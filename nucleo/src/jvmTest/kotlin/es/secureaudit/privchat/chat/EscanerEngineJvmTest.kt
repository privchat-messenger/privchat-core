package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.escaner.CodecImagen
import es.secureaudit.p2pmsg.escaner.EscanerPdf
import es.secureaudit.p2pmsg.escaner.FiltroEscaner
import es.secureaudit.p2pmsg.escaner.OrigenesEscaner
import es.secureaudit.p2pmsg.escaner.PaginasEscaneadas
import es.secureaudit.p2pmsg.escaner.Raster
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import javax.imageio.IIOImage
import javax.imageio.ImageIO
import javax.imageio.ImageWriteParam
import javax.imageio.stream.MemoryCacheImageOutputStream
import kotlin.random.Random

/**
 * El PDF del escáner entre dos motores de verdad (docs/diseno-escaner-pdf.md
 * §5, «nada nuevo en el cable»): sale de `PaginasEscaneadas` como lo hace la
 * pantalla, se manda con `OrigenesEscaner.enviar` y llega al otro lado byte a
 * byte. Los dos caminos: el pequeño (en memoria, el bucket justo) y el grande
 * (en flujo, leyendo el origen `escaner:` por el abridor envuelto).
 */
class EscanerEngineJvmTest {

    private val codec = object : CodecImagen {
        override fun descodificar(bytes: ByteArray, ladoMax: Int): Raster? {
            val img = ImageIO.read(ByteArrayInputStream(bytes)) ?: return null
            val px = IntArray(img.width * img.height)
            img.getRGB(0, 0, img.width, img.height, px, 0, img.width)
            return Raster(img.width, img.height, px).reducida(ladoMax)
        }

        override fun codificar(r: Raster, calidad: Int): ByteArray {
            val img = BufferedImage(r.ancho, r.alto, BufferedImage.TYPE_INT_RGB)
            img.setRGB(0, 0, r.ancho, r.alto, r.pixeles, 0, r.ancho)
            val salida = ByteArrayOutputStream()
            val escritor = ImageIO.getImageWritersByFormatName("jpeg").next()
            MemoryCacheImageOutputStream(salida).use { flujo ->
                escritor.output = flujo
                val p = escritor.defaultWriteParam.apply {
                    compressionMode = ImageWriteParam.MODE_EXPLICIT
                    compressionQuality = calidad / 100f
                }
                escritor.write(null, IIOImage(img, null, null), p)
            }
            escritor.dispose()
            return salida.toByteArray()
        }
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        return ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 3 },
        ).also {
            // Lo que hace cada plataforma al arrancar.
            it.abridorDocumento = OrigenesEscaner.envolver(null)
            it.start()
            motores.add(it)
        }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-escaner").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(segundos: Int, descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + segundos * 1000L
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun emparejados(): Pair<ChatEngine, ChatEngine> {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera(20, "el saludo llega a Ana") { ana.state.value.messages(bruno.peerId).any { it.body == "hola" } }
        return ana to bruno
    }

    /** Una «foto» de [w]x[h]: ruido, para que el JPEG pese como una página de verdad (o más). */
    private fun foto(w: Int, h: Int, semilla: Int): ByteArray {
        val rnd = Random(semilla)
        val px = IntArray(w * h) { Raster.argb(200 + rnd.nextInt(55), 190 + rnd.nextInt(65), rnd.nextInt(256)) }
        return codec.codificar(Raster(w, h, px), 95)
    }

    private fun recibido(ana: ChatEngine, bruno: ChatEngine, nombre: String): ByteArray {
        val m = ana.state.value.messages(bruno.peerId).first { it.attachment?.name == nombre }
        val salida = ByteArrayOutputStream()
        ana.copiarAdjuntoA(m.attachment!!.id, salida)
        return salida.toByteArray()
    }

    @Test
    fun unPdfPequenoLlegaEntero() {
        val (ana, bruno) = emparejados()
        val paginas = PaginasEscaneadas(File(raiz, "escaner"))
        val orden = listOf(paginas.anadir(foto(600, 850, 1)) to 0, paginas.anadir(foto(600, 850, 2)) to 1)
        val doc = paginas.preparar(orden, FiltroEscaner.DOCUMENTO, codec, "Factura")
        assertTrue("cabe en memoria: ${doc.tamano}", doc.tamano <= EscanerPdf.EN_MEMORIA)
        val esperado = doc.enMemoria()

        OrigenesEscaner.enviar(bruno, ana.peerId, "Factura.pdf", doc)
        paginas.cerrar()

        espera(30, "el PDF llega a Ana") { ana.state.value.messages(bruno.peerId).any { it.attachment?.name == "Factura.pdf" } }
        assertArrayEquals(esperado, recibido(ana, bruno, "Factura.pdf"))
        assertTrue(String(esperado, Charsets.ISO_8859_1).startsWith("%PDF-1.4"))
    }

    @Test
    fun unPdfGrandeSaleEnFlujoYLlegaEntero() {
        val (ana, bruno) = emparejados()
        val paginas = PaginasEscaneadas(File(raiz, "escaner"))
        // Ruido a 2400x1700 y calidad 88: cada página pasa de 1,5 MB, así
        // que 14 superan con creces el umbral del flujo.
        val orden = (0 until 14).map { paginas.anadir(foto(1700, 2400, 10 + it)) to 0 }
        val doc = paginas.preparar(orden, FiltroEscaner.COLOR, codec, "Contrato")
        assertTrue("va en flujo: ${doc.tamano}", doc.tamano > EscanerPdf.EN_MEMORIA)
        val esperado = doc.enMemoria()

        OrigenesEscaner.enviar(bruno, ana.peerId, "Contrato.pdf", doc)
        // El origen ya no existe: el motor lo copió a su bóveda dentro de la llamada.
        paginas.cerrar()

        espera(180, "el PDF grande llega a Ana") {
            ana.state.value.messages(bruno.peerId).any { m ->
                m.attachment?.name == "Contrato.pdf" && m.attachment.sizeBytes == esperado.size.toLong()
            }
        }
        // Y la copia local del que lo mandó es el mismo PDF.
        val salida = ByteArrayOutputStream()
        val mio = bruno.state.value.messages(ana.peerId).first { it.attachment?.name == "Contrato.pdf" }
        bruno.copiarAdjuntoA(mio.attachment!!.id, salida)
        assertArrayEquals(esperado, salida.toByteArray())
        assertEquals(esperado.size, recibido(ana, bruno, "Contrato.pdf").size)
        assertArrayEquals(esperado, recibido(ana, bruno, "Contrato.pdf"))
    }
}
