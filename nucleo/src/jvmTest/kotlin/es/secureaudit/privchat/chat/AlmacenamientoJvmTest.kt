package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Collections

/**
 * Ajustes → Almacenamiento y los avisos nuevos (19-11-2026), entre motores de
 * verdad:
 *
 * 1. El aviso de un adjunto dice lo mismo que la lista («📷 Foto», «📄 x.pdf»)
 *    y el de un lugar, «📍 …», no el `geo:` en crudo.
 * 2. [ChatEngine.usoDeArchivos] ve cada archivo con su chat, su clase y su
 *    tamaño en disco; [ChatEngine.borrarArchivos] lo quita del chat y del disco.
 * 3. «Vaciar temporales» solo borra lo que lleva rato sin tocarse y nunca
 *    lo protegido (la caché de Tor).
 */
class AlmacenamientoJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        return ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
    }

    @Before
    fun preparar() {
        TextosMotor.traductor = null
        raiz = Files.createTempDirectory("privchat-almacen").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, chat: String) = m.state.value.messages(chat)

    @Test
    fun avisosMedidaYBorrado() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        val avisos = Collections.synchronizedList(mutableListOf<String>())
        ana.onIncomingText = { _, texto -> avisos.add(texto) }
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")

        bruno.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        bruno.sendText(ana.peerId, "Plaza Mayor\ngeo:40.4155,-3.7074?z=17")
        bruno.sendAttachment(ana.peerId, "IMG_2041.jpg", ByteArray(5_000) { it.toByte() }, "")
        bruno.sendAttachment(ana.peerId, "factura.pdf", ByteArray(8_000) { (it * 7).toByte() }, "")
        espera("los dos archivos llegan a Ana") { mensajes(ana, bruno.peerId).count { it.attachment != null && !it.attachment!!.enCurso } == 2 }
        espera("y sus avisos") { avisos.size >= 4 }

        // 1. Los avisos, como la lista.
        assertTrue("el texto sale tal cual: $avisos", "hola" in avisos)
        assertTrue("el lugar con su nombre: $avisos", "📍 Plaza Mayor" in avisos)
        assertTrue("la foto por su clase: $avisos", "📷 Foto" in avisos)
        assertTrue("el pdf con su nombre: $avisos", "📄 factura.pdf" in avisos)
        assertFalse("nada de «Adjunto:»: $avisos", avisos.any { it.startsWith("Adjunto:") })

        // 2. La medida.
        val uso = ana.usoDeArchivos()
        val deBruno = uso.deChat(bruno.peerId)
        assertEquals("dos archivos del chat con Bruno", 2, deBruno.size)
        assertEquals(setOf(ClaseArchivo.FOTO, ClaseArchivo.DOCUMENTO), deBruno.map { it.clase }.toSet())
        assertTrue("el tamaño es el del disco (cifrado: algo más que el original)", deBruno.all { it.bytes >= 5_000 })
        assertEquals("el pdf es el más grande", "factura.pdf", uso.masGrandes(1).single().nombre)
        assertEquals(1, uso.porChat.size)
        assertEquals(uso.bytesChats, uso.porChat.single().bytes)
        assertFalse("los recibidos no son salientes", deBruno.any { it.saliente })
        assertTrue("Bruno ve los suyos como salientes", bruno.usoDeArchivos().deChat(ana.peerId).all { it.saliente })

        // ...y el borrado: solo el pdf, del chat y del disco.
        val pdf = deBruno.first { it.clase == ClaseArchivo.DOCUMENTO }
        ana.borrarArchivos(listOf(pdf.msgId))
        assertFalse("el fichero ya no está", File(File(raiz, "att_ana"), pdf.msgId).exists())
        assertFalse("ni el mensaje", mensajes(ana, bruno.peerId).any { it.id == pdf.msgId })
        assertEquals("queda la foto", listOf(ClaseArchivo.FOTO), ana.usoDeArchivos().deChat(bruno.peerId).map { it.clase })
        assertEquals("Bruno conserva los suyos", 2, bruno.usoDeArchivos().deChat(ana.peerId).size)

        // La medida entera, con las carpetas de un aparato de prueba.
        val carpetas = CarpetasAlmacen(
            mensajes = listOf(File(raiz, "ana.db")),
            archivos = File(raiz, "att_ana"),
        )
        val medida = Almacenamiento.medir(carpetas, ana.usoDeArchivos())
        assertTrue("la base ocupa algo", medida.partes.getValue(ParteAlmacen.MENSAJES) > 0)
        assertTrue("los archivos, al menos la foto", medida.partes.getValue(ParteAlmacen.ARCHIVOS) >= 5_000)
        assertEquals(medida.partes.values.sum(), medida.total)
    }

    @Test
    fun vaciarTemporalesRespetaLoRecienteYLoProtegido() {
        val cache = File(raiz, "cache").apply { mkdirs() }
        val viejo = File(cache, "copia_tmp").apply { writeBytes(ByteArray(4_000)) }
        val carpetaVieja = File(cache, "paquetes").apply { mkdirs() }
        File(carpetaVieja, "p.bin").writeBytes(ByteArray(2_000))
        val reciente = File(cache, "enviando.mp4").apply { writeBytes(ByteArray(3_000)) }
        val tor = File(cache, "tor_cache").apply { mkdirs() }
        File(tor, "dir.sqlite3").writeBytes(ByteArray(9_000))
        val haceUnaHora = System.currentTimeMillis() - 3_600_000
        for (f in listOf(viejo, carpetaVieja, File(carpetaVieja, "p.bin"), tor, File(tor, "dir.sqlite3"))) f.setLastModified(haceUnaHora)

        val carpetas = CarpetasAlmacen(
            mensajes = emptyList(),
            archivos = File(raiz, "nada"),
            temporales = listOf(cache),
            nuncaVaciar = setOf("tor_cache"),
        )
        assertEquals("se cuentan los temporales menos Tor", 9_000L, Almacenamiento.medir(carpetas, UsoArchivos(emptyList())).partes[ParteAlmacen.TEMPORALES])
        val liberado = Almacenamiento.vaciarTemporales(carpetas)
        assertEquals("se liberan los dos viejos", 6_000L, liberado)
        assertFalse(viejo.exists())
        assertFalse(carpetaVieja.exists())
        assertTrue("lo reciente se queda", reciente.exists())
        assertTrue("la caché de Tor no se toca", File(tor, "dir.sqlite3").exists())
    }

    @Test
    fun clasesPorNombre() {
        assertEquals(ClaseArchivo.FOTO, ClaseArchivo.de("IMG_1.JPG"))
        assertEquals(ClaseArchivo.FOTO, ClaseArchivo.de("pegatina-gato.webp"))
        assertEquals(ClaseArchivo.VIDEO, ClaseArchivo.de("video-1.mp4"))
        assertEquals(ClaseArchivo.VOZ, ClaseArchivo.de("nota-voz-3.opus"))
        assertEquals(ClaseArchivo.VOZ, ClaseArchivo.de("lo-que-sea.c2", "voz"))
        assertEquals(ClaseArchivo.AUDIO, ClaseArchivo.de("cancion.mp3"))
        assertEquals(ClaseArchivo.DOCUMENTO, ClaseArchivo.de("factura.pdf"))
        assertEquals(ClaseArchivo.DOCUMENTO, ClaseArchivo.de("hoja.xlsx"))
        assertEquals(ClaseArchivo.OTRO, ClaseArchivo.de("europa.mbtiles"))
        assertEquals(ClaseArchivo.HISTORIA, ClaseArchivo.de("x.jpg", "reel"))
    }
}
