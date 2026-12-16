package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.ContentVault
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files

/**
 * Archivos grandes en flujo (docs/diseno-archivos-grandes-y-presentacion.md
 * §1) entre dos motores: varios fragmentos, contenido identico al llegar,
 * fichero v2 en el receptor, el pie que cruza el ultimo fragmento, los
 * sobres soltados al confirmar, copiar en flujo, y el reenvio.
 */
class ArchivosGrandesEngineJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()
    private val almacenes = mutableMapOf<String, SecureStorage>()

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
        ).also {
            it.abridorDocumento = AbridorDocumento { origen, desde ->
                val f = File(origen)
                if (!f.exists()) {
                    null
                } else {
                    f.inputStream().also { e ->
                        var quedan = desde
                        val basura = ByteArray(64 * 1024)
                        while (quedan > 0) {
                            val n = e.read(basura, 0, minOf(quedan, basura.size.toLong()).toInt())
                            if (n < 0) break
                            quedan -= n
                        }
                    }
                }
            }
            it.start(); motores.add(it); almacenes[it.peerId] = storage
        }
    }

    /** Un documento en disco: desde la 1.20.0 el origen es un URI, no un flujo. */
    private fun documento(nombre: String, datos: ByteArray): File =
        File(raiz, nombre).also { it.writeBytes(datos) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-grandes").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 60_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, chat: String) = m.state.value.messages(chat)

    @Test
    fun unArchivoDeVariosFragmentosLlegaEnteroYEnFlujo() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("saludo") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }

        // 3,5 MB: cuatro fragmentos, y un pie que se reparte con el ultimo.
        val contenido = ByteArray(3_500_000) { (it * 13 + it / 1000).toByte() }
        val pie = "p".repeat(3000)
        val doc = documento("grande.bin", contenido)
        val id = bruno.sendAttachmentStream(ana.peerId, "grande.bin", contenido.size.toLong(), doc.absolutePath, pie)
        assertEquals("cuatro fragmentos anunciados", 4, almacenes[bruno.peerId]!!.transferencia(id)?.totalFrag)
        assertTrue("la copia local de Bruno va en flujo", ContentVault.esFlujo(File(File(raiz, "att_bruno"), id)))

        espera("Ana tiene el adjunto") {
            mensajes(ana, bruno.peerId).any { it.attachment?.name == "grande.bin" && it.attachment?.enCurso == false }
        }
        val enAna = mensajes(ana, bruno.peerId).first { it.attachment?.name == "grande.bin" }
        assertEquals("el pie llega entero", pie, enAna.attachment?.pie)
        assertEquals("y el tamaño", contenido.size.toLong(), enAna.attachment?.sizeBytes)
        val ficheroAna = File(File(raiz, "att_ana"), enAna.id)
        assertTrue("fichero por fragmentos en Ana", ContentVault.esPorFragmentos(ficheroAna))
        assertArrayEquals("contenido identico", contenido, ana.readAttachment(enAna.id))
        val copia = ByteArrayOutputStream()
        ana.copiarAdjuntoA(enAna.id, copia)
        assertArrayEquals("copiar en flujo da lo mismo", contenido, copia.toByteArray())

        espera("todo confirmado en Bruno") { mensajes(bruno, ana.peerId).first { it.id == id }.state == MessageState.ACKED }
        assertTrue("los sobres confirmados se sueltan", (0 until 4).all { almacenes[bruno.peerId]!!.blobOf("$id-$it")?.isEmpty() == true })
        assertTrue("y no queda nada en la cola", almacenes[bruno.peerId]!!.pendingOutgoingIds(ana.peerId, incluirEnviados = true).isEmpty())

        // Ana lo reenvia a Bruno en flujo: llega como uno nuevo.
        ana.reenviarAdjunto(enAna.id, bruno.peerId)
        espera("Bruno recibe el reenvio") {
            mensajes(bruno, ana.peerId).any { !it.outgoing && it.attachment?.name == "grande.bin" && it.attachment?.enCurso == false }
        }
        val reenviado = mensajes(bruno, ana.peerId).first { !it.outgoing && it.attachment?.name == "grande.bin" && it.attachment?.enCurso == false }
        assertArrayEquals("identico tras el reenvio", contenido, bruno.readAttachment(reenviado.id))
    }

    @Test
    fun unTamanoFalsoSeAbortaYSeLimpia() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        val contenido = ByteArray(10_000)
        val lanzo = runCatching {
            bruno.sendAttachmentStream(ana.peerId, "falso.bin", 20_000L, documento("falso.bin", contenido).absolutePath)
        }.isFailure
        assertTrue("mide distinto de lo anunciado: lanza", lanzo)
        assertTrue("sin fragmentos en cola", almacenes[bruno.peerId]!!.pendingOutgoingIds(ana.peerId, incluirEnviados = true).isEmpty())
        assertEquals("sin fichero a medias", 0, File(raiz, "att_bruno").listFiles()?.size ?: 0)
        assertTrue("y sin transferencia", almacenes[bruno.peerId]!!.transferenciasActivas("outgoing").isEmpty())
        assertTrue("y sin burbuja", mensajes(bruno, ana.peerId).none { it.attachment != null })
    }
}
