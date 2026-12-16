package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.RoutingTransport
import es.secureaudit.privchat.chat.ChatEngine
import org.junit.After
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Fallo 107 (implementacion.md §4.111), visto el 12-10 con MeshCore entre el
 * Realme y ROOT: los trozos del Realme llegaban al teléfono ROOT y ROOT los
 * tiraba sin decir nada, porque la malla reconocía solo con la clave del par
 * renovada «en uso» y ROOT se había quedado atrás en el cambio de semilla
 * (lo del Realme no le llegaba, así que no se ponía al día nunca). Aquí: dos
 * motores de verdad con la clave renovada; a uno se le desfasa el estado del
 * par como entonces, y aun así reconoce el sello del otro.
 */
class MallaClavesJvmTest {

    private class Extremo(val engine: ChatEngine, val loopback: LoopbackTransport, val storage: SecureStorage) {
        val peerId: String get() = engine.peerId
    }

    private lateinit var raiz: File
    private val extremos = mutableListOf<Extremo>()

    private fun extremo(etiqueta: String): Extremo {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val loopback = LoopbackTransport("loopback://${identity.peerId}")
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = RoutingTransport(loopback, null, null),
            displayName = etiqueta,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start() }
        return Extremo(engine, loopback, storage).also { extremos.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-malla-claves").toFile()
    }

    @After
    fun limpiar() {
        for (e in extremos) runCatching { e.engine.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(que: String, ms: Long = 30_000, cond: () -> Boolean) {
        val fin = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < fin) { if (cond()) return; Thread.sleep(100) }
        assertTrue("tiempo agotado: $que", cond())
    }

    private fun emparejados(a: Extremo, b: Extremo) {
        b.engine.addContactFromInvitation(a.engine.createInvitation(a.peerId.take(4)), "a")
        b.engine.sendText(a.peerId, "hola")
        espera("el saludo") { a.engine.state.value.messages(b.peerId).any { it.body == "hola" } }
        a.engine.sendText(b.peerId, "hola a ti")
        espera("la respuesta") { b.engine.state.value.messages(a.peerId).any { it.body == "hola a ti" } }
        espera("la clave del par renovada en los dos") {
            a.engine.sendDummy(b.peerId); b.engine.sendDummy(a.peerId)
            Thread.sleep(150)
            a.engine.clavesCercaRenovadasCon(b.peerId) != null && b.engine.clavesCercaRenovadasCon(a.peerId) != null &&
                a.engine.claveCercaCon(b.peerId)!!.contentEquals(b.engine.claveCercaCon(a.peerId)!!)
        }
    }

    private fun reconoce(claves: es.secureaudit.p2pmsg.transport.Cerca.ClavesDelPar, k: ByteArray) = claves.aceptadas.any { it.contentEquals(k) }

    @Test
    fun conElEstadoDelParDesfasadoSeSigueReconociendoAlOtro() {
        val realme = extremo("realme")
        val root = extremo("root")
        emparejados(realme, root)
        val sello = realme.engine.clavesMallaCon(root.peerId)!!.anuncio
        // Lo de siempre: la renovada, la misma en los dos.
        assertTrue(sello.contentEquals(realme.engine.clavesCercaRenovadasCon(root.peerId)!!.anuncio))
        assertTrue(reconoce(root.engine.clavesMallaCon(realme.peerId)!!, sello))

        // ROOT se queda atrás: su estado del par no dice qué semilla usa el otro (no le llega nada suyo).
        root.storage.setParEstado(realme.peerId, 0, 0)
        assertNull("con lo de antes, ROOT ya no tenía claves para la malla y tiraba todo", root.engine.clavesCercaRenovadasCon(realme.peerId))
        val deRoot = root.engine.clavesMallaCon(realme.peerId)
        assertNotNull("con el arreglo sigue habiendo claves", deRoot)
        assertTrue("y reconoce el sello renovado del Realme", reconoce(deRoot!!, sello))

        // Y el Realme reconoce lo que ROOT selle mientras tanto (sea la renovada o la de identidad).
        assertTrue(reconoce(realme.engine.clavesMallaCon(root.peerId)!!, deRoot.anuncio))
    }
}
