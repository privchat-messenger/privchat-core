package es.secureaudit.p2pmsg.monero

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.PagoPayload
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.chat.ChatEngine
import es.secureaudit.privchat.chat.MessageState
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Enviar Monero a un contacto desde el chat, de punta a punta
 * (docs/diseno-monedero-monero.md §6.1, fase 1): dos [ChatEngine] de verdad
 * por un transporte en memoria y dos monederos de verdad contra un `monerod
 * --regtest` local, unidos por [PagosMonero].
 *
 * Ana pide la dirección → el teléfono de Bruno contesta solo con una
 * subdirección nueva etiquetada «Ana» → Ana paga 0,5 XMR → aviso con la clave
 * de la transacción → Bruno lo comprueba **antes de sincronizar** → tras 10
 * bloques, el monedero de Bruno ve la entrada en esa subdirección. Y con el
 * monedero de Bruno apagado, «no disponible».
 */
class PagosMoneroRegtestTest {

    private lateinit var raiz: File
    private lateinit var regtest: RegtestLocal
    private val motores = mutableListOf<ChatEngine>()
    private val abiertos = mutableListOf<Monedero>()

    @Before
    fun preparar() {
        regtest = RegtestLocal().arrancar()
        raiz = Files.createTempDirectory("privchat-pagos").toFile()
    }

    @After
    fun limpiar() {
        for (m in abiertos) runCatching { m.cerrar() }
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        if (::regtest.isInitialized) regtest.close()
        if (::raiz.isInitialized) raiz.deleteRecursively()
    }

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
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun emparejar(a: ChatEngine, b: ChatEngine) {
        b.addContactFromInvitation(a.createInvitation("Bruno"), "Ana")
        b.sendText(a.peerId, "hola")
        espera("el saludo llega") { a.state.value.messages(b.peerId).any { it.body == "hola" } }
        a.sendText(b.peerId, "hola a ti")
        espera("confirmada") { a.state.value.messages(b.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED } }
    }

    private fun monedero(n: String): Monedero =
        MotorMoneroJni.crear(File(raiz, n).absolutePath, n.repeat(64).take(64).toByteArray(), RedMonero.REGTEST, 0, "English", regtest.tcp)
            .also { it.conectar(regtest.nodo); abiertos.add(it) }

    @Test
    fun anaPagaABrunoDesdeElChat() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        emparejar(ana, bruno)
        val mAna = monedero("a")
        val mBruno = monedero("b")
        regtest.minar(mAna.direccion(), 120)
        mAna.sincronizar()
        mBruno.sincronizar()

        // Bruno: el monedero abierto de la pantalla (aquí, el de la prueba).
        var brunoEncendido = true
        val pagosBruno = PagosMonero(
            bruno, RedMonero.REGTEST, MotorMoneroJni::validarDireccion,
            usarMonedero = { bloque -> if (brunoEncendido) { bloque(mBruno); true } else false },
            nombreDe = { "Ana" }, enFondo = { Thread(it).start() },
        )
        val pagosAna = PagosMonero(
            ana, RedMonero.REGTEST, MotorMoneroJni::validarDireccion,
            usarMonedero = { bloque -> bloque(mAna); true },
            nombreDe = { "Bruno" }, enFondo = { Thread(it).start() },
        )
        val direcciones = LinkedBlockingQueue<Pair<ByteArray, String>>()
        val noDisponibles = CopyOnWriteArrayList<ByteArray>()
        val pagosRecibidos = CopyOnWriteArrayList<PagoPayload.Enviado>()
        pagosAna.alRecibirDireccion = { _, id, d -> direcciones.add(id to d) }
        pagosAna.alNoDisponible = { _, id -> noDisponibles.add(id) }
        pagosBruno.alRecibirPago = { _, p -> pagosRecibidos.add(p) }

        bruno.anunciaMonero = true
        bruno.sendText(ana.peerId, "pásame lo de la cena")
        espera("Ana ve el monedero de Bruno") { ana.soportaMonero(bruno.peerId) }

        // 1. Pedir → la dirección vuelve sola.
        val id = pagosAna.pedirDireccion(bruno.peerId)
        val (idVuelta, direccion) = direcciones.poll(30, TimeUnit.SECONDS) ?: error("no volvió la dirección")
        assertArrayEquals(id, idVuelta)
        assertEquals("una subdirección", 2, MotorMoneroJni.validarDireccion(RedMonero.REGTEST, direccion))
        assertTrue("no es la principal", direccion != mBruno.direccion())

        // 2. Ana paga (la pantalla enseñaría la comisión y pediría el PIN) y avisa.
        val importe = RedMonero.ATOMICAS_POR_XMR / 2
        val comision = mAna.prepararEnvio(direccion, importe, 0)
        assertTrue(comision > 0)
        val envio = mAna.confirmarEnvio(direccion, importe)
        pagosAna.avisarEnviado(bruno.peerId, id, importe, envio)

        // 3. Bruno: la burbuja y la comprobación con la clave, sin sincronizar.
        espera("Bruno ve la burbuja") { bruno.state.value.messages(ana.peerId).any { it.pago != null } }
        espera("y su monedero el aviso") { pagosRecibidos.isNotEmpty() }
        val aviso = pagosRecibidos.single()
        assertEquals(importe, aviso.importe)
        assertEquals(envio.txid, aviso.txidHex())
        val c = mBruno.comprobarPago(aviso.txidHex(), aviso.claveTxHex(), direccion)
        assertEquals("comprobado con la clave antes de sincronizar", importe, c.recibido)
        assertTrue(c.enPool)
        espera("la burbuja de Ana confirmada") { ana.state.value.messages(bruno.peerId).any { it.pago != null && it.state == MessageState.ACKED } }

        // 4. Confirmado en la cadena: el monedero de Bruno lo ve en ESA subdirección.
        regtest.minar(mAna.direccion(), 10)
        mBruno.sincronizar()
        val entrada = mBruno.historial().single { it.entra && it.txid == envio.txid }
        assertEquals(importe, entrada.importe)
        assertEquals(1, entrada.subdireccion)
        assertEquals(importe, mBruno.saldo().desbloqueado)

        // 5. Una dirección que llega dos veces, o sin pedirla, no se usa.
        bruno.enviarPago(ana.peerId, PagoPayload.Direccion(id, direccion))
        Thread.sleep(1500)
        assertTrue("la repetida se ignora", direcciones.isEmpty())

        // 6. Con el monedero de Bruno apagado: «no disponible».
        brunoEncendido = false
        val id2 = pagosAna.pedirDireccion(bruno.peerId)
        espera("no disponible") { noDisponibles.any { it.contentEquals(id2) } }
        assertTrue(direcciones.isEmpty())
    }
}
