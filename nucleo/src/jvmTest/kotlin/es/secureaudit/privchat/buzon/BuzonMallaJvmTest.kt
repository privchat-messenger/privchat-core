package es.secureaudit.privchat.buzon

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.MedioTcpPrueba
import es.secureaudit.p2pmsg.transport.RedDePrueba
import es.secureaudit.p2pmsg.transport.RoutingTransport
import es.secureaudit.p2pmsg.transport.TransporteCerca
import es.secureaudit.privchat.chat.ChatEngine
import es.secureaudit.privchat.chat.MessageState
import es.secureaudit.privchat.malla.ClienteMalla
import es.secureaudit.privchat.malla.EscritorProto
import es.secureaudit.privchat.malla.LectorProto
import es.secureaudit.privchat.malla.Meshtastic
import es.secureaudit.privchat.malla.TransporteMalla
import es.secureaudit.privchat.malla.TuboMalla
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Fase 4 de la malla (docs/diseno-meshtastic.md §12): el Buzón de casa como
 * pasarela de su dueño. Berta está fuera, sin internet y con un nodo; su
 * Buzón tiene otro nodo en casa. Por el aire (una radio falsa, como en
 * `TransporteMallaJvmTest`): Berta le deja al Buzón lo que tiene para Ana y
 * le pide lo suyo, y lo que Ana dejó en casa le llega a Berta por radio.
 * Ana sigue con «internet» (el bus) y la red de casa.
 */
class BuzonMallaJvmTest {

    private class NodoFalso(val numero: Long, val radio: RadioFalsa) : TuboMalla {
        lateinit var cliente: ClienteMalla
        override val activo = true

        override fun enviar(mensaje: ByteArray): Boolean {
            val l = LectorProto(mensaje)
            while (l.siguiente()) when (l.campo) {
                3 -> {
                    val id = l.varint()
                    entregar(EscritorProto().apply { mensaje(3, EscritorProto().apply { uint32(1, numero) }.resultado()) }.resultado())
                    val lora = EscritorProto().apply { uint32(1, 1); uint32(2, 0); uint32(7, Meshtastic.REGION_EU_868.toLong()); uint32(8, 3); bool(9, true) }.resultado()
                    entregar(EscritorProto().apply { mensaje(5, EscritorProto().apply { mensaje(6, lora) }.resultado()) }.resultado())
                    entregar(EscritorProto().apply { uint32(7, id) }.resultado())
                }
                1 -> {
                    val p = (Meshtastic.deRadio(EscritorProto().apply { mensaje(2, l.bytes()) }.resultado()) as Meshtastic.DelNodo.Paq).paquete
                    val carga = p.datos!!.carga
                    entregar(EscritorProto().apply { mensaje(11, EscritorProto().apply { uint32(2, 15); uint32(3, 16); uint32(4, p.id) }.resultado()) }.resultado())
                    radio.emitir(this, carga)
                }
                else -> l.saltar()
            }
            return true
        }

        fun entregar(fromRadio: ByteArray) = cliente.recibir(fromRadio)

        fun oir(de: Long, carga: ByteArray) {
            val datos = EscritorProto().apply { uint32(1, Meshtastic.PUERTO_PRIVADO.toLong()); bytes(2, carga) }.resultado()
            val paquete = EscritorProto().apply { fixed32(1, de); fixed32(2, Meshtastic.DIFUSION); mensaje(4, datos); fixed32(6, 1); float(8, 6.5f) }.resultado()
            entregar(EscritorProto().apply { mensaje(2, paquete) }.resultado())
        }

        override fun cerrar() {}
    }

    private class RadioFalsa {
        val nodos = CopyOnWriteArrayList<NodoFalso>()
        fun emitir(de: NodoFalso, carga: ByteArray) {
            for (otro in nodos) if (otro !== de) otro.oir(de.numero, carga)
        }
    }

    private class Extremo(
        val engine: ChatEngine,
        val loopback: LoopbackTransport,
        val cerca: TransporteCerca,
        val malla: TransporteMalla?,
        val storage: SecureStorage,
    ) {
        val direccion: String get() = loopback.myAddress()
        val peerId: String get() = engine.peerId
    }

    private lateinit var raiz: File
    private val extremos = mutableListOf<Extremo>()
    private val radio = RadioFalsa()

    private fun extremo(etiqueta: String, nodo: Long? = null): Extremo {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val loopback = LoopbackTransport("loopback://${identity.peerId}")
        val cerca = TransporteCerca(identity.peerId)
        cerca.anadirMedio(MedioTcpPrueba(etiqueta))
        val malla = nodo?.let { n ->
            val falso = NodoFalso(n, radio)
            radio.nodos.add(falso)
            val cliente = ClienteMalla(falso)
            falso.cliente = cliente
            TransporteMalla(identity.peerId).also { t -> t.conectar(cliente); cliente.arrancar(); t.encendido = true }
        }
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = RoutingTransport(loopback, null, cerca, malla),
            displayName = etiqueta,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start() }
        malla?.contactos = {
            engine.state.value.contacts.mapNotNull { c ->
                val dir = c.address ?: return@mapNotNull null
                TransporteMalla.Contacto(c.peerId, dir, { engine.clavesCercaRenovadasCon(c.peerId) })
            }
        }
        return Extremo(engine, loopback, cerca, malla, storage).also { extremos.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-buzon-malla").toFile()
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
    }

    @After
    fun limpiar() {
        for (e in extremos) runCatching { e.malla?.parar() }
        for (e in extremos) runCatching { e.cerca.parar() }
        for (e in extremos) runCatching { e.engine.close() }
        RedDePrueba.limpiar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, ms: Long = 40_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(e: Extremo, peer: String) = e.engine.state.value.messages(peer)

    private fun emparejados(a: Extremo, b: Extremo) {
        b.engine.addContactFromInvitation(a.engine.createInvitation(a.engine.peerId.take(4)), "a")
        b.engine.sendText(a.peerId, "hola")
        espera("el saludo") { mensajes(a, b.peerId).any { it.body == "hola" } }
        a.engine.sendText(b.peerId, "hola a ti")
        espera("la respuesta") { mensajes(b, a.peerId).any { it.body == "hola a ti" } }
        espera("la clave del par renovada en los dos") {
            a.engine.sendDummy(b.peerId)
            b.engine.sendDummy(a.peerId)
            Thread.sleep(150)
            a.engine.clavesCercaRenovadasCon(b.peerId) != null && b.engine.clavesCercaRenovadasCon(a.peerId) != null
        }
    }

    @Test
    fun bertaFueraDeCasaYSinInternetLlegaASuBuzonPorRadio() {
        val ana = extremo("ana")
        val berta = extremo("berta", nodo = 1001)
        val buzon = extremo("buzon", nodo = 1002)
        emparejados(ana, berta)
        val servidor = ServidorBuzon(buzon.storage, buzon.engine, buzon.cerca).also { it.arrancar() }
        val peerBuzon = berta.engine.addContactFromInvitation(servidor.invitacion(), "Mi Buzón")
        berta.engine.sendDummy(peerBuzon)
        espera("el Buzón reconoce a su dueña") { servidor.dueno() == berta.peerId }
        val cliente = ClienteBuzon(berta.storage, berta.engine, berta.cerca).also { it.arrancar() }
        cliente.emparejar(peerBuzon)
        cliente.setPermitido(ana.peerId, true)
        Buzon.depositante(ana.engine, ana.cerca)
        // La clave del par con el Buzón también renovada (la malla no manda sin ella).
        espera("claves del par Berta–Buzón renovadas") {
            berta.engine.sendDummy(peerBuzon); buzon.engine.sendDummy(berta.peerId); Thread.sleep(150)
            berta.engine.clavesCercaRenovadasCon(peerBuzon) != null && buzon.engine.clavesCercaRenovadasCon(berta.peerId) != null
        }
        espera("los dos nodos listos") { berta.malla!!.nodoPuedeEmitir && buzon.malla!!.nodoPuedeEmitir }
        cliente.porRadio = { berta.malla!!.nodoPuedeEmitir }
        cliente.torEnLinea = { false }

        // Se va el «internet» para todos: Ana habla con el Buzón por la red de
        // casa, y Berta, lejos, solo por radio.
        LoopbackNetwork.unregisterAll()
        berta.cerca.parar()
        ana.cerca.activarContacto(berta.peerId, berta.direccion, { ana.engine.clavesCercaCon(berta.peerId) }, System.currentTimeMillis() + 600_000)
        espera("Ana da con el Buzón") { berta.direccion in ana.cerca.estado.value.buzones }
        ana.engine.sendText(berta.peerId, "te lo dejo en casa")
        espera("el Buzón guarda lo de Ana para Berta") { servidor.guardados().first >= 1 }
        ana.cerca.parar()

        // Berta, lejos, escribe a Ana: no hay Tor ni enlace; y pide a su Buzón por radio.
        berta.engine.sendText(ana.peerId, "desde el monte")
        cliente.ultimaSincronizacion = 0
        println(">>> buzon=${cliente.buzon()} direccion=${berta.storage.getOnionAddress(peerBuzon)} porRadio=${cliente.porRadio()} internet=${cliente.internet()}")
        assertTrue("toca sincronizar por radio", cliente.sincronizarSiToca())
        espera("el Buzón guarda lo de Berta para Ana (llegó por radio)", 60_000) { servidor.guardados().second >= 1 }
        espera("y lo de Ana le llega a Berta por radio", 60_000) {
            berta.malla!!.mantenimiento(); buzon.malla!!.mantenimiento()
            mensajes(berta, ana.peerId).any { it.body == "te lo dejo en casa" }
        }
        // Lo que Berta mandó a Ana quedó «por radio» (salió por la malla; Ana no lo oyó) y además en el Buzón.
        val estado = mensajes(berta, ana.peerId).first { it.body == "desde el monte" }.state
        println(">>> estado de «desde el monte» en Berta: $estado")
        assertTrue("por radio, no $estado", estado == MessageState.POR_RADIO)
    }
}
