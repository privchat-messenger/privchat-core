package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.mapaConcurrente

/**
 * Transporte en memoria, dentro del propio dispositivo.
 *
 * Existe porque [TorHiddenServiceTransport] todavia no tiene runtime (arti /
 * Orbot) y sin un transporte no hay forma de ejercitar el protocolo completo.
 * Lo que va por este bus son exactamente los mismos bytes que irian por Tor:
 * el sobre cifrado que produce la capa de sesion. Nadie descifra por atajo,
 * ni se comparte estado entre los dos extremos.
 *
 * Lo que NO simula: latencia real, perdida de paquetes, reordenacion, ni la
 * desanonimizacion que Tor evita. El dia que exista el transporte real, lo
 * unico que cambia es que implementacion de [Transport] se inyecta.
 */
object LoopbackNetwork {

    private val listeners = mapaConcurrente<String, (ByteArray) -> Unit>()

    /** Quien atiende peticiones de invitacion en cada direccion (2.0). */
    private val invitaciones = mapaConcurrente<String, (ByteArray) -> ByteArray?>()

    fun registerInvitationHandler(address: String, handler: (ByteArray) -> ByteArray?) {
        invitaciones[address] = handler
    }

    /** La peticion, contestada en linea por el motor de la otra direccion; null si nadie escucha. */
    fun fetchInvitation(address: String, request: ByteArray): ByteArray? =
        invitaciones[address]?.invoke(request.copyOf())

    // Entrega en un hilo aparte: si el emisor y el receptor comparten el hilo,
    // un `send` acaba llamando al `onMessage` del otro extremo dentro de la
    // misma pila y cualquier bloqueo se convierte en un interbloqueo.
    private val delivery = HiloUnico("loopback-delivery")

    fun register(address: String, onMessage: (ByteArray) -> Unit) {
        listeners[address] = onMessage
    }

    fun unregister(address: String) {
        listeners.remove(address)
        invitaciones.remove(address)
    }

    fun unregisterAll() {
        listeners.clear()
        invitaciones.clear()
    }

    fun isReachable(address: String): Boolean = listeners.containsKey(address)

    /** Devuelve false si nadie escucha en esa direccion (peer "desconectado"). */
    fun deliver(address: String, data: ByteArray): Boolean {
        val listener = listeners[address] ?: return false
        delivery.ejecutar {
            runCatching { listener(data.copyOf()) }
        }
        return true
    }
}

class LoopbackTransport(private val address: String) : Transport, TransporteInvitaciones, AtiendeInvitaciones {

    override fun listen(onMessage: (ByteArray) -> Unit) {
        LoopbackNetwork.register(address, onMessage)
    }

    override var manejadorInvitaciones: ((ByteArray) -> ByteArray?)? = null
        set(value) {
            field = value
            if (value != null) LoopbackNetwork.registerInvitationHandler(address, value)
        }

    override fun invitationFetch(onion: String, request: ByteArray): ByteArray? =
        LoopbackNetwork.fetchInvitation(onion, request)

    override fun send(address: String, data: ByteArray): Boolean =
        LoopbackNetwork.deliver(address, data)

    override fun myAddress(): String = address

    fun stop() = LoopbackNetwork.unregister(address)
}
