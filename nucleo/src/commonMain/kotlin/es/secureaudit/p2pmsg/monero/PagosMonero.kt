package es.secureaudit.p2pmsg.monero

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.protocol.PagoPayload
import es.secureaudit.privchat.chat.ChatEngine

/**
 * Enviar Monero a un contacto desde el chat (docs/diseno-monedero-monero.md
 * §6.1): lo que une el cable (`PAGO` en [ChatEngine]) con el monedero.
 *
 * - **Bruno** contesta solo a «pídeme una dirección»: con su monedero
 *   ([usarMonedero], sin red: una subdirección nueva no gasta ni enseña el
 *   saldo) crea una subdirección etiquetada con el nombre de Ana y se la
 *   devuelve. Con el monedero apagado contesta «no disponible».
 * - **Ana** pide ([pedirDireccion]) y recibe la dirección en [alRecibirDireccion]
 *   solo si contesta a una petición suya a ese contacto, aún sin usar, y es
 *   una **subdirección** de la red del monedero. Paga con su monedero (la
 *   pantalla enseña la comisión y pide el PIN) y avisa con [avisarEnviado].
 *
 * [usarMonedero] lo pone la app: usa el monedero abierto si la pantalla lo
 * tiene (nunca dos wallet2 sobre los mismos ficheros) o lo abre sin red y lo
 * cierra; devuelve false si está apagado. Todo lo que toca el monedero va en
 * [enFondo], nunca en el hilo de recepción del motor.
 */
class PagosMonero(
    private val motor: ChatEngine,
    private val red: Int,
    private val validar: (red: Int, direccion: String) -> Int,
    private val usarMonedero: (bloque: (Monedero) -> Unit) -> Boolean,
    private val nombreDe: (peerId: String) -> String,
    private val enFondo: (() -> Unit) -> Unit,
) {

    /** Ana: la dirección que contestó [peerId] a la petición [id]. */
    @kotlin.concurrent.Volatile
    var alRecibirDireccion: ((peerId: String, id: ByteArray, direccion: String) -> Unit)? = null

    /** Ana: [peerId] tiene el monedero apagado. */
    @kotlin.concurrent.Volatile
    var alNoDisponible: ((peerId: String, id: ByteArray) -> Unit)? = null

    /** Bruno: llegó el aviso de un pago (la burbuja ya está en el chat). */
    @kotlin.concurrent.Volatile
    var alRecibirPago: ((peerId: String, pago: PagoPayload.Enviado) -> Unit)? = null

    // Lo pedido y sin contestar: peer → ids (hex). Una dirección solo vale una vez.
    private val pedidas = HashMap<String, MutableSet<String>>()
    private val cerrojo = Cerrojo()

    init {
        motor.alPago = { de, pago -> atender(de, pago) }
    }

    /** Ana pide a [peerId] una dirección. Devuelve el id de la petición. */
    fun pedirDireccion(peerId: String): ByteArray {
        val id = CryptoPrimitives.randomBytes(PagoPayload.ID_BYTES)
        bloqueado(cerrojo) { pedidas.getOrPut(peerId) { HashSet() }.add(PagoPayload.hex(id)) }
        motor.enviarPago(peerId, PagoPayload.Pedir(id))
        return id
    }

    /** Ana avisa a [peerId] del pago hecho a la dirección de la petición [id]. */
    fun avisarEnviado(peerId: String, id: ByteArray, importe: Long, envio: EnvioMonero): String {
        val txid = PagoPayload.deHex(envio.txid) ?: error("txid no válido")
        val claves = envio.claveTx.chunked(64).map { PagoPayload.deHex(it) ?: error("clave no válida") }
        return motor.enviarPago(peerId, PagoPayload.Enviado(id, importe, txid, claves))
    }

    private fun atender(de: String, pago: PagoPayload.Pago) {
        when (pago) {
            is PagoPayload.Pedir -> enFondo { contestar(de, pago.id) }
            is PagoPayload.Direccion -> {
                val clave = PagoPayload.hex(pago.id)
                val era = bloqueado(cerrojo) { pedidas[de]?.remove(clave) == true }
                when {
                    !era -> Log.w(TAG, "Dirección de ${de.take(8)} que no se pidió (o ya usada): se ignora")
                    validar(red, pago.direccion) != 2 -> Log.w(TAG, "Dirección de ${de.take(8)} que no es una subdirección de esta red: se ignora")
                    else -> alRecibirDireccion?.invoke(de, pago.id, pago.direccion)
                }
            }
            is PagoPayload.NoDisponible -> {
                val era = bloqueado(cerrojo) { pedidas[de]?.remove(PagoPayload.hex(pago.id)) == true }
                if (era) alNoDisponible?.invoke(de, pago.id)
            }
            is PagoPayload.Enviado -> alRecibirPago?.invoke(de, pago)
        }
    }

    /** Bruno: una subdirección nueva para [de], o «no disponible». */
    private fun contestar(de: String, id: ByteArray) {
        var direccion: String? = null
        val abierto = runCatching {
            usarMonedero { m -> direccion = m.subdireccionNueva(nombreDe(de)).second }
        }.onFailure { Log.w(TAG, "No se pudo crear la subdirección para ${de.take(8)}", it) }.getOrDefault(false)
        val respuesta = direccion?.takeIf { abierto }?.let { PagoPayload.Direccion(id, it) } ?: PagoPayload.NoDisponible(id)
        runCatching { motor.enviarPago(de, respuesta) }.onFailure { Log.w(TAG, "Respuesta de pago a ${de.take(8)} no enviada", it) }
    }

    companion object {
        private const val TAG = "PagosMonero"
    }
}
