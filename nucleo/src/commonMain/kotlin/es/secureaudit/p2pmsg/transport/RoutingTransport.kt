package es.secureaudit.p2pmsg.transport

/**
 * Reparte los envíos según la forma de la dirección del destinatario, y
 * desde «En persona» (docs/diseno-sin-internet.md §5.3) también según si
 * hay un enlace cercano vivo con él.
 *
 * Existe porque los transportes tienen que convivir: el peer de prueba
 * vive dentro del dispositivo y solo se alcanza por el bus en memoria,
 * mientras que un contacto real se alcanza por su `.onion`. Sin esto,
 * activar Tor dejaría muerto al peer de prueba y con él la forma de probar
 * la app en un solo dispositivo.
 *
 * La regla cercana va **delante** de las otras dos y no necesita una forma
 * de dirección nueva: el transporte cercano indexa sus enlaces por la
 * misma dirección onion con la que el motor llama. Un extraño no puede
 * provocar el camino cercano porque un enlace vivo exige el secreto del
 * par; y si el enlace cae entre la comprobación y la escritura, `send`
 * devuelve false y el sobre sigue por Tor en el acto. El relleno nunca se
 * desvía ([enviarRelleno]).
 *
 * La dirección propia es la de Tor en cuanto el servicio onion está
 * publicado; hasta entonces, la del bus local. Es lo que acaba dentro de las
 * invitaciones, así que una invitación generada antes del bootstrap solo
 * sirve dentro del dispositivo — la UI avisa del estado.
 */
class RoutingTransport(
    private val loopback: LoopbackTransport,
    private val tor: TorTransport?,
    private val cerca: TransporteCerca? = null,
    /**
     * La malla LoRa (docs/diseno-meshtastic.md §7): el último recurso,
     * **solo cuando Tor no entrega**. Null donde no hay nodo.
     */
    private val malla: es.secureaudit.privchat.malla.TransporteMalla? = null,
) : Transport, TransporteInvitaciones, AtiendeInvitaciones {

    /** El mismo manejador para todos: quien pida por el bus, por Tor o por el enlace cercano recibe lo mismo. */
    override var manejadorInvitaciones: ((ByteArray) -> ByteArray?)? = null
        set(value) {
            field = value
            loopback.manejadorInvitaciones = value
            tor?.manejadorInvitaciones = value
            cerca?.manejadorInvitaciones = value
        }

    override fun invitationFetch(onion: String, request: ByteArray): ByteArray? {
        if (cerca?.enlaceVivo(onion) == true) {
            cerca.invitationFetch(onion, request)?.let { return it }
        }
        return when {
            onion.endsWith(ONION_SUFFIX) -> tor?.invitationFetch(onion, request)
            else -> loopback.invitationFetch(onion, request)
        }
    }

    override fun listen(onMessage: (ByteArray) -> Unit) {
        loopback.listen(onMessage)
        tor?.listen(onMessage)
        cerca?.listen(onMessage)
        malla?.listen(onMessage)
    }

    override fun send(address: String, data: ByteArray): Boolean {
        if (cerca?.enlaceVivo(address) == true && cerca.send(address, data)) { porRadio.remove(address); return true }
        if (enviarRelleno(address, data)) { porRadio.remove(address); return true }
        // Sin Tor (apagado, o un onion que no contesta): por radio, si el
        // interruptor está encendido y hay nodo. El relleno nunca pasa por aquí.
        if (malla?.send(address, data) == true) { porRadio.add(address); return true }
        return false
    }

    override fun enviarSoloMalla(address: String, data: ByteArray): Boolean {
        // La nota de voz Codec2 (docs/diseno-codec2-voip.md §2): SOLO por la
        // malla. Nunca cerca ni Tor —su sobre de tamaño exacto sería una fuga
        // de P2 por Tor—. Sin malla, o si la malla lo rechaza, devuelve false:
        // el mensaje espera a que haya radio; jamás cae a otra vía.
        val ok = malla?.send(address, data) == true
        if (ok) porRadio.add(address)
        return ok
    }

    override fun esBuzon(address: String): Boolean = cerca?.esBuzon(address) == true

    /**
     * Las vías del aviso de pánico (docs/diseno-panico-y-voz.md §3.3): la
     * misma cadena que [send], mirando solo el estado. Tor cuenta como viva
     * únicamente con el onion publicado **y** la autoprueba de vuelta
     * ([TorTransport.alcanzable], fallo 80: «Online» a secas no demuestra
     * nada); la malla, con el interruptor encendido y un nodo que pueda emitir
     * (lo que el nodo acepta sale aunque el teléfono ya esté triturando, §3.4).
     * El bus local de las pruebas siempre está vivo.
     */
    override fun hayViaViva(address: String): Boolean {
        if (cerca?.enlaceVivo(address) == true) return true
        if (!address.endsWith(ONION_SUFFIX)) return true
        if (tor != null && tor.status.value is TorStatus.Online && tor.alcanzable.value) return true
        return malla?.let { it.encendido && it.nodoPuedeEmitir } == true
    }

    /** Las direcciones cuyo último envío salió por la malla ([esPorRadio]). */
    private val porRadio = es.secureaudit.p2pmsg.comun.conjuntoConcurrente<String>()

    override fun esPorRadio(address: String): Boolean = address in porRadio

    override fun enviarRelleno(address: String, data: ByteArray): Boolean = when {
        address.endsWith(ONION_SUFFIX) -> tor?.send(address, data) ?: false
        else -> loopback.send(address, data)
    }

    override fun myAddress(): String {
        val onion = tor?.myAddress().orEmpty()
        return if (onion.isNotEmpty()) onion else loopback.myAddress()
    }

    fun stop() {
        malla?.parar()
        cerca?.parar()
        loopback.stop()
        tor?.stop()
    }

    private companion object {
        const val ONION_SUFFIX = ".onion"
    }
}
