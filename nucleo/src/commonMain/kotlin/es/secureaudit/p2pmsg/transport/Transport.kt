package es.secureaudit.p2pmsg.transport

interface Transport {
    fun listen(onMessage: (ByteArray) -> Unit)
    fun send(address: String, data: ByteArray): Boolean
    fun myAddress(): String

    /**
     * Como [send], pero **nunca por el enlace cercano** («En persona»,
     * docs/diseno-sin-internet.md §8.2): el relleno existe para tapar la
     * cadencia ante quien mira la red Tor, y por radio o red local quien
     * está cerca ya ve que hay un enlace; mandarle relleno solo gastaría
     * batería. Un transporte sin camino cercano lo trata como un envío.
     */
    fun enviarRelleno(address: String, data: ByteArray): Boolean = send(address, data)

    /**
     * Si lo que se mande ahora a [address] lo recoge su Buzón y no el
     * contacto (docs/diseno-buzon.md §5): el mensaje queda «en su Buzón» y no
     * «entregado» hasta que el contacto lo confirme.
     */
    fun esBuzon(address: String): Boolean = false

    /**
     * Si lo último que se mandó a [address] salió **por la malla LoRa**
     * (docs/diseno-meshtastic.md §7): el mensaje queda «por radio» hasta que
     * el contacto lo confirme, para que quien lo mandó sepa por dónde fue.
     */
    fun esPorRadio(address: String): Boolean = false

    /**
     * Envía **solo por la malla LoRa**, nunca por Tor ni por el enlace
     * cercano (docs/diseno-codec2-voip.md §2). Lo usa la nota de voz Codec2
     * (bucket [es.secureaudit.p2pmsg.protocol.Buckets.EXACTO]): su sobre mide
     * el tamaño exacto de la voz, que no es uno de los cuatro cuantos, así que
     * por Tor sería una fuga de P2. El motor marca esas filas como «voz» y las
     * manda por aquí; **nunca** por [send]. Un transporte sin malla devuelve
     * false (y el mensaje espera a que haya radio; no cae a Tor).
     */
    fun enviarSoloMalla(address: String, data: ByteArray): Boolean = false

    /**
     * Si **ahora mismo** hay alguna vía por la que un sobre a [address] podría
     * salir (docs/diseno-panico-y-voz.md §3.3): un enlace cercano vivo, Tor
     * con el onion publicado y la autoprueba de vuelta, o un nodo de malla
     * encendido que pueda emitir. Lo usa el aviso de pánico para no esperar
     * en vano: sin vía viva, el tope de la ventana es cero y se tritura en el
     * acto. No abre nada ni prueba nada; mira el estado que ya hay. Un
     * transporte que no sabe decirlo responde que sí (el de las pruebas).
     */
    fun hayViaViva(address: String): Boolean = true
}

/**
 * Lo que el gestor de canales necesita del transporte, y nada mas: publicar
 * el servicio onion de un canal propio, despublicarlo, y sondear uno ajeno.
 * [TorTransport] lo implementa sobre arti; el arnes instrumentado lo falsea
 * con un bus en memoria para probar el ciclo publicador-lector sin red.
 */
interface TransporteLlamadas {
    /**
     * El transporte de una llamada (docs/diseno-videollamadas.md §15.4):
     * [llamadaPublicar] para quien llama (onion nuevo, devuelve el
     * identificador y la dirección), [llamadaConectar] para quien contesta.
     * Los eventos de [llamadaRecibir] son `tipo(1) | camino(1) | datos`:
     * 0 = mensaje, 1 = camino nuevo, 2 = camino caído. [TorTransport] lo hace
     * sobre arti; las pruebas, con un bus en memoria.
     */
    fun llamadaPublicar(semilla: ByteArray): Pair<Long, String>?

    /**
     * El onion **de sala** de un participante (docs/diseno-llamadas-grupo-y-directos.md
     * §5.4): como [llamadaPublicar], pero atiende a varios pares a la vez,
     * hasta [maxCaminos] caminos vivos (dos por par y margen). Lo demas es
     * igual: los eventos llevan el numero de camino, y a cada camino se le
     * manda con [llamadaEnviar]. Null si este transporte no lo hace.
     */
    fun salaPublicar(semilla: ByteArray, maxCaminos: Int): Pair<Long, String>? = null
    fun llamadaConectar(onion: String, caminos: Int): Long?
    fun llamadaEnviar(llamada: Long, camino: Int, datos: ByteArray): Boolean
    fun llamadaConfirmar(llamada: Long, camino: Int)
    fun llamadaRecibir(llamada: Long, plazoMs: Int): ByteArray?
    fun llamadaCerrar(llamada: Long)

    companion object {
        const val EVENTO_MENSAJE: Byte = 0
        const val EVENTO_CAMINO_NUEVO: Byte = 1
        const val EVENTO_CAMINO_CAIDO: Byte = 2
        /** Camino «todos los confirmados» de [llamadaEnviar] (voz y control, con prioridad). */
        const val TODOS = -1
        /** Un solo camino, el menos atascado, por la cola de vídeo (sin prioridad). */
        const val UNO_VIDEO = -2

        /**
         * El vídeo de una **sala** (docs/diseno-llamadas-grupo-y-directos.md §7):
         * por la cola de vídeo (sin prioridad) de **ese** camino. Un onion de
         * sala atiende a varios pares y cada uno tiene sus caminos: con
         * [UNO_VIDEO] «el menos atascado» podría ser el de otra persona. Las
         * llamadas 1:1 no lo usan.
         */
        const val VIDEO_POR_CAMINO = -100
        fun videoPor(camino: Int): Int = VIDEO_POR_CAMINO - camino
    }
}

interface TransporteCanales {
    fun addChannelService(seed: ByteArray): String?
    fun removeChannelService(onion: String): Boolean
    fun channelFetch(onion: String, request: ByteArray): ByteArray?

    /**
     * Pide **otro circuito** con ese onion (O286): lo llama quien mira un directo cuando el que tiene baja por debajo
     * de lo que el directo necesita. El circuito nuevo se abre al lado, sin dejar de usar el que hay; si entra, los
     * [channelFetch] siguientes van por él. Bloquea lo que tarde el encuentro (hasta 45 s): desde un hilo que pueda
     * esperar. False = no hay otro (tope de la hora, no entró, o este transporte no sabe hacerlo): se sigue igual.
     */
    fun otroCircuito(onion: String): Boolean = false
}

/**
 * Pedir el resto de una invitacion compacta al onion de quien la reparte
 * (PrivChat 2.0, docs/diseno-firmas-postcuanticas.md §4.3). Es el mismo
 * gesto que sondear un canal —un flujo, una peticion, una respuesta, sin
 * cache— contra el servicio de mensajeria en vez del de un canal.
 * [TorTransport] lo hace con `nativeChannelFetch`; el bus en memoria lo
 * resuelve entre motores para probarlo sin red.
 */
interface TransporteInvitaciones {
    /** Bloquea hasta un minuto. Null si el otro no responde o no es una respuesta. */
    fun invitationFetch(onion: String, request: ByteArray): ByteArray?
}

/** El otro lado del mismo gesto: quien atiende las peticiones que llegan a mi direccion. */
interface AtiendeInvitaciones {
    var manejadorInvitaciones: ((request: ByteArray) -> ByteArray?)?
}

class TorHiddenServiceTransport private constructor() : Transport {
    override fun listen(onMessage: (ByteArray) -> Unit) {
        throw NotImplementedError("Requiere runtime con acceso a la red Tor (arti/Orbot).")
    }

    override fun send(address: String, data: ByteArray): Boolean {
        throw NotImplementedError("Requiere runtime con acceso a la red Tor.")
    }

    override fun myAddress(): String {
        throw NotImplementedError("Requiere runtime con acceso a la red Tor.")
    }

    companion object {
        fun create(): TorHiddenServiceTransport = TorHiddenServiceTransport()
    }
}
