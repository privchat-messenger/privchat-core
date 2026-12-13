package es.secureaudit.p2pmsg.transport

/**
 * La frontera con arti (el Tor en Rust): lo que el transporte le pide y lo
 * que arti le devuelve. Son bytes, cadenas, enteros y un handle opaco; no
 * cruza ningun objeto de dominio (docs/diseno-multiplataforma.md §3.7). En la
 * JVM la implementa [ArtiNative] por JNI (`ArtiNative.jvm.kt`); en iOS sera
 * la hermana `extern "C"` por cinterop (B1).
 */
interface FronteraArti {

    fun load(): Boolean

    fun nativeStart(
        stateDir: String,
        cacheDir: String,
        hsSeed: ByteArray,
        logFilter: String,
        bridges: String,
        ptBinary: String,
        callback: ArtiCallback,
    ): Long

    fun nativeBridgesInUse(handle: Long): Int

    fun nativeOnionAddress(handle: Long): String?

    fun nativeTorHttpPost(
        handle: Long,
        host: String,
        port: Int,
        useTls: Boolean,
        path: String,
        contentType: String,
        body: String,
    ): String?

    /**
     * GET HTTP a traves de Tor. Lo usan la comprobacion de version nueva del
     * APK directo (lote de endurecimiento, punto 4) y las teselas del mapa en
     * linea (docs/diseno-lugar-en-mapa.md §7.2): el mismo camino que
     * [nativeTorHttpPost], sin cuerpo, pero devolviendo **bytes**.
     *
     * Devuelve `[codigo HTTP en 2 bytes, big-endian] ++ cuerpo` si hubo
     * respuesta (un 404 tambien lo es: las teselas lo distinguen de un
     * fallo), o null si no hubo (sin circuito, TLS malo, plazo vencido,
     * respuesta de mas de [tope] bytes, cuerpo cortado). [userAgent] vacio =
     * sin cabecera; [plazoMs] cubre conectar, TLS y leer. La parte nativa
     * recorta [tope] a 1 MiB y [plazoMs] a 60 s (docs/diseno-frontera-nativa.md).
     */
    fun nativeTorHttpGet(
        handle: Long,
        host: String,
        port: Int,
        useTls: Boolean,
        path: String,
        accept: String,
        userAgent: String,
        tope: Int,
        plazoMs: Int,
    ): ByteArray?

    /**
     * Peticion **cruda** del monedero de Monero (docs/diseno-monedero-monero.md
     * §4.1): wallet2 arma la peticion HTTP entera y arti solo la lleva a un
     * `.onion` y trae la respuesta entera (cabeceras y cuerpo) hasta que el
     * nodo cierra. [para] = 0 sincronizar (circuitos apartados de la
     * mensajeria), 1 emitir (un circuito nuevo cada vez, §4.3). La parte
     * nativa rechaza lo que no sea `.onion` y recorta [tope] a 64 MiB y
     * [plazoMs] a 5 min. Por defecto null: solo la JVM lo tiene (en Apple el
     * monedero no existe, D9).
     */
    fun nativeTorPeticionCruda(
        handle: Long,
        host: String,
        port: Int,
        peticion: ByteArray,
        tope: Int,
        plazoMs: Int,
        para: Int,
    ): ByteArray? = null

    fun nativeSend(handle: Long, address: String, data: ByteArray): Boolean

    fun nativeAddChannelService(handle: Long, seed: ByteArray): String?

    fun nativeRemoveChannelService(handle: Long, onion: String): Boolean

    fun nativeChannelFetch(handle: Long, onion: String, request: ByteArray): ByteArray?

    /** Otro circuito con un canal o un directo (O286; `channel_renew` en `arti-jni`). Bloquea. Donde no existe, false. */
    fun nativeChannelRenew(handle: Long, onion: String): Boolean = false

    // ---- Llamadas (docs/diseno-videollamadas.md §15.4) ----
    //
    // Por defecto «no hay»: una plataforma cuya biblioteca nativa aún no las
    // trae compila igual y la app no ofrece llamar. La llamada es un
    // identificador con propiedad en Rust, como el nodo.

    /** Quien llama: publica el onion de la llamada con [semilla] (32 B al azar). 0 si no se pudo. */
    fun nativeLlamadaPublicar(handle: Long, semilla: ByteArray): Long = 0

    /** El onion de sala (§5.4 de las llamadas en grupo): atiende hasta [maxCaminos] caminos a la vez. 0 si no se pudo. */
    fun nativeLlamadaPublicarSala(handle: Long, semilla: ByteArray, maxCaminos: Int): Long = 0

    /** La dirección del onion de una llamada publicada, sin «.onion». */
    fun nativeLlamadaOnion(llamada: Long): String? = null

    /** Quien contesta: abre [caminos] (1 o 2) caminos aislados al onion. 0 si no se pudo. */
    fun nativeLlamadaConectar(handle: Long, onion: String, caminos: Int): Long = 0

    /** Por el camino [camino], o por todos los confirmados si es negativo. Nunca bloquea. */
    fun nativeLlamadaEnviar(llamada: Long, camino: Int, datos: ByteArray): Boolean = false

    /** Desde ahora [camino] recibe todo lo que se difunde. */
    fun nativeLlamadaConfirmar(llamada: Long, camino: Int) {}

    /** El siguiente evento (`tipo | camino | datos`), esperando como mucho [plazoMs]; null si no hubo. */
    fun nativeLlamadaRecibir(handle: Long, llamada: Long, plazoMs: Int): ByteArray? = null

    /** Cuelga: retira el onion, corta los caminos y olvida la llamada. */
    fun nativeLlamadaCerrar(llamada: Long) {}

    fun nativeStop(handle: Long)
}

/**
 * La biblioteca nativa de arti de esta plataforma. [ruta], si se fija antes
 * del primer [load], obliga a cargar exactamente ese fichero y ningun otro
 * (el escritorio la fija: docs/diseno-frontera-nativa.md).
 */
expect object ArtiNative : FronteraArti {
    var ruta: String?
}

interface ArtiCallback {
    fun onStatus(status: String)

    fun onMessage(data: ByteArray)

    fun onChannelRequest(onion: String, request: ByteArray): ByteArray?

    fun onInvitationRequest(request: ByteArray): ByteArray?
}
