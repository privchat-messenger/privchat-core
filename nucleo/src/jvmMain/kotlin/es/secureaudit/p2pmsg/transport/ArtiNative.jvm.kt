package es.secureaudit.p2pmsg.transport

/**
 * La frontera JNI con `privchat_arti` (arti-jni/src/lib.rs): las nueve
 * funciones y el objeto de callback. Es el codigo que vivia en
 * `ArtiNative.kt` hasta la 2.8, ahora como `actual` de la JVM.
 */
actual object ArtiNative : FronteraArti {

    @Volatile
    private var loaded = false

    @Volatile
    actual var ruta: String? = null

    @Synchronized
    override fun load(): Boolean {
        if (loaded) return true
        return try {
            val absoluta = ruta
            // Sin respaldo a `loadLibrary` si hay ruta fijada: si quien
            // arranca dijo cual es la biblioteca buena, cargar otra --la que
            // toque encontrar por el camino de busqueda del sistema-- es
            // exactamente lo que no se quiere.
            if (absoluta != null) System.load(absoluta) else System.loadLibrary("privchat_arti")
            loaded = true
            true
        } catch (e: UnsatisfiedLinkError) {
            false
        }
    }

    external override fun nativeStart(
        stateDir: String,
        cacheDir: String,
        hsSeed: ByteArray,
        logFilter: String,
        bridges: String,
        ptBinary: String,
        callback: ArtiCallback,
    ): Long

    external override fun nativeBridgesInUse(handle: Long): Int

    external override fun nativeOnionAddress(handle: Long): String?

    external override fun nativeTorHttpPost(
        handle: Long,
        host: String,
        port: Int,
        useTls: Boolean,
        path: String,
        contentType: String,
        body: String,
    ): String?

    external override fun nativeTorHttpGet(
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

    external override fun nativeTorPeticionCruda(
        handle: Long,
        host: String,
        port: Int,
        peticion: ByteArray,
        tope: Int,
        plazoMs: Int,
        para: Int,
    ): ByteArray?

    external override fun nativeSend(handle: Long, address: String, data: ByteArray): Boolean

    external override fun nativeAddChannelService(handle: Long, seed: ByteArray): String?

    external override fun nativeRemoveChannelService(handle: Long, onion: String): Boolean

    external override fun nativeChannelFetch(handle: Long, onion: String, request: ByteArray): ByteArray?

    external override fun nativeChannelRenew(handle: Long, onion: String): Boolean

    external override fun nativeLlamadaPublicar(handle: Long, semilla: ByteArray): Long

    external override fun nativeLlamadaPublicarSala(handle: Long, semilla: ByteArray, maxCaminos: Int): Long

    external override fun nativeLlamadaOnion(llamada: Long): String?

    external override fun nativeLlamadaConectar(handle: Long, onion: String, caminos: Int): Long

    external override fun nativeLlamadaEnviar(llamada: Long, camino: Int, datos: ByteArray): Boolean

    external override fun nativeLlamadaConfirmar(llamada: Long, camino: Int)

    external override fun nativeLlamadaRecibir(handle: Long, llamada: Long, plazoMs: Int): ByteArray?

    external override fun nativeLlamadaCerrar(llamada: Long)

    external override fun nativeStop(handle: Long)
}
