package es.secureaudit.p2pmsg.transport

/* Relleno del objetivo linuxX64 de vigilancia; ver comun/Plataforma.native.kt. */

private const val PENDIENTE = "nativo: pendiente de B1 (iOS)"

actual object ArtiNative : FronteraArti {
    actual var ruta: String? = null
    override fun load(): Boolean = TODO(PENDIENTE)
    override fun nativeStart(stateDir: String, cacheDir: String, hsSeed: ByteArray, logFilter: String, bridges: String, ptBinary: String, callback: ArtiCallback): Long = TODO(PENDIENTE)
    override fun nativeBridgesInUse(handle: Long): Int = TODO(PENDIENTE)
    override fun nativeOnionAddress(handle: Long): String? = TODO(PENDIENTE)
    override fun nativeTorHttpPost(handle: Long, host: String, port: Int, useTls: Boolean, path: String, contentType: String, body: String): String? = TODO(PENDIENTE)
    override fun nativeTorHttpGet(handle: Long, host: String, port: Int, useTls: Boolean, path: String, accept: String, userAgent: String, tope: Int, plazoMs: Int): ByteArray? = TODO(PENDIENTE)
    override fun nativeSend(handle: Long, address: String, data: ByteArray): Boolean = TODO(PENDIENTE)
    override fun nativeAddChannelService(handle: Long, seed: ByteArray): String? = TODO(PENDIENTE)
    override fun nativeRemoveChannelService(handle: Long, onion: String): Boolean = TODO(PENDIENTE)
    override fun nativeChannelFetch(handle: Long, onion: String, request: ByteArray): ByteArray? = TODO(PENDIENTE)
    override fun nativeStop(handle: Long): Unit = TODO(PENDIENTE)
}
