package es.secureaudit.p2pmsg.monero

/**
 * La frontera JNI con `privchat_monero` (monero-jni/src/jni.cpp), el monedero
 * de Monero sobre wallet2 oficial (docs/diseno-monedero-monero.md §2.1).
 *
 * Como [es.secureaudit.p2pmsg.audio.Codec2Nativo]: Android y el escritorio
 * comparten este `jvmMain`; iPhone tendrá su hermana por cinterop. La
 * biblioteca **no** se carga al arrancar la app: solo al encender el monedero
 * (§2.1), así que quien no lo usa no mete wallet2 en su proceso.
 *
 * Aquí solo está la frontera cruda; el uso es [MonederoJni]. Los secretos van
 * en `ByteArray` (contraseña, semilla), nunca en `String`, y quien llama los
 * pone a ceros.
 */
object MoneroNativo {

    /**
     * La única puerta de red del monedero: la biblioteca da la petición HTTP
     * entera y espera la respuesta HTTP entera (cabeceras y cuerpo), o null si
     * no se pudo. [para] es [PARA_SINCRONIZAR] o [PARA_EMITIR]: emitir va por
     * otro circuito (§4.3). Se llama desde el hilo dueño del monedero, nunca
     * desde el de la pantalla.
     */
    fun interface Transporte {
        fun peticion(host: String, puerto: String, peticion: ByteArray, plazoMs: Int, para: Int): ByteArray?
    }

    const val PARA_SINCRONIZAR = 0
    const val PARA_EMITIR = 1

    // Códigos de privchat_monero.h.
    const val OK = 0
    const val ERROR = -1
    const val PARADO = -2
    const val SIN_RED = -3
    const val FONDOS = -4
    const val NO_PREPARADO = -5
    const val DIRECCION = -6
    const val CONTRASENA = -7

    // Redes (privchat_monero.h).
    const val RED_PRINCIPAL = 0
    const val RED_STAGENET = 2
    const val RED_REGTEST = 100

    @Volatile
    private var cargada = false

    /** Ruta absoluta (escritorio empaquetado y pruebas); null en Android. */
    @Volatile
    var ruta: String? = null

    @Synchronized
    fun cargar(): Boolean {
        if (cargada) return true
        return try {
            val absoluta = ruta
            if (absoluta != null) System.load(absoluta) else System.loadLibrary("privchat_monero")
            cargada = true
            true
        } catch (e: UnsatisfiedLinkError) {
            false
        }
    }

    val disponible: Boolean get() = cargar()

    @JvmStatic external fun nativeVersion(): String
    @JvmStatic external fun nativeCrear(
        ruta: String, contrasena: ByteArray, red: Int, altura: Long, idioma: String,
        transporte: Transporte, error: Array<String?>,
    ): LongArray
    @JvmStatic external fun nativeRestaurar(
        ruta: String, contrasena: ByteArray, red: Int, semilla: ByteArray, altura: Long,
        transporte: Transporte, error: Array<String?>,
    ): LongArray
    @JvmStatic external fun nativeAbrir(
        ruta: String, contrasena: ByteArray, red: Int, transporte: Transporte, error: Array<String?>,
    ): LongArray
    @JvmStatic external fun nativeConectar(asa: Long, nodo: String): Int
    @JvmStatic external fun nativeAlturaNodo(asa: Long): Long
    @JvmStatic external fun nativeSincronizar(asa: Long): LongArray
    @JvmStatic external fun nativeAlturaSincronizada(asa: Long): Long
    @JvmStatic external fun nativeSaldo(asa: Long): LongArray
    @JvmStatic external fun nativeDireccion(asa: Long): String?
    @JvmStatic external fun nativeSubdireccionNueva(asa: Long, etiqueta: String): String?
    @JvmStatic external fun nativeSubdirecciones(asa: Long): String?
    @JvmStatic external fun nativeSemilla(asa: Long): ByteArray?
    @JvmStatic external fun nativeAlturaInicio(asa: Long): Long
    @JvmStatic external fun nativeHistorial(asa: Long): String?
    @JvmStatic external fun nativeClaveTx(asa: Long, txid: String): String?
    @JvmStatic external fun nativePonerNota(asa: Long, txid: String, nota: ByteArray): Int
    @JvmStatic external fun nativePrepararEnvio(asa: Long, direccion: String, importe: Long, prioridad: Int): LongArray
    @JvmStatic external fun nativeConfirmarEnvio(asa: Long, direccion: String, importe: Long): Array<String?>
    @JvmStatic external fun nativeComprobarPago(asa: Long, txid: String, clave: String, direccion: String): LongArray
    @JvmStatic external fun nativeValidarDireccion(red: Int, direccion: String): Int
    @JvmStatic external fun nativeGuardar(asa: Long): Int
    @JvmStatic external fun nativeParar(asa: Long)
    @JvmStatic external fun nativeCerrar(asa: Long)
    @JvmStatic external fun nativeError(asa: Long): String
}
