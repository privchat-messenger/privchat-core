package es.secureaudit.p2pmsg.audio

/**
 * La frontera JNI con `privchat_codec2` (codec2-jni/src/lib.rs): codificar y
 * descodificar voz Codec2 para la nota de voz por la malla
 * (docs/diseno-codec2-voip.md §2).
 *
 * Vive aquí, en la capa de plataforma (no en `commonMain`), igual que Opus:
 * el códec de Opus es del sistema (MediaCodec en Android, Concentus en el PC,
 * AVFoundation en iOS) y Codec2 es una biblioteca nativa propia que cada
 * plataforma carga a su manera. Android y el escritorio comparten este `jvmMain`
 * por JNI; iPhone tendrá su hermana por cinterop en `iosMain`. `commonMain`
 * (`VozMalla`, `ChatEngine`) solo ve bytes: nunca toca audio.
 *
 * Entra y sale **PCM de 16 kHz mono little-endian**, como las notas Opus; el
 * remuestreo a los 8 kHz de Codec2 lo hace el módulo nativo.
 */
object Codec2Nativo {

    @Volatile
    private var cargada = false

    /**
     * Ruta absoluta de la biblioteca, para el escritorio empaquetado (que no
     * tiene un `java.library.path` útil). En Android se queda null y se carga
     * por nombre desde `nativeLibraryDir`, como `privchat_arti`.
     */
    @Volatile
    var ruta: String? = null

    @Synchronized
    fun cargar(): Boolean {
        if (cargada) return true
        return try {
            val absoluta = ruta
            if (absoluta != null) System.load(absoluta) else System.loadLibrary("privchat_codec2")
            cargada = true
            true
        } catch (e: UnsatisfiedLinkError) {
            false
        }
    }

    val disponible: Boolean get() = cargar()

    private external fun nativeCodificar(pcm16: ByteArray, modo: Int): ByteArray?
    private external fun nativeDescodificar(frames: ByteArray, modo: Int): ByteArray?
    private external fun nativeDuracionMs(framesLen: Int, modo: Int): Int

    /**
     * Codifica PCM de 16 kHz mono LE a tramas Codec2 del [modo] dado
     * ([es.secureaudit.p2pmsg.protocol.VozMalla.MODO_1300] o `MODO_1200`).
     * Devuelve las tramas, o null si la biblioteca no está.
     */
    fun codificar(pcm16le: ByteArray, modo: Int): ByteArray? {
        if (!cargar()) return null
        return nativeCodificar(pcm16le, modo)
    }

    /** Descodifica tramas Codec2 a PCM de 16 kHz mono LE. Null si no hay biblioteca. */
    fun descodificar(frames: ByteArray, modo: Int): ByteArray? {
        if (!cargar()) return null
        return nativeDescodificar(frames, modo)
    }

    /** Milisegundos de voz de esas tramas, para la burbuja (sin descodificar). */
    fun duracionMs(framesLen: Int, modo: Int): Int {
        if (!cargar()) return 0
        return nativeDuracionMs(framesLen, modo)
    }
}
