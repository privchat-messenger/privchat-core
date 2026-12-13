package es.secureaudit.p2pmsg.traduccion

/**
 * La biblioteca `privchat_voz` (voz-jni: whisper.cpp, MIT) en la JVM: Android
 * y escritorio. Como `privchat_traductor`, se carga **la primera vez que se
 * transcribe**, no al arrancar la app.
 *
 * El texto vuelve como bytes UTF-8. Lo que vuelve de `cargar` es un
 * identificador, no un puntero.
 */
object VozNativa : MotorVoz {

    /** Ruta absoluta de la biblioteca (escritorio); null = `System.loadLibrary` (Android). */
    @Volatile
    var ruta: String? = null

    private var cargada = false

    @Synchronized
    fun cargarBiblioteca(): Boolean {
        if (cargada) return true
        return try {
            val absoluta = ruta
            if (absoluta != null) System.load(absoluta) else System.loadLibrary("privchat_voz")
            cargada = true
            true
        } catch (e: UnsatisfiedLinkError) {
            false
        }
    }

    @JvmStatic private external fun nativeCargar(modelo: ByteArray, detector: ByteArray, error: Array<String?>): Long
    @JvmStatic private external fun nativeTranscribir(id: Long, pcm: FloatArray, idioma: String?, hilos: Int, idiomaSal: Array<String?>, error: Array<String?>): ByteArray?
    @JvmStatic private external fun nativeTranscribirRapido(id: Long, pcm: FloatArray, idioma: String?, hilos: Int, idiomaSal: Array<String?>, error: Array<String?>): ByteArray?
    @JvmStatic private external fun nativeAvance(): Int
    @JvmStatic private external fun nativeCancelar()
    @JvmStatic private external fun nativeSoltar(id: Long): Int
    @JvmStatic private external fun nativeCargados(): Int

    /** El último error de la nativa, para el registro (nunca lleva texto del usuario). */
    @Volatile
    var ultimoError: String? = null
        private set

    override fun cargar(modelo: ByteArray, detector: ByteArray): Long {
        if (!cargarBiblioteca()) return 0
        val e = arrayOfNulls<String>(1)
        val id = nativeCargar(modelo, detector, e)
        if (id == 0L) ultimoError = e[0]
        return id
    }

    override fun transcribir(id: Long, pcm: FloatArray, idioma: String?, hilos: Int): MotorVoz.Transcrito? {
        if (!cargarBiblioteca()) return null
        val e = arrayOfNulls<String>(1)
        val lengua = arrayOfNulls<String>(1)
        val r = nativeTranscribir(id, pcm, idioma, hilos, lengua, e)
        if (r == null) {
            ultimoError = e[0]
            return null
        }
        return MotorVoz.Transcrito(r.toString(Charsets.UTF_8), lengua[0].orEmpty())
    }

    override fun transcribirRapido(id: Long, pcm: FloatArray, idioma: String?, hilos: Int): MotorVoz.Transcrito? {
        if (!cargarBiblioteca()) return null
        val e = arrayOfNulls<String>(1)
        val lengua = arrayOfNulls<String>(1)
        val r = try {
            nativeTranscribirRapido(id, pcm, idioma, hilos, lengua, e)
        } catch (_: UnsatisfiedLinkError) {
            // Una biblioteca anterior a esta función: el camino de siempre.
            return transcribir(id, pcm, idioma, hilos)
        }
        if (r == null) {
            ultimoError = e[0]
            return null
        }
        return MotorVoz.Transcrito(r.toString(Charsets.UTF_8), lengua[0].orEmpty())
    }

    override fun avance(): Int = if (cargada) nativeAvance() else 0

    override fun cancelar() {
        if (cargada) nativeCancelar()
    }

    override fun soltar(id: Long) {
        if (cargarBiblioteca()) nativeSoltar(id)
    }

    fun cargados(): Int = if (cargarBiblioteca()) nativeCargados() else 0
}
