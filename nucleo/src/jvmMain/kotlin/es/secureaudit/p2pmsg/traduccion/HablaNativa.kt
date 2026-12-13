package es.secureaudit.p2pmsg.traduccion

/**
 * La biblioteca `privchat_habla` (habla-jni) en la JVM: Android y escritorio.
 * Según dónde se compile lleva dentro sherpa-onnx con Supertonic-3 (Android,
 * Linux: con paquete) o habla con las voces del sistema (Windows, macOS).
 * Como las otras, se carga **la primera vez que se usa**, no al arrancar.
 *
 * El texto cruza como bytes UTF-8 y lo que vuelve es PCM en memoria. Lo que
 * vuelve de `cargar` es un identificador, no un puntero.
 */
object HablaNativa : MotorHabla {

    /** Ruta absoluta de la biblioteca (escritorio); null = `System.loadLibrary` (Android). */
    @Volatile
    var ruta: String? = null

    private var cargada = false

    @Synchronized
    fun cargarBiblioteca(): Boolean {
        if (cargada) return true
        return try {
            val absoluta = ruta
            if (absoluta != null) System.load(absoluta) else System.loadLibrary("privchat_habla")
            cargada = true
            true
        } catch (e: UnsatisfiedLinkError) {
            false
        }
    }

    @JvmStatic private external fun nativeConPaquete(): Boolean
    @JvmStatic private external fun nativeAdmite(idioma: String): Boolean
    @JvmStatic private external fun nativePoner(nombre: String, datos: ByteArray): Boolean
    @JvmStatic private external fun nativeCargar(hilos: Int, error: Array<String?>): Long
    @JvmStatic private external fun nativeSintetizar(id: Long, texto: ByteArray, idioma: String, frecuencia: IntArray, error: Array<String?>): FloatArray?
    @JvmStatic private external fun nativeCancelar()
    @JvmStatic private external fun nativeSoltar(id: Long): Int

    /** El último error de la nativa, para el registro (nunca lleva texto del usuario). */
    @Volatile
    var ultimoError: String? = null
        private set

    override val conPaquete: Boolean get() = cargarBiblioteca() && nativeConPaquete()

    override fun admite(idioma: String): Boolean = cargarBiblioteca() && nativeAdmite(idioma)

    override fun poner(nombre: String, bytes: ByteArray): Boolean = cargarBiblioteca() && nativePoner(nombre, bytes)

    override fun cargar(hilos: Int): Long {
        if (!cargarBiblioteca()) return 0
        val e = arrayOfNulls<String>(1)
        val id = nativeCargar(hilos, e)
        if (id == 0L) ultimoError = e[0]
        return id
    }

    override fun sintetizar(id: Long, texto: String, idioma: String): MotorHabla.Audio? {
        if (!cargarBiblioteca()) return null
        val e = arrayOfNulls<String>(1)
        val hz = IntArray(1)
        val pcm = nativeSintetizar(id, texto.toByteArray(Charsets.UTF_8), idioma, hz, e)
        if (pcm == null) {
            ultimoError = e[0]
            return null
        }
        return MotorHabla.Audio(pcm, hz[0])
    }

    override fun cancelar() {
        if (cargada) nativeCancelar()
    }

    override fun soltar(id: Long) {
        if (cargarBiblioteca()) nativeSoltar(id)
    }
}
