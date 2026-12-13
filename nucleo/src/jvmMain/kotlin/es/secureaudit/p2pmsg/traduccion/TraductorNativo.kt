package es.secureaudit.p2pmsg.traduccion

/**
 * La biblioteca `privchat_traductor` (traductor-jni: bergamot-translator,
 * MPL-2.0) en la JVM: Android y escritorio. Aparte de `privchat_arti`, como
 * `privchat_codec2`: se carga **la primera vez que se traduce**, no al
 * arrancar la app.
 *
 * El texto cruza como bytes UTF-8 (el «UTF-8 modificado» de JNI rompe los
 * emojis). Lo que vuelve de la nativa es un identificador, no un puntero.
 */
object TraductorNativo : MotorTraduccion {

    /** Ruta absoluta de la biblioteca (escritorio); null = `System.loadLibrary` (Android). */
    @Volatile
    var ruta: String? = null

    private var cargada = false

    @Synchronized
    fun cargarBiblioteca(): Boolean {
        if (cargada) return true
        return try {
            val absoluta = ruta
            if (absoluta != null) System.load(absoluta) else System.loadLibrary("privchat_traductor")
            cargada = true
            true
        } catch (e: UnsatisfiedLinkError) {
            false
        }
    }

    val disponible: Boolean get() = cargarBiblioteca()

    @JvmStatic private external fun nativeCargar(modelo: ByteArray, lista: ByteArray, vocabOrigen: ByteArray, vocabDestino: ByteArray?, error: Array<String?>): Long
    @JvmStatic private external fun nativeTraducir(id: Long, textoUtf8: ByteArray, error: Array<String?>): ByteArray?
    @JvmStatic private external fun nativeSoltar(id: Long): Int
    @JvmStatic private external fun nativeCargados(): Int

    /** El último error de la nativa, para el registro (nunca lleva texto del usuario). */
    @Volatile
    var ultimoError: String? = null
        private set

    override fun cargar(modelo: ByteArray, lista: ByteArray, vocabOrigen: ByteArray, vocabDestino: ByteArray?): Long {
        if (!cargarBiblioteca()) return 0
        val e = arrayOfNulls<String>(1)
        val id = nativeCargar(modelo, lista, vocabOrigen, vocabDestino, e)
        if (id == 0L) ultimoError = e[0]
        return id
    }

    override fun traducir(id: Long, texto: String): String? {
        if (!cargarBiblioteca()) return null
        // Un 0 dentro del texto corta la cadena en C: no se manda.
        if (texto.indexOf('\u0000') >= 0) return null
        val e = arrayOfNulls<String>(1)
        val r = nativeTraducir(id, texto.toByteArray(Charsets.UTF_8), e)
        if (r == null) ultimoError = e[0]
        return r?.toString(Charsets.UTF_8)
    }

    override fun soltar(id: Long) {
        if (cargarBiblioteca()) nativeSoltar(id)
    }

    fun cargados(): Int = if (cargarBiblioteca()) nativeCargados() else 0
}
