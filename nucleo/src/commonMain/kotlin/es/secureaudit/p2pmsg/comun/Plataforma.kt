package es.secureaudit.p2pmsg.comun

/**
 * Lo poco que el codigo comun necesita de la plataforma y no puede escribir
 * el mismo: hash, reloj y exclusion mutua. Cada plataforma pone su `actual`
 * (`Plataforma.jvm.kt` en la JVM: `MessageDigest`, `System.currentTimeMillis`
 * y `synchronized`). La criptografia de clave publica va aparte, en
 * `crypto/Primitivas`.
 */

/** SHA-256 de una sola pieza. */
expect fun sha256(datos: ByteArray): ByteArray

/** SHA-256 por trozos, para lo que se hashea segun se recorre. */
expect class HashSha256() {
    fun update(datos: ByteArray, desde: Int = 0, longitud: Int = datos.size - desde)
    fun digest(): ByteArray
}

/** Milisegundos Unix: el reloj de pared, el mismo que `System.currentTimeMillis()`. */
expect fun ahoraMs(): Long

/**
 * Un cerrojo reentrante (`ReentrantLock` en la JVM): lo que era `synchronized(objeto)`.
 *
 * [justo]: los que esperan entran por orden de llegada. Lo pide el cerrojo
 * de la base (fallo 111): sin orden, un hilo que encadena consultas —un
 * refresco completo son cientos— lo volvia a coger antes de que despertara
 * el que esperaba, y la consulta corta de la interfaz se quedaba atras
 * segundos. Donde la plataforma no distingue (iOS), no hace nada.
 */
expect class Cerrojo(justo: Boolean = false) {
    fun tomar()
    fun soltar()
}

/**
 * Ejecuta [bloque] con [cerrojo] tomado. Es `inline` a proposito, como lo es
 * `synchronized`: asi un `return` dentro del bloque sale de la funcion que
 * lo contiene, que es como esta escrito el codigo portado.
 */
@OptIn(kotlin.contracts.ExperimentalContracts::class)
inline fun <T> bloqueado(cerrojo: Cerrojo, bloque: () -> T): T {
    kotlin.contracts.contract { callsInPlace(bloque, kotlin.contracts.InvocationKind.EXACTLY_ONCE) }
    cerrojo.tomar()
    try {
        return bloque()
    } finally {
        cerrojo.soltar()
    }
}

/**
 * Lo que lanza el protocolo cuando algo no verifica (una prekey con firma
 * falsa, posible intermediario). En la JVM es `java.lang.SecurityException`,
 * la misma de siempre, para que quien la capturara la siga capturando.
 */
expect open class ExcepcionDeSeguridad(mensaje: String) : RuntimeException

/** Una linea a la consola de errores (stderr), que es donde escribe el registro por defecto. */
expect fun escribirEnConsolaDeErrores(linea: String)

/**
 * Un numero con [decimales] decimales **en el formato del idioma del
 * aparato** («1,5» en un telefono en español), que es lo que hacia
 * `"%.1f".format(x)`. Es de plataforma porque el separador decimal lo decide
 * el sistema, no nosotros.
 */
expect fun formatearDecimales(valor: Double, decimales: Int): String
