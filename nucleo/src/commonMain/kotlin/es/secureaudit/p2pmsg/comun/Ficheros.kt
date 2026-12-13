package es.secureaudit.p2pmsg.comun

/**
 * Lo que `:nucleo` necesita del sistema de ficheros, declarado en comun y
 * resuelto en cada plataforma. **En la JVM son `typealias` a `java.io.File`,
 * `InputStream`, `OutputStream` y `RandomAccessFile`** (`Ficheros.jvm.kt`):
 * asi la app, el demonio y el escritorio siguen pasando y recibiendo
 * exactamente los tipos de siempre, y el bytecode de `:nucleo` no cambia de
 * firma. En iOS seran clases sobre POSIX (B1).
 *
 * Solo se declara el subconjunto que el codigo usa; lo que `java.io` tiene de
 * mas no hace falta y no se promete. Los nombres son los de Java a proposito:
 * el codigo portado se lee igual y el `typealias` encaja sin adaptadores.
 */

/** Un camino en el sistema de ficheros: `java.io.File` en la JVM. */
expect class Fichero(ruta: String) {
    constructor(padre: Fichero?, nombre: String)

    // Con la forma de Java (metodos, no propiedades): es lo que el `typealias`
    // a `java.io.File` puede casar. Las propiedades de siempre (`name`,
    // `parentFile`, `isFile`...) son extensiones de abajo en comun, y en la
    // JVM las sinteticas de Kotlin sobre Java.
    fun getName(): String
    fun getPath(): String
    fun getAbsolutePath(): String
    fun getParentFile(): Fichero?
    fun isFile(): Boolean
    fun isDirectory(): Boolean

    fun exists(): Boolean
    fun delete(): Boolean
    fun mkdirs(): Boolean
    fun renameTo(destino: Fichero): Boolean
    fun length(): Long
    fun canExecute(): Boolean
    fun getUsableSpace(): Long
    fun setExecutable(ejecutable: Boolean): Boolean
}

val Fichero.name: String get() = getName()
val Fichero.path: String get() = getPath()
val Fichero.absolutePath: String get() = getAbsolutePath()
val Fichero.parentFile: Fichero? get() = getParentFile()
val Fichero.usableSpace: Long get() = getUsableSpace()

/** Los hijos de un directorio, o null si no lo es (como `File.listFiles()`). */
expect fun Fichero.hijos(): List<Fichero>?

/** Cuando cambio por ultima vez, en ms desde la epoca (0 si no existe), como `File.lastModified()`. */
expect fun Fichero.ultimaModificacion(): Long

/** El fichero entero, en memoria. */
expect fun Fichero.leerBytes(): ByteArray

/** Sustituye el contenido por [datos]. */
expect fun Fichero.escribirBytes(datos: ByteArray)

/** Borra un arbol entero. true si no queda nada. */
expect fun Fichero.borrarRecursivo(): Boolean

/** Un flujo de lectura sobre el fichero, con bufer. */
expect fun Fichero.abrirLectura(): FuenteBytes

/**
 * Lectura desde el byte [desde], sin leer lo anterior (reanudar la subida de
 * un adjunto grande: en la JVM es `skip`, en iOS `fseeko`). Null si el
 * fichero no llega hasta ahi.
 */
expect fun Fichero.abrirLecturaDesde(desde: Long): FuenteBytes?

/** Un flujo de escritura que trunca el fichero, con bufer. */
expect fun Fichero.abrirEscritura(): SumideroBytes

/** Flujo de entrada de bytes: `java.io.InputStream` en la JVM. */
expect abstract class FuenteBytes() : AutoCloseable {
    abstract fun read(): Int
    open fun read(b: ByteArray, off: Int, len: Int): Int
    override fun close()
}

/** Flujo de salida de bytes: `java.io.OutputStream` en la JVM. */
expect abstract class SumideroBytes() : AutoCloseable {
    abstract fun write(b: Int)
    open fun write(b: ByteArray, off: Int, len: Int)
    open fun flush()
    override fun close()
}

/** Todo lo que queda en la fuente, en memoria. */
expect fun FuenteBytes.leerTodo(): ByteArray

/** Envuelve la fuente en un bufer. */
expect fun FuenteBytes.enBufer(): FuenteBytes

/** Envuelve el sumidero en un bufer. */
expect fun SumideroBytes.enBufer(): SumideroBytes

/** Escribe el array entero. */
fun SumideroBytes.write(b: ByteArray) = write(b, 0, b.size)

/** Lee hasta llenar [b], como `InputStream.read(byte[])`. -1 al final. */
fun FuenteBytes.read(b: ByteArray): Int = read(b, 0, b.size)

/** Copia de una fuente a un sumidero hasta el final. Devuelve los bytes copiados. */
fun FuenteBytes.copiarA(destino: SumideroBytes, bufer: Int = 64 * 1024): Long {
    val b = ByteArray(bufer)
    var total = 0L
    while (true) {
        val n = read(b, 0, b.size)
        if (n < 0) break
        destino.write(b, 0, n)
        total += n
    }
    return total
}

/** Lee hasta llenar [largo] bytes o acabarse la fuente. Devuelve cuantos leyo. */
fun FuenteBytes.leerHasta(destino: ByteArray, desde: Int, largo: Int): Int {
    var total = 0
    while (total < largo) {
        val n = read(destino, desde + total, largo - total)
        if (n < 0) break
        total += n
    }
    return total
}

/** Una fuente sobre un array: `ByteArrayInputStream`. */
class FuenteEnMemoria(private val datos: ByteArray, private var pos: Int = 0, private val fin: Int = datos.size) : FuenteBytes() {
    override fun read(): Int = if (pos >= fin) -1 else datos[pos++].toInt() and 0xff
    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        if (pos >= fin) return -1
        val n = minOf(len, fin - pos)
        datos.copyInto(b, off, pos, pos + n)
        pos += n
        return n
    }
    override fun close() {}
}

/** Un sumidero que acumula en memoria: `ByteArrayOutputStream`. */
class SumideroEnMemoria(capacidad: Int = 256) : SumideroBytes() {
    private var datos = ByteArray(maxOf(capacidad, 16))
    private var n = 0
    private fun asegurar(extra: Int) {
        if (n + extra > datos.size) datos = datos.copyOf(maxOf(datos.size * 2, n + extra))
    }
    override fun write(b: Int) {
        asegurar(1)
        datos[n++] = b.toByte()
    }
    override fun write(b: ByteArray, off: Int, len: Int) {
        asegurar(len)
        b.copyInto(datos, n, off, off + len)
        n += len
    }
    override fun flush() {}
    override fun close() {}
    fun toByteArray(): ByteArray = datos.copyOf(n)
    fun size(): Int = n
}

/** Una fuente que permite devolver bytes ya leidos: `PushbackInputStream`. */
class FuenteConDevolucion(private val entrada: FuenteBytes, capacidad: Int) : FuenteBytes() {
    private val devueltos = ByteArray(capacidad)
    private var pos = capacidad
    override fun read(): Int = if (pos < devueltos.size) devueltos[pos++].toInt() and 0xff else entrada.read()
    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        var copiados = 0
        while (pos < devueltos.size && copiados < len) {
            b[off + copiados++] = devueltos[pos++]
        }
        if (copiados > 0) return copiados
        return entrada.read(b, off, len)
    }
    fun unread(b: ByteArray, off: Int, len: Int) {
        check(len <= pos) { "no caben $len bytes devueltos" }
        pos -= len
        b.copyInto(devueltos, pos, off, off + len)
    }
    override fun close() = entrada.close()
}

/** Acceso posicional a un fichero: `java.io.RandomAccessFile` en la JVM. */
expect class AccesoAleatorio(fichero: Fichero, modo: String) : AutoCloseable {
    fun seek(pos: Long)
    fun read(b: ByteArray, off: Int, len: Int): Int
    fun readFully(b: ByteArray)
    fun write(b: ByteArray, off: Int, len: Int)
    fun length(): Long
    fun setLength(nueva: Long)
    override fun close()
}

/** Escribe el array entero en la posicion actual. */
fun AccesoAleatorio.write(b: ByteArray) = write(b, 0, b.size)

/** Fuerza lo escrito al disco (`fd.sync()`), para lo que hay que sobreescribir de verdad. */
expect fun AccesoAleatorio.sincronizar()

/**
 * Fuerza a disco lo que ya tiene este fichero (`fsync` sobre un descriptor
 * nuevo: el sistema sincroniza el fichero, no el descriptor). Para el
 * material de clave, el diario de un cambio de PIN y todo lo que se renombra
 * encima de algo vivo (fallo 124, §7.5 del diagnóstico).
 */
fun Fichero.sincronizar() {
    AccesoAleatorio(this, "rw").use { it.sincronizar() }
}

/** Escribe [datos] y los fuerza a disco antes de volver. */
fun Fichero.escribirBytesSincronizado(datos: ByteArray) {
    escribirBytes(datos)
    sincronizar()
}

/**
 * Escritura atómica: a `<nombre>.tmp`, `fsync`, y renombrado encima. Si el
 * renombrado falla se borra el temporal y se lanza [ErrorES]: **nunca** se
 * escribe encima del destino, que es lo que dejaba un fichero truncado si el
 * proceso moría a mitad (fallo 124, revisión §2.1).
 */
fun Fichero.escribirAtomico(datos: ByteArray) {
    val tmp = Fichero(getParentFile() ?: Fichero("."), getName() + ".tmp")
    tmp.escribirBytesSincronizado(datos)
    renombrarEncima(tmp, this)
}

/**
 * Renombra [origen] sobre [destino] aunque exista, de forma atomica donde la
 * plataforma lo permite: `rename(2)` en Android e iOS lo hace solo;
 * `java.io.File.renameTo` en Windows se niega si el destino existe, y por eso
 * la JVM va por `Files.move(REPLACE_EXISTING, ATOMIC_MOVE)`.
 */
expect fun renombrarSobre(origen: Fichero, destino: Fichero): Boolean

/** Renombra [tmp] sobre [destino]; si no puede, borra [tmp] y lanza [ErrorES]. */
fun renombrarEncima(tmp: Fichero, destino: Fichero) {
    if (!renombrarSobre(tmp, destino)) {
        tmp.delete()
        throw ErrorES("No se pudo renombrar ${tmp.getName()} sobre ${destino.getName()}")
    }
}

/** Copia este fichero entero en [destino] y fuerza el destino a disco. */
fun Fichero.copiarA(destino: Fichero) {
    abrirLectura().use { entrada -> destino.abrirEscritura().use { salida -> entrada.copiarA(salida) } }
    destino.sincronizar()
}

/** El error de entrada/salida de la plataforma: `java.io.IOException` en la JVM. */
expect open class ErrorES(mensaje: String) : Exception {
    constructor(mensaje: String, causa: Throwable?)
}

/** Se acabaron los datos antes de tiempo: `java.io.EOFException` en la JVM. */
expect class FinDeDatos(mensaje: String) : ErrorES
