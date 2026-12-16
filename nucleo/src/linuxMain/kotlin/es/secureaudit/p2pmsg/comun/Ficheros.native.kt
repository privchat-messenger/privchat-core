package es.secureaudit.p2pmsg.comun

/* Relleno del objetivo linuxX64 de vigilancia; ver Plataforma.native.kt. */

private const val PENDIENTE = "nativo: pendiente de B1 (iOS)"

actual class Fichero actual constructor(ruta: String) {
    actual constructor(padre: Fichero?, nombre: String) : this(nombre)

    actual fun getName(): String = TODO(PENDIENTE)
    actual fun getPath(): String = TODO(PENDIENTE)
    actual fun getAbsolutePath(): String = TODO(PENDIENTE)
    actual fun getParentFile(): Fichero? = TODO(PENDIENTE)
    actual fun isFile(): Boolean = TODO(PENDIENTE)
    actual fun isDirectory(): Boolean = TODO(PENDIENTE)

    actual fun exists(): Boolean = TODO(PENDIENTE)
    actual fun delete(): Boolean = TODO(PENDIENTE)
    actual fun mkdirs(): Boolean = TODO(PENDIENTE)
    actual fun renameTo(destino: Fichero): Boolean = TODO(PENDIENTE)
    actual fun length(): Long = TODO(PENDIENTE)
    actual fun canExecute(): Boolean = TODO(PENDIENTE)
    actual fun getUsableSpace(): Long = TODO(PENDIENTE)
    actual fun setExecutable(ejecutable: Boolean): Boolean = TODO(PENDIENTE)
}

actual fun Fichero.hijos(): List<Fichero>? = TODO(PENDIENTE)
actual fun Fichero.ultimaModificacion(): Long = TODO(PENDIENTE)
actual fun Fichero.leerBytes(): ByteArray = TODO(PENDIENTE)
actual fun Fichero.escribirBytes(datos: ByteArray): Unit = TODO(PENDIENTE)
actual fun Fichero.borrarRecursivo(): Boolean = TODO(PENDIENTE)
actual fun Fichero.abrirLectura(): FuenteBytes = TODO(PENDIENTE)
actual fun Fichero.abrirEscritura(): SumideroBytes = TODO(PENDIENTE)

actual abstract class FuenteBytes actual constructor() : AutoCloseable {
    actual abstract fun read(): Int
    actual open fun read(b: ByteArray, off: Int, len: Int): Int {
        var i = 0
        while (i < len) {
            val c = read()
            if (c < 0) return if (i == 0) -1 else i
            b[off + i++] = c.toByte()
        }
        return i
    }
    actual override fun close() {}
}

actual abstract class SumideroBytes actual constructor() : AutoCloseable {
    actual abstract fun write(b: Int)
    actual open fun write(b: ByteArray, off: Int, len: Int) {
        for (i in 0 until len) write(b[off + i].toInt())
    }
    actual open fun flush() {}
    actual override fun close() {}
}

actual fun FuenteBytes.leerTodo(): ByteArray {
    val out = SumideroEnMemoria()
    copiarA(out)
    return out.toByteArray()
}

actual fun FuenteBytes.enBufer(): FuenteBytes = this
actual fun SumideroBytes.enBufer(): SumideroBytes = this

actual class AccesoAleatorio actual constructor(fichero: Fichero, modo: String) : AutoCloseable {
    actual fun seek(pos: Long): Unit = TODO(PENDIENTE)
    actual fun read(b: ByteArray, off: Int, len: Int): Int = TODO(PENDIENTE)
    actual fun readFully(b: ByteArray): Unit = TODO(PENDIENTE)
    actual fun write(b: ByteArray, off: Int, len: Int): Unit = TODO(PENDIENTE)
    actual fun length(): Long = TODO(PENDIENTE)
    actual fun setLength(nueva: Long): Unit = TODO(PENDIENTE)
    actual override fun close(): Unit = TODO(PENDIENTE)
}

actual fun AccesoAleatorio.sincronizar(): Unit = TODO(PENDIENTE)

actual open class ErrorES actual constructor(mensaje: String) : Exception(mensaje) {
    actual constructor(mensaje: String, causa: Throwable?) : this(mensaje)
}

actual class FinDeDatos actual constructor(mensaje: String) : ErrorES(mensaje)

actual fun Fichero.abrirLecturaDesde(desde: Long): FuenteBytes? = TODO()
