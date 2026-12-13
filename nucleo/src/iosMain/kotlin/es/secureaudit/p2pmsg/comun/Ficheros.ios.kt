@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.comun

import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileSystemFreeSize
import platform.Foundation.NSNumber
import platform.posix.DIR
import platform.posix.EEXIST
import platform.posix.F_OK
import platform.posix.S_IFDIR
import platform.posix.S_IFMT
import platform.posix.S_IFREG
import platform.posix.SEEK_SET
import platform.posix.X_OK
import platform.posix.access
import platform.posix.chmod
import platform.posix.closedir
import platform.posix.errno
import platform.posix.fclose
import platform.posix.fflush
import platform.posix.fopen
import platform.posix.fread
import platform.posix.fseeko
import platform.posix.fsync
import platform.posix.ftruncate
import platform.posix.fileno
import platform.posix.fwrite
import platform.posix.getcwd
import platform.posix.mkdir
import platform.posix.opendir
import platform.posix.readdir
import platform.posix.rename
import platform.posix.rmdir
import platform.posix.stat
import platform.posix.unlink

/*
 * La capa de ficheros de iOS sobre POSIX (docs/diseno-apple.md, B1). Es la
 * misma API que `java.io.File` presta en la JVM por `typealias`, escrita a
 * mano: rutas, existencia, lectura y escritura enteras, flujos con bufer y
 * acceso posicional. Lo que iOS anade por encima (proteccion de datos con el
 * telefono bloqueado, exclusion de la copia de iCloud) va en la app, sobre
 * estas rutas, no aqui.
 */

actual class Fichero actual constructor(private val ruta: String) {
    actual constructor(padre: Fichero?, nombre: String) : this(if (padre == null) nombre else padre.ruta.trimEnd('/') + "/" + nombre)

    /** El `stat` del fichero, leido DENTRO del ambito: la estructura muere al salir de `memScoped`. */
    private inline fun <T> conEstado(f: (stat) -> T): T? = memScoped {
        val s = alloc<stat>()
        if (stat(ruta, s.ptr) != 0) null else f(s)
    }

    actual fun getName(): String = ruta.trimEnd('/').substringAfterLast('/')
    actual fun getPath(): String = ruta
    actual fun getAbsolutePath(): String = if (ruta.startsWith("/")) ruta else memScoped {
        val buf = ByteArray(4096)
        val cwd = buf.usePinned { getcwd(it.addressOf(0), buf.size.convert()) }?.toKString() ?: ""
        "$cwd/$ruta"
    }
    actual fun getParentFile(): Fichero? {
        val limpia = ruta.trimEnd('/')
        val i = limpia.lastIndexOf('/')
        return when {
            i < 0 -> null
            i == 0 -> Fichero("/")
            else -> Fichero(limpia.substring(0, i))
        }
    }
    actual fun isFile(): Boolean = conEstado { (it.st_mode.toInt() and S_IFMT) == S_IFREG } ?: false
    actual fun isDirectory(): Boolean = conEstado { (it.st_mode.toInt() and S_IFMT) == S_IFDIR } ?: false
    actual fun exists(): Boolean = access(ruta, F_OK) == 0
    actual fun delete(): Boolean = if (isDirectory()) rmdir(ruta) == 0 else unlink(ruta) == 0
    actual fun mkdirs(): Boolean {
        if (isDirectory()) return false
        getParentFile()?.let { if (!it.isDirectory()) it.mkdirs() }
        return mkdir(ruta, 0b111_000_000.convert()) == 0 || errno == EEXIST
    }
    actual fun renameTo(destino: Fichero): Boolean = rename(ruta, destino.ruta) == 0
    actual fun length(): Long = conEstado { it.st_size } ?: 0L
    /** `st_mtimespec` en Darwin: segundos y nanosegundos. */
    fun ultimaModificacionMs(): Long = conEstado { it.st_mtimespec.tv_sec * 1000L + it.st_mtimespec.tv_nsec / 1_000_000L } ?: 0L
    actual fun canExecute(): Boolean = access(ruta, X_OK) == 0
    actual fun setExecutable(ejecutable: Boolean): Boolean {
        val actual = conEstado { it.st_mode.toInt() } ?: return false
        val nuevo = if (ejecutable) actual or 0b001_001_001 else actual and 0b001_001_001.inv()
        return chmod(ruta, nuevo.convert()) == 0
    }
    actual fun getUsableSpace(): Long {
        val atributos = NSFileManager.defaultManager.attributesOfFileSystemForPath(ruta, null) ?: return 0L
        return (atributos[NSFileSystemFreeSize] as? NSNumber)?.longLongValue ?: 0L
    }

    override fun toString(): String = ruta
    override fun equals(other: Any?): Boolean = other is Fichero && other.ruta == ruta
    override fun hashCode(): Int = ruta.hashCode()
}

actual fun Fichero.ultimaModificacion(): Long = ultimaModificacionMs()

actual fun Fichero.hijos(): List<Fichero>? {
    if (!isDirectory()) return null
    val d: kotlinx.cinterop.CPointer<DIR> = opendir(getPath()) ?: return null
    val lista = mutableListOf<Fichero>()
    try {
        while (true) {
            val e = readdir(d) ?: break
            val nombre = e.pointed.d_name.toKString()
            if (nombre != "." && nombre != "..") lista += Fichero(this, nombre)
        }
    } finally {
        closedir(d)
    }
    return lista
}

actual fun Fichero.leerBytes(): ByteArray = abrirLectura().use { it.leerTodo() }

/** `rename(2)` sustituye el destino de forma atomica en Darwin. */
actual fun renombrarSobre(origen: Fichero, destino: Fichero): Boolean = origen.renameTo(destino)

actual fun Fichero.escribirBytes(datos: ByteArray) {
    abrirEscritura().use { it.write(datos, 0, datos.size) }
}

actual fun Fichero.borrarRecursivo(): Boolean {
    hijos()?.forEach { it.borrarRecursivo() }
    return !exists() || delete()
}

actual fun Fichero.abrirLectura(): FuenteBytes = FuenteDeFichero(getPath())

actual fun Fichero.abrirLecturaDesde(desde: Long): FuenteBytes? {
    if (desde > length()) return null
    val fuente = FuenteDeFichero(getPath())
    if (!fuente.colocar(desde)) {
        fuente.close()
        return null
    }
    return fuente
}

actual fun Fichero.abrirEscritura(): SumideroBytes = SumideroDeFichero(getPath())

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

/** Lectura con bufer de 64 KiB sobre `fopen`. */
private class FuenteDeFichero(ruta: String) : FuenteBytes() {
    private val f = fopen(ruta, "rb") ?: throw ErrorES("no se puede abrir $ruta")
    private val bufer = ByteArray(64 * 1024)
    private var pos = 0
    private var fin = 0
    private var cerrado = false

    /** Se coloca en el byte [pos] (antes de leer nada). */
    fun colocar(pos: Long): Boolean = fseeko(f, pos, SEEK_SET) == 0

    private fun rellenar(): Boolean {
        val n = bufer.usePinned { p -> fread(p.addressOf(0), 1u, bufer.size.convert(), f) }.toInt()
        pos = 0
        fin = n
        return n > 0
    }

    override fun read(): Int {
        if (pos >= fin && !rellenar()) return -1
        return bufer[pos++].toInt() and 0xff
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        if (pos >= fin && !rellenar()) return -1
        val n = minOf(len, fin - pos)
        bufer.copyInto(b, off, pos, pos + n)
        pos += n
        return n
    }

    override fun close() {
        if (!cerrado) {
            cerrado = true
            fclose(f)
        }
    }
}

/** Escritura que trunca, sobre `fopen`; `fclose` vacía el bufer de la libc. */
private class SumideroDeFichero(ruta: String) : SumideroBytes() {
    private val f = fopen(ruta, "wb") ?: throw ErrorES("no se puede crear $ruta")
    private var cerrado = false

    override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

    override fun write(b: ByteArray, off: Int, len: Int) {
        if (len == 0) return
        val n = b.usePinned { p -> fwrite(p.addressOf(off), 1u, len.convert(), f) }.toInt()
        if (n != len) throw ErrorES("escritura corta: $n de $len")
    }

    override fun flush() {
        fflush(f)
    }

    override fun close() {
        if (!cerrado) {
            cerrado = true
            if (fclose(f) != 0) throw ErrorES("fallo al cerrar")
        }
    }
}

actual fun FuenteBytes.leerTodo(): ByteArray {
    val out = SumideroEnMemoria()
    copiarA(out)
    return out.toByteArray()
}

actual fun FuenteBytes.enBufer(): FuenteBytes = this
actual fun SumideroBytes.enBufer(): SumideroBytes = this

/** `RandomAccessFile` sobre `fopen`: "r" lee; "rw"/"rws" leen y escriben y crean si no existe. */
actual class AccesoAleatorio actual constructor(fichero: Fichero, modo: String) : AutoCloseable {
    private val ruta = fichero.getPath()
    private val f = run {
        val soloLectura = modo == "r"
        if (!soloLectura && !fichero.exists()) fclose(fopen(ruta, "wb") ?: throw ErrorES("no se puede crear $ruta"))
        fopen(ruta, if (soloLectura) "rb" else "r+b") ?: throw ErrorES("no se puede abrir $ruta")
    }
    private val sincrono = modo == "rws" || modo == "rwd"

    actual fun seek(pos: Long) {
        if (fseeko(f, pos, SEEK_SET) != 0) throw ErrorES("seek $pos")
    }

    actual fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        val n = b.usePinned { p -> fread(p.addressOf(off), 1u, len.convert(), f) }.toInt()
        return if (n == 0) -1 else n
    }

    actual fun readFully(b: ByteArray) {
        var total = 0
        while (total < b.size) {
            val n = read(b, total, b.size - total)
            if (n < 0) throw FinDeDatos("fichero mas corto de lo esperado")
            total += n
        }
    }

    actual fun write(b: ByteArray, off: Int, len: Int) {
        if (len == 0) return
        val n = b.usePinned { p -> fwrite(p.addressOf(off), 1u, len.convert(), f) }.toInt()
        if (n != len) throw ErrorES("escritura corta: $n de $len")
        if (sincrono) sincronizar()
    }

    actual fun length(): Long = memScoped {
        fflush(f)
        val s = alloc<stat>()
        if (stat(ruta, s.ptr) != 0) throw ErrorES("stat $ruta")
        s.st_size
    }

    actual fun setLength(nueva: Long) {
        fflush(f)
        if (ftruncate(fileno(f), nueva) != 0) throw ErrorES("truncar a $nueva")
    }

    actual override fun close() {
        fclose(f)
    }

    internal fun descriptor(): Int = fileno(f)
    internal fun vaciar() = fflush(f)
}

actual fun AccesoAleatorio.sincronizar() {
    vaciar()
    fsync(descriptor())
}

actual open class ErrorES actual constructor(mensaje: String) : Exception(mensaje) {
    actual constructor(mensaje: String, causa: Throwable?) : this(mensaje) {
        causa?.let { addSuppressed(it) }
    }
}

actual class FinDeDatos actual constructor(mensaje: String) : ErrorES(mensaje)
