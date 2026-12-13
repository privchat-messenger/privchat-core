@file:Suppress("ACTUAL_TYPEALIAS_TO_JAVA_CLASS", "NO_ACTUAL_CLASS_MEMBER_FOR_EXPECTED_CLASS")

package es.secureaudit.p2pmsg.comun

import java.io.EOFException
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile

/*
 * En la JVM los tipos comunes SON los de `java.io`: la app, el demonio y el
 * escritorio siguen viendo `File`, `InputStream` y `OutputStream` en la API
 * de `:nucleo`, sin adaptadores y sin cambio de firma (docs/diseno-apple.md,
 * B0: nada observable cambia).
 */

actual typealias Fichero = File

actual fun Fichero.hijos(): List<Fichero>? = listFiles()?.toList()

actual fun Fichero.ultimaModificacion(): Long = lastModified()

actual fun Fichero.leerBytes(): ByteArray = readBytes()

actual fun Fichero.escribirBytes(datos: ByteArray) = writeBytes(datos)

actual fun Fichero.borrarRecursivo(): Boolean = deleteRecursively()

actual fun renombrarSobre(origen: Fichero, destino: Fichero): Boolean = try {
    java.nio.file.Files.move(
        origen.toPath(), destino.toPath(),
        java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE,
    )
    true
} catch (e: java.nio.file.AtomicMoveNotSupportedException) {
    runCatching { java.nio.file.Files.move(origen.toPath(), destino.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING) }.isSuccess
} catch (e: Exception) {
    false
}

actual fun Fichero.abrirLectura(): FuenteBytes = inputStream().buffered()

actual fun Fichero.abrirEscritura(): SumideroBytes = outputStream().buffered()

actual typealias FuenteBytes = InputStream

actual typealias SumideroBytes = OutputStream

actual fun FuenteBytes.leerTodo(): ByteArray = readBytes()

actual fun FuenteBytes.enBufer(): FuenteBytes = buffered()

actual fun SumideroBytes.enBufer(): SumideroBytes = buffered()

actual typealias AccesoAleatorio = RandomAccessFile

actual fun AccesoAleatorio.sincronizar() = fd.sync()

actual typealias ErrorES = IOException

actual typealias FinDeDatos = EOFException

actual fun Fichero.abrirLecturaDesde(desde: Long): FuenteBytes? {
    val flujo = java.io.FileInputStream(this)
    var quedan = desde
    while (quedan > 0) {
        val saltado = flujo.skip(quedan)
        if (saltado <= 0) {
            flujo.close()
            return null
        }
        quedan -= saltado
    }
    return flujo
}
