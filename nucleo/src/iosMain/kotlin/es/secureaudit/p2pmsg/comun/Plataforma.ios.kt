@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.comun

import es.secureaudit.cripto.pc_sha256
import es.secureaudit.p2pmsg.crypto.enC
import es.secureaudit.p2pmsg.crypto.salida
import kotlinx.cinterop.convert
import platform.Foundation.NSDate
import platform.Foundation.NSLocale
import platform.Foundation.NSNumber
import platform.Foundation.NSNumberFormatter
import platform.Foundation.NSNumberFormatterDecimalStyle
import platform.Foundation.NSRecursiveLock
import platform.Foundation.currentLocale
import platform.Foundation.timeIntervalSince1970
import platform.posix.fflush
import platform.posix.fputs
import platform.posix.stderr

/* Los `actual` de iOS de comun/Plataforma.kt (docs/diseno-apple.md, B1). */

actual fun sha256(datos: ByteArray): ByteArray = datos.enC { dd, nd -> salida(32) { o, c -> pc_sha256(dd, nd, o, c) } }

/**
 * Por trozos, acumulando: la frontera C no expone el hash incremental, y lo
 * que se hashea por trozos en el nucleo (el remolque post-cuantico) son
 * unos cientos de bytes.
 */
actual class HashSha256 {
    private var acumulado = ByteArray(0)
    actual fun update(datos: ByteArray, desde: Int, longitud: Int) {
        acumulado += datos.copyOfRange(desde, desde + longitud)
    }
    actual fun digest(): ByteArray {
        val h = sha256(acumulado)
        acumulado = ByteArray(0)
        return h
    }
}

actual fun ahoraMs(): Long = (NSDate().timeIntervalSince1970 * 1000.0).toLong()

/** Reentrante, como `synchronized`: `NSRecursiveLock`. */
actual class Cerrojo actual constructor(justo: Boolean) {
    private val lock = NSRecursiveLock()
    actual fun tomar() = lock.lock()
    actual fun soltar() = lock.unlock()
}

actual open class ExcepcionDeSeguridad actual constructor(mensaje: String) : RuntimeException(mensaje)

actual fun escribirEnConsolaDeErrores(linea: String) {
    fputs(linea + "\n", stderr)
    fflush(stderr)
}

/** El separador decimal del idioma del aparato, como `String.format` en la JVM. */
actual fun formatearDecimales(valor: Double, decimales: Int): String {
    val f = NSNumberFormatter()
    f.locale = NSLocale.currentLocale
    f.numberStyle = NSNumberFormatterDecimalStyle
    f.minimumFractionDigits = decimales.convert()
    f.maximumFractionDigits = decimales.convert()
    f.usesGroupingSeparator = false
    return f.stringFromNumber(NSNumber(double = valor)) ?: valor.toString()
}
