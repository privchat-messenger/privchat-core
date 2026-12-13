package es.secureaudit.p2pmsg.comun

import java.security.MessageDigest

actual fun sha256(datos: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(datos)

actual class HashSha256 {
    private val md = MessageDigest.getInstance("SHA-256")
    actual fun update(datos: ByteArray, desde: Int, longitud: Int) = md.update(datos, desde, longitud)
    actual fun digest(): ByteArray = md.digest()
}

actual fun ahoraMs(): Long = System.currentTimeMillis()

/** Reentrante, como lo era `synchronized`: el mismo hilo puede volver a entrar. */
actual class Cerrojo actual constructor(justo: Boolean) {
    private val lock = java.util.concurrent.locks.ReentrantLock(justo)
    actual fun tomar() = lock.lock()
    actual fun soltar() = lock.unlock()
}

@Suppress("ACTUAL_TYPEALIAS_TO_JAVA_CLASS")
actual typealias ExcepcionDeSeguridad = SecurityException

actual fun escribirEnConsolaDeErrores(linea: String) = System.err.println(linea)

actual fun formatearDecimales(valor: Double, decimales: Int): String = "%.${decimales}f".format(valor)
