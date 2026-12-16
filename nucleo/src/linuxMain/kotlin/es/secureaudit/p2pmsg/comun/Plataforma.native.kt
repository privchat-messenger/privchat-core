package es.secureaudit.p2pmsg.comun

/*
 * Relleno para el objetivo linuxX64 de vigilancia (ver nucleo/build.gradle.kts).
 * Nada de esto se ejecuta: existe para que `commonMain` compile contra un
 * segundo objetivo y el compilador cace lo que sea de la JVM. Las
 * implementaciones de verdad llegan con iOS (docs/diseno-apple.md, B1).
 */

private const val PENDIENTE = "nativo: pendiente de B1 (iOS)"

actual fun sha256(datos: ByteArray): ByteArray = TODO(PENDIENTE)

actual class HashSha256 {
    actual fun update(datos: ByteArray, desde: Int, longitud: Int): Unit = TODO(PENDIENTE)
    actual fun digest(): ByteArray = TODO(PENDIENTE)
}

actual fun ahoraMs(): Long = TODO(PENDIENTE)

actual class Cerrojo actual constructor(justo: Boolean) {
    actual fun tomar() {}
    actual fun soltar() {}
}

actual open class ExcepcionDeSeguridad actual constructor(mensaje: String) : RuntimeException(mensaje)

actual fun escribirEnConsolaDeErrores(linea: String) {
    println(linea)
}

actual fun formatearDecimales(valor: Double, decimales: Int): String = TODO(PENDIENTE)
