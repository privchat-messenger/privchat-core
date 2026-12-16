package es.secureaudit.p2pmsg.comun

/* Relleno del objetivo linuxX64 de vigilancia; ver Plataforma.native.kt. */

private const val PENDIENTE = "nativo: pendiente de B1 (iOS)"

actual class HiloUnico actual constructor(nombre: String) {
    actual fun ejecutar(tarea: () -> Unit): Boolean = TODO(PENDIENTE)
    actual fun apagar(): Unit = TODO(PENDIENTE)
    actual fun apagarYa(): Unit = TODO(PENDIENTE)
}

actual class Pestillo actual constructor(cuenta: Int) {
    actual fun abrir(): Unit = TODO(PENDIENTE)
    actual fun esperar(ms: Long): Boolean = TODO(PENDIENTE)
}

actual fun <K : Any, V : Any> mapaConcurrente(): MutableMap<K, V> = HashMap()
actual fun <T : Any> conjuntoConcurrente(): MutableSet<T> = HashSet()
actual fun <T> conjuntoSincronizado(): MutableSet<T> = HashSet()
actual fun ahoraNanos(): Long = TODO(PENDIENTE)
actual fun formatearHoraDeMensaje(segundosUnix: Double): String = TODO(PENDIENTE)
