package es.secureaudit.p2pmsg.comun

import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Collections
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit

actual class HiloUnico actual constructor(nombre: String) {
    private val ejecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, nombre).apply { isDaemon = true }
    }

    actual fun ejecutar(tarea: () -> Unit): Boolean = try {
        ejecutor.execute(tarea)
        true
    } catch (e: RejectedExecutionException) {
        false
    }

    actual fun apagar() {
        ejecutor.shutdown()
    }

    actual fun apagarYa() {
        ejecutor.shutdownNow()
    }
}

actual class Pestillo actual constructor(cuenta: Int) {
    private val latch = CountDownLatch(cuenta)
    actual fun abrir() = latch.countDown()
    actual fun esperar(ms: Long): Boolean = latch.await(ms, TimeUnit.MILLISECONDS)
}

actual fun <K : Any, V : Any> mapaConcurrente(): MutableMap<K, V> = ConcurrentHashMap()

actual fun <T : Any> conjuntoConcurrente(): MutableSet<T> = ConcurrentHashMap.newKeySet()

actual fun <T> conjuntoSincronizado(): MutableSet<T> = Collections.synchronizedSet(HashSet())

actual fun ahoraNanos(): Long = System.nanoTime()

// El codigo que habia en ChatEngine hasta la 2.8, tal cual: SimpleDateFormat
// no es seguro entre hilos y por eso lleva cerrojo.
private val RELOJ_LOCK = Any()

/**
 * Las fechas en el idioma de la interfaz (2.24.1): el del sistema si es uno
 * de los cuatro de la app y, si no, inglés, que es lo que pinta la
 * interfaz (`values/`). Con el sistema en francés la lista salía «2 oct.»
 * bajo una interfaz en inglés. Se rehacen si el idioma cambia en marcha
 * (en Android, el idioma propio de la app).
 */
private val IDIOMAS_DE_LA_APP = setOf("en", "es", "ru", "zh")
private var formatos: Triple<String, SimpleDateFormat, SimpleDateFormat>? = null

private fun formatos(): Triple<String, SimpleDateFormat, SimpleDateFormat> {
    val sistema = Locale.getDefault()
    // El formato guarda la zona con la que nace: si se viaja, se rehace.
    val clave = sistema.toLanguageTag() + "|" + java.util.TimeZone.getDefault().id
    val f = formatos
    if (f != null && f.first == clave) return f
    val locale = if (sistema.language in IDIOMAS_DE_LA_APP) sistema else Locale.ENGLISH
    // El chino pone el mes delante y el día con 日 («10月2日»); «d MMM» daba «2 10月».
    val conFecha = if (locale.language == "zh") "M月d日 HH:mm" else "d MMM HH:mm"
    return Triple(clave, SimpleDateFormat("HH:mm", locale), SimpleDateFormat(conFecha, locale)).also { formatos = it }
}

actual fun formatearHoraDeMensaje(segundosUnix: Double): String {
    val instante = Date((segundosUnix * 1000).toLong())
    val ahora = Calendar.getInstance()
    val hoy = (ahora.clone() as Calendar).apply {
        set(Calendar.HOUR_OF_DAY, 0)
        set(Calendar.MINUTE, 0)
        set(Calendar.SECOND, 0)
        set(Calendar.MILLISECOND, 0)
    }
    return synchronized(RELOJ_LOCK) {
        val (_, hoyF, conFecha) = formatos()
        if (instante.time >= hoy.timeInMillis) hoyF.format(instante) else conFecha.format(instante)
    }
}
