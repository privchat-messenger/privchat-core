@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.comun

import platform.Foundation.NSCalendar
import platform.Foundation.NSDate
import platform.Foundation.NSDateFormatter
import platform.Foundation.NSLocale
import platform.Foundation.NSRecursiveLock
import platform.Foundation.preferredLanguages
import platform.Foundation.dateWithTimeIntervalSince1970
import platform.Foundation.timeIntervalSince1970
import platform.darwin.DISPATCH_TIME_NOW
import platform.darwin.dispatch_async
import platform.darwin.dispatch_queue_create
import platform.darwin.dispatch_semaphore_create
import platform.darwin.dispatch_semaphore_signal
import platform.darwin.dispatch_semaphore_wait
import platform.darwin.dispatch_time
import platform.posix.CLOCK_MONOTONIC_RAW
import platform.posix.clock_gettime_nsec_np
import kotlinx.cinterop.convert
import kotlin.concurrent.AtomicInt

/* Hilos y estructuras concurrentes de iOS: GCD, semaforos y NSRecursiveLock. */

/** Una cola serie de GCD: las tareas van una detras de otra, como en el ejecutor de un hilo. */
actual class HiloUnico actual constructor(nombre: String) {
    private val cola = dispatch_queue_create(nombre, null)
    private val apagado = AtomicInt(0)

    actual fun ejecutar(tarea: () -> Unit): Boolean {
        if (apagado.value != 0) return false
        dispatch_async(cola) { if (apagado.value != 2) tarea() }
        return true
    }

    /** No acepta mas; lo encolado termina. */
    actual fun apagar() {
        apagado.compareAndSet(0, 1)
    }

    /** No acepta mas y lo encolado que aun no ha empezado no se ejecuta. */
    actual fun apagarYa() {
        apagado.value = 2
    }
}

/** Un contador a la baja sobre un semaforo de GCD. */
actual class Pestillo actual constructor(cuenta: Int) {
    private val restantes = AtomicInt(cuenta)
    private val semaforo = dispatch_semaphore_create(0)

    actual fun abrir() {
        if (restantes.value > 0 && restantes.decrementAndGet() == 0) dispatch_semaphore_signal(semaforo)
    }

    actual fun esperar(ms: Long): Boolean {
        if (restantes.value <= 0) return true
        val plazo = dispatch_time(DISPATCH_TIME_NOW, ms * 1_000_000L)
        val r = dispatch_semaphore_wait(semaforo, plazo)
        if (r == 0L) dispatch_semaphore_signal(semaforo) // que los demas que esperen tambien salgan
        return r == 0L
    }
}

/** Un mapa con todas sus operaciones bajo cerrojo reentrante. */
private class MapaBajoCerrojo<K : Any, V : Any> : MutableMap<K, V> {
    private val lock = NSRecursiveLock()
    private val mapa = HashMap<K, V>()
    private inline fun <T> con(f: () -> T): T { lock.lock(); try { return f() } finally { lock.unlock() } }
    override val size: Int get() = con { mapa.size }
    override fun isEmpty(): Boolean = con { mapa.isEmpty() }
    override fun containsKey(key: K): Boolean = con { mapa.containsKey(key) }
    override fun containsValue(value: V): Boolean = con { mapa.containsValue(value) }
    override fun get(key: K): V? = con { mapa[key] }
    override fun put(key: K, value: V): V? = con { mapa.put(key, value) }
    override fun remove(key: K): V? = con { mapa.remove(key) }
    override fun putAll(from: Map<out K, V>) = con { mapa.putAll(from) }
    override fun clear() = con { mapa.clear() }
    override val keys: MutableSet<K> get() = con { mapa.keys.toMutableSet() }
    override val values: MutableCollection<V> get() = con { mapa.values.toMutableList() }
    override val entries: MutableSet<MutableMap.MutableEntry<K, V>> get() = con { HashMap(mapa).entries }
}

private class ConjuntoBajoCerrojo<T> : MutableSet<T> {
    private val lock = NSRecursiveLock()
    private val conjunto = HashSet<T>()
    private inline fun <R> con(f: () -> R): R { lock.lock(); try { return f() } finally { lock.unlock() } }
    override val size: Int get() = con { conjunto.size }
    override fun isEmpty(): Boolean = con { conjunto.isEmpty() }
    override fun contains(element: T): Boolean = con { conjunto.contains(element) }
    override fun containsAll(elements: Collection<T>): Boolean = con { conjunto.containsAll(elements) }
    override fun add(element: T): Boolean = con { conjunto.add(element) }
    override fun remove(element: T): Boolean = con { conjunto.remove(element) }
    override fun addAll(elements: Collection<T>): Boolean = con { conjunto.addAll(elements) }
    override fun removeAll(elements: Collection<T>): Boolean = con { conjunto.removeAll(elements.toSet()) }
    override fun retainAll(elements: Collection<T>): Boolean = con { conjunto.retainAll(elements.toSet()) }
    override fun clear() = con { conjunto.clear() }
    override fun iterator(): MutableIterator<T> = con { HashSet(conjunto).iterator() }
}

actual fun <K : Any, V : Any> mapaConcurrente(): MutableMap<K, V> = MapaBajoCerrojo()
actual fun <T : Any> conjuntoConcurrente(): MutableSet<T> = ConjuntoBajoCerrojo()
actual fun <T> conjuntoSincronizado(): MutableSet<T> = ConjuntoBajoCerrojo()

private val IDIOMAS_DE_LA_APP = setOf("en", "es", "ru", "zh")

private fun localeDeLaInterfaz(): NSLocale {
    val preferido = NSLocale.preferredLanguages.firstOrNull() as? String
    val idioma = preferido?.substringBefore('-')?.substringBefore('_')?.lowercase()?.takeIf { it in IDIOMAS_DE_LA_APP } ?: "en"
    val id = if (preferido != null && preferido.lowercase().startsWith(idioma)) preferido else idioma
    return NSLocale(localeIdentifier = id)
}

actual fun ahoraNanos(): Long = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW.convert()).toLong()

/**
 * «HH:mm» si es de hoy, «d MMM HH:mm» si no, en la zona del aparato y en el
 * idioma de la interfaz (2.24.1): el primero de los idiomas preferidos, que es
 * el que mira Compose, si es uno de los cuatro de la app; si no, inglés. Con
 * la región conservada («zh-Hans-ES»). `NSLocale.currentLocale` se resuelve
 * contra las localizaciones del paquete y la región: con el iPhone en chino y
 * región España la lista salía «2 oct» bajo una interfaz en chino.
 */
actual fun formatearHoraDeMensaje(segundosUnix: Double): String {
    val instante = NSDate.dateWithTimeIntervalSince1970(segundosUnix)
    val inicioDeHoy = NSCalendar.currentCalendar.startOfDayForDate(NSDate())
    val f = NSDateFormatter()
    f.locale = localeDeLaInterfaz()
    // La plantilla localizada pone cada parte en el orden de ese idioma
    // («10月2日 14:09», «2 oct, 14:09», «Oct 2, 14:09»); «d MMM» daba «2 10月».
    f.setLocalizedDateFormatFromTemplate(if (instante.timeIntervalSince1970 >= inicioDeHoy.timeIntervalSince1970) "HHmm" else "dMMMHHmm")
    return f.stringFromDate(instante)
}
