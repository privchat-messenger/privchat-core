package es.secureaudit.p2pmsg.comun

/**
 * Hilos y estructuras concurrentes que el motor y el transporte usan, en
 * comun. En la JVM (`Concurrencia.jvm.kt`) son `java.util.concurrent` tal
 * cual; en iOS seran GCD y colas serie (B1).
 */

/** Un hilo de trabajo unico con cola, como `Executors.newSingleThreadExecutor`. */
expect class HiloUnico(nombre: String) {
    /** Encola [tarea]. false si el hilo ya esta apagado (era `RejectedExecutionException`). */
    fun ejecutar(tarea: () -> Unit): Boolean

    /** Deja de aceptar tareas; las encoladas terminan. */
    fun apagar()

    /** Deja de aceptar tareas y descarta las encoladas (`shutdownNow`). */
    fun apagarYa()
}

/** Un contador a la baja para esperar a otro hilo: `CountDownLatch`. */
expect class Pestillo(cuenta: Int) {
    fun abrir()

    /** true si llego a cero antes de [ms] milisegundos. */
    fun esperar(ms: Long): Boolean
}

/** Un mapa seguro entre hilos: `ConcurrentHashMap`. */
expect fun <K : Any, V : Any> mapaConcurrente(): MutableMap<K, V>

/** Un conjunto seguro entre hilos: `ConcurrentHashMap.newKeySet()`. */
expect fun <T : Any> conjuntoConcurrente(): MutableSet<T>

/** Un conjunto con todas sus operaciones bajo cerrojo: `Collections.synchronizedSet`. */
expect fun <T> conjuntoSincronizado(): MutableSet<T>

/** Reloj monotono en nanosegundos, para medir duraciones: `System.nanoTime`. */
expect fun ahoraNanos(): Long

/**
 * La hora de un mensaje tal como se ensena: «HH:mm» si es de hoy y
 * «d MMM HH:mm» si no, en la zona y el idioma del aparato. Es de plataforma
 * porque el calendario local y los nombres de mes los pone el sistema.
 */
expect fun formatearHoraDeMensaje(segundosUnix: Double): String
