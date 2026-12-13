package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.comun.ahoraMs
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * El motor de transcripción de la plataforma (whisper.cpp, MIT, por JNI o por
 * cinterop: voz-jni). Todo por memoria: el modelo y el detector de voz llegan
 * descifrados y no tocan el disco. [cargar] y [transcribir] bloquean;
 * [avance] y [cancelar] se llaman desde otro hilo mientras tanto.
 */
interface MotorVoz {
    /** Carga el modelo de Whisper y el detector de voz. 0 si falla. */
    fun cargar(modelo: ByteArray, detector: ByteArray): Long
    /** PCM mono a 16 kHz en [-1, 1]. Texto vacío = no hay voz. Null = fallo o cancelado. */
    fun transcribir(id: Long, pcm: FloatArray, idioma: String?, hilos: Int): Transcrito?
    /**
     * Lo mismo para un trozo corto que corre prisa (los subtítulos de una
     * llamada): la mitad de tiempo por 1–2 puntos más de error
     * (docs/diseno-traduccion-chats.md §14.8). Donde no lo hay, el de siempre.
     */
    fun transcribirRapido(id: Long, pcm: FloatArray, idioma: String?, hilos: Int): Transcrito? = transcribir(id, pcm, idioma, hilos)
    /** 0–100 de la transcripción en curso. */
    fun avance(): Int
    fun cancelar()
    fun soltar(id: Long)

    class Transcrito(val texto: String, val idioma: String)
}

/**
 * Transcribir una nota de voz en el aparato (docs/diseno-traduccion-chats.md §9).
 *
 * - **Nada sale**: aquí no hay red.
 * - El **detector de voz va siempre delante** (lo hace la nativa): con
 *   silencio o ruido no hay texto, en vez de una frase inventada.
 * - Notas de menos de [MIN_MS]: no se transcriben.
 * - Una transcripción a la vez, cancelable, y el modelo se suelta tras
 *   [OCIO_MS] sin uso.
 */
class Transcriptor(
    private val motor: MotorVoz?,
    private val modelos: GestorModelos,
    private val despachador: CoroutineDispatcher,
    private val hilos: Int = 4,
    private val reloj: () -> Long = { ahoraMs() },
) {
    sealed class Resultado {
        /** [idioma]: dos letras, el que oyó Whisper. */
        data class Hecha(val texto: String, val idioma: String) : Resultado()
        /** Silencio, ruido o una nota demasiado corta: no hay nada que escribir. */
        object SinVoz : Resultado()
        /** Hay que descargar el paquete de voz antes. */
        object FaltaPaquete : Resultado()
        object NoDisponible : Resultado()
        object Cancelada : Resultado()
        object Fallo : Resultado()
    }

    val disponible: Boolean get() = motor != null

    private val cerrojo = Mutex()
    private val ambito = CoroutineScope(SupervisorJob() + despachador)
    private var cargado = 0L
    private var ultimoUso = 0L
    private var vigia: Job? = null
    @kotlin.concurrent.Volatile
    private var pedidaCancelacion = false
    @kotlin.concurrent.Volatile
    private var enCurso = false

    fun listo(): Boolean = modelos.listo(ModelosConocidos.ID_VOZ)

    /** 0–100 de lo que se está transcribiendo ahora; 0 si no hay nada. */
    fun avance(): Int = if (enCurso) runCatching { motor?.avance() }.getOrNull() ?: 0 else 0

    /** Abandona la transcripción en curso (el botón de la barra de progreso). */
    fun cancelar() {
        if (!enCurso) return
        pedidaCancelacion = true
        runCatching { motor?.cancelar() }
    }

    /**
     * @param pcm mono a 16 kHz en [-1, 1].
     * @param idioma el idioma si ya se sabe (los subtítulos de un directo: detectarlo en cada trozo cuesta el doble); null = detectarlo.
     * @param antesDeCargar se llama, ya con el turno cogido, antes de cargar el
     *   modelo: aquí se suelta el de traducir (nunca los dos a la vez, §12).
     */
    suspend fun transcribir(pcm: FloatArray, idioma: String? = null, rapido: Boolean = false, antesDeCargar: suspend () -> Unit = {}): Resultado = withContext(despachador) {
        val m = motor ?: return@withContext Resultado.NoDisponible
        if (!listo()) return@withContext Resultado.FaltaPaquete
        if (pcm.size < MIN_MS * FRECUENCIA / 1000) return@withContext Resultado.SinVoz
        if (pcm.size > MAX_MS / 1000 * FRECUENCIA) return@withContext Resultado.NoDisponible
        cerrojo.withLock {
            pedidaCancelacion = false
            val id = if (cargado != 0L) cargado else {
                antesDeCargar()
                val modelo = modelos.leer(ModelosConocidos.ID_VOZ, ModelosConocidos.VOZ_MODELO) ?: return@withLock Resultado.Fallo
                val detector = modelos.leer(ModelosConocidos.ID_VOZ, ModelosConocidos.VOZ_DETECTOR) ?: return@withLock Resultado.Fallo
                val nuevo = runCatching { m.cargar(modelo, detector) }.getOrDefault(0L)
                // Este procesador no puede (la nativa lo dice al cargar): no es un fallo de la nota.
                if (nuevo == 0L) return@withLock Resultado.NoDisponible
                cargado = nuevo
                nuevo
            }
            enCurso = true
            val r = try {
                runCatching { if (rapido) m.transcribirRapido(id, pcm, idioma, hilos) else m.transcribir(id, pcm, idioma, hilos) }.getOrNull()
            } finally {
                enCurso = false
            }
            ultimoUso = reloj()
            vigilar(m)
            when {
                pedidaCancelacion -> Resultado.Cancelada
                r == null -> Resultado.Fallo
                r.texto.isBlank() -> Resultado.SinVoz
                else -> Resultado.Hecha(r.texto.trim(), r.idioma.substringBefore('-').lowercase())
            }
        }
    }

    /** Suelta el modelo cargado (al bloquear la app, al borrar modelos, antes de traducir). */
    suspend fun soltar() = cerrojo.withLock { soltarYa() }

    private fun soltarYa() {
        val m = motor ?: return
        if (cargado != 0L) runCatching { m.soltar(cargado) }
        cargado = 0L
    }

    private fun vigilar(m: MotorVoz) {
        if (vigia?.isActive == true) return
        vigia = ambito.launch {
            while (true) {
                delay(OCIO_MS / 4)
                val listo = cerrojo.withLock {
                    if (cargado == 0L) true
                    else if (reloj() - ultimoUso >= OCIO_MS) { soltarYa(); true } else false
                }
                if (listo) break
            }
        }
    }

    companion object {
        const val OCIO_MS = 60_000L
        const val FRECUENCIA = 16_000
        /** Notas de menos de un segundo no se transcriben (§9.4). */
        const val MIN_MS = 1_000
        /** Ninguna nota de PrivChat llega a esto; más es un abuso del motor. */
        const val MAX_MS = 15 * 60_000
        const val MOTOR = "whisper"
    }
}
