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
 * El motor de texto a voz de la plataforma (docs/diseno-traduccion-chats.md
 * §4.3). Dos clases:
 *
 * - **Con paquete** ([conPaquete]): sherpa-onnx (Apache-2.0) con Supertonic-3
 *   (OpenRAIL-M), en Android y Linux (`habla-jni`). El modelo llega descifrado
 *   y por memoria, fichero a fichero ([poner]) y luego [cargar].
 * - **Del sistema**: las voces instaladas de Windows (SAPI) y de Apple
 *   (`AVSpeechSynthesizer`). No hay nada que descargar ni que cargar.
 *
 * En los dos casos lo que sale es PCM **en memoria**: nada se escribe a disco
 * y el motor no abre ninguna conexión. [sintetizar] bloquea; [cancelar] se
 * llama desde otro hilo.
 */
interface MotorHabla {
    val conPaquete: Boolean
    /** ¿Hay voz para este idioma (dos letras) en este aparato, ahora? */
    fun admite(idioma: String): Boolean
    /** Solo con paquete: un fichero del modelo, antes de [cargar]. */
    fun poner(nombre: String, bytes: ByteArray): Boolean
    /** Solo con paquete: monta el motor con lo puesto. 0 si falla. Los del sistema devuelven 1. */
    fun cargar(hilos: Int): Long
    /** Null = fallo o cancelado. */
    fun sintetizar(id: Long, texto: String, idioma: String): Audio?
    fun cancelar()
    fun soltar(id: Long)

    /** Mono, en [-1, 1]. */
    class Audio(val pcm: FloatArray, val frecuencia: Int)
}

/**
 * «Escuchar la traducción» de una nota de voz (F3, §9.1): el texto ya
 * traducido, dicho por una voz sintética en el aparato.
 *
 * - **Nada sale** y **nada se guarda**: el audio vive en memoria hasta que
 *   deja de sonar.
 * - Una síntesis a la vez, cancelable; el modelo (si lo hay) se suelta tras
 *   [OCIO_MS] sin uso.
 * - Lo que suena no es la voz de nadie: la interfaz lo dice siempre («Voz
 *   sintética»).
 */
class Lector(
    private val motor: MotorHabla?,
    private val modelos: GestorModelos,
    private val despachador: CoroutineDispatcher,
    private val hilos: Int = 4,
    private val reloj: () -> Long = { ahoraMs() },
) {
    sealed class Resultado {
        class Hecho(val audio: MotorHabla.Audio) : Resultado()
        /** Hay que descargar el paquete de voz sintética antes. */
        object FaltaPaquete : Resultado()
        object NoDisponible : Resultado()
        object Cancelado : Resultado()
        object Fallo : Resultado()
    }

    val disponible: Boolean get() = motor != null

    /** true donde la voz se descarga (Android, Linux); false donde es la del sistema. */
    val conPaquete: Boolean get() = motor?.conPaquete == true

    private val cerrojo = Mutex()
    private val ambito = CoroutineScope(SupervisorJob() + despachador)
    private var cargado = 0L
    private var ultimoUso = 0L
    private var vigia: Job? = null
    @kotlin.concurrent.Volatile
    private var pedidaCancelacion = false
    @kotlin.concurrent.Volatile
    private var enCurso = false

    /** ¿Se puede leer en [idioma] en este aparato? Con paquete: los idiomas del modelo. Del sistema: si hay voz instalada. */
    fun admite(idioma: String): Boolean {
        val m = motor ?: return false
        if (m.conPaquete && (idioma !in ModelosConocidos.IDIOMAS_HABLA || ModelosConocidos.habla() == null)) return false
        return runCatching { m.admite(idioma) }.getOrDefault(false)
    }

    fun listo(): Boolean = !conPaquete || modelos.listo(ModelosConocidos.ID_HABLA)

    fun cancelar() {
        if (!enCurso) return
        pedidaCancelacion = true
        runCatching { motor?.cancelar() }
    }

    /**
     * @param antesDeCargar con el turno cogido y antes de cargar el modelo:
     *   aquí se sueltan el de traducir y el de transcribir (§12).
     */
    suspend fun sintetizar(texto: String, idioma: String, antesDeCargar: suspend () -> Unit = {}): Resultado = withContext(despachador) {
        val m = motor ?: return@withContext Resultado.NoDisponible
        if (!admite(idioma)) return@withContext Resultado.NoDisponible
        if (!listo()) return@withContext Resultado.FaltaPaquete
        val limpio = preparar(texto)
        if (limpio.isEmpty()) return@withContext Resultado.Fallo
        cerrojo.withLock {
            pedidaCancelacion = false
            val id = if (cargado != 0L) cargado else {
                antesDeCargar()
                if (m.conPaquete) {
                    for (nombre in ModelosConocidos.HABLA_FICHEROS) {
                        val b = modelos.leer(ModelosConocidos.ID_HABLA, nombre) ?: return@withLock Resultado.Fallo
                        if (!runCatching { m.poner(nombre, b) }.getOrDefault(false)) return@withLock Resultado.Fallo
                    }
                }
                val nuevo = runCatching { m.cargar(hilos) }.getOrDefault(0L)
                if (nuevo == 0L) return@withLock Resultado.NoDisponible
                cargado = nuevo
                nuevo
            }
            enCurso = true
            val r = try {
                runCatching { m.sintetizar(id, limpio, idioma) }.getOrNull()
            } finally {
                enCurso = false
            }
            ultimoUso = reloj()
            vigilar(m)
            when {
                pedidaCancelacion -> Resultado.Cancelado
                r == null || r.pcm.isEmpty() || r.frecuencia <= 0 -> Resultado.Fallo
                else -> Resultado.Hecho(r)
            }
        }
    }

    /** Suelta el modelo cargado (al borrar el paquete, antes de traducir o transcribir). */
    suspend fun soltar() = cerrojo.withLock { soltarYa() }

    private fun soltarYa() {
        val m = motor ?: return
        if (cargado != 0L) runCatching { m.soltar(cargado) }
        cargado = 0L
    }

    private fun vigilar(m: MotorHabla) {
        if (!m.conPaquete || vigia?.isActive == true) return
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
        /** Una transcripción traducida no pasa de esto; lo que sobre no se lee. */
        const val MAX_LETRAS = 2_000

        /** Espacios en uno, sin caracteres de control, y cortado en un final de palabra. */
        fun preparar(texto: String): String {
            val sb = StringBuilder(minOf(texto.length, MAX_LETRAS))
            var espacio = false
            for (c in texto) {
                if (c.isWhitespace() || c.code < 0x20) { espacio = sb.isNotEmpty(); continue }
                if (espacio) { sb.append(' '); espacio = false }
                sb.append(c)
            }
            if (sb.length <= MAX_LETRAS) return sb.toString()
            val corte = sb.lastIndexOf(" ", MAX_LETRAS).takeIf { it > MAX_LETRAS / 2 } ?: MAX_LETRAS
            return sb.substring(0, corte).trimEnd()
        }
    }
}
