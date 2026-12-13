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
 * El motor de traducción de la plataforma (Bergamot, MPL-2.0, por JNI o por
 * cinterop). Todo por memoria: los modelos llegan descifrados y no tocan el
 * disco. Las tres llamadas bloquean.
 */
interface MotorTraduccion {
    /** Carga un sentido. 0 si falla. [vocabDestino] null = el mismo que el de origen. */
    fun cargar(modelo: ByteArray, lista: ByteArray, vocabOrigen: ByteArray, vocabDestino: ByteArray?): Long
    fun traducir(id: Long, texto: String): String?
    fun soltar(id: Long)
}

/**
 * Traducir un texto en el aparato (docs/diseno-traduccion-chats.md §8 y §12).
 *
 * - **Traduce quien recibe** y nada sale: aquí no hay red.
 * - Los fragmentos intocables se sacan antes y se devuelven después
 *   ([Fragmentos]); si una marca no vuelve, **no hay traducción**.
 * - Los dos saltos del pivote (ru→en→es) van **de uno en uno**: cargar,
 *   traducir, soltar, cargar el segundo. Un modelo en uso son ~260–410 MB;
 *   dos a la vez no caben en el presupuesto.
 * - El modelo se suelta tras [OCIO_MS] sin uso.
 */
class Traductor(
    private val motor: MotorTraduccion?,
    private val modelos: GestorModelos,
    private val despachador: CoroutineDispatcher,
    private val reloj: () -> Long = { ahoraMs() },
    private val conocidos: List<ModelosConocidos.Paquete> = ModelosConocidos.PAQUETES,
) {
    sealed class Resultado {
        data class Hecha(val texto: String, val origen: String, val destino: String, val avisos: Set<Comprobaciones.Aviso>) : Resultado()
        /** Hay que descargar estos paquetes antes. */
        data class FaltanPaquetes(val paquetes: List<String>) : Resultado()
        /** El idioma no está en la lista, o esta plataforma no tiene motor. */
        object NoDisponible : Resultado()
        /** Una marca no volvió: «No se pudo traducir sin tocar números o direcciones.» */
        object Intocables : Resultado()
        object Fallo : Resultado()
    }

    val disponible: Boolean get() = motor != null

    private val cerrojo = Mutex()
    private val ambito = CoroutineScope(SupervisorJob() + despachador)
    private var cargado: Pair<String, Long>? = null     // «ruen» → id del motor
    private var ultimoUso = 0L
    private var vigia: Job? = null

    /** Los paquetes que harían falta para [origen]→[destino] y no están. Vacío = se puede ya. */
    fun faltan(origen: String, destino: String): List<String> =
        saltos(origen, destino).orEmpty().map { paqueteDe(it) }.distinct().filter { !modelos.listo(it) }

    /** true si el par se puede traducir con los paquetes de esta versión (estén o no bajados). */
    fun admite(origen: String, destino: String): Boolean = motor != null && saltos(origen, destino) != null

    suspend fun traducir(texto: String, origen: String, destino: String, nombres: Collection<String> = emptyList()): Resultado =
        withContext(despachador) {
            val m = motor ?: return@withContext Resultado.NoDisponible
            val camino = saltos(origen, destino) ?: return@withContext Resultado.NoDisponible
            val faltan = camino.map { paqueteDe(it) }.distinct().filter { !modelos.listo(it) }
            if (faltan.isNotEmpty()) return@withContext Resultado.FaltanPaquetes(faltan)
            if (texto.length > MAX_TEXTO) return@withContext Resultado.Fallo
            val protegido = Fragmentos.proteger(texto, nombres) ?: return@withContext Resultado.Intocables
            // Solo emojis o espacios: no hay nada que traducir.
            if (protegido.texto.isBlank()) return@withContext Resultado.NoDisponible
            cerrojo.withLock {
                var actual = protegido.texto
                for ((o, d) in camino) {
                    val id = asegurar(m, o, d) ?: return@withLock Resultado.Fallo
                    actual = runCatching { m.traducir(id, actual) }.getOrNull() ?: return@withLock Resultado.Fallo
                    // Entre salto y salto las marcas tienen que seguir enteras.
                    if (Fragmentos.restaurar(actual, protegido) == null) return@withLock Resultado.Intocables
                }
                ultimoUso = reloj()
                vigilar(m)
                val final = Fragmentos.restaurar(actual, protegido) ?: return@withLock Resultado.Intocables
                Resultado.Hecha(final, origen, destino, Comprobaciones.avisos(texto, final, origen, destino))
            }
        }

    /** Los sentidos que hay que encadenar, o null si alguno no tiene paquete en esta versión. */
    fun saltos(origen: String, destino: String): List<Pair<String, String>>? {
        val o = origen.substringBefore('-').lowercase()
        val d = destino.substringBefore('-').lowercase()
        if (o == d) return null
        val en = ModelosConocidos.PIVOTE
        val camino = when {
            o == en -> listOf(en to d)
            d == en -> listOf(o to en)
            else -> listOf(o to en, en to d)
        }
        return camino.takeIf { c -> c.all { s -> conocidos.any { it.id == paqueteDe(s) } } }
    }

    /** Suelta el modelo cargado (al bloquear la app, al borrar modelos, con poca memoria). */
    suspend fun soltar() = cerrojo.withLock { soltarYa() }

    // ---------------------------------------------------------------- dentro

    private fun soltarYa() {
        val m = motor ?: return
        cargado?.let { runCatching { m.soltar(it.second) } }
        cargado = null
    }

    private fun asegurar(m: MotorTraduccion, o: String, d: String): Long? {
        val par = o + d
        cargado?.let { if (it.first == par) return it.second }
        soltarYa()   // de uno en uno
        val paquete = paqueteDe(o to d)
        val modelo = modelos.leer(paquete, ModelosConocidos.modelo(o, d)) ?: return null
        val lista = modelos.leer(paquete, ModelosConocidos.lista(o, d)) ?: return null
        val vocab = modelos.leer(paquete, ModelosConocidos.vocab(o, d))
        val vo = vocab ?: modelos.leer(paquete, ModelosConocidos.vocabOrigen(o, d)) ?: return null
        val vd = if (vocab != null) null else modelos.leer(paquete, ModelosConocidos.vocabDestino(o, d)) ?: return null
        val id = runCatching { m.cargar(modelo, lista, vo, vd) }.getOrDefault(0L)
        if (id == 0L) return null
        cargado = par to id
        return id
    }

    private fun vigilar(m: MotorTraduccion) {
        if (vigia?.isActive == true) return
        vigia = ambito.launch {
            while (true) {
                delay(OCIO_MS / 4)
                val listo = cerrojo.withLock {
                    if (cargado == null) true
                    else if (reloj() - ultimoUso >= OCIO_MS) { soltarYa(); true } else false
                }
                if (listo) break
            }
        }
    }

    companion object {
        const val OCIO_MS = 60_000L
        /** Un mensaje de texto de PrivChat cabe de sobra; más es un abuso del motor. */
        const val MAX_TEXTO = 16_000
        const val MOTOR = "bergamot"

        /** El paquete que lleva un sentido: el del idioma que no es el pivote. */
        fun paqueteDe(salto: Pair<String, String>): String =
            ModelosConocidos.idTexto(if (salto.first == ModelosConocidos.PIVOTE) salto.second else salto.first)
    }
}
