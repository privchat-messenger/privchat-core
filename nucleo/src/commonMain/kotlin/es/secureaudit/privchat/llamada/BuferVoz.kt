package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado

/**
 * El búfer de reproducción de la voz de una llamada
 * (docs/diseno-videollamadas.md §15.4), la idea de OnionPhone sin su código.
 *
 * Entran lotes de tramas Opus de 20 ms numeradas ([meter]); el altavoz pide
 * una cada 20 ms ([sacar]) y recibe la que toca o null (que el decodificador
 * convierte en ocultación de pérdida). Tres reglas:
 *
 * 1. **Al empezar, y tras quedarse vacío un segundo**, no suena nada hasta
 *    tener [objetivoMs] de voz por delante: arrancar con el búfer en cero es
 *    cortar a la primera variación de Tor.
 * 2. **El objetivo se adapta**: es el percentil 90 del retraso de los últimos
 *    75 lotes (~18 s) sobre el mejor de ellos, más la duración de un lote,
 *    entre [MIN_OBJETIVO_MS] y [MAX_OBJETIVO_MS]. Tor a trompicones lo sube;
 *    un circuito tranquilo lo baja.
 * 3. **Si sobra voz** (más de 200 ms por encima del objetivo, p. ej. tras un
 *    atasco que se desatasca de golpe), se salta una trama de cada vez, en
 *    vez de arrastrar el retraso el resto de la llamada.
 *
 * Una trama que llega cuando ya pasó su turno se cuenta como tardía y se tira.
 */
class BuferVoz(
    private val msPorLote: Int,
    /**
     * Tramas seguidas con el búfer vacío tras las que deja de avanzar y vuelve
     * a llenarse hasta el objetivo. En una llamada 1:1, un segundo entero (el
     * de siempre). En una sala, **una** (O166 de las llamadas en grupo): el
     * punto de reproducción queda anclado al primer lote, y si ese lote llegó
     * rápido, todo lote más lento llega con sus primeras tramas ya pasadas; con
     * un segundo de espera el búfer casi nunca recupera el margen (fase 0:
     * ocultaba del 5 al 13 % de una voz que llegaba a tiempo). Con una, en
     * cuanto se queda seco para, coge el margen que la red pide y sigue.
     */
    private val vacioParaRellenar: Int = VACIO_PARA_RELLENAR,
    private val reloj: () -> Long = { ahoraMs() },
) {
    companion object {
        const val TRAMA_MS = 20
        const val MIN_OBJETIVO_MS = 240
        const val MAX_OBJETIVO_MS = 1500
        // ~18 s de lotes: lo bastante para ver la dispersión de Tor y lo bastante
        // corto para olvidar el pico del arranque (visto en el emulador el 08-11:
        // un arranque lento dejó el búfer en el tope durante toda la ventana).
        private const val VENTANA = 75
        private const val VACIO_PARA_RELLENAR = 50
    }

    private val cerrojo = Cerrojo()
    private val tramas = HashMap<Long, ByteArray>()
    private var siguiente = -1L
    private var mayor = -1L
    private var llenando = true
    private var vacioSeguidas = 0
    private val desfases = ArrayDeque<Long>()

    /** Lo que se espera tener por delante antes de sonar. */
    var objetivoMs: Int = 300
        private set

    var reproducidas = 0L
        private set
    var ocultadas = 0L
        private set
    var tardias = 0L
        private set

    /**
     * Tramas en silencio mientras el búfer volvía a llenarse **después de
     * haber empezado a sonar**. Con el rellenado al primer vacío (las salas),
     * los cortes de la red salen aquí y no en [ocultadas]: quien pinte la
     * calidad tiene que sumarlas, o un enlace a trompicones diría «0 %».
     */
    var rellenando = 0L
        private set

    /** Un lote: la trama [seq0] y las siguientes, en orden. */
    fun meter(seq0: Long, lote: List<ByteArray>) {
        val ahora = reloj()
        bloqueado(cerrojo) {
            // El desfase de cada lote (llegada − su hora teórica) mide la red:
            // el menor de la ventana es el mejor camino; lo demás, retraso.
            desfases.addLast(ahora - seq0 * TRAMA_MS)
            while (desfases.size > VENTANA) desfases.removeFirst()
            val base = desfases.min()
            val retrasos = desfases.map { (it - base).toInt() }.sorted()
            val p90 = retrasos[(retrasos.size * 9 / 10).coerceAtMost(retrasos.size - 1)]
            objetivoMs = (p90 + msPorLote).coerceIn(MIN_OBJETIVO_MS, MAX_OBJETIVO_MS)
            for ((i, t) in lote.withIndex()) {
                val s = seq0 + i
                if (siguiente >= 0 && s < siguiente) {
                    tardias++
                    continue
                }
                tramas[s] = t
                if (s > mayor) mayor = s
            }
            if (siguiente < 0 && lote.isNotEmpty()) siguiente = seq0
        }
    }

    /** La trama que toca ahora, o null (silencio al empezar u ocultación de pérdida). */
    fun sacar(): ByteArray? = bloqueado(cerrojo) {
        if (siguiente < 0) return@bloqueado null
        val porDelante = (mayor - siguiente + 1) * TRAMA_MS
        if (llenando) {
            if (porDelante < objetivoMs) {
                if (reproducidas > 0) rellenando++
                return@bloqueado null
            }
            llenando = false
        }
        if (porDelante > objetivoMs + 200) {
            tramas.remove(siguiente)
            siguiente++
        }
        val t = tramas.remove(siguiente)
        siguiente++
        if (t == null) {
            ocultadas++
            if (tramas.isEmpty() && ++vacioSeguidas >= vacioParaRellenar) {
                llenando = true
                vacioSeguidas = 0
            }
        } else {
            reproducidas++
            vacioSeguidas = 0
        }
        t
    }

    /** Lo que hay por delante, en ms (para la línea de calidad). */
    fun porDelanteMs(): Int = bloqueado(cerrojo) {
        if (siguiente < 0) 0 else ((mayor - siguiente + 1) * TRAMA_MS).toInt().coerceAtLeast(0)
    }
}
