package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import kotlin.math.abs
import kotlin.math.sqrt

/**
 * El descodificador Opus de **una voz** de la sala (16 kHz, mono, tramas de
 * 20 ms). Lo pone la plataforma ([MediosLlamada.descodificador]): cada voz
 * lleva el suyo, porque Opus guarda estado entre tramas.
 */
interface DescodificadorVoz {
    /** [MezclaSala.MUESTRAS] muestras; con [trama] null, la ocultación de pérdidas del propio Opus. */
    fun descodificar(trama: ByteArray?): ShortArray
    fun cerrar() {}
}

/**
 * N voces en un altavoz (docs/diseno-llamadas-grupo-y-directos.md §5.5).
 *
 * Cada hablante tiene **su** [BuferVoz] y **su** descodificador; el altavoz
 * pide aquí una trama de PCM cada 20 ms ([siguiente]) y recibe la suma de
 * todas, con un limitador para que tres personas hablando a la vez no saturen.
 *
 * **Quién habla** se calcula aquí, midiendo la energía de lo que se
 * descodifica, en el aparato de quien escucha ([hablando]). No viaja ningún
 * «estoy hablando»: sería decirle a la red cuándo habla cada uno.
 *
 * Seguro entre hilos: las voces entran y salen desde el gestor mientras el
 * altavoz mezcla.
 */
class MezclaSala(
    private val nuevoDescodificador: () -> DescodificadorVoz?,
    private val reloj: () -> Long = { ahoraMs() },
) {
    companion object {
        const val MUESTRAS = 320

        /** Energía (RMS de 16 bits) por encima de la cual se pinta que alguien habla. */
        const val UMBRAL_HABLA = 600

        /** Lo que dura el aro encendido tras la última trama con voz: sin esto parpadea entre sílabas. */
        const val COLA_HABLA_MS = 400L

        /** Tramas seguidas sin nada que descodificar tras las que una voz deja de gastar procesador. */
        private const val VACIAS_PARA_CALLAR = 50

        /** El techo de la mezcla, con algo de margen bajo los 32 767. */
        private const val TECHO = 30_000
    }

    private class Voz(val bufer: BuferVoz, val dec: DescodificadorVoz) {
        var silenciada = false
        var sonando = false
        var vacias = 0
        var hablaHastaMs = 0L
    }

    private val cerrojo = Cerrojo()
    private val voces = HashMap<String, Voz>()
    private val suma = IntArray(MUESTRAS)
    private var ganancia = 1.0

    /** Añade la voz de [id]. False si la plataforma no da descodificador (esa voz no sonaría). */
    fun poner(id: String, bufer: BuferVoz): Boolean {
        val dec = runCatching { nuevoDescodificador() }.getOrNull() ?: return false
        val vieja = bloqueado(cerrojo) { voces.put(id, Voz(bufer, dec)) }
        runCatching { vieja?.dec?.cerrar() }
        return true
    }

    fun quitar(id: String) {
        val v = bloqueado(cerrojo) { voces.remove(id) }
        runCatching { v?.dec?.cerrar() }
    }

    /** «Silenciar para mí»: local, sin avisar a nadie. Su voz se sigue descodificando (y su aro, pintando). */
    fun silenciar(id: String, si: Boolean) = bloqueado(cerrojo) { voces[id]?.silenciada = si }

    fun silenciada(id: String): Boolean = bloqueado(cerrojo) { voces[id]?.silenciada == true }

    /** Si a [id] se le está oyendo ahora (para el aro de su fila). */
    fun hablando(id: String): Boolean = bloqueado(cerrojo) { (voces[id]?.hablaHastaMs ?: 0L) > reloj() }

    fun cerrar() {
        val todas = bloqueado(cerrojo) { voces.values.toList().also { voces.clear() } }
        for (v in todas) runCatching { v.dec.cerrar() }
    }

    /** Los 20 ms que tocan ahora, ya mezclados. Lo llama el hilo del altavoz, que marca el paso. */
    fun siguiente(): ShortArray {
        val ahora = reloj()
        val salida = ShortArray(MUESTRAS)
        bloqueado(cerrojo) {
            suma.fill(0)
            var alguna = false
            for (v in voces.values) {
                val trama = v.bufer.sacar()
                if (trama == null) {
                    // Una voz que aún no ha empezado, o que lleva un segundo
                    // sin nada, no gasta un descodificador en producir silencio.
                    if (!v.sonando) continue
                    if (++v.vacias >= VACIAS_PARA_CALLAR) {
                        v.sonando = false
                        v.vacias = 0
                        continue
                    }
                } else {
                    v.sonando = true
                    v.vacias = 0
                }
                val pcm = runCatching { v.dec.descodificar(trama) }.getOrNull() ?: continue
                val n = minOf(pcm.size, MUESTRAS)
                var energia = 0.0
                for (i in 0 until n) {
                    val s = pcm[i].toInt()
                    energia += (s * s).toDouble()
                }
                if (trama != null && n > 0 && sqrt(energia / n) >= UMBRAL_HABLA) v.hablaHastaMs = ahora + COLA_HABLA_MS
                if (v.silenciada) continue
                for (i in 0 until n) suma[i] += pcm[i].toInt()
                alguna = true
            }
            if (!alguna) return@bloqueado
            // Limitador: si la suma se sale, se baja la trama entera de golpe
            // (cortar las crestas suena a roto) y se recupera despacio.
            var pico = 0
            for (s in suma) if (abs(s) > pico) pico = abs(s)
            val hace_falta = if (pico > TECHO) TECHO.toDouble() / pico else 1.0
            ganancia = if (hace_falta < ganancia) hace_falta else ganancia + (hace_falta - ganancia) * 0.05
            for (i in 0 until MUESTRAS) {
                salida[i] = (suma[i] * ganancia).toInt().coerceIn(-32768, 32767).toShort()
            }
        }
        return salida
    }
}

/**
 * Una sola cosa con micro o altavoz a la vez (§6.6): una llamada 1:1 o una
 * sala. [GestorLlamadas] y [GestorSala] comparten uno; quien lo tiene es quien
 * está ocupado, y el otro contesta `OCUPADO` o «Cuelga primero la llamada en
 * curso».
 */
class TurnoDeVoz {
    private val cerrojo = Cerrojo()
    private var dueno: Any? = null

    /** True si [quien] se queda con el turno (o ya lo tenía). */
    fun tomar(quien: Any): Boolean = bloqueado(cerrojo) {
        if (dueno == null || dueno === quien) {
            dueno = quien
            true
        } else {
            false
        }
    }

    fun soltar(quien: Any) = bloqueado(cerrojo) { if (dueno === quien) dueno = null }

    /** Si lo tiene otro que no es [quien]. */
    fun ocupadoPorOtro(quien: Any): Boolean = bloqueado(cerrojo) { dueno != null && dueno !== quien }
}
