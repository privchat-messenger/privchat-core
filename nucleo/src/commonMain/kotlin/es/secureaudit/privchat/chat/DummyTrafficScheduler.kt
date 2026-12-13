package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro as Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

/**
 * Tráfico de relleno periódico (§6.2 del documento de diseño).
 *
 * Un observador que solo vea el tamaño y la cadencia de los paquetes no debe
 * poder distinguir "hay conversación" de "no hay nada que decir". Sin
 * relleno, el propio hecho de que aparezca tráfico ya delata que ha pasado
 * algo, por muy cifrado que vaya el contenido.
 *
 * Lo que esto NO consigue: si el adversario controla los dos guards de Tor,
 * la correlación temporal sigue siendo posible. El documento ya lo asume como
 * riesgo residual (§1.3) — el relleno lo dificulta, no lo elimina.
 *
 * El intervalo es aleatorio dentro de un rango: uno fijo sería un latido
 * reconocible y facilitaría exactamente el análisis que se quiere evitar.
 */
class DummyTrafficScheduler(
    private val engine: ChatEngine,
    private val minIntervalMillis: Long = 20_000,
    private val maxIntervalMillis: Long = 90_000,
) {

    private var job: Job? = null

    @kotlin.concurrent.Volatile
    var sentCount: Int = 0
        private set

    fun start(scope: CoroutineScope) {
        if (job?.isActive == true) return
        job = scope.launch {
            while (isActive) {
                // Cuando sale el siguiente relleno lo ve la red: el intervalo
                // sale de un generador criptografico, no de kotlin.random
                // (auditoria 2026-09, B-4).
                val rango = (maxIntervalMillis - minIntervalMillis + 1).toInt()
                delay(minIntervalMillis + CryptoPrimitives.randomInt(rango).toLong())
                try {
                    if (engine.sendDummyToRandomContact()) sentCount++
                } catch (e: Exception) {
                    // El relleno nunca debe tumbar la app: si falla un envío,
                    // se reintenta en el siguiente tick.
                    Log.w("DummyTraffic", "Fallo enviando relleno", e)
                }
            }
        }
    }

    fun stop() {
        job?.cancel()
        job = null
    }
}
