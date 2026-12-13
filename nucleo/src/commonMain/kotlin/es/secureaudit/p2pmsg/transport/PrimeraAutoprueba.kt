package es.secureaudit.p2pmsg.transport

import kotlinx.coroutines.delay

/**
 * La primera autoprueba tras arrancar Tor, **repetida** mientras no vuelva.
 *
 * ## Por qué existe
 *
 * La primera autoprueba sale en cuanto Tor dice «en línea», antes de que el
 * servicio haya subido su descriptor nuevo. Si la app se cerró hace poco, los
 * HSDir todavía sirven el descriptor del arranque anterior, cuyos puntos de
 * introducción murieron con aquel proceso: la autoprueba acaba en
 * `NOT_RECOGNIZED`. Hasta aquí la app no repetía hasta la vuelta del
 * vigilante, a los 20 minutos, y la pantalla se quedaba todo ese tiempo en
 * «comprobando que responde…» con el nodo ya alcanzable. Medido el 12-12-2026
 * (implementacion.md §4.185): reabierta enseguida, verde a los 1218 s.
 *
 * Estas repeticiones no pasan por [VigilanteOnion]: un fallo aquí es de
 * esperar y no debe acercar un reinicio de Tor.
 */
object PrimeraAutoprueba {

    /** Cuántas veces se prueba como mucho. */
    const val INTENTOS = 6

    /** Lo que se espera entre una fallida y la siguiente. */
    const val ESPERA_MILLIS = 60_000L

    /**
     * Llama a [probar] hasta que devuelva `true`, [intentos] veces como mucho
     * y con [esperaMillis] entre una y otra. Se deja en cuanto [sigue] dice
     * que no (Tor parado o reiniciándose). Devuelve si alguna volvió.
     * [probar] bloquea lo que tarde la autoprueba; una excepción cuenta como
     * fallida.
     */
    suspend fun hastaQueVuelva(
        intentos: Int = INTENTOS,
        esperaMillis: Long = ESPERA_MILLIS,
        sigue: () -> Boolean = { true },
        esperar: suspend (Long) -> Unit = { delay(it) },
        probar: () -> Boolean,
    ): Boolean {
        for (i in 0 until intentos) {
            if (!sigue()) return false
            val ok = try { probar() } catch (e: Exception) { false }
            if (ok) return true
            if (i < intentos - 1) esperar(esperaMillis)
        }
        return false
    }
}
