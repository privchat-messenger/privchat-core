package es.secureaudit.p2pmsg.comun

/**
 * La «pausa de ficheros» del cambio de PIN (fallo 124,
 * docs/diagnostico-fluidez-calculadora.md §7): los escritores de ficheros
 * cifrados con la clave de contenido entran por [escribiendo]; quien
 * conmuta el material llama a [parados], que cierra la puerta a los
 * escritores nuevos, espera a que terminen los que están dentro (una
 * transferencia de varios GB puede tardar) y ejecuta su bloque. Al salir,
 * la puerta se abre y los que esperaban siguen, ya con la clave nueva.
 *
 * Sin esto, un adjunto que empezase a escribirse con la clave vieja y
 * terminase después de conmutar quedaría ilegible para siempre.
 */
class PuertaDeFicheros {

    private val cerrojo = Cerrojo()
    private var activos = 0

    /** No nulo mientras la puerta está cerrada: los escritores esperan en él. */
    private var cerrada: Pestillo? = null

    /** Lo abre el último escritor en salir mientras alguien espera a que no quede ninguno. */
    private var vacia: Pestillo? = null

    /** Un escritor: entra (o espera a que la puerta se abra), escribe, sale. */
    fun <T> escribiendo(bloque: () -> T): T {
        while (true) {
            val esperar = bloqueado(cerrojo) {
                if (cerrada == null) {
                    activos++
                    null
                } else {
                    cerrada
                }
            }
            if (esperar == null) break
            esperar.esperar(30_000)
        }
        try {
            return bloque()
        } finally {
            val abrir = bloqueado(cerrojo) {
                activos--
                if (activos == 0) vacia else null
            }
            abrir?.abrir()
        }
    }

    /** Cuántos escritores hay dentro ahora mismo (para la nota de la interfaz). */
    fun activos(): Int = bloqueado(cerrojo) { activos }

    /**
     * Ejecuta [bloque] sin ningún escritor dentro. Espera a los que haya
     * como mucho [esperaMaxMs] (diez minutos: una transferencia grande); si
     * siguen, sigue igualmente y lo dice devolviendo false en [alEsperar].
     */
    fun <T> parados(esperaMaxMs: Long = 10 * 60_000L, alEsperar: (Int) -> Unit = {}, bloque: () -> T): T {
        val esperar = bloqueado(cerrojo) {
            check(cerrada == null) { "La puerta de ficheros ya está cerrada" }
            cerrada = Pestillo(1)
            if (activos > 0) {
                alEsperar(activos)
                Pestillo(1).also { vacia = it }
            } else {
                null
            }
        }
        esperar?.esperar(esperaMaxMs)
        try {
            return bloque()
        } finally {
            val abrir = bloqueado(cerrojo) {
                vacia = null
                cerrada.also { cerrada = null }
            }
            abrir?.abrir()
        }
    }
}
