package es.secureaudit.privchat.agenda

/**
 * De hora de pared a instante y vuelta (docs/diseno-calendario-notas.md §5).
 *
 * Lo unico que se le pide a la plataforma es **el desfase de una zona en un
 * instante** y el nombre de la zona del aparato; lo demas —que hacer con la
 * hora que no existe el dia que se adelanta el reloj, o con la que existe dos
 * veces el dia que se atrasa— se decide aqui, una sola vez y para todas.
 *
 * Es una interfaz y no dos funciones sueltas para que las pruebas puedan
 * poner la zona que quieran sin tocar la del sistema.
 */
interface Zonas {
    /** Nombre IANA de la zona del aparato ahora mismo («Europe/Madrid»). */
    fun delAparato(): String

    /** Segundos que [zona] va por delante de UTC en el instante [instante] (epoch s). Zona desconocida: 0. */
    fun desfase(zona: String, instante: Long): Int
}

/** La del sistema, con los `actual` de cada plataforma. */
object ZonasDelSistema : Zonas {
    override fun delAparato(): String = zonaDelAparato()
    override fun desfase(zona: String, instante: Long): Int = desfaseDeZona(zona, instante)
}

expect fun zonaDelAparato(): String

expect fun desfaseDeZona(zona: String, instante: Long): Int

/** La hora de pared de [instante] (epoch s) en [zona]; null = la del aparato. */
fun Zonas.aLocal(instante: Long, zona: String? = null): Momento {
    val z = zona ?: delAparato()
    return Momento.deSegundosUtc(instante + desfase(z, instante))
}

/**
 * El instante (epoch s) de una hora de pared en [zona]; null = la del aparato.
 *
 * - Si la hora **existe dos veces** (se atrasa el reloj), la primera.
 * - Si **no existe** (se adelanta), el primer instante valido despues: el
 *   del propio cambio. Las 02:30 del dia que a las 02:00 pasan a ser las
 *   03:00 son las 03:00.
 *
 * Sin bucles por tiempo: dos candidatos y, como mucho, una busqueda binaria
 * de pasos contados.
 */
fun Zonas.aInstante(local: Momento, zona: String? = null): Long {
    val z = zona ?: delAparato()
    val pared = local.comoSiFueraUtc()
    val antes = desfase(z, pared - 86_400)
    val despues = desfase(z, pared + 86_400)
    val conAntes = pared - antes
    val conDespues = pared - despues
    val valeAntes = desfase(z, conAntes) == antes
    val valeDespues = desfase(z, conDespues) == despues
    return when {
        valeAntes && valeDespues -> minOf(conAntes, conDespues)
        valeAntes -> conAntes
        valeDespues -> conDespues
        else -> {
            // Hueco: el cambio esta entre los dos candidatos. Se busca el
            // primer segundo con el desfase nuevo.
            var bajo = minOf(conAntes, conDespues)
            var alto = maxOf(conAntes, conDespues)
            val viejo = desfase(z, bajo)
            var pasos = 0
            while (alto - bajo > 1 && pasos < 40) {
                val medio = bajo + (alto - bajo) / 2
                if (desfase(z, medio) == viejo) bajo = medio else alto = medio
                pasos++
            }
            alto
        }
    }
}
