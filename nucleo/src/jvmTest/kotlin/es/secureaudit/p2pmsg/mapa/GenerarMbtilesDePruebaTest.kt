package es.secureaudit.p2pmsg.mapa

import java.io.File
import org.junit.Assume.assumeTrue
import org.junit.Test

/**
 * Deja un MBTiles **sintético** de ~1 000 teselas de colores con su `z/x/y`
 * pintado, alrededor de la Puerta del Sol de z12 a z16 más el mundo a z2,
 * para la prueba a ojo del visor en el emulador y en el PC
 * (docs/diseno-lugar-en-mapa.md §12, fase 2): se ve si la rejilla está bien,
 * si el arrastre deja huecos y si el pellizco cambia de nivel. Nada real.
 *
 * ```
 * set PRIVCHAT_GENERAR_MBTILES=C:\ruta\sintetico.mbtiles
 * gradlew :nucleo:jvmTest --tests "*GenerarMbtilesDePruebaTest*"
 * ```
 */
class GenerarMbtilesDePruebaTest {
    @Test
    fun generar() {
        val ruta = System.getenv("PRIVCHAT_GENERAR_MBTILES")
        assumeTrue("se pide con PRIVCHAT_GENERAR_MBTILES=<fichero>", !ruta.isNullOrBlank())
        val l = mutableListOf<Tesela>()
        l.addAll(MapasDePrueba.dieciseis)
        for ((z, radio) in listOf(12 to 1, 13 to 2, 14 to 3, 15 to 6, 16 to 13)) {
            val c = Proyeccion.teselaDe(40.4168, -3.7038, z)
            for (dx in -radio..radio) for (dy in -radio..radio) l.add(Tesela(z, c.x + dx, c.y + dy))
        }
        MapasDePrueba.mbtiles(
            File(ruta!!), l,
            mapOf(
                "name" to "Sintético Sol", "format" to "png", "minzoom" to "2", "maxzoom" to "16",
                "center" to "-3.7038,40.4168,15", "attribution" to "Teselas sintéticas de prueba",
            ),
        )
        println("MBTiles sintético: ${l.size} teselas en $ruta (${File(ruta).length()} bytes)")
    }
}
