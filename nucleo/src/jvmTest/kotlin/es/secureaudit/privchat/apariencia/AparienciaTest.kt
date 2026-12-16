package es.secureaudit.privchat.apariencia

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * El formato, la migración y el contraste de Ajustes → Apariencia (fase 3 de
 * docs/diseno-apariencia.md, §5 y §8.3 punto 5).
 */
class AparienciaTest {

    @Test
    fun `sin nada guardado todo va por defecto y el tema es el del sistema`() {
        assertEquals(Apariencia(), Apariencia.de(null))
        assertEquals(Apariencia(), Apariencia.de(""))
        assertEquals(Tema.SISTEMA, Apariencia.de(null).tema)
        assertTrue(Apariencia().esPorDefecto)
    }

    @Test
    fun `migracion desde el tema viejo`() {
        // Quien venía de antes de la fase 3 solo tenía la clave vieja.
        assertEquals(Apariencia(tema = Tema.CLARO), Apariencia.de(null, "claro"))
        assertEquals(Apariencia(tema = Tema.OSCURO), Apariencia.de(null, "oscuro"))
        assertEquals(Apariencia(tema = Tema.SISTEMA), Apariencia.de(null, "sistema"))
        // Lo que hacían Android y la común con un texto desconocido: oscuro.
        assertEquals(Tema.OSCURO, Apariencia.de(null, "rarisimo").tema)
    }

    @Test
    fun `el tema de la clave vieja manda sobre el del texto`() {
        // Una copia de antes de la fase 3 restaurada encima trae solo `tema`.
        val guardado = Apariencia(tema = Tema.NEGRO, letra = 130).texto()
        val leido = Apariencia.de(guardado, "claro")
        assertEquals(Tema.CLARO, leido.tema)
        assertEquals(130, leido.letra)
    }

    @Test
    fun `ida y vuelta de todos los valores`() {
        for (tema in Tema.entries) for (letra in Apariencia.LETRAS) for (d in Densidad.entries)
            for (b in FormaBurbuja.entries) for (c in ColorBurbuja.entries) for (a in Animaciones.entries)
                for (fondo in listOf<String?>(null) + Apariencia.FONDOS) for (p in listOf(true, false))
                    for (t in listOf(true, false)) {
                        val x = Apariencia(tema, letra, d, b, c, fondo, a, p, t)
                        assertEquals(x, Apariencia.de(x.texto(), tema.texto))
                        assertEquals(x, Apariencia.de(x.texto()))
                    }
    }

    @Test
    fun `el formato es el acordado`() {
        assertEquals(
            "v1;tema=sistema;letra=100;densidad=comoda;burbuja=redondeada;color=verde;fondo=privchat;animaciones=normales;previa=si;tor=si;acento=verde;icono=verde",
            Apariencia().texto(),
        )
        assertEquals(
            "v1;tema=sistema;letra=100;densidad=comoda;burbuja=redondeada;color=verde;fondo=privchat;animaciones=normales;previa=si;tor=no;acento=verde;icono=verde",
            Apariencia(estadoTor = false).texto(),
        )
        // «Ninguno» elegido: «liso», que no se confunde con el «ninguno» de antes del 14-11.
        assertTrue(Apariencia(fondo = null).texto().contains(";fondo=liso;"))
    }

    @Test
    fun `el estado de Tor se ve salvo que diga no`() {
        // Un texto de antes de O78 no trae `tor`: se sigue viendo, como siempre.
        val viejo = "v1;tema=sistema;letra=100;densidad=comoda;burbuja=redondeada;color=verde;fondo=ninguno;animaciones=normales;previa=si"
        assertEquals(Apariencia(), Apariencia.de(viejo))
        assertTrue(Apariencia.de("v1;tor=si").estadoTor)
        assertFalse(Apariencia.de("v1;tor=no").estadoTor)
        assertFalse(Apariencia.de("v1; tor = no ").estadoTor)
        assertTrue(Apariencia.de("v1;tor=").estadoTor)
        assertTrue(Apariencia.de("v1;tor=NO").estadoTor)
        assertTrue(Apariencia.de("v1;tor=0").estadoTor)
        assertFalse(Apariencia(estadoTor = false).esPorDefecto)
        assertTrue(Apariencia(tema = Tema.NEGRO, estadoTor = true).esPorDefecto)
    }

    @Test
    fun `lo que no se entiende cae en su valor por defecto y lo desconocido se ignora`() {
        val x = Apariencia.de("v9;tema=negro;letra=999;densidad=apretada;burbuja=estrella;color=rojo;fondo=fotodemiperro;animaciones=locas;previa=quizas;tor=apagado;futuro=1;;sinigual")
        assertEquals(Tema.NEGRO, x.tema)
        assertEquals(100, x.letra)
        assertEquals(Densidad.COMODA, x.densidad)
        assertEquals(FormaBurbuja.REDONDEADA, x.burbuja)
        assertEquals(ColorBurbuja.VERDE, x.colorPropio)
        assertEquals(Apariencia.FONDO_DE_SERIE, x.fondo)
        assertEquals(Animaciones.NORMALES, x.animaciones)
        assertTrue(x.vistaPrevia)
        assertTrue(x.estadoTor)
    }

    @Test
    fun `el verde es exactamente el de siempre`() {
        // primaryContainer y onPrimaryContainer de ui/theme/Color.kt (MintPale/MintInk y MintDeep/MintSoft).
        assertEquals(0xFFD3F3E3, ColorBurbuja.VERDE.fondoClaro)
        assertEquals(0xFF0A4A31, ColorBurbuja.VERDE.textoClaro)
        assertEquals(0xFF0E3D2A, ColorBurbuja.VERDE.fondoOscuro)
        assertEquals(0xFFB6F5D6, ColorBurbuja.VERDE.textoOscuro)
    }

    @Test
    fun `cada color de burbuja se lee en los dos temas`() {
        // El pie de la burbuja (hora, estado) va en onSurfaceVariant: TextMuted
        // en oscuro y TextMutedOnPaper en claro. También tiene que leerse.
        val apagadoOscuro = 0xFF97A3B0
        val apagadoClaro = 0xFF5B6773
        for (c in ColorBurbuja.entries) {
            for (oscuro in listOf(false, true)) {
                val fondo = c.colorFondo(oscuro)
                val texto = contraste(fondo, c.colorTexto(oscuro))
                assertTrue("$c oscuro=$oscuro: texto $texto", texto >= 4.5)
                val pie = contraste(fondo, if (oscuro) apagadoOscuro else apagadoClaro)
                assertTrue("$c oscuro=$oscuro: pie $pie", pie >= 4.5)
            }
        }
    }

    @Test
    fun `ningun color de burbuja es rojo`() {
        // Rojo = «esto no se deshace». Tono HSV entre 345 y 15 grados con saturación: prohibido.
        for (c in ColorBurbuja.entries) for (argb in listOf(c.fondoClaro, c.fondoOscuro)) {
            val r = ((argb shr 16) and 0xFF) / 255.0
            val g = ((argb shr 8) and 0xFF) / 255.0
            val b = (argb and 0xFF) / 255.0
            val max = maxOf(r, g, b)
            val min = minOf(r, g, b)
            if (max - min < 0.08) continue // gris
            val h = when (max) {
                r -> 60 * (((g - b) / (max - min)).mod(6.0))
                g -> 60 * ((b - r) / (max - min) + 2)
                else -> 60 * ((r - g) / (max - min) + 4)
            }
            assertFalse("$c tiene tono rojo ($h)", h < 15 || h > 345)
        }
    }

    @Test
    fun `los fondos son los trece de FondosChat`() {
        assertEquals(13, Apariencia.FONDOS.size)
        assertEquals(13, Apariencia.FONDOS.toSet().size)
        assertTrue(Apariencia.FONDO_DE_SERIE in Apariencia.FONDOS)
    }

    /** O98 (14-11): el fondo de serie lo ve todo el mundo, también quien ya tenía «ninguno» guardado. */
    @Test
    fun `el fondo de serie llega a todos y liso es ninguno`() {
        assertEquals(Apariencia.FONDO_DE_SERIE, Apariencia().fondo)
        assertEquals(Apariencia.FONDO_DE_SERIE, Apariencia.de(null).fondo)
        assertEquals(Apariencia.FONDO_DE_SERIE, Apariencia.de("v1;tema=oscuro").fondo)
        assertEquals(Apariencia.FONDO_DE_SERIE, Apariencia.de("v1;fondo=ninguno").fondo)
        assertNull(Apariencia.de("v1;fondo=liso").fondo)
        assertEquals("hojas", Apariencia.de("v1;fondo=hojas").fondo)
    }

    @Test
    fun `contraste conocido`() {
        assertEquals(21.0, contraste(0xFF000000, 0xFFFFFFFF), 0.01)
        assertEquals(1.0, contraste(0xFF777777, 0xFF777777), 0.001)
    }

    /** O4: el color de la app se guarda, se lee y no rompe los textos viejos. */
    @Test
    fun elAcentoSeGuardaYUnTextoViejoQuedaEnVerde() {
        for (a in Acento.entries) assertEquals(a, Apariencia.de(Apariencia(acento = a).texto()).acento)
        assertEquals(Acento.VERDE, Apariencia.de("v1;tema=oscuro;letra=115").acento)
        assertEquals(Acento.VERDE, Apariencia.de("v1;acento=rojo").acento)
        assertTrue(Apariencia().esPorDefecto)
    }

    /** El color del icono (19-11): se guarda aparte del de la app y un texto viejo queda en verde. */
    @Test
    fun elIconoSeGuardaAparteYUnTextoViejoQuedaEnVerde() {
        for (i in Acento.entries) {
            val x = Apariencia(acento = Acento.AZUL, icono = i)
            assertEquals(x, Apariencia.de(x.texto()))
        }
        assertEquals(Acento.VERDE, Apariencia.de("v1;tema=oscuro;acento=rosa").icono)
        assertEquals(Acento.VERDE, Apariencia.de("v1;icono=rojo").icono)
    }

    /** O4: VERDE es exactamente el de siempre, y el verde de «verificado» también. */
    @Test
    fun elAcentoVerdeEsElDeSiempre() {
        assertEquals(0xFF5EE3A1, Acento.VERDE.oscuro)
        assertEquals(0xFF0F7A52, Acento.VERDE.claro)
        assertEquals(0xFF0E3D2A, Acento.VERDE.contenedorOscuro)
        assertEquals(0xFFD3F3E3, Acento.VERDE.contenedorClaro)
        assertEquals(Acento.VERDE.oscuro, PaletaApariencia.VERIFICADO_OSCURO)
        assertEquals(Acento.VERDE.claro, PaletaApariencia.VERIFICADO_CLARO)
    }

    /** O4: cada acento se lee (4,5:1) sobre el fondo de la app, con su texto encima y en su contenedor. */
    @Test
    fun cadaAcentoSeLee() {
        val fondoOscuro = 0xFF0B0E11
        val fondoNegro = PaletaApariencia.NEGRO_FONDO
        val fondoClaro = 0xFFF5F7FA
        val blanco = 0xFFFFFFFF
        for (a in Acento.entries) {
            for ((color, fondo) in listOf(a.oscuro to fondoOscuro, a.oscuro to fondoNegro, a.claro to fondoClaro, a.claro to blanco)) {
                assertTrue("${a.texto}: ${color.toString(16)} sobre ${fondo.toString(16)}", contraste(color, fondo) >= 4.5)
            }
            assertTrue("${a.texto}: texto sobre el color (oscuro)", contraste(a.sobreOscuro, a.oscuro) >= 4.5)
            assertTrue("${a.texto}: texto sobre el color (claro)", contraste(a.sobreClaro, a.claro) >= 4.5)
            assertTrue("${a.texto}: contenedor oscuro", contraste(a.sobreContenedorOscuro, a.contenedorOscuro) >= 4.5)
            assertTrue("${a.texto}: contenedor claro", contraste(a.sobreContenedorClaro, a.contenedorClaro) >= 4.5)
        }
    }
}
