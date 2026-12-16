package es.secureaudit.p2pmsg.comun

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Locale
import java.util.TimeZone

/**
 * 2.24.1: la hora de la lista va en el idioma de la interfaz. Con el sistema
 * en un idioma que la app no tiene (francés) la interfaz sale en inglés y la
 * fecha también; el chino lleva su orden («9月21日»), no «21 9月»; y si el
 * idioma cambia en marcha, la fecha cambia con él.
 */
class HoraDeMensajeIdiomaJvmTest {

    private lateinit var antes: Locale
    private lateinit var zonaAntes: TimeZone
    /** 2026-09-21 16:13 en Madrid: nunca «hoy». */
    private val instante = 1_790_000_000.0

    @Before
    fun guardar() {
        antes = Locale.getDefault()
        zonaAntes = TimeZone.getDefault()
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Madrid"))
    }

    @After
    fun restaurar() {
        Locale.setDefault(antes)
        TimeZone.setDefault(zonaAntes)
    }

    @Test
    fun laFechaVaEnElIdiomaDeLaInterfaz() {
        Locale.setDefault(Locale.FRENCH)
        assertEquals("francés → inglés, como la interfaz", "21 Sep 16:13", formatearHoraDeMensaje(instante))
        Locale.setDefault(Locale.forLanguageTag("zh-ES"))
        assertEquals("el chino con su orden", "9月21日 16:13", formatearHoraDeMensaje(instante))
        Locale.setDefault(Locale.forLanguageTag("es-ES"))
        assertTrue(formatearHoraDeMensaje(instante), formatearHoraDeMensaje(instante).startsWith("21 sept"))
        Locale.setDefault(Locale.forLanguageTag("ru-RU"))
        assertTrue(formatearHoraDeMensaje(instante), formatearHoraDeMensaje(instante).startsWith("21 сент"))
    }
}
