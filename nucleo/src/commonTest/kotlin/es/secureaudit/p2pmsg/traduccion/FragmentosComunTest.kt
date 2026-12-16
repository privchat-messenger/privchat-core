package es.secureaudit.p2pmsg.traduccion

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Fragmentos intocables y comprobaciones (docs/diseno-traduccion-chats.md §8.2 y §8.3).
 * Aquí el «modelo» es una función de prueba: lo que se comprueba es que una
 * dirección no puede salir cambiada **haga lo que haga** el modelo.
 */
class FragmentosComunTest {

    // Dirección de ejemplo de la documentación de Monero (95 caracteres).
    private val xmr = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"

    @Test fun la_direccion_sale_y_vuelve_identica() {
        assertEquals(95, xmr.length)
        val original = "Mándame 0,5 XMR a $xmr antes de las 18:30, no más tarde."
        val p = assertNotNull(Fragmentos.proteger(original))
        assertEquals(listOf(xmr), p.fragmentos)
        assertFalse(p.texto.contains(xmr))
        assertTrue(p.texto.contains("ZZZ1"))
        // Un modelo que traduce todo lo demás y respeta la marca.
        val traducido = p.texto.replace("Mándame", "Send me").replace("antes de las", "before").replace("no más tarde", "no later")
        val final = assertNotNull(Fragmentos.restaurar(traducido, p))
        assertTrue(final.contains(xmr))
        assertEquals(listOf(xmr), Fragmentos.direccionesMonero(original))
    }

    @Test fun control_sin_proteger_el_texto_lleva_la_direccion() {
        // El control: si no se protegiera, el modelo recibiría la dirección entera.
        val p = assertNotNull(Fragmentos.proteger("hola $xmr"))
        assertEquals("hola ZZZ1", p.texto)
    }

    @Test fun marca_perdida_repetida_inventada_o_tocada_no_se_ensena() {
        val p = assertNotNull(Fragmentos.proteger("paga a $xmr y mira https://privchat.wiki/i#UENLabc"))
        assertEquals(2, p.fragmentos.size)
        assertNull(Fragmentos.restaurar("pay to ZZZ1 and look", p), "falta una")
        assertNull(Fragmentos.restaurar("pay to ZZZ1 and ZZZ1 look ZZZ2", p), "repetida")
        assertNull(Fragmentos.restaurar("pay to ZZZ1 and look ZZZ2 ZZZ3", p), "inventada")
        assertNull(Fragmentos.restaurar("pay to zzz1 and look ZZZ2", p), "tocada")
        assertNull(Fragmentos.restaurar("pay to ZZZ01 and look ZZZ2", p), "tocada con cero")
        assertNotNull(Fragmentos.restaurar("look ZZZ2, pay to ZZZ1", p), "cambiar el orden vale")
    }

    @Test fun sin_fragmentos_una_marca_que_aparece_es_un_fallo() {
        val p = assertNotNull(Fragmentos.proteger("hola, qué tal"))
        assertTrue(p.fragmentos.isEmpty())
        assertEquals("hi, how are you", Fragmentos.restaurar("hi, how are you ", p))
        assertNull(Fragmentos.restaurar("hi ZZZ1", p))
    }

    @Test fun el_texto_que_ya_trae_la_marca_usa_otra() {
        val p = assertNotNull(Fragmentos.proteger("ZZZ1 es raro, escribe a ana@ejemplo.org"))
        assertEquals("XQX", p.prefijo)
        assertEquals(listOf("ana@ejemplo.org"), p.fragmentos)
        assertNull(Fragmentos.proteger("ZZZ XQX QZQ a@b.co"))
    }

    @Test fun lo_que_se_reconoce() {
        fun frag(t: String, nombres: List<String> = emptyList()) = Fragmentos.proteger(t, nombres)!!.fragmentos
        assertEquals(listOf("https://ejemplo.org/a?b=1"), frag("mira https://ejemplo.org/a?b=1."))
        assertEquals(listOf("https://privchat.wiki/es/i#UENLxyz_-"), frag("entra: https://privchat.wiki/es/i#UENLxyz_-"))
        assertEquals(listOf("geo:40.4168,-3.7038"), frag("estoy en geo:40.4168,-3.7038, ven"))
        assertEquals(listOf("12345 67890 12345 67890 12345 67890"), frag("mi huella es 12345 67890 12345 67890 12345 67890"))
        assertEquals(listOf("`rm -rf x`"), frag("ejecuta `rm -rf x` y ya"))
        assertEquals(listOf("@marta"), frag("díselo a @marta"))
        assertEquals(listOf("Rosa"), frag("Rosa llega mañana", listOf("Rosa")))
        assertEquals(emptyList(), frag("Rosales llega mañana", listOf("Rosa")))
        val onion = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
        assertEquals(listOf(onion), frag("el sitio es $onion"))
        // Las cifras no se sacan: pasan por el modelo y se comprueban después.
        assertEquals(emptyList(), frag("quedamos a las 18:30 con 300 euros"))
        // Demasiados fragmentos: no se traduce.
        assertNull(Fragmentos.proteger((1..13).joinToString(" ") { "a$it@b.co" }))
    }

    @Test fun los_emojis_no_pasan_por_el_modelo() {
        val p = assertNotNull(Fragmentos.proteger("🙂 hola 👍🏽 qué tal  🎉🎉"))
        assertEquals("🙂 ", p.cabeza)
        assertEquals("  🎉🎉", p.cola)
        assertEquals(listOf("👍🏽"), p.fragmentos)
        assertEquals("hola ZZZ1 qué tal", p.texto)
        assertEquals("🙂 hi ZZZ1 how are you  🎉🎉".replace("ZZZ1", "👍🏽"), Fragmentos.restaurar(" hi ZZZ1 how are you ", p))
        // Solo emojis: nada que traducir, y vuelve entero.
        val solo = assertNotNull(Fragmentos.proteger("👍👍"))
        assertEquals("", solo.texto)
        assertEquals("👍👍", Fragmentos.restaurar("", solo))
    }

    @Test fun cifras() {
        assertEquals(listOf("18", "30", "300"), Comprobaciones.cifras("a las 18:30 con 300 €"))
        assertEquals(Comprobaciones.cifras("1.000 a las 05"), Comprobaciones.cifras("1,000 at 5"))
        assertEquals(Comprobaciones.cifras("١٢٣ و ۴۵"), Comprobaciones.cifras("123 and 45"))
        assertTrue(Comprobaciones.Aviso.CIFRAS in Comprobaciones.avisos("a las 5", "at 6", "es", "en"))
        // Con el chino, la cifra puede ir en numerales: no es un aviso. Una que falta o cambia, sí.
        assertFalse(Comprobaciones.Aviso.CIFRAS in Comprobaciones.avisos("tengo 10", "我有十", "es", "zh"))
        assertFalse(Comprobaciones.Aviso.CIFRAS in Comprobaciones.avisos("明天五点在北站见", "Nos vemos mañana a las 5", "zh", "es"))
        assertFalse(Comprobaciones.Aviso.CIFRAS in Comprobaciones.avisos("我们一起去，三百块，18:30", "Vamos juntos, 300 yuanes, 18:30", "zh", "es"))
        assertTrue(Comprobaciones.Aviso.CIFRAS in Comprobaciones.avisos("明天五点见", "Nos vemos mañana a las 6", "zh", "es"))
        assertTrue(Comprobaciones.Aviso.CIFRAS in Comprobaciones.avisos("18:30见", "Nos vemos a las 18:00", "zh", "es"))
        assertEquals(listOf("5", "15", "300", "2000", "25", "2024"), Comprobaciones.numeralesChinos("五 十五 三百 两千 二十五 二〇二四"))
        assertFalse(Comprobaciones.Aviso.CIFRAS in Comprobaciones.avisos("a las 18:30", "at 18:30", "es", "en"))
    }

    @Test fun negaciones() {
        assertEquals(true, Comprobaciones.tieneNegacion("No voy a ir", "es"))
        assertEquals(false, Comprobaciones.tieneNegacion("Voy a ir", "es"))
        assertEquals(true, Comprobaciones.tieneNegacion("I don't know", "en"))
        assertEquals(true, Comprobaciones.tieneNegacion("Я не приду", "ru"))
        assertEquals(true, Comprobaciones.tieneNegacion("我不去", "zh"))
        assertNull(Comprobaciones.tieneNegacion("gelmiyorum", "tr"))
        assertTrue(Comprobaciones.Aviso.NEGACION in Comprobaciones.avisos("No voy", "I am going", "es", "en"))
        assertFalse(Comprobaciones.Aviso.NEGACION in Comprobaciones.avisos("No voy", "I'm not going", "es", "en"))
        // Con un idioma sin lista no hay aviso (ni falso ni verdadero).
        assertTrue(Comprobaciones.avisos("No voy", "gelmiyorum", "es", "tr").isEmpty())
    }
}
