package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** El enlace de invitación (docs/diseno-enlace-invitacion.md §2 y §3.2): la compacta con otra ropa, y nada más. */
class EnlaceInvitacionJvmTest {

    private val identidad = IdentityKeyPair.generate()
    private val inviteId = "0123456789abcdef0123456789abcdef"
    private val onion = "a".repeat(56) + ".onion"
    private val compacta = Invitation.encodeCompacta(inviteId, identidad.publicBundle(), onion)

    @Test
    fun elEnlaceEsLaCompactaDetrasDeLaAlmohadillaYVuelveIntacta() {
        val enlace = Invitation.enlaceDe(compacta)
        assertTrue(enlace.startsWith("https://privchat.wiki/i#UENL"), enlace)
        assertEquals(178, enlace.length)
        assertEquals(compacta, Invitation.deEnlace(enlace))
        assertEquals(compacta, Invitation.deEnlace("privchat:$compacta"))
        assertEquals(compacta, Invitation.deEnlace("privchat://$compacta"))
        assertEquals(compacta, Invitation.deEnlace("  $enlace  "))
        // Lo que sale es lo que la app ya sabía pegar: la misma lectura.
        val leida = Invitation.leer(Invitation.deEnlace(enlace)!!) as Invitation.Leida.Compacta
        assertEquals(inviteId, leida.compacta.inviteId)
        assertEquals(onion, leida.compacta.address)
    }

    /** El idioma del enlace es el de la app de quien invita; inglés en la raíz, como siempre, y tres carpetas más. */
    @Test
    fun elEnlaceSaleEnElIdiomaDeLaAppDeQuienInvita() {
        assertEquals("https://privchat.wiki/i#$compacta", Invitation.enlaceDe(compacta, null))
        assertEquals("https://privchat.wiki/i#$compacta", Invitation.enlaceDe(compacta, "en"))
        assertEquals("https://privchat.wiki/i#$compacta", Invitation.enlaceDe(compacta, "en-GB"))
        assertEquals("https://privchat.wiki/es/i#$compacta", Invitation.enlaceDe(compacta, "es"))
        assertEquals("https://privchat.wiki/es/i#$compacta", Invitation.enlaceDe(compacta, "es-MX"))
        assertEquals("https://privchat.wiki/ru/i#$compacta", Invitation.enlaceDe(compacta, "ru"))
        assertEquals("https://privchat.wiki/zh/i#$compacta", Invitation.enlaceDe(compacta, "zh-Hans-CN"))
        assertEquals("https://privchat.wiki/zh/i#$compacta", Invitation.enlaceDe(compacta, " ZH "))
        // Un idioma sin página propia cae al inglés, no a una ruta que no existe.
        for (otro in listOf("fr", "de", "pt-BR", "", "  ", "e", "español")) {
            assertEquals("https://privchat.wiki/i#$compacta", Invitation.enlaceDe(compacta, otro), otro)
        }
        // Las cuatro variantes vuelven a la misma compacta: el cable no cambia.
        for (idioma in listOf(null, "en", "es", "ru", "zh")) {
            val enlace = Invitation.enlaceDe(compacta, idioma)
            assertEquals(compacta, Invitation.deEnlace(enlace), enlace)
            assertEquals(compacta, Invitation.deEnlace(enlace.replaceFirst("#", "/#")), "con barra final: $enlace")
            // Esquema y dominio en mayúsculas: el navegador los normaliza, nosotros también.
            assertEquals(compacta, Invitation.deEnlace(enlace.replaceFirst("https://privchat.wiki/", "HTTPS://PrivChat.Wiki/")), enlace)
            // El idioma solo pinta la página sin app; con app, la misma lectura.
            assertEquals(inviteId, (Invitation.leer(Invitation.deEnlace(enlace)!!) as Invitation.Leida.Compacta).compacta.inviteId)
        }
        assertEquals("en", Invitation.idiomaDelEnlace("en-US"))
        assertEquals("es", Invitation.idiomaDelEnlace("es_ES"))
        assertEquals("ru", Invitation.idiomaDelEnlace("RU"))
        assertEquals("en", Invitation.idiomaDelEnlace(null))
    }

    @Test
    fun soloNuestroDominioNuestraRutaYUnaCompacta() {
        assertNull(Invitation.deEnlace("https://privchat.wlki/i#$compacta"))
        assertNull(Invitation.deEnlace("https://privchat.wiki/guia#$compacta"))
        assertNull(Invitation.deEnlace("https://privchat.wiki/i?x=$compacta"))
        assertNull(Invitation.deEnlace("http://privchat.wiki/i#$compacta"))
        assertNull(Invitation.deEnlace("https://privchat.wiki/i#"))
        assertNull(Invitation.deEnlace("https://privchat.wiki/i#hola%20mundo"))
        // Rutas que se parecen a las cuatro y no lo son.
        for (ruta in listOf("/en/i", "/i/es", "/is", "/es/is", "/ES/i", "/es//i", "//i", "/es", "/es/i/x", "/fr/i", "/es/i?x=1", "/i.html", "/es/i.html", "")) {
            assertNull(Invitation.deEnlace("https://privchat.wiki$ruta#$compacta"), ruta)
        }
        // Otro sitio con nuestras rutas, `www.`, un puerto o `http` en cualquier caja.
        assertNull(Invitation.deEnlace("https://www.privchat.wiki/es/i#$compacta"))
        assertNull(Invitation.deEnlace("https://privchat.wiki:443/es/i#$compacta"))
        assertNull(Invitation.deEnlace("http://privchat.wiki/es/i#$compacta"))
        assertNull(Invitation.deEnlace("HTTP://PRIVCHAT.WIKI/es/i#$compacta"))
        assertNull(Invitation.deEnlace("https://privchat.wiki.evil.example/es/i#$compacta"))
        assertNull(Invitation.deEnlace("https://evil.example/https://privchat.wiki/es/i#$compacta"))
        // Una invitación completa no es un enlace: 8 900 caracteres no caben en un SMS y la app no la reclama.
        val completa = Invitation.encode(inviteId, onion, "yo", es.secureaudit.p2pmsg.crypto.PrekeyBundle.generate(identidad).bundle)
        assertNull(Invitation.deEnlace("https://privchat.wiki/i#$completa"))
        assertNull(Invitation.deEnlace("https://privchat.wiki/es/i#$completa"))
        assertNull(Invitation.deEnlace(compacta))
    }

    @Test
    fun laHuellaSaleDelEnlaceAntesDePedirNada() {
        assertEquals(identidad.publicBundle().fingerprint(), Invitation.huellaDe(Invitation.deEnlace(Invitation.enlaceDe(compacta))!!))
        assertEquals(identidad.publicBundle().fingerprint(), Invitation.huellaDe(Invitation.deEnlace(Invitation.enlaceDe(compacta, "ru"))!!))
        assertNull(Invitation.huellaDe("basura"))
    }
}
