package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.borrarRecursivo
import es.secureaudit.p2pmsg.comun.directorioTemporal
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.storage.abrirAlmacenDePrueba
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Una traducción no sobrevive a su mensaje (docs/diseno-traduccion-chats.md
 * §11.1 y §11.2), por el camino que sea. Cada caso lleva su control: otra
 * traducción, de otro mensaje, que tiene que seguir ahí.
 */
class IndiceTraduccionComunTest {

    private lateinit var dir: Fichero
    private lateinit var s: SecureStorage
    private lateinit var indice: IndiceTraduccion

    @BeforeTest fun preparar() {
        dir = directorioTemporal("privchat-traduccion")
        s = SecureStorage(abrirAlmacenDePrueba(Fichero(dir, "a.db").getAbsolutePath(), "clave".toCharArray()))
        indice = IndiceTraduccion(s)
        s.upsertContact(peerId = "ana", displayName = "Ana", address = null, identidad = IdentityKeyPair.generate().publicBundle(), verified = false)
        for (id in listOf("m1", "m2", "control")) {
            s.enqueueMessage(msgId = id, peerId = "ana", direction = "outgoing", ciphertextBlob = ByteArray(8), bucketSize = "TEXT", body = "привет $id")
            indice.guardar(IndiceTraduccion.Guardada(id, IndiceTraduccion.TIPO_TEXTO, "es", "ru", "hola $id", 0, "bergamot"))
        }
    }

    @AfterTest fun limpiar() {
        s.close()
        dir.borrarRecursivo()
    }

    private fun hay(id: String) = indice.leer(id, IndiceTraduccion.TIPO_TEXTO, "es") != null

    @Test fun se_guarda_se_lee_y_se_sustituye() {
        assertEquals("hola m1", indice.leer("m1", IndiceTraduccion.TIPO_TEXTO, "es")?.texto)
        assertNull(indice.leer("m1", IndiceTraduccion.TIPO_TEXTO, "en"))
        indice.guardar(IndiceTraduccion.Guardada("m1", IndiceTraduccion.TIPO_TEXTO, "es", "ru", "otra", IndiceTraduccion.AVISO_CIFRAS, "bergamot"))
        val t = assertNotNull(indice.leer("m1", IndiceTraduccion.TIPO_TEXTO, "es"))
        assertEquals("otra", t.texto)
        assertEquals(IndiceTraduccion.AVISO_CIFRAS, t.avisos)
        assertEquals(3, indice.deConversacion("ana", "es").size)
        assertEquals(3, indice.cuantas())
    }

    @Test fun borrar_el_mensaje_borra_su_traduccion() {
        s.deleteMessage("m1")
        assertTrue(!hay("m1")); assertTrue(hay("control"))
    }

    @Test fun eliminar_para_todos_borra_su_traduccion() {
        s.marcarBorradoRemoto("m1")
        assertTrue(!hay("m1")); assertTrue(hay("control"))
    }

    @Test fun editar_el_mensaje_borra_su_traduccion() {
        s.setEditado("m1", "другой текст")
        assertTrue(!hay("m1")); assertTrue(hay("control"))
    }

    @Test fun vaciar_el_chat_las_borra_todas() {
        s.enqueueMessage(msgId = "x1", peerId = "otro", direction = "outgoing", ciphertextBlob = ByteArray(8), bucketSize = "TEXT", body = "x")
        indice.guardar(IndiceTraduccion.Guardada("x1", IndiceTraduccion.TIPO_TEXTO, "es", "ru", "equis", 0, "bergamot"))
        s.clearConversation("ana")
        assertEquals(0, indice.deConversacion("ana", "es").size)
        assertTrue(hay("x1"), "el control, de otro chat, sigue")
    }

    @Test fun guardar_una_traduccion_sube_la_version_de_su_conversacion() {
        val antes = s.versionesDeChat()["ana"] ?: 0
        indice.guardar(IndiceTraduccion.Guardada("m2", IndiceTraduccion.TIPO_TEXTO, "en", "ru", "hi", 0, "bergamot"))
        assertTrue((s.versionesDeChat()["ana"] ?: 0) > antes)
    }

    @Test fun paquetes() {
        assertTrue(indice.paquetes().isEmpty())
        indice.ponerPaquete("texto-ru", "ab".repeat(32), "f1", listo = false)
        assertEquals(false, indice.paquete("texto-ru")?.listo)
        indice.ponerPaquete("texto-ru", "ab".repeat(32), "f1", listo = true)
        assertEquals(true, indice.paquete("texto-ru")?.listo)
        indice.quitarPaquete("texto-ru")
        assertNull(indice.paquete("texto-ru"))
    }

    /** Al borrar el chat se van «traducir siempre» y el idioma recordado; los de otro chat, no. */
    @Test fun borrarElChatSeLlevaSusAjustesDeTraduccion() {
        for (chat in listOf("ana", "control")) {
            s.setSetting("traduccion.siempre.$chat", "1")
            s.setSetting("traduccion.idioma.$chat", "ru")
        }
        s.borrarEstadoChat("ana")
        assertNull(s.getSetting("traduccion.siempre.ana"))
        assertNull(s.getSetting("traduccion.idioma.ana"))
        assertEquals("1", s.getSetting("traduccion.siempre.control"))
        assertEquals("ru", s.getSetting("traduccion.idioma.control"))
    }
}
