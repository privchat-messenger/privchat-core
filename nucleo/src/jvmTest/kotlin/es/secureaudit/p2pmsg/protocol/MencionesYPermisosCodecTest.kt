package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

/**
 * Los codecs de la 1.19.0 (docs/diseno-grupos-moderacion.md): el
 * `TextPayload` v2 con menciones, los `PERMISOS` firmados y la `PETICION`.
 * Lo que fijan es la interoperabilidad: la v1 sigue siendo la v1 byte a
 * byte salvo el bit de capacidad, y lo nuevo se cae solo sin tirar nada.
 */
class MencionesYPermisosCodecTest {

    private val id = "0123456789abcdef0123456789abcdef"
    private val ana = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    private val bruno = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    private val grupo = "00112233445566778899aabbccddeeff"

    @Test
    fun `sin menciones es la version 3 sin el bit de menciones`() {
        val bytes = TextPayload.encode("hola", id)
        assertEquals("version 3 (2.0)", 3.toByte(), bytes[0])
        // Dos bytes de flags: RESPUESTA, y en el byte alto los que todo cliente
        // anuncia: FLAG_REELS (2.9.0), FLAG_GRANDE (2.15), FLAG_VOZ (2.20),
        // FLAG_PERFIL2 (2.30, frase y portada de Mi perfil) y, desde la fase 1
        // de las llamadas en grupo, FLAG_CAPACIDADES (0x8000, el ultimo).
        // 0x01|0x02|0x04|0x40|0x80 = 0xC7.
        assertEquals(0xC7, bytes[1].toInt() and 0xFF)
        assertEquals(0x01, bytes[2].toInt())
        assertEquals(
            "la 2.31 no pone el de capacidades", 0x47,
            TextPayload.encode("hola", id, anunciaCapacidades = false)[1].toInt(),
        )
        assertEquals(
            "un cliente anterior no pone ninguno", 0,
            TextPayload.encode(
                "hola", id, anunciaReels = false, anunciaGrande = false, anunciaVoz = false, anunciaPerfil2 = false,
                anunciaCapacidades = false,
            )[1].toInt(),
        )
        // Lo que sigue: cita y texto, nada mas.
        assertEquals(3 + 16 + 4, bytes.size)
        val c = TextPayload.decode(bytes)
        assertEquals("hola", c.texto)
        assertEquals(id, c.respuestaA)
        assertTrue(c.menciones.isEmpty())
    }

    @Test
    fun `con menciones va el bit de menciones y vuelven enteras`() {
        val texto = "hola @Ana y @Bruno"
        val menciones = listOf(TextPayload.Mencion(ana, 5, 4), TextPayload.Mencion(bruno, 12, 6))
        val bytes = TextPayload.encode(texto, null, menciones = menciones)
        assertEquals("version 3", 3.toByte(), bytes[0])
        assertEquals("bit MENCIONES", 0x10, bytes[2].toInt() and 0x10)
        val c = TextPayload.decode(bytes)
        assertEquals(texto, c.texto)
        assertEquals(menciones, c.menciones)
        assertNull(c.respuestaA)
        // Con cita delante, tambien.
        val c2 = TextPayload.decode(TextPayload.encode(texto, id, menciones = menciones, esEdicion = true))
        assertEquals(id, c2.respuestaA)
        assertTrue(c2.esEdicion)
        assertEquals(menciones, c2.menciones)
        // Y el texto pintado por el tramo es lo que el emisor escribio.
        assertEquals("@Ana", texto.substring(5, 9))
        assertEquals("@Bruno", texto.substring(12, 18))
    }

    @Test
    fun `una mencion fuera del texto se descarta sin tirar el mensaje`() {
        // A mano: version 3, flags con MENCIONES, una mencion que apunta mas alla del texto.
        val texto = "hola".toByteArray()
        val buf = ByteBuffer.allocate(3 + 1 + 19 + texto.size)
        buf.put(3).put(0).put(0x10).put(1)
        buf.put(ByteArray(16) { 0xAA.toByte() }).putShort(100).put(5)
        buf.put(texto)
        val c = TextPayload.decode(buf.array())
        assertEquals("hola", c.texto)
        assertTrue(c.menciones.isEmpty())
    }

    @Test
    fun `mas menciones de las posibles no revienta`() {
        val buf = ByteBuffer.allocate(4)
        buf.put(3).put(0).put(0x10).put(40)
        val c = TextPayload.decode(buf.array())
        assertNull(c.respuestaA)
        assertTrue(c.menciones.isEmpty())
    }

    @Test
    fun `encode no acepta una mencion que no cabe`() {
        var lanzo = false
        try {
            TextPayload.encode("hola", menciones = listOf(TextPayload.Mencion(ana, 3, 4)))
        } catch (e: IllegalArgumentException) {
            lanzo = true
        }
        assertTrue(lanzo)
    }

    @Test
    fun `las menciones van y vuelven de la base como texto`() {
        val menciones = listOf(TextPayload.Mencion(ana, 5, 4), TextPayload.Mencion(bruno, 12, 6))
        val texto = TextPayload.mencionesATexto(menciones)
        assertEquals("$ana:5:4;$bruno:12:6", texto)
        assertEquals(menciones, TextPayload.mencionesDeTexto(texto))
        assertNull(TextPayload.mencionesATexto(emptyList()))
        assertTrue(TextPayload.mencionesDeTexto(null).isEmpty())
        assertTrue(TextPayload.mencionesDeTexto("basura;$ana:x:1").isEmpty())
    }

    @Test
    fun `permisos firmados van, vuelven y solo los verifica la clave del admin`() {
        val admin = IdentityKeyPair.generate()
        val otro = IdentityKeyPair.generate()
        val flags = Grupo.PERMISO_ESCRIBIR or Grupo.PERMISO_ENCUESTAS or 0x8000 // un bit del futuro
        val p = Grupo.firmarPermisos(admin, grupo, 3, flags, listOf(ana, bruno))
        val bytes = Grupo.encodePermisos(p)
        val leido = Grupo.decodePermisos(bytes)
        assertEquals(3, leido.version)
        assertEquals(flags, leido.flags)
        assertEquals(listOf(ana, bruno), leido.moderadores)
        assertTrue(Grupo.verificarPermisos(leido, admin.publicBundle(), grupo))
        assertFalse("otra clave no vale", Grupo.verificarPermisos(leido, otro.publicBundle(), grupo))
        assertFalse("otro grupo no vale", Grupo.verificarPermisos(leido, admin.publicBundle(), ana))
        // Un byte tocado invalida la firma.
        val tocado = bytes.copyOf().also { it[4] = (it[4].toInt() xor 1).toByte() }
        assertFalse(Grupo.verificarPermisos(Grupo.decodePermisos(tocado), admin.publicBundle(), grupo))
    }

    @Test
    fun `permisos rotos lanzan ListaInvalida y no otra cosa`() {
        val admin = IdentityKeyPair.generate()
        val bytes = Grupo.encodePermisos(Grupo.firmarPermisos(admin, grupo, 1, 0, emptyList()))
        for (corte in listOf(0, 3, 6, 7, bytes.size - 1)) {
            var lanzo = false
            try { Grupo.decodePermisos(bytes.copyOf(corte)) } catch (e: Grupo.ListaInvalida) { lanzo = true }
            assertTrue("truncado a $corte", lanzo)
        }
        var lanzo = false
        try { Grupo.decodePermisos(bytes + byteArrayOf(0)) } catch (e: Grupo.ListaInvalida) { lanzo = true }
        assertTrue("sobran bytes", lanzo)
        lanzo = false
        try { Grupo.firmarPermisos(admin, grupo, 0, 0, emptyList()) } catch (e: Grupo.ListaInvalida) { lanzo = true }
        assertTrue("version 0", lanzo)
    }

    @Test
    fun `la peticion va y vuelve, y lo raro es null`() {
        val p = Grupo.Peticion(Grupo.PETICION_SOLO_LECTURA, bruno)
        val bytes = Grupo.encodePeticion(p)
        assertEquals(17, bytes.size)
        assertEquals(p, Grupo.decodePeticion(bytes))
        assertNull(Grupo.decodePeticion(bytes.copyOf(16)))
        assertNull(Grupo.decodePeticion(bytes + byteArrayOf(0)))
        assertNull(Grupo.decodePeticion(byteArrayOf(9) + bytes.copyOfRange(1, 17)))
    }

    @Test
    fun `los subtipos nuevos se reconocen y un byte desconocido sigue siendo null`() {
        assertEquals(Grupo.Subtipo.PERMISOS, Grupo.Subtipo.fromByte(0x0D))
        assertEquals(Grupo.Subtipo.PETICION, Grupo.Subtipo.fromByte(0x0E))
        // 0x0F y 0x10 los ocupo la 1.21.0; 0x11–0x16, el regimen grande de la
        // 2.15 (docs/diseno-grupos-200.md §3); el 0x17, el anuncio de una llamada
        // de grupo (fase 2 de docs/diseno-llamadas-grupo-y-directos.md §5.2); el
        // primero libre es el 0x18.
        assertEquals(Grupo.Subtipo.SOLICITO, Grupo.Subtipo.fromByte(0x0F))
        assertEquals(Grupo.Subtipo.INVITACION_DE, Grupo.Subtipo.fromByte(0x10))
        assertEquals(Grupo.Subtipo.LISTA3, Grupo.Subtipo.fromByte(0x11))
        assertEquals(Grupo.Subtipo.MENSAJE2, Grupo.Subtipo.fromByte(0x16))
        assertEquals(Grupo.Subtipo.LLAMADA, Grupo.Subtipo.fromByte(0x17))
        assertNull(Grupo.Subtipo.fromByte(0x18))
    }
}
