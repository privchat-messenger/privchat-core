package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Los codecs del regimen grande (2.15, docs/diseno-grupos-200.md §3): la
 * LISTA3 sin direcciones con contador de 2 bytes, ROLES3 y PERMISOS3, el
 * MENSAJE2 con la cadena por autor, el bit FLAG_GRANDE y el nombre visible
 * del perfil. Lo que fijan: que lo v2 sigue byte a byte como en la 2.14, que
 * lo v3 cabe en 16 KB con 200 miembros y que nada de esto se confunde entre si.
 */
class GruposGrandesCodecTest {

    private val grupo = "00112233445566778899aabbccddeeff"

    private fun peer() = CryptoPrimitives.randomBytes(16).joinToString("") { "%02x".format(it) }

    @Test
    fun `una lista de 200 cabe en el bucket de 16 KB y verifica`() {
        val admin = IdentityKeyPair.generate()
        val miembros = (1..200).map { Grupo.Miembro(peer(), "x".repeat(56) + ".onion") }
        val lista = Grupo.firmarLista3(admin, grupo, 7, "Los doscientos", miembros)
        val bytes = Grupo.encodeLista3(lista)
        // 4 + 1 + 14 + 2 + 200×16 + firma hibrida (3373) ≈ 6,6 KB: cabe en TEXT_LARGE con margen.
        assertTrue("mide ${bytes.size}", bytes.size < 16_384 - 64)
        val leida = Grupo.decodeLista3(bytes)
        assertTrue(leida.v3)
        assertEquals(7, leida.version)
        assertEquals(200, leida.miembros.size)
        assertEquals("las direcciones NO viajan", "", leida.miembros[0].onion)
        assertEquals(miembros.map { it.peerId }, leida.miembros.map { it.peerId })
        assertTrue(Grupo.verificarLista3(leida, admin.publicBundle(), grupo))
        assertTrue(Grupo.verificarListaDe(leida, admin.publicBundle(), grupo))
        // La misma lista NO verifica como v2 ni con otro grupo ni con otro admin.
        assertFalse(Grupo.verificarLista(leida, admin.publicBundle(), grupo))
        assertFalse(Grupo.verificarLista3(leida, admin.publicBundle(), "ff".repeat(16)))
        assertFalse(Grupo.verificarLista3(leida, IdentityKeyPair.generate().publicBundle(), grupo))
    }

    @Test
    fun `la lista v2 sigue siendo la de siempre y la v3 no se lee como v2`() {
        val admin = IdentityKeyPair.generate()
        val miembros = (1..3).map { Grupo.Miembro(peer(), "y".repeat(56) + ".onion") }
        val v2 = Grupo.encodeLista(Grupo.firmarLista(admin, grupo, 1, "Tres", miembros))
        val leida = Grupo.decodeLista(v2)
        assertFalse(leida.v3)
        assertEquals("y".repeat(56) + ".onion", leida.miembros[0].onion)
        assertTrue(Grupo.verificarLista(leida, admin.publicBundle(), grupo))
        // Una v3 pasada por el lector v2 (o al reves) no casca: lanza ListaInvalida o no verifica.
        val v3 = Grupo.encodeLista3(Grupo.firmarLista3(admin, grupo, 1, "Tres", miembros))
        try {
            val cruzada = Grupo.decodeLista(v3)
            assertFalse(Grupo.verificarLista(cruzada, admin.publicBundle(), grupo))
        } catch (e: Grupo.ListaInvalida) {
            // tambien vale
        }
        try {
            val cruzada = Grupo.decodeLista3(v2)
            assertFalse(Grupo.verificarLista3(cruzada, admin.publicBundle(), grupo))
        } catch (e: Grupo.ListaInvalida) {
            // tambien vale
        }
    }

    @Test
    fun `los techos de la lista v3`() {
        val admin = IdentityKeyPair.generate()
        val tope = (1..Grupo.MAX_MIEMBROS_PROTOCOLO_V3).map { Grupo.Miembro(peer(), "") }
        val enElTecho = Grupo.encodeLista3(Grupo.firmarLista3(admin, grupo, 1, "Tope", tope))
        assertEquals(Grupo.MAX_MIEMBROS_PROTOCOLO_V3, Grupo.decodeLista3(enElTecho).miembros.size)
        var lanzo = false
        try {
            Grupo.firmarLista3(admin, grupo, 1, "Mas", tope + Grupo.Miembro(peer(), ""))
        } catch (e: Grupo.ListaInvalida) {
            lanzo = true
        }
        assertTrue("1025 miembros no se firman", lanzo)
        // Y el contador de un byte de la v2 sigue parando en 16.
        lanzo = false
        try {
            Grupo.firmarLista(admin, grupo, 1, "Mas", (1..17).map { Grupo.Miembro(peer(), "z.onion") })
        } catch (e: Grupo.ListaInvalida) {
            lanzo = true
        }
        assertTrue("la v2 sigue rechazando 17", lanzo)
    }

    @Test
    fun `roles3 y permisos3 con cientos de entradas`() {
        val admin = IdentityKeyPair.generate()
        val peers = (1..200).map { peer() }
        val roles = Grupo.firmarRoles3(admin, grupo, 3, peers.map { it to (if (it.startsWith("a")) Grupo.ROL_SOLO_LECTURA else Grupo.ROL_MIEMBRO) })
        val rb = Grupo.encodeRoles3(roles)
        val rl = Grupo.decodeRoles3(rb)
        assertTrue(rl.v3)
        assertEquals(200, rl.roles.size)
        assertTrue(Grupo.verificarRoles3(rl, admin.publicBundle(), grupo))
        assertFalse("no verifica con el dominio v2", Grupo.verificarRoles(rl, admin.publicBundle(), grupo))

        val permisos = Grupo.firmarPermisos3(admin, grupo, 2, Grupo.PERMISO_ESCRIBIR or Grupo.PERMISO_REACCIONAR, peers.take(30))
        val pb = Grupo.encodePermisos3(permisos)
        val pl = Grupo.decodePermisos3(pb)
        assertTrue(pl.v3)
        assertEquals(30, pl.moderadores.size)
        assertEquals(Grupo.PERMISO_ESCRIBIR or Grupo.PERMISO_REACCIONAR, pl.flags)
        assertTrue(Grupo.verificarPermisos3(pl, admin.publicBundle(), grupo))
        assertFalse(Grupo.verificarPermisos(pl, admin.publicBundle(), grupo))
        // Los v2 siguen parando en 16.
        var lanzo = false
        try {
            Grupo.firmarRoles(admin, grupo, 1, peers.take(17).map { it to 0 })
        } catch (e: Grupo.ListaInvalida) {
            lanzo = true
        }
        assertTrue(lanzo)
    }

    @Test
    fun `mensaje2 lleva el anterior del autor y el mensaje de siempre no cambia`() {
        val id = peer()
        val anterior = peer()
        val texto = TextPayload.encode("hola")
        val v1 = Grupo.encodeMensaje(id, texto)
        assertEquals(16 + texto.size, v1.size)
        val m1 = Grupo.decodeMensaje(v1)
        assertEquals(id, m1.grupoMsgId)
        assertNull(m1.anteriorDelAutor)

        val v2 = Grupo.encodeMensaje2(id, anterior, texto)
        assertEquals(32 + texto.size, v2.size)
        val m2 = Grupo.decodeMensaje2(v2)
        assertEquals(id, m2.grupoMsgId)
        assertEquals(anterior, m2.anteriorDelAutor)
        assertEquals("hola", TextPayload.decode(m2.textoPayload).texto)
        // El primero de una cadena: ceros, que no es el id de nadie.
        assertEquals(Grupo.CADENA_INICIO, Grupo.decodeMensaje2(Grupo.encodeMensaje2(id, Grupo.CADENA_INICIO, texto)).anteriorDelAutor)
        var lanzo = false
        try {
            Grupo.decodeMensaje2(ByteArray(20))
        } catch (e: PacketError) {
            lanzo = true
        }
        assertTrue("truncado lanza PacketError", lanzo)
    }

    @Test
    fun `el bit FLAG_GRANDE se anuncia y se lee, y un cliente anterior no lo pone`() {
        val con = TextPayload.decode(TextPayload.encode("hola"))
        assertTrue(con.anunciaGrande)
        val sin = TextPayload.decode(TextPayload.encode("hola", anunciaGrande = false))
        assertFalse(sin.anunciaGrande)
        assertTrue("los demas bits no se tocan", sin.anunciaReels)
        assertEquals("hola", sin.texto)
    }

    @Test
    fun `el perfil con nombre visible y el perfil de siempre`() {
        val foto = CryptoPrimitives.randomBytes(500)
        val deSiempre = PerfilPayload.encode(10L, foto)
        val leido = PerfilPayload.decode(deSiempre)!!
        assertNull("sin bit, el nombre no se dice", leido.nombre)
        assertEquals(500, leido.foto!!.size)

        val conNombre = PerfilPayload.encode(11L, foto, "Ana María")
        assertEquals(deSiempre.size + 1 + "Ana María".encodeToByteArray().size, conNombre.size)
        val l2 = PerfilPayload.decode(conNombre)!!
        assertEquals("Ana María", l2.nombre)
        assertEquals(500, l2.foto!!.size)
        assertEquals(11L, l2.contador)

        // Sin foto pero con nombre: vale, y «quitar el nombre» viaja como vacio.
        val soloNombre = PerfilPayload.decode(PerfilPayload.encode(12L, null, "Bruno"))!!
        assertNull(soloNombre.foto)
        assertEquals("Bruno", soloNombre.nombre)
        assertEquals("", PerfilPayload.decode(PerfilPayload.encode(13L, null, ""))!!.nombre)

        // Lo que haria un 2.14 con los bytes de mas: su decode exigia que la
        // foto fuese el resto, asi que devolveria null. Aqui se comprueba que
        // el nuestro tampoco acepta basura detras del nombre, ni un nombre
        // anunciado que no esta, ni uno demasiado largo.
        assertNull(PerfilPayload.decode(conNombre + byteArrayOf(0)))
        assertNull(PerfilPayload.decode(conNombre.copyOf(conNombre.size - 1)))
        val sinNombreDetras = deSiempre.copyOf().also { it[1] = (it[1].toInt() or 0x02).toByte() }
        assertNull(PerfilPayload.decode(sinNombreDetras))
        var lanzo = false
        try {
            PerfilPayload.encode(14L, null, "x".repeat(PerfilPayload.MAX_NOMBRE_BYTES + 1))
        } catch (e: IllegalArgumentException) {
            lanzo = true
        }
        assertTrue(lanzo)
    }
}
