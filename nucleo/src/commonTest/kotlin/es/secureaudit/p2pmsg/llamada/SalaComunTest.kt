package es.secureaudit.p2pmsg.llamada

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.protocol.Capacidades
import es.secureaudit.p2pmsg.protocol.Grupo
import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import es.secureaudit.p2pmsg.protocol.SalaPayload
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * La sala (docs/diseno-llamadas-grupo-y-directos.md §5.2–§5.3): los mensajes
 * `SALA_*`, el anuncio de grupo, y **la prueba de que el cifrado cifra, por
 * enlace**: dos enlaces de la misma sala no comparten clave, la de uno no
 * abre otro, y una clave de sala no vale nunca como clave de llamada 1:1.
 */
class SalaComunTest {

    private val onionAna = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"
    private val onionBruno = "bcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxy"
    private val grupo = "00112233445566778899aabbccddeeff"

    private class Enlace(val entra: CifradoLlamada.ClavesSala, val atiende: CifradoLlamada.ClavesSala) {
        val canalEntra = CifradoLlamada.Canal(entra.claves)
        val canalAtiende = CifradoLlamada.Canal(atiende.claves)
    }

    /** Lo que hacen de verdad dos teléfonos: `SALA_ENTRO` y `SALA_VALE`, cada uno con su efímera. */
    private fun enlace(idSala: ByteArray, onionDelQueAtiende: String): Enlace {
        val secreto = CryptoPrimitives.randomBytes(32)
        val a = CryptoPrimitives.generateX25519()
        val b = CryptoPrimitives.generateX25519()
        val entra = CifradoLlamada.derivarSala(secreto, CryptoPrimitives.x25519Agree(a.jcaPrivate, b.publicKey), idSala, onionDelQueAtiende, a.publicKey, b.publicKey, soyQuienEntra = true)
        val atiende = CifradoLlamada.derivarSala(secreto, CryptoPrimitives.x25519Agree(b.jcaPrivate, a.publicKey), idSala, onionDelQueAtiende, a.publicKey, b.publicKey, soyQuienEntra = false)
        return Enlace(entra, atiende)
    }

    // ---------------- La prueba de que el cifrado cifra, por enlace ----------------

    @Test
    fun losDosExtremosDeUnEnlaceDerivanLoMismoCruzadoYLaMismaEtiqueta() {
        val e = enlace(CryptoPrimitives.randomBytes(16), onionAna)
        assertContentEquals(e.entra.claves.envio, e.atiende.claves.recepcion)
        assertContentEquals(e.entra.claves.recepcion, e.atiende.claves.envio)
        assertContentEquals(e.entra.etiqueta, e.atiende.etiqueta)
        assertEquals(CifradoLlamada.ETIQUETA_BYTES, e.entra.etiqueta.size)
        // La etiqueta no es un trozo de ninguna de las dos claves.
        assertFalse(contiene(e.entra.claves.envio, e.entra.etiqueta) || contiene(e.entra.claves.recepcion, e.entra.etiqueta))
        // Lo que cifra uno lo abre el otro, en los dos sentidos.
        val voz = ByteArray(401) { (it * 7).toByte() }
        assertContentEquals(voz, e.canalAtiende.descifrar(e.canalEntra.cifrar(2, voz))!!.claro)
        assertContentEquals(voz, e.canalEntra.descifrar(e.canalAtiende.cifrar(2, voz))!!.claro)
    }

    @Test
    fun dosEnlacesDeLaMismaSalaNoCompartenClaveNiEtiqueta() {
        // Carla entra en la sala de Ana y Bruno: un enlace con cada uno, en la misma sala.
        val idSala = CryptoPrimitives.randomBytes(16)
        val conAna = enlace(idSala, onionAna)
        val conBruno = enlace(idSala, onionBruno)
        val claves = listOf(conAna.entra.claves.envio, conAna.entra.claves.recepcion, conBruno.entra.claves.envio, conBruno.entra.claves.recepcion)
        for (i in claves.indices) for (j in i + 1 until claves.size) assertFalse(claves[i].contentEquals(claves[j]), "claves $i y $j iguales")
        assertFalse(conAna.entra.etiqueta.contentEquals(conBruno.entra.etiqueta))

        // El mismo lote de voz, cifrado para cada enlace, no se parece; y en el cable no hay ni rastro del claro.
        val voz = ByteArray(401) { 0x5a }
        val paraAna = conAna.canalEntra.cifrar(2, voz)
        val paraBruno = conBruno.canalEntra.cifrar(2, voz)
        assertEquals(paraAna.size, paraBruno.size)
        assertFalse(paraAna.contentEquals(paraBruno))
        assertFalse(contiene(paraAna, voz.copyOf(16)) || contiene(paraBruno, voz.copyOf(16)))

        // La clave de un enlace no abre el otro: lo de Ana no autentica en el enlace de Bruno, y al revés.
        assertNull(conBruno.canalAtiende.descifrar(paraAna), "una trama del enlace con Ana ha autenticado en el de Bruno")
        assertNull(conAna.canalAtiende.descifrar(paraBruno))
        // Ni siquiera Bruno, que está en la sala, puede colar una trama suya como si fuera de Ana para Carla.
        val deBruno = conBruno.canalAtiende.cifrar(2, voz)
        assertNull(conAna.canalEntra.descifrar(deBruno), "una trama de Bruno ha autenticado en el enlace de Ana")
        // Y cada una abre donde debe.
        assertNotNull(conAna.canalAtiende.descifrar(paraAna))
        assertNotNull(conBruno.canalAtiende.descifrar(paraBruno))
    }

    @Test
    fun unaClaveDeSalaNoValeComoClaveDeLlamadaNiAlReves() {
        // Con exactamente la misma materia, la etiqueta de dominio las separa.
        val secreto = CryptoPrimitives.randomBytes(32)
        val id = CryptoPrimitives.randomBytes(16)
        val a = CryptoPrimitives.generateX25519()
        val b = CryptoPrimitives.generateX25519()
        val compartido = CryptoPrimitives.x25519Agree(a.jcaPrivate, b.publicKey)
        val llamada = CifradoLlamada.derivar(secreto, compartido, id, onionAna, a.publicKey, b.publicKey, soyQuienLlama = true)
        val sala = CifradoLlamada.derivarSala(secreto, compartido, id, onionAna, a.publicKey, b.publicKey, soyQuienEntra = true)
        assertFalse(llamada.envio.contentEquals(sala.claves.envio))
        assertFalse(llamada.recepcion.contentEquals(sala.claves.recepcion))
        val claro = ByteArray(64) { 9 }
        val deLlamada = CifradoLlamada.Canal(llamada).cifrar(2, claro)
        val otroLado = CifradoLlamada.derivarSala(secreto, compartido, id, onionAna, a.publicKey, b.publicKey, soyQuienEntra = false)
        assertNull(CifradoLlamada.Canal(otroLado.claves).descifrar(deLlamada), "una trama de llamada 1:1 ha autenticado en un enlace de sala")
        // Cambia el onion de quien atiende, la sala o una efímera: clave distinta.
        val otroOnion = CifradoLlamada.derivarSala(secreto, compartido, id, onionBruno, a.publicKey, b.publicKey, soyQuienEntra = true)
        val otraSala = CifradoLlamada.derivarSala(secreto, compartido, CryptoPrimitives.randomBytes(16), onionAna, a.publicKey, b.publicKey, soyQuienEntra = true)
        assertFalse(sala.claves.envio.contentEquals(otroOnion.claves.envio))
        assertFalse(sala.claves.envio.contentEquals(otraSala.claves.envio))
        assertFalse(sala.etiqueta.contentEquals(otroOnion.etiqueta) || sala.etiqueta.contentEquals(otraSala.etiqueta))
    }

    @Test
    fun elMensajeDeVozDeLaSalaCabeEnUnaCeldaComoElDeUnaLlamada() {
        val e = enlace(CryptoPrimitives.randomBytes(16), onionAna)
        // 401 B de voz en claro: 426 B cifrados, que con los 4 del prefijo de longitud son los 430 B
        // del flujo: una celda de Tor (498 B útiles).
        assertEquals(426, e.canalEntra.cifrar(2, ByteArray(401)).size)
        // Un PING y su PONG son 4 B de claro: 29 B, 33 en el flujo. Una celda cada uno.
        assertEquals(29, e.canalEntra.cifrar(4, ByteArray(4)).size)
        assertTrue(CifradoLlamada.ETIQUETA_BYTES + e.canalEntra.cifrar(1, ByteArray(0)).size + 4 < 498)
    }

    // ---------------- SALA_* ----------------

    @Test
    fun losMensajesDeSalaVanYVuelven() {
        val id = CryptoPrimitives.randomBytes(16)
        val huella = SalaPayload.huellaGrupo(grupo)
        assertEquals(8, huella.size)
        val dentro = listOf("0011223344556677", "8899aabbccddeeff")

        val entro = SalaPayload.decode(SalaPayload.encode(SalaPayload.Entro(id, huella, SalaPayload.MARCA_HABLANTE, ByteArray(32) { 1 }, ByteArray(32) { 2 }, onionAna))) as SalaPayload.Entro
        assertContentEquals(id, entro.idSala)
        assertContentEquals(huella, entro.grupo)
        assertEquals(SalaPayload.MARCA_HABLANTE, entro.marcas)
        assertContentEquals(ByteArray(32) { 1 }, entro.secreto)
        assertContentEquals(ByteArray(32) { 2 }, entro.ea)
        assertEquals(onionAna, entro.onion)

        val vale = SalaPayload.decode(SalaPayload.encode(SalaPayload.Vale(id, SalaPayload.MARCA_HABLANTE, ByteArray(32) { 3 }, onionBruno, dentro))) as SalaPayload.Vale
        assertContentEquals(ByteArray(32) { 3 }, vale.eb)
        assertEquals(onionBruno, vale.onion)
        assertEquals(dentro, vale.dentro)

        val no = SalaPayload.decode(SalaPayload.encode(SalaPayload.No(id, SalaPayload.MOTIVO_YA_NO_ESTOY, dentro))) as SalaPayload.No
        assertEquals(SalaPayload.MOTIVO_YA_NO_ESTOY, no.motivo)
        assertEquals(dentro, no.dentro)

        assertTrue(SalaPayload.decode(SalaPayload.encode(SalaPayload.Salgo(id))) is SalaPayload.Salgo)
        assertEquals(dentro[1], (SalaPayload.decode(SalaPayload.encode(SalaPayload.Fuera(id, dentro[1]))) as SalaPayload.Fuera).peer)
        val timbre = SalaPayload.decode(SalaPayload.encode(SalaPayload.Timbre(id, huella, SalaPayload.MARCA_HABLANTE))) as SalaPayload.Timbre
        assertContentEquals(huella, timbre.grupo)

        assertEquals("0011223344556677", SalaPayload.peerCorto("00112233445566778899AABBCCDDEEFF".lowercase()))
    }

    @Test
    fun elAvisoDeUnDirectoParaContactosVaYVuelveYNoLlevaANadie() {
        // DIRECTO_AVISO = 15 (§10): id de sala, empieza o termina, marcas y la hora de quien avisa. Nada más:
        // 2 + 16 + 1 + 1 + 8 = 28 B, sin sitio para un peer_id.
        val id = CryptoPrimitives.randomBytes(16)
        val bytes = SalaPayload.encode(SalaPayload.DirectoAviso(id, Grupo.SALA_EMPIEZA, Grupo.SALA_MARCA_DIRECTO, 1_795_000_000_000L))
        assertEquals(28, bytes.size)
        assertEquals(SalaPayload.DIRECTO_AVISO, bytes[1])
        val aviso = SalaPayload.decode(bytes) as SalaPayload.DirectoAviso
        assertContentEquals(id, aviso.idSala)
        assertEquals(Grupo.SALA_EMPIEZA, aviso.accion)
        assertEquals(Grupo.SALA_MARCA_DIRECTO, aviso.marcas)
        assertEquals(1_795_000_000_000L, aviso.marcaMs)
        val fin = SalaPayload.decode(SalaPayload.encode(SalaPayload.DirectoAviso(id, Grupo.SALA_TERMINA, 0, 5L))) as SalaPayload.DirectoAviso
        assertEquals(Grupo.SALA_TERMINA, fin.accion)
        // Lo raro se ignora: una acción que no existe, una hora a cero, uno truncado y uno con cola.
        assertNull(SalaPayload.decode(bytes.copyOf().also { it[2 + 16] = 3 }))
        assertNull(SalaPayload.decode(bytes.copyOf().also { for (i in 20 until 28) it[i] = 0 }))
        assertNull(SalaPayload.decode(bytes.copyOf(27)))
        assertNull(SalaPayload.decode(bytes + 0))
        // Los motivos nuevos de SALA_NO (los dos escuchamos; ya hablan todos los que caben) van y vuelven.
        for (motivo in listOf(SalaPayload.MOTIVO_LOS_DOS_ESCUCHAMOS, SalaPayload.MOTIVO_HABLANTES_COMPLETOS)) {
            val no = SalaPayload.decode(SalaPayload.encode(SalaPayload.No(id, motivo, listOf("0011223344556677")))) as SalaPayload.No
            assertEquals(motivo, no.motivo)
            assertEquals(listOf("0011223344556677"), no.dentro)
        }
        // La huella de «ningún grupo» (un directo para contactos) no es la de ningún grupo de verdad.
        assertEquals(8, SalaPayload.SIN_GRUPO.size)
        assertFalse(SalaPayload.SIN_GRUPO.contentEquals(SalaPayload.huellaGrupo(grupo)))
    }

    @Test
    fun elMayorMensajeDeSalaCabeEnElCuantoDe1KB() {
        // SALA_VALE con 31 personas dentro: 2 + 16 + 1 + 32 + 56 + 1 + 248 = 356 B (§5.2).
        val lleno = SalaPayload.encode(
            SalaPayload.Vale(ByteArray(16), 1, ByteArray(32), onionAna, List(SalaPayload.MAX_DENTRO) { i -> "%016x".formatoHex(i) }),
        )
        assertEquals(356, lleno.size)
        assertEquals(2 + 16 + 8 + 1 + 32 + 32 + 56, SalaPayload.encode(SalaPayload.Entro(ByteArray(16), ByteArray(8), 1, ByteArray(32), ByteArray(32), onionAna)).size)
    }

    private fun String.formatoHex(i: Int): String = i.toString(16).padStart(16, '0')

    @Test
    fun unClienteAnteriorNoConfundeLaSalaConUnaLlamada() {
        // La 2.27–2.31 pasa todo LLAMADA por `LlamadaPayload.decode`: con un SALA_* le da null,
        // así que lo confirma y lo tira. Por eso no se reutilizan OFERTA ni RESPUESTA (§5.2).
        val id = CryptoPrimitives.randomBytes(16)
        val huella = SalaPayload.huellaGrupo(grupo)
        val todos = listOf(
            SalaPayload.Entro(id, huella, 1, ByteArray(32) { 1 }, ByteArray(32) { 2 }, onionAna),
            SalaPayload.Vale(id, 1, ByteArray(32) { 3 }, onionBruno, emptyList()),
            SalaPayload.No(id, SalaPayload.MOTIVO_LLENA, emptyList()),
            SalaPayload.Salgo(id),
            SalaPayload.Fuera(id, "0011223344556677"),
            SalaPayload.Timbre(id, huella, 1),
            SalaPayload.DirectoAviso(id, Grupo.SALA_EMPIEZA, Grupo.SALA_MARCA_DIRECTO, 1_795_000_000_000L),
        )
        for (m in todos) {
            val bytes = SalaPayload.encode(m)
            assertNull(LlamadaPayload.decode(bytes), "la 2.31 tomaría un ${m::class.simpleName} por una llamada")
            assertNull(LlamadaPayload.decodeCapacidades(bytes))
        }
        // Y al revés: nada de una llamada 1:1, ni el mapa de capacidades, se toma por un mensaje de sala.
        val de1a1 = listOf(
            LlamadaPayload.encode(LlamadaPayload.Oferta(id, false, ByteArray(32) { 1 }, ByteArray(32) { 2 }, onionAna)),
            LlamadaPayload.encode(LlamadaPayload.Respuesta(id, false, ByteArray(32) { 3 })),
            LlamadaPayload.encode(LlamadaPayload.Timbre(id)),
            LlamadaPayload.encode(LlamadaPayload.Colgar(id, 0)),
            LlamadaPayload.encode(LlamadaPayload.Aviso(id, true, 1234)),
            LlamadaPayload.encodeCapacidades(id, Capacidades.PROPIAS),
        )
        for (b in de1a1) assertNull(SalaPayload.decode(b))
    }

    @Test
    fun losMensajesDeSalaRarosNoLanzan() {
        val bueno = SalaPayload.encode(SalaPayload.Vale(ByteArray(16), 1, ByteArray(32), onionAna, listOf("0011223344556677")))
        assertNull(SalaPayload.decode(ByteArray(0)))
        assertNull(SalaPayload.decode(bueno.copyOf(bueno.size - 1)), "truncado")
        assertNull(SalaPayload.decode(bueno + 0), "con cola")
        assertNull(SalaPayload.decode(bueno.copyOf().also { it[0] = 2 }), "otra versión")
        assertNull(SalaPayload.decode(bueno.copyOf().also { it[1] = 17 }), "subtipo que no existe")
        // Dice que trae 200 personas y no las trae.
        assertNull(SalaPayload.decode(bueno.copyOf().also { it[2 + 16 + 1 + 32 + 56] = 200.toByte() }))
        // Un onion que no es un onion.
        val malo = SalaPayload.encode(SalaPayload.Entro(ByteArray(16), ByteArray(8), 1, ByteArray(32), ByteArray(32), onionAna)).also { it[2 + 16 + 8 + 1 + 64] = '!'.code.toByte() }
        assertNull(SalaPayload.decode(malo))
    }

    // ---------------- El anuncio de grupo y el permiso ----------------

    @Test
    fun elAnuncioDeSalaVaYVuelveYLoRaroSeIgnora() {
        val id = "0123456789abcdef0123456789abcdef"
        val cuerpo = Grupo.encodeAnuncioSala(Grupo.AnuncioSala(id, Grupo.SALA_EMPIEZA, Grupo.SALA_MARCA_VIDEO, 1_700_000_000_000))
        assertEquals(16 + 1 + 1 + 8, cuerpo.size)
        val a = Grupo.decodeAnuncioSala(cuerpo)!!
        assertEquals(id, a.idSala)
        assertEquals(Grupo.SALA_EMPIEZA, a.accion)
        assertEquals(Grupo.SALA_MARCA_VIDEO, a.marcas)
        assertEquals(1_700_000_000_000, a.marcaMs)
        // El marco entero de grupo: subtipo 0x17, en el cuanto de 1 KB de sobra.
        val marco = Grupo.encode(Grupo.Subtipo.LLAMADA, grupo, cuerpo)
        assertEquals(0x17, marco[1].toInt())
        assertTrue(marco.size < 100)
        assertEquals(Grupo.Subtipo.LLAMADA, Grupo.decode(marco).subtipo)
        // Lo que no cuadra no lanza: null.
        assertNull(Grupo.decodeAnuncioSala(cuerpo.copyOf(cuerpo.size - 1)))
        assertNull(Grupo.decodeAnuncioSala(cuerpo + 0))
        assertNull(Grupo.decodeAnuncioSala(cuerpo.copyOf().also { it[16] = 9 }), "acción desconocida")
        assertNull(Grupo.decodeAnuncioSala(cuerpo.copyOf().also { for (i in 18 until 26) it[i] = 0 }), "marca a cero")
    }

    @Test
    fun elPermisoDeLlamadasEsUnBitNuevoQueNoPisaNinguno() {
        val viejos = listOf(Grupo.PERMISO_ESCRIBIR, Grupo.PERMISO_ENCUESTAS, Grupo.PERMISO_REACCIONAR, Grupo.PERMISO_EDITAR)
        assertEquals(0x0010, Grupo.PERMISO_LLAMADAS)
        assertTrue(viejos.none { it and Grupo.PERMISO_LLAMADAS != 0 })
        // Y el mapa que anuncia este cliente dice que entiende las salas.
        assertTrue(Capacidades.tiene(Capacidades.PROPIAS, Capacidades.SALAS))
        assertTrue(Capacidades.tiene(Capacidades.PROPIAS, Capacidades.NOTA_VOZ_GRUPO))
    }

    private fun contiene(h: ByteArray, n: ByteArray): Boolean {
        if (n.isEmpty() || h.size < n.size) return false
        for (i in 0..h.size - n.size) {
            var igual = true
            for (j in n.indices) if (h[i + j] != n[j]) { igual = false; break }
            if (igual) return true
        }
        return false
    }
}
