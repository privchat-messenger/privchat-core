package es.secureaudit.p2pmsg.llamada

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Llamadas (docs/diseno-videollamadas.md §15.2–§15.3): la señalización
 * `LlamadaPayload`, la derivación de la clave por llamada y el canal cifrado
 * del flujo. Incluye **la prueba de que el cifrado cifra** que pide el §15.3
 * (lección de TerminalPhone 1.1.8 y Zerion 3.0.11).
 */
class LlamadaComunTest {

    private val onion = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"

    private class Extremos(val llama: CifradoLlamada.Canal, val contesta: CifradoLlamada.Canal, val claves: Pair<CifradoLlamada.Claves, CifradoLlamada.Claves>)

    /** Lo que harían de verdad los dos teléfonos: oferta y respuesta, cada uno con su efímera. */
    private fun extremos(): Extremos {
        val secreto = CryptoPrimitives.randomBytes(32)
        val id = CryptoPrimitives.randomBytes(16)
        val a = CryptoPrimitives.generateX25519()
        val b = CryptoPrimitives.generateX25519()
        val ca = CifradoLlamada.derivar(secreto, CryptoPrimitives.x25519Agree(a.jcaPrivate, b.publicKey), id, onion, a.publicKey, b.publicKey, soyQuienLlama = true)
        val cb = CifradoLlamada.derivar(secreto, CryptoPrimitives.x25519Agree(b.jcaPrivate, a.publicKey), id, onion, a.publicKey, b.publicKey, soyQuienLlama = false)
        return Extremos(CifradoLlamada.Canal(ca), CifradoLlamada.Canal(cb), ca to cb)
    }

    @Test
    fun laSenalizacionVaYVuelve() {
        val id = CryptoPrimitives.randomBytes(16)
        val oferta = LlamadaPayload.Oferta(id, true, CryptoPrimitives.randomBytes(32), CryptoPrimitives.randomBytes(32), onion)
        val bytes = LlamadaPayload.encode(oferta)
        assertEquals(139, bytes.size, "la oferta cabe de sobra en el bucket TEXT")
        val vuelta = LlamadaPayload.decode(bytes) as LlamadaPayload.Oferta
        assertContentEquals(id, vuelta.id)
        assertTrue(vuelta.conVideo)
        assertContentEquals(oferta.secreto, vuelta.secreto)
        assertContentEquals(oferta.ea, vuelta.ea)
        assertEquals(onion, vuelta.onion)

        val r = LlamadaPayload.decode(LlamadaPayload.encode(LlamadaPayload.Respuesta(id, false, oferta.ea))) as LlamadaPayload.Respuesta
        assertFalse(r.conVideo)
        assertContentEquals(oferta.ea, r.eb)
        for (m in listOf(
            LlamadaPayload.Timbre(id), LlamadaPayload.Rechazo(id), LlamadaPayload.Ocupado(id),
            LlamadaPayload.Colgar(id, LlamadaPayload.MOTIVO_SIN_AUDIO), LlamadaPayload.Camara(id, true),
        )) {
            val v = assertNotNull(LlamadaPayload.decode(LlamadaPayload.encode(m)))
            assertEquals(m::class, v::class)
        }
        assertEquals(LlamadaPayload.MOTIVO_SIN_AUDIO, (LlamadaPayload.decode(LlamadaPayload.encode(LlamadaPayload.Colgar(id, LlamadaPayload.MOTIVO_SIN_AUDIO))) as LlamadaPayload.Colgar).motivo)
    }

    @Test
    fun laSenalizacionRaraNoLanza() {
        assertNull(LlamadaPayload.decode(ByteArray(0)))
        assertNull(LlamadaPayload.decode(ByteArray(18)))
        val bien = LlamadaPayload.encode(LlamadaPayload.Timbre(ByteArray(16) { 1 }))
        assertNull(LlamadaPayload.decode(bien + 0), "bytes de más")
        val oferta = LlamadaPayload.encode(LlamadaPayload.Oferta(ByteArray(16), false, ByteArray(32) { 1 }, ByteArray(32) { 2 }, onion))
        oferta[oferta.size - 1] = '1'.code.toByte()
        assertNull(LlamadaPayload.decode(oferta), "un onion que no es base32 se rechaza")
        assertFailsWith<IllegalArgumentException> {
            LlamadaPayload.encode(LlamadaPayload.Oferta(ByteArray(16), false, ByteArray(32), ByteArray(32), "corto"))
        }
        val r = kotlin.random.Random(7)
        repeat(2000) { assertTrue(runCatching { LlamadaPayload.decode(r.nextBytes(r.nextInt(0, 200))) }.isSuccess) }
    }

    @Test
    fun losDosExtremosDerivanLoMismoCruzado() {
        val e = extremos()
        val (ca, cb) = e.claves
        assertContentEquals(ca.envio, cb.recepcion)
        assertContentEquals(ca.recepcion, cb.envio)
        val voz = ByteArray(360) { it.toByte() }
        val t = assertNotNull(e.contesta.descifrar(e.llama.cifrar(2, voz)))
        assertEquals(2.toByte(), t.tipo)
        assertContentEquals(voz, t.claro)
        val t2 = assertNotNull(e.llama.descifrar(e.contesta.cifrar(2, voz)))
        assertContentEquals(voz, t2.claro)
    }

    @Test
    fun elMensajeDeVozCabeEnUnaCelda() {
        val e = extremos()
        val m = e.llama.cifrar(2, ByteArray(360))
        // 360 de voz + 9 de cabecera + 16 de etiqueta + 4 del prefijo de arti-jni ≤ 498 útiles de una celda.
        assertEquals(385, m.size)
        assertTrue(m.size + 4 <= 498)
    }

    /** La prueba que pide el §15.3: el cifrado cifra de verdad. */
    @Test
    fun elCifradoCifra() {
        val e = extremos()
        val claro = "esto es lo que digo por la llamada, que nadie lo lea".encodeToByteArray() + ByteArray(300) { 0x41 }
        val m = e.llama.cifrar(2, claro)
        // Ni el claro ni un trozo de 16 bytes de él aparecen en lo cifrado.
        for (i in 0..claro.size - 16) {
            val trozo = claro.copyOfRange(i, i + 16)
            assertFalse(contiene(m, trozo), "un trozo del claro aparece en el cable (desde $i)")
        }
        // El mismo claro dos veces da dos cifrados distintos (contador distinto).
        assertFalse(e.llama.cifrar(2, claro).copyOfRange(9, 40).contentEquals(m.copyOfRange(9, 40)))
        // Las dos direcciones y dos llamadas distintas no comparten clave.
        val otra = extremos()
        assertFalse(e.claves.first.envio.contentEquals(otra.claves.first.envio))
        assertFalse(e.claves.first.envio.contentEquals(e.claves.first.recepcion))
        // Una clave de ceros no se acepta.
        assertFailsWith<IllegalArgumentException> { CifradoLlamada.Claves(ByteArray(32), ByteArray(32) { 1 }, ByteArray(16)) }
        // Quien no tiene la clave no descifra: la otra llamada no lo abre.
        assertNull(otra.contesta.descifrar(m))
    }

    @Test
    fun unByteCambiadoNoDescifra() {
        val e = extremos()
        val m = e.llama.cifrar(2, ByteArray(100) { 3 })
        for (i in m.indices) {
            val roto = m.copyOf()
            roto[i] = (roto[i].toInt() xor 0x01).toByte()
            assertNull(e.contesta.descifrar(roto), "con el byte $i cambiado no debe abrir")
        }
        assertNotNull(e.contesta.descifrar(m), "el bueno, sí (los rotos no quemaron su contador)")
    }

    @Test
    fun elDuplicadoDelOtroCaminoSeTira() {
        val e = extremos()
        val mensajes = List(50) { e.llama.cifrar(2, byteArrayOf(it.toByte())) }
        // Llegan por dos caminos, desordenados: cada uno vale una sola vez.
        val llegadas = (mensajes + mensajes.reversed()).shuffled(kotlin.random.Random(3))
        val abiertos = llegadas.mapNotNull { e.contesta.descifrar(it) }
        assertEquals(50, abiertos.size)
        assertEquals((0L until 50L).toSet(), abiertos.map { it.contador }.toSet())
    }

    @Test
    fun loDemasiadoViejoSeTira() {
        val e = extremos()
        val viejo = e.llama.cifrar(2, byteArrayOf(1))
        repeat(CifradoLlamada.VentanaRepeticion.TAM + 5) { e.contesta.descifrar(e.llama.cifrar(2, byteArrayOf(2))) }
        assertNull(e.contesta.descifrar(viejo))
    }

    private fun contiene(h: ByteArray, n: ByteArray): Boolean {
        outer@ for (i in 0..h.size - n.size) {
            for (j in n.indices) if (h[i + j] != n[j]) continue@outer
            return true
        }
        return false
    }
}
