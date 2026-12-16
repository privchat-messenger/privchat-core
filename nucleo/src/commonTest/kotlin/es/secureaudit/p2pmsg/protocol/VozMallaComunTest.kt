package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.crypto.X3DH
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * La nota de voz Codec2 por la malla (docs/diseno-codec2-voip.md §2): el sobre
 * `PCV2`, el bucket [Buckets.EXACTO] sin relleno, y la ida y vuelta por el
 * cifrado real. No toca el códec (eso es nativo, por plataforma): aquí las
 * «tramas» son bytes cualesquiera.
 */
class VozMallaComunTest {

    private val aad = "voz".encodeToByteArray()

    private class Pareja(val a: RatchetState, val b: RatchetState)

    private fun pareja(): Pareja {
        val alice = IdentityKeyPair.generate()
        val bob = IdentityKeyPair.generate()
        val bobGen = PrekeyBundle.generate(bob)
        val (secretosA, inicial) = X3DH.initiate(alice, bobGen.bundle)
        val secretosB = X3DH.respond(bobGen.signedPrekeyPrivateJca, bobGen.oneTimePrekeysPrivate, bob, inicial, bobGen.kemPrivate)
        val a = RatchetState.initSender(secretosA, bobGen.bundle.signedPrekeyPublic)
        val b = RatchetState.initReceiver(secretosB, bobGen.bundle.signedPrekeyPublic, bobGen.signedPrekeyPrivateJca)
        a.pq.suAbreSobres = true
        b.pq.suAbreSobres = true
        return Pareja(a, b)
    }

    @Test
    fun el_cuerpo_pcv2_ida_y_vuelta() {
        val tramas = ByteArray(1750) { (it % 251).toByte() } // ~10 s @ 1300
        val cuerpo = VozMalla.encode(VozMalla.MODO_1300, 10_000, tramas)
        val leida = assertNotNull(VozMalla.decode(cuerpo), "se lee como PCV2")
        assertEquals(VozMalla.MODO_1300, leida.modo)
        assertEquals(10_000, leida.duracionMs)
        assertContentEquals(tramas, leida.tramas)
    }

    @Test
    fun un_cuerpo_que_no_es_pcv2_no_lanza() {
        assertNull(VozMalla.decode(ByteArray(3)), "demasiado corto")
        assertNull(VozMalla.decode("holaaaa".encodeToByteArray()), "sin la marca")
    }

    @Test
    fun el_sobre_exacto_no_se_rellena_a_un_cuanto() {
        // Un texto de 500 B va en el cuanto de 1 KB (1201 B de sobre). Una nota
        // de voz de 500 B de tramas va al tamaño justo, sin inflarse.
        val tramas = ByteArray(500) { it.toByte() }
        val cuerpo = VozMalla.encode(VozMalla.MODO_1300, 2_000, tramas)
        val plano = Packet.voz(cuerpo).toPlaintext()
        assertEquals(HEADER_SIZE + cuerpo.size, plano.size, "el sobre EXACTO mide cabecera + carga, sin relleno")
        assertTrue(plano.size < Buckets.TEXT_LARGE, "una nota corta NO ocupa el cuanto de 16 KB")

        // Y una de 10 s (1750 B de tramas) sigue siendo mucho menor que 16 KB:
        // es lo que hace que quepa por la malla (§2.1).
        val larga = Packet.voz(VozMalla.encode(VozMalla.MODO_1300, 10_000, ByteArray(1750))).toPlaintext()
        assertTrue(larga.size < 2_000, "10 s de voz Codec2 caben en < 2 KB de sobre")
    }

    @Test
    fun la_nota_de_voz_cifra_y_descifra_entera() {
        val p = pareja()
        val tramas = ByteArray(1750) { (it * 7 % 251).toByte() }
        val cuerpo = VozMalla.encode(VozMalla.MODO_1300, 10_000, tramas)

        val wire = encryptPacket(p.a, Packet.voz(cuerpo), aad)
        // El sobre en el cable es compacto: ~1,8 KB, no 16 KB. (Hay algo de
        // sobrecoste de cabecera cifrada y AEAD, pero nada de relleno a cuanto.)
        assertTrue(wire.size < 2_300, "el sobre de voz es compacto en el cable: ${wire.size} B")

        val recibido = decryptPacket(p.b, wire, aad)
        assertEquals(MsgType.VOZ, recibido.msgType)
        val nota = assertNotNull(VozMalla.decode(recibido.payload), "el receptor lee la nota")
        assertEquals(VozMalla.MODO_1300, nota.modo)
        assertEquals(10_000, nota.duracionMs)
        assertContentEquals(tramas, nota.tramas, "las tramas llegan intactas")
    }

    @Test
    fun el_bucket_exacto_va_y_vuelve_por_la_cabecera() {
        assertEquals(Buckets.EXACTO_ID, Buckets.idDe(Buckets.EXACTO))
        assertEquals(Buckets.EXACTO, Buckets.deId(Buckets.EXACTO_ID))
        assertEquals(0, Buckets.idDe("TEXT"))
        assertEquals("TEXT", Buckets.deId(0))
        assertNull(Buckets.deId(7), "un id que no existe no es ningún bucket")
    }
}
