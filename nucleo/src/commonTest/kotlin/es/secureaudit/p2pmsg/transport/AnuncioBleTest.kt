package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * Las dos formas del anuncio Bluetooth (docs/diseno-sin-internet.md §6.3):
 * la de Android (datos de fabricante) y la del iPhone (dos UUID de servicio),
 * y que cada una se lee tal como la entregan Android y CoreBluetooth.
 */
class AnuncioBleTest {

    @Test
    fun datos_de_fabricante_ida_y_vuelta() {
        val sello = CryptoPrimitives.randomBytes(16)
        val (psm, leido) = assertNotNull(AnuncioBle.deDatosFabricante(AnuncioBle.datosFabricante(0x0085, sello)))
        assertEquals(0x0085, psm)
        assertContentEquals(sello, leido)
        assertNull(AnuncioBle.deDatosFabricante(ByteArray(17)))
    }

    @Test
    fun los_uuid_del_iphone_como_los_da_android_y_como_los_da_corebluetooth() {
        val sello = CryptoPrimitives.randomBytes(16)
        val u128 = AnuncioBle.uuidDelSello(sello)
        val u16 = AnuncioBle.uuid16DelPsm(0x00C1)
        assertEquals(36, u128.length)
        assertEquals("00C1", u16)
        // Android expande el de 16 bits a la base del SIG, en minúsculas.
        val comoAndroid = listOf(u128.lowercase(), "000000c1-0000-1000-8000-00805f9b34fb")
        val (psmA, selloA) = assertNotNull(AnuncioBle.deUuids(comoAndroid))
        assertEquals(0x00C1, psmA)
        assertContentEquals(sello, selloA)
        // CoreBluetooth da el de 16 bits corto y el orden puede variar.
        val (psmI, selloI) = assertNotNull(AnuncioBle.deUuids(listOf(u16, u128)))
        assertEquals(0x00C1, psmI)
        assertContentEquals(sello, selloI)
        assertNull(AnuncioBle.deUuids(listOf(u128)), "sin psm no hay por dónde abrir")
        assertNull(AnuncioBle.deUuids(listOf("180D")), "un pulsómetro no es un PrivChat")
    }
}
