package es.secureaudit.p2pmsg.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * El perfil con frase de estado y portada (2.30, docs/diseno-apariencia.md
 * §19.4): el bloque EXTRA, y que sin él los bytes son los de siempre.
 */
class PerfilExtraCodecTest {

    private val foto = ByteArray(300) { it.toByte() }

    @Test
    fun idaYVueltaConFraseYPortada() {
        val c = PerfilPayload.decode(PerfilPayload.encode(7, foto, "Ana", "De viaje hasta el lunes 🌍", "oceano"))!!
        assertEquals(7L, c.contador)
        assertArrayEquals(foto, c.foto)
        assertEquals("Ana", c.nombre)
        assertEquals("De viaje hasta el lunes 🌍", c.estado)
        assertEquals("oceano", c.portada)
    }

    @Test
    fun quitadasVanVaciasYSinNombreElNombreVaVacio() {
        val c = PerfilPayload.decode(PerfilPayload.encode(8, null, null, "", ""))!!
        assertNull(c.foto)
        assertEquals("con frase o portada el nombre va siempre", "", c.nombre)
        assertEquals("", c.estado)
        assertEquals("", c.portada)
    }

    @Test
    fun sinFraseNiPortadaLosBytesSonLosDeLa229() {
        // Lo que lee una 2.29: el mismo formato que antes, byte a byte.
        val nuevo = PerfilPayload.encode(9, foto, "Ana")
        val c = PerfilPayload.decode(nuevo)!!
        assertNull(c.estado)
        assertNull(c.portada)
        assertEquals(1 + 1 + 8 + 2 + foto.size + 1 + 3, nuevo.size)
        assertEquals("solo el bit de nombre", 0x02, nuevo[1].toInt())
    }

    @Test
    fun conEstadoElBitExtraVaPuesto() {
        val b = PerfilPayload.encode(10, foto, "Ana", "hola", "")
        assertEquals(0x02 or 0x04, b[1].toInt())
    }

    @Test(expected = IllegalArgumentException::class)
    fun fraseDemasiadoLarga() {
        PerfilPayload.encode(11, null, "", "x".repeat(PerfilPayload.MAX_ESTADO_BYTES + 1), "")
    }

    @Test
    fun lasCargasRotasSeDescartan() {
        val buena = PerfilPayload.encode(12, foto, "Ana", "hola", "bosque")
        // Cortada a mitad del bloque extra.
        assertNull(PerfilPayload.decode(buena.copyOf(buena.size - 3)))
        // Un byte de más detrás de la portada.
        assertNull(PerfilPayload.decode(buena + byteArrayOf(1)))
        // EXTRA sin el bit de nombre.
        val sinNombre = buena.copyOf().also { it[1] = (0x04).toByte() }
        assertNull(PerfilPayload.decode(sinNombre))
    }
}
