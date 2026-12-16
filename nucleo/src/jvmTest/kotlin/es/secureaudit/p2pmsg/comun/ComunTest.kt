package es.secureaudit.p2pmsg.comun

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.nio.BufferUnderflowException
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64
import kotlin.random.Random

/**
 * Los ayudantes comunes contra lo que sustituyen en la JVM, byte a byte y con
 * entradas al azar: `LectorBytes`/`EscritorBytes` contra `ByteBuffer`,
 * `Base64Url` contra `java.util.Base64`, `decimalDeHex` contra `BigInteger`,
 * `aHex` contra `"%02x".format`, y `igualesTiempoConstante` contra
 * `MessageDigest.isEqual`. Parte de lo que codifican es cable o esta en
 * disco: cualquier diferencia seria un cambio de formato disfrazado.
 */
class ComunTest {

    private val azar = Random(20260918)

    @Test
    fun escritorYLectorSonByteBuffer() {
        repeat(200) {
            val b = azar.nextInt().toByte()
            val s = azar.nextInt().toShort()
            val i = azar.nextInt()
            val l = azar.nextLong()
            val bytes = azar.nextBytes(azar.nextInt(0, 40))
            val esperado = ByteBuffer.allocate(1 + 2 + 4 + 8 + bytes.size + 3)
                .put(b).putShort(s).putInt(i).putLong(l).put(bytes).array()
            val nuestro = EscritorBytes(1 + 2 + 4 + 8 + bytes.size + 3)
                .put(b).putShort(s).putInt(i).putLong(l).put(bytes).array()
            assertArrayEquals(esperado, nuestro)

            val jvm = ByteBuffer.wrap(esperado)
            val lector = LectorBytes(nuestro)
            assertEquals(jvm.get(), lector.get())
            assertEquals(jvm.short, lector.short)
            assertEquals(jvm.int, lector.int)
            assertEquals(jvm.long, lector.long)
            assertArrayEquals(ByteArray(bytes.size).also { jvm.get(it) }, lector.bytes(bytes.size))
            assertEquals(jvm.remaining(), lector.remaining())
            assertEquals(jvm.hasRemaining(), lector.hasRemaining())
        }
    }

    @Test
    fun laVentanaConDesplazamientoEsLaDeWrap() {
        val datos = azar.nextBytes(64)
        val jvm = ByteBuffer.wrap(datos, 10, 20)
        val nuestro = LectorBytes(datos, 10, 20)
        assertEquals(jvm.int, nuestro.int)
        assertEquals(jvm.remaining(), nuestro.remaining())
        assertEquals(jvm.short, nuestro.short)
        assertEquals(14, nuestro.remaining())
    }

    @Test
    fun quedarseSinBytesLanzaComoElBuffer() {
        val datos = byteArrayOf(1, 2, 3)
        var jvmLanza = false
        try { ByteBuffer.wrap(datos).int } catch (e: BufferUnderflowException) { jvmLanza = true }
        var nuestroLanza = false
        try { LectorBytes(datos).int } catch (e: FaltanBytes) { nuestroLanza = true }
        assertTrue(jvmLanza)
        assertTrue(nuestroLanza)
        // Y a mitad: leer 3 y pedir 1 mas.
        val l = LectorBytes(datos)
        l.bytes(3)
        assertFalse(l.hasRemaining())
        try { l.get(); assertTrue("tenia que lanzar", false) } catch (e: FaltanBytes) { }
    }

    @Test
    fun elEscritorNoDesborda() {
        val e = EscritorBytes(2)
        e.putShort(1)
        try { e.put(1); assertTrue("tenia que lanzar", false) } catch (ex: IllegalStateException) { }
    }

    @Test
    fun base64UrlEsElDeJava() {
        val codificador = Base64.getUrlEncoder().withoutPadding()
        val descodificador = Base64.getUrlDecoder()
        repeat(500) {
            val datos = azar.nextBytes(azar.nextInt(0, 70))
            val texto = Base64Url.codificar(datos)
            assertEquals(codificador.encodeToString(datos), texto)
            assertArrayEquals(datos, Base64Url.descodificar(texto))
            assertArrayEquals(descodificador.decode(texto), Base64Url.descodificar(texto))
            // Con relleno tambien se acepta, como en Java.
            val conRelleno = Base64.getUrlEncoder().encodeToString(datos)
            assertArrayEquals(datos, Base64Url.descodificar(conRelleno))
        }
        for (malo in listOf("a", "abcde", "ab+c", "ab/c", "ab c", "abc=d")) {
            var javaLanza = false
            try { descodificador.decode(malo) } catch (e: IllegalArgumentException) { javaLanza = true }
            var nuestroLanza = false
            try { Base64Url.descodificar(malo) } catch (e: IllegalArgumentException) { nuestroLanza = true }
            assertEquals("'$malo'", javaLanza, nuestroLanza)
        }
    }

    @Test
    fun base64EstandarEsElDeJava() {
        val codificador = Base64.getEncoder()
        val descodificador = Base64.getDecoder()
        repeat(500) {
            val datos = azar.nextBytes(azar.nextInt(0, 70))
            val texto = Base64Estandar.codificar(datos)
            assertEquals(codificador.encodeToString(datos), texto)
            assertArrayEquals(datos, Base64Estandar.descodificar(texto))
            assertArrayEquals(descodificador.decode(texto), Base64Estandar.descodificar(texto))
        }
        for (malo in listOf("a", "abcde", "ab-c", "ab_c", "ab c")) {
            var javaLanza = false
            try { descodificador.decode(malo) } catch (e: IllegalArgumentException) { javaLanza = true }
            var nuestroLanza = false
            try { Base64Estandar.descodificar(malo) } catch (e: IllegalArgumentException) { nuestroLanza = true }
            assertEquals("'$malo'", javaLanza, nuestroLanza)
        }
    }

    @Test
    fun elJsonEsElDeOrgJson() {
        val o = ObjetoJson().put("a", 1).put("b", "x").put("c", null).put("d", true).put("l", 5L)
            .put("arr", ArrayJson().put(ArrayJson().put(1).put(2)).put(ObjetoJson().put("n", 7)))
        val texto = o.toString()
        val esperado = org.json.JSONObject().put("a", 1).put("b", "x").put("c", org.json.JSONObject.NULL).put("d", true).put("l", 5L)
            .put("arr", org.json.JSONArray().put(org.json.JSONArray().put(1).put(2)).put(org.json.JSONObject().put("n", 7))).toString()
        assertEquals(esperado, texto)
        val leido = ObjetoJson(texto)
        assertEquals(1, leido.getInt("a"))
        assertEquals("x", leido.getString("b"))
        assertTrue(leido.has("c") && leido.isNull("c"))
        assertTrue(leido.getBoolean("d"))
        assertEquals(5L, leido.getLong("l"))
        assertEquals(2, leido.getArray("arr").length())
        assertEquals(2, leido.getArray("arr").getArray(0).getInt(1))
        assertEquals(7, leido.getArray("arr").getObjeto(1).getInt("n"))
        assertEquals(9, leido.optInt("no", 9))
    }

    @Test
    fun decimalDeHexEsBigInteger() {
        repeat(300) {
            val bytes = azar.nextBytes(azar.nextInt(1, 40))
            val hex = bytes.aHex()
            assertEquals(BigInteger(hex, 16).toString(), decimalDeHex(hex))
        }
        assertEquals("0", decimalDeHex("00"))
        assertEquals("0", decimalDeHex("0000"))
        assertEquals("255", decimalDeHex("00ff"))
        // Y la huella entera, tal como la usa PublicIdentity.
        val h = MessageDigest.getInstance("SHA-256").digest("hola".toByteArray()).aHex()
        assertEquals(
            BigInteger(h, 16).toString().take(30).padStart(30, '0'),
            decimalDeHex(h).take(30).padStart(30, '0'),
        )
    }

    @Test
    fun hexIdaYVuelta() {
        repeat(100) {
            val bytes = azar.nextBytes(azar.nextInt(0, 50))
            assertEquals(bytes.joinToString("") { "%02x".format(it) }, bytes.aHex())
            assertArrayEquals(bytes, bytes.aHex().deHex())
            assertArrayEquals(bytes, bytes.aHex().uppercase().deHex())
        }
    }

    @Test
    fun latin1EsElDeJava() {
        repeat(200) {
            // Bytes al azar leidos como Latin-1 (lo que entrega un lector de QR) y vuelta.
            val bytes = azar.nextBytes(azar.nextInt(0, 60))
            val texto = String(bytes, Charsets.ISO_8859_1)
            assertArrayEquals(bytes, latin1(texto))
        }
        for (raro in listOf("PCIĀx", "a€b", "😀", "PCK😀ÿ")) {
            assertArrayEquals(raro, raro.toByteArray(Charsets.ISO_8859_1), latin1(raro))
        }
    }

    @Test
    fun igualdadEnTiempoConstante() {
        repeat(100) {
            val a = azar.nextBytes(32)
            val b = a.copyOf()
            assertTrue(igualesTiempoConstante(a, b))
            assertEquals(MessageDigest.isEqual(a, b), igualesTiempoConstante(a, b))
            b[azar.nextInt(32)] = (b[azar.nextInt(32)] + 1).toByte()
            assertEquals(MessageDigest.isEqual(a, b), igualesTiempoConstante(a, b))
            assertFalse(igualesTiempoConstante(a, a.copyOf(31)))
        }
    }

    @Test
    fun elHashPorTrozosEsElDeUnaPieza() {
        repeat(50) {
            val datos = azar.nextBytes(azar.nextInt(0, 300))
            val corte = if (datos.isEmpty()) 0 else azar.nextInt(datos.size)
            val h = HashSha256()
            h.update(datos, 0, corte)
            h.update(datos, corte, datos.size - corte)
            assertArrayEquals(sha256(datos), h.digest())
            assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(datos), sha256(datos))
        }
    }
}
