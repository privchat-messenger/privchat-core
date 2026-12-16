package es.secureaudit.p2pmsg.storage

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream

/**
 * El contenedor de la mudanza (docs/diseno-mudanza-identidad.md §3).
 *
 * Los parámetros de Argon2id se bajan aquí a propósito: lo que se prueba es
 * el formato, no lo caro que es derivar. Los de verdad (128 MiB, 4) harían
 * que esta clase tardase minutos sin comprobar nada más.
 */
class MudanzaTest {

    private val FRASE = "una frase de paso larga".toCharArray()
    private val MEM = 8 * 1024
    private val ITER = 1

    private fun ficheros(vararg pares: Pair<String, ByteArray>): Map<String, ByteArray> = pares.toMap()

    private fun escribir(
        datos: Map<String, ByteArray>,
        frase: CharArray = FRASE,
        conMensajes: Boolean = true,
    ): ByteArray {
        val manifiesto = Mudanza.Manifiesto(
            versionApp = "1.23.0",
            fechaSegundos = 1_757_000_000,
            peerId = "a1b2c3d4",
            conMensajes = conMensajes,
            ficheros = datos.map { Mudanza.Entrada(it.key, it.value.size.toLong()) },
        )
        val salida = ByteArrayOutputStream()
        Mudanza.escribir(salida, frase, manifiesto, MEM, ITER, Mudanza.PARALELISMO) { nombre ->
            ByteArrayInputStream(datos.getValue(nombre))
        }
        return salida.toByteArray()
    }

    private fun leer(bytes: ByteArray, frase: CharArray = FRASE): Pair<Mudanza.Manifiesto, Map<String, ByteArray>> {
        val lector = Mudanza.Lector(ByteArrayInputStream(bytes), frase)
        val recogido = HashMap<String, ByteArrayOutputStream>()
        lector.extraer { nombre -> recogido.getOrPut(nombre) { ByteArrayOutputStream() } }
        return lector.manifiesto to recogido.mapValues { it.value.toByteArray() }
    }

    @Test
    fun idaYVueltaConVariosFicheros() {
        val datos = ficheros(
            "identity.bin" to ByteArray(96) { it.toByte() },
            "tor_hsid.bin" to ByteArray(64) { (it * 3).toByte() },
            "privchat.db" to ByteArray(300_000) { (it % 251).toByte() },
        )
        val (manifiesto, salida) = leer(escribir(datos))
        assertEquals("1.23.0", manifiesto.versionApp)
        assertEquals("a1b2c3d4", manifiesto.peerId)
        assertTrue(manifiesto.conMensajes)
        assertEquals(3, manifiesto.ficheros.size)
        assertEquals(300_160L, manifiesto.bytesTotales)
        for ((nombre, contenido) in datos) assertArrayEquals(nombre, contenido, salida[nombre])
    }

    /** Un fichero más grande que el trozo: el caso de la base de verdad. */
    @Test
    fun unFicheroDeVariosTrozos() {
        val grande = ByteArray(Mudanza.TROZO * 2 + 12345) { (it % 97).toByte() }
        val (_, salida) = leer(escribir(ficheros("privchat.db" to grande)))
        assertArrayEquals(grande, salida["privchat.db"])
    }

    @Test
    fun unFicheroVacioTambienLlega() {
        val (_, salida) = leer(escribir(ficheros("prekeys.bin" to ByteArray(0))))
        assertArrayEquals(ByteArray(0), salida["prekeys.bin"])
    }

    /** La frase mala se distingue del fichero roto: es el único error que el
     * usuario puede arreglar, y no se escribe nada. */
    @Test
    fun fraseIncorrectaFallaEnElManifiesto() {
        val bytes = escribir(ficheros("identity.bin" to ByteArray(32)))
        try {
            Mudanza.Lector(ByteArrayInputStream(bytes), "otra frase distinta".toCharArray())
            throw AssertionError("debería haber rechazado la frase")
        } catch (e: Mudanza.FraseIncorrecta) {
            // Correcto.
        }
    }

    @Test
    fun ficheroTruncadoSeDetecta() {
        val bytes = escribir(ficheros("privchat.db" to ByteArray(200_000) { it.toByte() }))
        val cortado = bytes.copyOfRange(0, bytes.size - 5000)
        try {
            leer(cortado)
            throw AssertionError("debería haber detectado el truncado")
        } catch (e: Mudanza.MudanzaInvalida) {
            assertTrue(e.message!!.contains("truncado") || e.message!!.contains("incompleto"))
        }
    }

    /** Cada registro va atado a su índice: reordenarlos no cuela. */
    @Test
    fun registrosReordenadosNoDescifran() {
        val datos = ficheros(
            "a.bin" to ByteArray(50) { 1 },
            "b.bin" to ByteArray(50) { 2 },
        )
        val bytes = escribir(datos)
        val trozos = trocear(bytes)
        assertEquals(3, trozos.size) // manifiesto + dos ficheros
        val revuelto = ByteArrayOutputStream()
        revuelto.write(bytes, 0, 30)
        escribirTrozo(revuelto, trozos[0])
        escribirTrozo(revuelto, trozos[2])
        escribirTrozo(revuelto, trozos[1])
        try {
            leer(revuelto.toByteArray())
            throw AssertionError("debería haber rechazado los registros reordenados")
        } catch (e: Mudanza.MudanzaInvalida) {
            assertTrue(e.message!!.contains("no descifra"))
        }
    }

    /** Un registro traído de OTRO fichero de mudanza tampoco: el AAD lleva
     * el índice, pero la clave sale de un salt distinto. */
    @Test
    fun registroDeOtroFicheroNoDescifra() {
        val uno = escribir(ficheros("a.bin" to ByteArray(50) { 1 }))
        val otro = escribir(ficheros("a.bin" to ByteArray(50) { 9 }))
        val mezcla = ByteArrayOutputStream()
        mezcla.write(uno, 0, 30)
        escribirTrozo(mezcla, trocear(uno)[0])
        escribirTrozo(mezcla, trocear(otro)[1])
        try {
            leer(mezcla.toByteArray())
            throw AssertionError("debería haber rechazado el registro ajeno")
        } catch (e: Mudanza.MudanzaInvalida) {
            assertTrue(e.message!!.contains("no descifra"))
        }
    }

    @Test
    fun unaCabeceraAjenaSeRechaza() {
        try {
            Mudanza.Lector(ByteArrayInputStream(ByteArray(60) { 7 }), FRASE)
            throw AssertionError("debería haber rechazado la cabecera")
        } catch (e: Mudanza.MudanzaInvalida) {
            assertTrue(e.message!!.contains("no es un fichero de mudanza"))
        }
    }

    /** Parámetros absurdos en la cabecera no pueden hacer que el teléfono
     * intente reservar gigabytes derivando. */
    @Test
    fun parametrosDeDerivacionFueraDeRangoSeRechazan() {
        val bytes = escribir(ficheros("a.bin" to ByteArray(10)))
        bytes[5] = 0x7F; bytes[6] = 0x7F; bytes[7] = 0x7F; bytes[8] = 0x7F.toByte()
        try {
            Mudanza.Lector(ByteArrayInputStream(bytes), FRASE)
            throw AssertionError("debería haber rechazado los parámetros")
        } catch (e: Mudanza.MudanzaInvalida) {
            assertTrue(e.message!!.contains("fuera de rango"))
        }
    }

    @Test
    fun laFraseCortaNoSeAcepta() {
        try {
            Mudanza.escribir(
                ByteArrayOutputStream(), "corta".toCharArray(),
                Mudanza.Manifiesto("1.23.0", 0, "a", false, emptyList()),
            ) { ByteArrayInputStream(ByteArray(0)) }
            throw AssertionError("debería haber exigido una frase más larga")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("${Mudanza.MIN_FRASE}"))
        }
    }

    @Test
    fun laMagiaSeReconoce() {
        val bytes = escribir(ficheros("a.bin" to ByteArray(10)))
        assertTrue(Mudanza.esFicheroDeMudanza(bytes.copyOfRange(0, 8)))
        assertTrue(!Mudanza.esFicheroDeMudanza(ByteArray(8)))
    }

    // ---- utilidades del test ----

    /** Devuelve los registros cifrados tal cual, sin la cabecera. */
    private fun trocear(bytes: ByteArray): List<ByteArray> {
        val out = mutableListOf<ByteArray>()
        var i = 30
        while (i < bytes.size) {
            val largo = java.nio.ByteBuffer.wrap(bytes, i, 4).int
            i += 4
            out.add(bytes.copyOfRange(i, i + largo))
            i += largo
        }
        return out
    }

    private fun escribirTrozo(salida: OutputStream, registro: ByteArray) {
        salida.write(java.nio.ByteBuffer.allocate(4).putInt(registro.size).array())
        salida.write(registro)
    }


    /**
     * Un fichero de la 1.x (version 1) se rechaza EN LA CABECERA, antes de
     * derivar nada, con su error propio: esa identidad ya no existe en la 2.0
     * (docs/diseno-firmas-postcuanticas.md §4.8).
     */
    @Test
    fun unFicheroDeLaVersionAnteriorSeRechazaEnLaCabecera() {
        val bytes = escribir(ficheros("identity.bin" to ByteArray(10)))
        bytes[4] = 1
        val t0 = System.nanoTime()
        try {
            Mudanza.Lector(ByteArrayInputStream(bytes), FRASE)
            throw AssertionError("un fichero v1 no puede abrirse")
        } catch (e: Mudanza.MudanzaDeVersionAnterior) {
            // Correcto, y sin pasar por Argon2id: casi instantaneo.
        }
        assertTrue((System.nanoTime() - t0) / 1_000_000 < 500)
        assertTrue(Mudanza.esFicheroDeMudanza(bytes.copyOf(5)))
    }

}
