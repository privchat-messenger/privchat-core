package es.secureaudit.p2pmsg.storage

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * La migración de B-6: sin PIN, la passphrase de la base pasa a estar
 * **derivada** en vez de ser el secreto de dispositivo en crudo
 * (`docs/diseno-clave-base-derivada.md`, §7 criterios 1 a 8).
 *
 * Lo que de verdad hay que demostrar aquí no es la fórmula —eso lo fija un
 * vector— sino que **morir a media migración es inocuo**: cada base dice por
 * sí misma en cuál de las dos passphrases está, y el material solo sube a v3
 * cuando ya no queda ninguna con la cruda.
 */
class ClaveBaseDerivadaTest {

    /** Sellado de mentira: aquí no hay Keystore, y no hace falta. */
    private class SelladoFalso : Sellado {
        override fun sellar(alias: String, claro: ByteArray): ByteArray =
            ByteArray(claro.size) { (claro[it].toInt() xor 0x5A).toByte() }
        override fun abrir(alias: String, sellado: ByteArray): ByteArray =
            ByteArray(sellado.size) { (sellado[it].toInt() xor 0x5A).toByte() }
        override fun existe(alias: String): Boolean = true
        override fun destruir(alias: String) = Unit
    }

    private lateinit var dir: File

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-clave-base").toFile()
    }

    @After
    fun limpiar() {
        dir.deleteRecursively()
    }

    private fun claves() = DatabaseKey(dir, SelladoFalso())

    private fun base(nombre: String = "privchat.db") = File(dir, nombre)

    private fun abrir(nombre: String, passphrase: CharArray) =
        AlmacenJdbc.abrir(base(nombre).absolutePath, passphrase)

    /** Deja el material como lo escribía la 2.3: v2 y sin derivar. */
    private fun materialDeLa23(): CharArray {
        val k = claves()
        k.derive()
        val blob = k.exportarMaterial()
        // El byte 4 es la versión: se baja a 2 a mano, que es exactamente lo
        // que hay en el disco de quien viene de la 2.3.
        blob[4] = 2
        File(dir, "db_key.bin").delete()
        claves().importarMaterial(blob)
        return claves().passphraseCruda() ?: error("un material v2 sin PIN tiene passphrase cruda")
    }

    /** Escribe algo reconocible, para poder afirmar después que sigue ahí. */
    private fun sembrar(nombre: String, passphrase: CharArray) {
        abrir(nombre, passphrase).use2 {
            it.ejecutar("CREATE TABLE prueba (id INTEGER PRIMARY KEY, texto TEXT)")
            it.ejecutar("INSERT INTO prueba (id, texto) VALUES (1, 'hola')")
        }
    }

    private fun leerSemilla(nombre: String, passphrase: CharArray): String? =
        abrir(nombre, passphrase).use2 { a ->
            a.consultar("SELECT texto FROM prueba WHERE id = 1").use { c ->
                if (c.primera()) c.texto(0) else null
            }
        }

    private inline fun <R> Almacen.use2(bloque: (Almacen) -> R): R =
        try { bloque(this) } finally { cerrar() }

    /** La migración de un dispositivo que viene de la 2.3, de principio a fin. */
    @Test
    fun unaBaseDeLa23SeRecifraYElMaterialSubeAV3() {
        val cruda = materialDeLa23()
        sembrar("privchat.db", cruda)

        val derivada = claves().derive().databasePassphrase
        assertFalse("la derivada no puede ser la cruda", cruda.concatToString() == derivada.concatToString())

        val (almacen, recifrada) = ClaveBaseDerivada.abrirMigrando(derivada, cruda) { abrir("privchat.db", it) }
        almacen.cerrar()
        assertTrue("una base de la 2.3 tiene que recifrarse", recifrada)
        claves().commitDerivada()

        assertEquals("el contenido se conserva", "hola", leerSemilla("privchat.db", derivada))
        assertNull("con el material en v3 ya no hay cruda que ofrecer", claves().passphraseCruda())
    }

    /**
     * **La que importa**: el proceso muere entre el recifrado y la escritura
     * del material. La apertura siguiente no reescribe nada y termina el
     * trabajo.
     */
    @Test
    fun morirEntreElRecifradoYElMaterialNoRompeNada() {
        val cruda = materialDeLa23()
        sembrar("privchat.db", cruda)
        val derivada = claves().derive().databasePassphrase

        // Recifrado hecho... y aquí muere el proceso: no se llama a commitDerivada().
        ClaveBaseDerivada.abrirMigrando(derivada, cruda) { abrir("privchat.db", it) }.first.cerrar()

        // Arranque siguiente: el material sigue diciendo v2 y ofrece la cruda.
        val cruda2 = claves().passphraseCruda()
        assertNotNull("el material no se subió a v3, y así tiene que estar", cruda2)
        val (almacen, recifrada) = ClaveBaseDerivada.abrirMigrando(derivada, cruda2!!) { abrir("privchat.db", it) }
        almacen.cerrar()
        assertFalse("ya estaba en la derivada: no se recifra dos veces", recifrada)
        claves().commitDerivada()

        assertEquals("hola", leerSemilla("privchat.db", derivada))
        assertNull(claves().passphraseCruda())
    }

    /** Dos bases y una a medias: las dos acaban en la derivada. */
    @Test
    fun conDosBasesUnaPuedeIrPorDelanteYLasDosLlegan() {
        val cruda = materialDeLa23()
        sembrar("privchat.db", cruda)
        sembrar("test_peer.db", cruda)
        val derivada = claves().derive().databasePassphrase

        // Se migra solo la primera y se muere.
        ClaveBaseDerivada.abrirMigrando(derivada, cruda) { abrir("privchat.db", it) }.first.cerrar()

        // Arranque siguiente: la primera ya está, la segunda no.
        val cruda2 = claves().passphraseCruda() ?: error("sigue habiendo migración pendiente")
        val (a1, r1) = ClaveBaseDerivada.abrirMigrando(derivada, cruda2) { abrir("privchat.db", it) }
        a1.cerrar()
        val (a2, r2) = ClaveBaseDerivada.abrirMigrando(derivada, cruda2) { abrir("test_peer.db", it) }
        a2.cerrar()
        claves().commitDerivada()

        assertFalse("la primera ya estaba migrada", r1)
        assertTrue("la segunda se había quedado atrás", r2)
        assertEquals("hola", leerSemilla("privchat.db", derivada))
        assertEquals("hola", leerSemilla("test_peer.db", derivada))
    }

    /** Con PIN no se toca nada: la fórmula no cambió y no hay migración. */
    @Test
    fun conPinNoHayNadaQueMigrar() {
        val k = claves()
        k.derive()
        val (conPin, salt) = k.prepareWithPin("246810")
        k.commitPin(salt)

        assertNull("con PIN no se ofrece passphrase cruda", claves().passphraseCruda())
        assertArrayEquals(
            "la passphrase con PIN es la misma de siempre",
            conPin.databasePassphrase,
            claves().derive("246810").databasePassphrase,
        )
    }

    /** Poner el PIN y quitarlo deja la base en la derivada, y abriéndose. */
    @Test
    fun ponerElPinYQuitarloAcabaEnLaDerivada() {
        val cruda = materialDeLa23()
        sembrar("privchat.db", cruda)

        // Poner el PIN: quien llama recifra y luego confirma, como hace la app.
        val k = claves()
        val (conPin, salt) = k.prepareWithPin("246810")
        abrir("privchat.db", cruda).use2 { it.cambiarPassphrase(conPin.databasePassphrase) }
        k.commitPin(salt)
        assertEquals("hola", leerSemilla("privchat.db", conPin.databasePassphrase))

        // Quitarlo: la de sin PIN ya es la derivada.
        val k2 = claves()
        val sinPin = k2.prepareWithoutPin()
        abrir("privchat.db", conPin.databasePassphrase).use2 { it.cambiarPassphrase(sinPin.databasePassphrase) }
        k2.commitNoPin()

        assertEquals("hola", leerSemilla("privchat.db", sinPin.databasePassphrase))
        assertArrayEquals(sinPin.databasePassphrase, claves().derive().databasePassphrase)
        assertNull("después de esto no queda migración pendiente", claves().passphraseCruda())
    }

    /**
     * La clave de contenido y la de la dirección **no se mueven**. Es lo que
     * garantiza que los adjuntos siguen abriéndose y que la dirección `.onion`
     * es la misma tras actualizar.
     */
    @Test
    fun laClaveDeContenidoYLaDeDireccionNoCambian() {
        materialDeLa23()
        val contenidoAntes = claves().derive().contentKey
        val direccionAntes = claves().claveDireccion()

        claves().commitDerivada()

        assertArrayEquals("los adjuntos dejarían de abrirse", contenidoAntes, claves().derive().contentKey)
        assertArrayEquals("la dirección .onion cambiaría", direccionAntes, claves().claveDireccion())
    }

    /** Una versión anterior **no** lee un material v3, y falla diciéndolo. */
    @Test
    fun unaVersionAnteriorRechazaElMaterialV3() {
        claves().derive()
        val blob = claves().exportarMaterial()
        assertEquals("un material nuevo nace en v3", 3, blob[4].toInt())

        // Lo que haría una 2.3: solo acepta 1 y 2.
        blob[4] = 4 // una del futuro, que es el mismo camino de código
        File(dir, "db_key.bin").delete()
        claves().importarMaterial(blob)
        try {
            claves().derive()
            fail("un material de versión desconocida tiene que rechazarse")
        } catch (e: IllegalArgumentException) {
            assertTrue(
                "el mensaje tiene que decir qué pasa: ${e.message}",
                e.message?.contains("material de clave") == true,
            )
        }
    }

    /** Una mudanza hecha con la 2.3 (material v2) se importa y migra igual. */
    @Test
    fun unaMudanzaDeLa23SeImportaYMigra() {
        val cruda = materialDeLa23()
        sembrar("privchat.db", cruda)
        val blob = claves().exportarMaterial()
        assertEquals("la 2.3 exporta v2", 2, blob[4].toInt())

        // Otro "teléfono": mismo material, base traída al lado.
        val destino = Files.createTempDirectory("privchat-clave-base-destino").toFile()
        try {
            DatabaseKey(destino, SelladoFalso()).importarMaterial(blob)
            base("privchat.db").copyTo(File(destino, "privchat.db"))

            val clavesDestino = DatabaseKey(destino, SelladoFalso())
            val crudaDestino = clavesDestino.passphraseCruda() ?: error("un v2 sin PIN tiene cruda")
            val derivadaDestino = clavesDestino.derive().databasePassphrase
            val (a, recifrada) = ClaveBaseDerivada.abrirMigrando(derivadaDestino, crudaDestino) {
                AlmacenJdbc.abrir(File(destino, "privchat.db").absolutePath, it)
            }
            a.cerrar()
            clavesDestino.commitDerivada()

            assertTrue(recifrada)
            AlmacenJdbc.abrir(File(destino, "privchat.db").absolutePath, derivadaDestino).use2 { al ->
                al.consultar("SELECT texto FROM prueba WHERE id = 1").use { c ->
                    assertTrue(c.primera())
                    assertEquals("hola", c.texto(0))
                }
            }
        } finally {
            destino.deleteRecursively()
        }
    }

    /**
     * Una passphrase que no es ninguna de las dos **no** se toma por
     * «migración pendiente»: sube la excepción de verdad. Si no, un fichero
     * corrupto acabaría recifrado a ciegas.
     */
    @Test
    fun siNoAbreConNingunaDeLasDosSubeElError() {
        val cruda = materialDeLa23()
        sembrar("privchat.db", cruda)
        val derivada = claves().derive().databasePassphrase
        val inventada = "f".repeat(64).toCharArray()

        try {
            ClaveBaseDerivada.abrirMigrando(derivada, inventada) { abrir("privchat.db", it) }
            fail("no puede darse por buena una base que no abre")
        } catch (e: Exception) {
            assertTrue("tiene que ser el error de SQLCipher: $e", ClaveBaseDerivada.esClaveQueNoAbre(e))
        }
    }

    /** La passphrase sigue siendo 64 caracteres hex: el formato en disco no cambia. */
    @Test
    fun laPassphraseSigueSiendoHexDe64() {
        val p = claves().derive().databasePassphrase
        assertEquals(64, p.size)
        assertTrue(p.all { it in '0'..'9' || it in 'a'..'f' })
    }
}
