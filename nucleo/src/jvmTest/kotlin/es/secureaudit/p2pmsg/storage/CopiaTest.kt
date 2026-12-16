package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.comun.FuenteEnMemoria
import es.secureaudit.p2pmsg.comun.SumideroEnMemoria
import es.secureaudit.p2pmsg.comun.sha256
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.nio.file.Files

/**
 * El contenedor de la copia periodica (docs/diseno-copia-periodica.md §3 y
 * fase 0 de §9). Los parametros de Argon2id se bajan a proposito: lo que se
 * prueba es el formato y la criptografia, no lo caro que es derivar.
 */
class CopiaTest {

    private val KDF = Copia.ParametrosKdf(8 * 1024, 1, 1)
    private val FRASE = "abeja abril acero agua ala alba alto ambar ancla arbol arena arroz avena"
    private val SALT = ByteArray(16) { (it * 7).toByte() }

    private lateinit var raiz: File

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-copia").toFile()
    }

    @After
    fun limpiar() {
        raiz.deleteRecursively()
    }

    private fun privada(frase: String = FRASE, salt: ByteArray = SALT) = Copia.derivar(frase, salt, KDF)

    private fun manifiesto(datos: Map<String, ByteArray>, excluidos: List<Copia.Excluido> = emptyList()) = Copia.Manifiesto(
        versionApp = "2.22.0",
        fechaSegundos = 1_792_000_000,
        peerId = "a1b2c3d4e5f60718a1b2c3d4e5f60718",
        plataforma = "prueba",
        generacion = 7,
        conPin = true,
        recuento = Copia.Recuento(contactos = 3, grupos = 1, canalesPropios = 1, canalesSuscritos = 2, mensajes = 40, adjuntos = datos.size),
        excluidos = excluidos,
        ajustesJson = """{"tema":"oscuro"}""",
        ficheros = datos.map { Copia.Entrada(it.key, it.value.size.toLong(), sha256(it.value)) },
    )

    private fun escribir(datos: Map<String, ByteArray>, publica: Copia.ClavePublica = privada().publica, m: Copia.Manifiesto = manifiesto(datos)): ByteArray {
        val salida = ByteArrayOutputStream()
        Copia.escribir(salida, publica, m) { nombre -> ByteArrayInputStream(datos.getValue(nombre)) }
        return salida.toByteArray()
    }

    private fun leer(bytes: ByteArray, frase: String = FRASE): Pair<Copia.Manifiesto, Map<String, ByteArray>> {
        val lector = Copia.Lector(ByteArrayInputStream(bytes), frase)
        val recogido = HashMap<String, ByteArrayOutputStream>()
        lector.extraer { nombre -> recogido.getOrPut(nombre) { ByteArrayOutputStream() } }
        return lector.manifiesto to recogido.mapValues { it.value.toByteArray() }
    }

    private fun datosDePrueba() = mapOf(
        "identity.bin" to ByteArray(96) { it.toByte() },
        "tor_hsid.bin" to ByteArray(64) { (it * 3).toByte() },
        "privchat.db" to ByteArray(300_000) { (it % 251).toByte() },
        "attachments/abc" to ByteArray(1_500_000) { (it % 13).toByte() },
        "canales/vacio.bin" to ByteArray(0),
    )

    // ---------------- La frase y el par ----------------

    @Test
    fun laFraseSeNormalizaYSeComprueba() {
        assertEquals(listOf("abeja", "arbol", "agua"), Frase.palabrasDe("1. Abeja,\n2) ÁRBOL;  agua "))
        assertTrue(Frase.esDeLaLista(FRASE))
        assertTrue("con tildes, mayusculas y numeros de orden es la misma", Frase.esDeLaLista(FRASE.uppercase().replace("arbol", "Árbol").replace(" ", ", ")))
        assertFalse("doce palabras no valen", Frase.esDeLaLista(FRASE.substringBeforeLast(' ')))
        assertFalse("una palabra fuera de la lista no vale", Frase.esDeLaLista(FRASE.replace("avena", "cebolla")))
        assertEquals(FRASE, Frase.canonica(FRASE.uppercase()))
    }

    @Test
    fun deLaMismaFraseSaleSiempreElMismoParYDeOtraNo() {
        val a = privada()
        val b = privada()
        assertArrayEquals(a.x25519Raw, b.x25519Raw)
        assertArrayEquals(a.mlKemSemilla, b.mlKemSemilla)
        assertTrue(a.publica.mismaQue(b.publica))
        val c = privada(FRASE.replace("avena", "azul"))
        assertFalse(a.publica.mismaQue(c.publica))
        // La mitad publica viaja y vuelve sin perder nada.
        val vuelta = Copia.ClavePublica.fromHex(a.publica.toHex())
        assertTrue(a.publica.mismaQue(vuelta))
        assertEquals(KDF, vuelta.kdf)
        assertEquals(8, a.publica.huella().length)
    }

    @Test(expected = Copia.FraseMalFormada::class)
    fun unaFraseQueNoEsDeLaListaNoGastaArgon2() {
        privada("esto no es una frase de la lista")
    }

    @Test
    fun medirParametrosDevuelveUnoDeLosDos() {
        val p = Copia.medirParametros()
        assertTrue(p == Copia.ParametrosKdf.POR_DEFECTO || p == Copia.ParametrosKdf.JUSTOS)
    }

    // ---------------- El fichero ----------------

    @Test
    fun idaYVueltaConVariosFicheros() {
        val datos = datosDePrueba()
        val (m, salida) = leer(escribir(datos))
        assertEquals("2.22.0", m.versionApp)
        assertEquals(7L, m.generacion)
        assertTrue(m.conPin)
        assertEquals(40, m.recuento.mensajes)
        assertEquals("""{"tema":"oscuro"}""", m.ajustesJson)
        assertEquals(datos.keys, salida.keys)
        for ((nombre, contenido) in datos) assertArrayEquals(nombre, contenido, salida.getValue(nombre))
    }

    @Test
    fun elManifiestoListaLoExcluidoPorConversacion() {
        val datos = mapOf("privchat.db" to ByteArray(10))
        val excl = listOf(Copia.Excluido("ana", 2, 50_000_000), Copia.Excluido("grupo", 1, 3_000_000_000))
        val (m, _) = leer(escribir(datos, m = manifiesto(datos, excl)))
        assertEquals(3, m.adjuntosExcluidos)
        assertEquals(3_050_000_000L, m.bytesExcluidos)
        assertEquals("grupo", m.excluidos[1].conversacion)
    }

    @Test
    fun laFraseIncorrectaFallaEnElManifiestoSinEscribirNada() {
        val bytes = escribir(datosDePrueba())
        var escrito = false
        try {
            val lector = Copia.Lector(ByteArrayInputStream(bytes), FRASE.replace("avena", "azul"))
            lector.extraer { escrito = true; ByteArrayOutputStream() }
            fail("tenia que fallar")
        } catch (e: Copia.FraseIncorrecta) {
            // lo esperado
        }
        assertFalse("no se escribio nada", escrito)
    }

    /** El aparato tiene la mitad publica y nada mas: con eso no se abre ninguna copia. */
    @Test
    fun conLaMitadPublicaNoSeAbreNada() {
        val privada = privada()
        val bytes = escribir(datosDePrueba(), privada.publica)
        // Lo unico que el aparato guarda son estos bytes: ni la privada X25519
        // ni la semilla ML-KEM estan dentro (son derivadas, no almacenadas).
        val guardado = privada.publica.toBytes()
        assertEquals(1 + 4 + 4 + 1 + 16 + 32 + 1184, guardado.size)
        assertFalse(contiene(guardado, privada.x25519Raw))
        assertFalse(contiene(guardado, privada.mlKemSemilla))
        // Y una privada que no sea la de la frase, aunque lleve la misma mitad
        // publica, no abre: lo que abre es lo que sale de la frase.
        val impostora = Copia.ClavePrivada(CryptoPrimitives.randomBytes(32), CryptoPrimitives.randomBytes(64), privada.publica)
        try {
            Copia.Lector(ByteArrayInputStream(bytes)) { _, _ -> impostora }
            fail("tenia que fallar")
        } catch (e: Copia.FraseIncorrecta) {
            // lo esperado
        }
        // Con la frase, si.
        val (m, _) = leer(bytes)
        assertEquals(7L, m.generacion)
    }

    @Test
    fun unFicheroTruncadoSeDetectaYNoSeDaPorBueno() {
        val bytes = escribir(datosDePrueba())
        val truncado = bytes.copyOf(bytes.size - 100_000)
        try {
            leer(truncado)
            fail("tenia que fallar")
        } catch (e: Copia.CopiaInvalida) {
            assertTrue(e.message!!.contains("truncado") || e.message!!.contains("incompleto") || e.message!!.contains("Falta"))
        }
    }

    @Test
    fun unRegistroReordenadoNoDescifra() {
        val datos = mapOf("a" to ByteArray(10) { 1 }, "b" to ByteArray(10) { 2 })
        val bytes = escribir(datos)
        // Tras la cabecera: registro 0 (manifiesto), 1 (a), 2 (b). Se intercambian 1 y 2.
        var pos = Copia.CABECERA_BYTES
        val registros = mutableListOf<ByteArray>()
        while (pos < bytes.size) {
            val largo = java.nio.ByteBuffer.wrap(bytes, pos, 4).int
            registros.add(bytes.copyOfRange(pos, pos + 4 + largo))
            pos += 4 + largo
        }
        assertEquals(3, registros.size)
        val reordenado = bytes.copyOfRange(0, Copia.CABECERA_BYTES) + registros[0] + registros[2] + registros[1]
        try {
            leer(reordenado)
            fail("tenia que fallar")
        } catch (e: Copia.CopiaInvalida) {
            // lo esperado: el indice va en el AAD
        }
    }

    @Test
    fun unByteCambiadoEnUnTrozoSeDetectaPorElAead() {
        val bytes = escribir(datosDePrueba())
        bytes[bytes.size - 5000] = (bytes[bytes.size - 5000].toInt() xor 0x55).toByte()
        try {
            leer(bytes)
            fail("tenia que fallar")
        } catch (e: Copia.CopiaInvalida) {
            // lo esperado
        }
    }

    /** Un adjunto que se borra o cambia mientras se escribe: el hash del manifiesto no cuadra y no se escribe. */
    @Test
    fun siUnFicheroCambiaPorDebajoLaCopiaNoSeDaPorBuena() {
        val datos = mapOf("privchat.db" to ByteArray(1000) { 1 })
        val m = manifiesto(datos)
        val cambiado = ByteArray(1000) { 2 }
        try {
            val salida = ByteArrayOutputStream()
            Copia.escribir(salida, privada().publica, m) { ByteArrayInputStream(cambiado) }
            fail("tenia que fallar")
        } catch (e: Copia.CopiaInvalida) {
            assertTrue(e.message!!.contains("hash"))
        }
    }

    /** Sin magia ni version en claro: dos copias del mismo contenido no se parecen en nada al principio. */
    @Test
    fun dosCopiasDelMismoContenidoNoCompartenNingunByteEnLosPrimeros64() {
        val datos = datosDePrueba()
        val publica = privada().publica
        val a = escribir(datos, publica)
        val b = escribir(datos, publica)
        val iguales = (0 until 64).count { a[it] == b[it] }
        // 64 bytes al azar coinciden en ~0,25 por azar; mas de 4 seria sospechoso.
        assertTrue("$iguales bytes iguales de 64", iguales <= 4)
        assertFalse("ni «PCMV» ni nada legible delante", String(a, 0, 4, Charsets.ISO_8859_1) == "PCMV")
        assertEquals(16, Copia.nombreAlAzar().length)
        assertTrue(Copia.pareceNombreDeCopia(Copia.nombreAlAzar()))
    }

    /** Una mudanza de siempre se sigue reconociendo y no se confunde con una copia. */
    @Test
    fun laMudanzaYLaCopiaSeDistinguenPorLaCabecera() {
        val mudanza = ByteArrayOutputStream().also { s ->
            Mudanza.escribir(
                s, "una frase de paso larga".toCharArray(),
                Mudanza.Manifiesto("1.23.0", 1, "a1b2", true, listOf(Mudanza.Entrada("x", 3))),
                8 * 1024, 1, Mudanza.PARALELISMO,
            ) { ByteArrayInputStream(byteArrayOf(1, 2, 3)) }
        }.toByteArray()
        assertTrue(Mudanza.esFicheroDeMudanza(mudanza.copyOf(8)))
        assertFalse(Mudanza.esFicheroDeMudanza(escribir(datosDePrueba()).copyOf(8)))
        // Y la mudanza no se abre como copia: parametros fuera de rango o frase incorrecta, nunca algo peor.
        try {
            Copia.Lector(ByteArrayInputStream(mudanza + ByteArray(2000)), FRASE)
            fail("tenia que fallar")
        } catch (e: Copia.CopiaInvalida) {
        } catch (e: Copia.FraseIncorrecta) {
        }
    }

    // ---------------- VACUUM INTO y la purga ----------------

    /**
     * Lo que el brief pide comprobar: que `VACUUM INTO` en el driver JDBC
     * (SQLite3MultipleCiphers) deja una base **cifrada con la misma clave**,
     * y que la purga sobre esa copia temporal no toca la base viva.
     */
    @Test
    fun vacuumIntoDaUnaBaseCifradaConLaMismaClaveYLaPurgaSoloTocaLaCopia() {
        val clave = "clave-de-prueba".toCharArray()
        val viva = SecureStorage(AlmacenJdbc.abrir(File(raiz, "viva.db").absolutePath, clave))
        fun mensaje(id: String, tipo: String = "text", ttl: Int? = null) = viva.enqueueMessage(
            msgId = id, peerId = "pepe", direction = "incoming", ciphertextBlob = ByteArray(4),
            bucketSize = "TEXT", body = "hola $id", msgType = tipo, ephemeralTtl = ttl,
        )
        mensaje("m1")
        mensaje("m2")
        mensaje("efimero", ttl = 3600)
        mensaje("historia", tipo = "reel")
        mensaje("prueba-peer")
        viva.ejecutarCrudo("UPDATE messages SET peer_id = 'peer-de-prueba' WHERE id = 'prueba-peer'")
        viva.rememberReceivedEnvelope("huella", "pepe", "m1", null)
        viva.setSetting("copia.aparato.carpeta", "content://algo")
        viva.setSetting("copia.publica", "aa")

        val copia = File(raiz, "copia.db")
        viva.instantaneaEn(copia)
        assertTrue(copia.isFile)
        assertFalse("sin -wal", File(raiz, "copia.db-wal").exists())
        // Con otra clave no abre: esta cifrada.
        try {
            AlmacenJdbc.abrir(copia.absolutePath, "otra".toCharArray()).cerrar()
            fail("tenia que fallar")
        } catch (e: java.sql.SQLException) {
            // lo esperado
        }
        val temporal = AlmacenJdbc.abrir(copia.absolutePath, clave)
        val r = PurgaCopia.aplicar(temporal, peerDePrueba = "peer-de-prueba")
        assertEquals(1, r.efimeros)
        assertEquals(1, r.historias)
        fun cuenta(db: Almacen, sql: String) = db.consultar(sql).use { it.siguiente(); it.entero(0) }
        assertEquals(2, cuenta(temporal, "SELECT count(*) FROM messages"))
        assertEquals(0, cuenta(temporal, "SELECT count(*) FROM received_envelopes"))
        assertEquals(0, cuenta(temporal, "SELECT count(*) FROM settings WHERE key LIKE 'copia.aparato.%'"))
        assertEquals("la mitad publica si viaja", 1, cuenta(temporal, "SELECT count(*) FROM settings WHERE key = 'copia.publica'"))
        temporal.cerrar()
        // La viva sigue entera.
        assertEquals(5, viva.consultarCrudo("SELECT count(*) FROM messages").use { it.siguiente(); it.entero(0) })
        assertNotNull(viva.receivedEnvelope("huella"))
        viva.close()
    }

    /** O290, P2: las llaves de los directos guardados en este aparato no viajan en la copia (sus segmentos tampoco van). */
    @Test
    fun lasLlavesDeLosDirectosGuardadosNoVanEnLaCopia() {
        val clave = "clave-de-prueba".toCharArray()
        val viva = SecureStorage(AlmacenJdbc.abrir(File(raiz, "viva.db").absolutePath, clave))
        val llave = "5a".repeat(32)
        viva.setSetting("directo.llave.0123456789abcdef0123456789abcdef", llave)
        viva.setSetting("directo.llave.fedcba9876543210fedcba9876543210", "c3".repeat(32))
        viva.setSetting("directo.con-llave-desde", "1795000000000")
        viva.setSetting("copia.publica", "aa")

        val copia = File(raiz, "copia.db")
        viva.instantaneaEn(copia)
        val temporal = AlmacenJdbc.abrir(copia.absolutePath, clave)
        fun cuenta(db: Almacen, sql: String) = db.consultar(sql).use { it.siguiente(); it.entero(0) }
        assertEquals("la instantánea las trae: es la base viva", 3, cuenta(temporal, "SELECT count(*) FROM settings WHERE key LIKE 'directo.%'"))
        PurgaCopia.aplicar(temporal)
        temporal.cerrar()

        // Se abre la copia ya purgada, como la abriría quien la restaura: no están.
        val abierta = SecureStorage(AlmacenJdbc.abrir(copia.absolutePath, clave))
        assertTrue("ninguna fila de directos en la copia", abierta.ajustesConPrefijo("directo.").isEmpty())
        assertEquals(null, abierta.getSetting("directo.llave.0123456789abcdef0123456789abcdef"))
        assertEquals("lo demás sí viaja", "aa", abierta.getSetting("copia.publica"))
        abierta.close()
        // La viva las conserva.
        assertEquals(llave, viva.getSetting("directo.llave.0123456789abcdef0123456789abcdef"))
        assertEquals(3, viva.ajustesConPrefijo("directo.").size)
        viva.close()
    }

    private fun contiene(pajar: ByteArray, aguja: ByteArray): Boolean {
        outer@ for (i in 0..pajar.size - aguja.size) {
            for (j in aguja.indices) if (pajar[i + j] != aguja[j]) continue@outer
            return true
        }
        return false
    }

    private fun OutputStream.escribirTodo(b: ByteArray) = write(b)
    private fun FuenteEnMemoria.nada() = Unit
    private fun SumideroEnMemoria.nada() = Unit
}
