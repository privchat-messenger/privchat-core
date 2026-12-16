package es.secureaudit.privchat.copia

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.SumideroBytes
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.Copia
import es.secureaudit.p2pmsg.storage.PurgaCopia
import es.secureaudit.p2pmsg.storage.SecureStorage
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files

/**
 * El gestor que hace, rota, prueba y tritura copias
 * (docs/diseno-copia-periodica.md §1.3, §4 y fase 1 de §9), con una carpeta
 * de destino en memoria y una base de verdad (JDBC + `VACUUM INTO`).
 */
class GestorCopiaJvmTest {

    private lateinit var raiz: File
    private lateinit var storage: SecureStorage
    private val CLAVE = "clave-de-prueba".toCharArray()
    private val KDF = Copia.ParametrosKdf(8 * 1024, 1, 1)
    private val FRASE = "abeja abril acero agua ala alba alto ambar ancla arbol arena arroz avena"

    /** La carpeta elegida: un mapa. Se puede «quitar el pendrive». */
    private class Carpeta : DestinoCopia {
        val ficheros = LinkedHashMap<String, ByteArray>()
        var presente = true
        override fun disponible() = presente
        override fun descripcion() = "Pendrive/Copias"
        override fun abrir(nombre: String): SumideroBytes = object : ByteArrayOutputStream() {
            override fun close() { ficheros[nombre] = toByteArray() }
        }
        override fun abrirLectura(nombre: String): FuenteBytes? = ficheros[nombre]?.let { ByteArrayInputStream(it) }
        override fun borrar(nombre: String): Boolean = ficheros.remove(nombre) != null
        override fun listar(): List<String> = ficheros.keys.toList()
    }

    private inner class Fuentes : FuentesCopia {
        override val versionApp = "2.22.0"
        override val plataforma = "prueba"
        override val peerId = "a1b2c3d4e5f60718a1b2c3d4e5f60718"
        var ultimaEscritura = 1_000L
        var pin = true
        override fun identidadSinAparato() = ByteArray(300) { 7 }
        override fun prekeysSinAparato() = ByteArray(5000) { 8 }
        override fun materialClave() = ByteArray(80) { 9 }
        override fun conPin() = pin
        override val hsid: Fichero? = File(raiz, "tor_hsid.bin").also { it.writeBytes(ByteArray(64) { 1 }) }
        override val dirCanales: Fichero = File(raiz, "canales").also { it.mkdirs(); File(it, "c1.bin").writeBytes(ByteArray(200) { 3 }) }
        override val dirAdjuntos: Fichero = File(raiz, "attachments").also { it.mkdirs() }
        override fun instantaneaBase(destino: Fichero): Copia.Recuento {
            storage.instantaneaEn(destino)
            val db = AlmacenJdbc.abrir(destino.absolutePath, CLAVE)
            try {
                return PurgaCopia.aplicar(db, peerDePrueba = "peer-de-prueba").recuento
            } finally {
                db.cerrar()
            }
        }
        override fun ajustesAparatoJson() = """{"tema":"oscuro"}"""
        override fun ultimaEscrituraMs() = ultimaEscritura
    }

    private lateinit var fuentes: Fuentes
    private lateinit var carpeta: Carpeta
    private lateinit var gestor: GestorCopia

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-gestor").toFile()
        storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "viva.db").absolutePath, CLAVE))
        fuentes = Fuentes()
        carpeta = Carpeta()
        gestor = GestorCopia(storage, fuentes, File(raiz, "cache"))
        // Configurada con la frase de prueba, como haria la pantalla.
        gestor.ajustes.publica = Copia.derivar(FRASE, ByteArray(16) { 5 }, KDF).publica
        gestor.ajustes.carpeta = "pendrive"
        gestor.ajustes.configuradaEn = 1_000
    }

    @After
    fun limpiar() {
        runCatching { storage.close() }
        raiz.deleteRecursively()
    }

    private fun adjunto(id: String, bytes: Int, peer: String = "ana", cuando: Double = 100.0) {
        storage.enqueueMessage(msgId = id, peerId = peer, direction = "incoming", ciphertextBlob = ByteArray(1), bucketSize = "TEXT", body = id, msgType = "attachment")
        storage.ejecutarCrudo("UPDATE messages SET created_at = ? WHERE id = ?", arrayOf(cuando, id))
        File(fuentes.dirAdjuntos, id).writeBytes(ByteArray(bytes) { (it % 7).toByte() })
    }

    private fun abrir(nombre: String): Copia.Manifiesto {
        val lector = Copia.Lector(carpeta.abrirLectura(nombre)!!, FRASE)
        lector.comprobar()
        return lector.manifiesto
    }

    @Test
    fun haceLaCopiaRotaYSoloSiCambioAlgo() {
        storage.enqueueMessage(msgId = "m1", peerId = "ana", direction = "incoming", ciphertextBlob = ByteArray(1), bucketSize = "TEXT", body = "hola")
        adjunto("foto", 2_000_000)
        val ahora = 2_000_000_000L * 1000

        val r1 = gestor.hacer(carpeta, ahoraMs = ahora)
        assertTrue(r1 is ResultadoCopia.Hecha)
        r1 as ResultadoCopia.Hecha
        assertEquals(1, r1.adjuntos)
        assertEquals(1, carpeta.ficheros.size)
        assertTrue(Copia.pareceNombreDeCopia(r1.nombre))
        val m1 = abrir(r1.nombre)
        assertEquals(1L, m1.generacion)
        assertTrue(m1.conPin)
        assertEquals(setOf("identity.bin", "prekeys.bin", "db_key.material", "tor_hsid.bin", "privchat.db", "canales/c1.bin", "attachments/foto"), m1.ficheros.map { it.nombre }.toSet())
        assertEquals("""{"tema":"oscuro"}""", m1.ajustesJson)
        assertEquals(1, gestor.ajustes.indice.size)
        assertEquals(ahora / 1000, gestor.ajustes.ultimaCopia)

        // No cambio nada: no se escribe, y se anota que se comprobo.
        assertFalse(gestor.toca(ahora + 1000))
        assertTrue(gestor.toca(ahora + 25 * 3600 * 1000L))
        assertTrue(gestor.hacer(carpeta, ahoraMs = ahora + 25 * 3600 * 1000L) is ResultadoCopia.SinCambios)
        assertEquals(1, carpeta.ficheros.size)

        // Cambio algo: otra copia, y asi hasta tres; la cuarta echa a la primera.
        val nombres = mutableListOf(r1.nombre)
        for (i in 1..3) {
            fuentes.ultimaEscritura = ahora + i * 25 * 3600 * 1000L + 5
            val r = gestor.hacer(carpeta, ahoraMs = ahora + i * 25 * 3600 * 1000L + 10) as ResultadoCopia.Hecha
            nombres.add(r.nombre)
        }
        assertEquals(3, carpeta.ficheros.size)
        assertFalse("la primera se borro", carpeta.ficheros.containsKey(nombres[0]))
        assertEquals(nombres.drop(1).reversed(), gestor.ajustes.indice.map { it.nombre })
        assertEquals(4L, abrir(nombres.last()).generacion)
        assertEquals(4L, gestor.ajustes.generacion)
    }

    @Test
    fun losAdjuntosEntranHastaLosTopesLosMasRecientesPrimeroYLoDemasSeLista() {
        gestor.ajustes.topeFichero = 1_000_000
        gestor.ajustes.topeTotal = 2_500_000
        adjunto("grande", 3_000_000, cuando = 400.0)          // fuera: por fichero
        adjunto("reciente", 900_000, cuando = 300.0)          // entra
        adjunto("medio", 900_000, cuando = 200.0)             // entra
        adjunto("viejo", 900_000, peer = "grupo", cuando = 100.0) // fuera: el total ya no da
        val r = gestor.hacer(carpeta, forzar = true) as ResultadoCopia.Hecha
        assertEquals(2, r.adjuntos)
        assertEquals(2, r.excluidos)
        assertEquals(3_900_000L, r.bytesExcluidos)
        val m = abrir(r.nombre)
        assertEquals(setOf("attachments/reciente", "attachments/medio"), m.ficheros.map { it.nombre }.filter { it.startsWith("attachments/") }.toSet())
        assertEquals(mapOf("ana" to 1, "grupo" to 1), m.excluidos.associate { it.conversacion to it.cuantos })
        assertEquals(2, m.recuento.adjuntos)
    }

    /** El recuento del manifiesto es el de lo que va: sin el peer de prueba ni efimeros (fallo visto en el emulador). */
    @Test
    fun elRecuentoEsElDeLaCopiaPurgada() {
        storage.upsertContact(peerId = "peer-de-prueba", displayName = "Peer de prueba", address = "loopback://x",
            identidad = es.secureaudit.p2pmsg.crypto.IdentityKeyPair.generate().publicBundle(), verified = false)
        storage.enqueueMessage(msgId = "p1", peerId = "peer-de-prueba", direction = "incoming", ciphertextBlob = ByteArray(1), bucketSize = "TEXT", body = "x")
        storage.enqueueMessage(msgId = "e1", peerId = "ana", direction = "incoming", ciphertextBlob = ByteArray(1), bucketSize = "TEXT", body = "y", ephemeralTtl = 60)
        storage.enqueueMessage(msgId = "n1", peerId = "ana", direction = "incoming", ciphertextBlob = ByteArray(1), bucketSize = "TEXT", body = "z")
        assertEquals(1, storage.recuentoParaCopia().contactos)
        val r = gestor.hacer(carpeta, forzar = true) as ResultadoCopia.Hecha
        val m = abrir(r.nombre)
        assertEquals(0, m.recuento.contactos)
        assertEquals(1, m.recuento.mensajes)
    }

    /** «Cambiar la frase»: las copias de la frase vieja no las toca la rotacion; se trituran solo si se pide. */
    @Test
    fun cambiarLaFraseApartaLasViejasYSoloSeTrituranSiSePide() {
        val viejas = (1..2).map { i -> fuentes.ultimaEscritura = i * 10_000L; (gestor.hacer(carpeta, forzar = true) as ResultadoCopia.Hecha).nombre }
        val otraFrase = "cobre barro arbol cielo labio galeon barro oro hierro fuente granja nogal madera"
        assertEquals(2, gestor.cambiarFrase(Copia.derivar(otraFrase, ByteArray(16) { 6 }, KDF).publica))
        assertEquals(0, gestor.ajustes.indice.size)
        // Cuatro copias nuevas con conservar=3: la rotacion no se lleva las viejas.
        repeat(4) { i -> fuentes.ultimaEscritura = 100_000L + i; gestor.hacer(carpeta, forzar = true) }
        assertEquals(3, gestor.ajustes.indice.size)
        assertTrue("las viejas siguen", viejas.all { carpeta.ficheros.containsKey(it) })
        // Siguen abriendo con la frase vieja, y la nueva abre las nuevas.
        Copia.Lector(carpeta.abrirLectura(viejas[0])!!, FRASE).comprobar()
        Copia.Lector(carpeta.abrirLectura(gestor.ajustes.indice.first().nombre)!!, otraFrase).comprobar()
        // Triturar las anteriores borra solo esas.
        assertEquals(2, gestor.triturarAnteriores(carpeta))
        assertTrue(viejas.none { carpeta.ficheros.containsKey(it) })
        assertEquals(3, carpeta.ficheros.size)
        assertEquals(0, gestor.ajustes.indiceAnterior.size)
    }

    @Test
    fun sinTopeEntraTodo() {
        gestor.ajustes.topeFichero = 0
        gestor.ajustes.topeTotal = 0
        adjunto("grande", 3_000_000)
        val r = gestor.hacer(carpeta, forzar = true) as ResultadoCopia.Hecha
        assertEquals(1, r.adjuntos)
        assertEquals(0, r.excluidos)
    }

    @Test
    fun laCarpetaAusenteSeSaltaSinErrorYCuentaDias() {
        carpeta.presente = false
        val ahora = 2_000_000_000L * 1000
        assertTrue(gestor.hacer(carpeta, ahoraMs = ahora) is ResultadoCopia.CarpetaAusente)
        assertEquals(ahora / 1000, gestor.ajustes.falloDesde)
        assertEquals(0, carpeta.ficheros.size)
        carpeta.presente = true
        assertTrue(gestor.hacer(carpeta, ahoraMs = ahora + 1000) is ResultadoCopia.Hecha)
        assertEquals(0L, gestor.ajustes.falloDesde)
    }

    @Test
    fun sinConfigurarNoHaceNada() {
        gestor.ajustes.olvidarTodo()
        assertFalse(gestor.toca())
        assertTrue(gestor.hacer(carpeta, forzar = true) is ResultadoCopia.NoConfigurada)
    }

    @Test
    fun siLaEscrituraFallaNoQuedaFicheroAMediasYSeAnotaElError() {
        val rota = object : DestinoCopia by carpeta {
            override fun abrir(nombre: String): SumideroBytes = object : SumideroBytes() {
                var escritos = 0
                override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
                override fun write(b: ByteArray, off: Int, len: Int) {
                    escritos += len
                    if (escritos > 5000) throw java.io.IOException("pendrive lleno")
                    carpeta.ficheros[nombre] = (carpeta.ficheros[nombre] ?: ByteArray(0)) + b.copyOfRange(off, off + len)
                }
                override fun flush() {}
                override fun close() {}
            }
        }
        val r = gestor.hacer(rota, forzar = true)
        assertTrue(r is ResultadoCopia.Fallo)
        assertEquals("el fichero a medias se borro", 0, carpeta.ficheros.size)
        assertEquals("pendrive lleno", gestor.ajustes.ultimoError)
        assertEquals(0, gestor.ajustes.indice.size)
        assertEquals(0L, gestor.ajustes.generacion)
        assertFalse("y el temporal se trituro", File(raiz, "cache/copia_tmp").exists())
    }

    @Test
    fun probarAbreLaUltimaYTriturarLasBorraTodas() {
        gestor.hacer(carpeta, forzar = true) as ResultadoCopia.Hecha
        fuentes.ultimaEscritura = 5_000
        gestor.hacer(carpeta, forzar = true) as ResultadoCopia.Hecha
        val c = gestor.probar(carpeta, FRASE)
        assertEquals(gestor.ajustes.indice.first().nombre, c.nombre)
        assertTrue(gestor.ajustes.probadaEn > 0)
        try {
            gestor.probar(carpeta, FRASE.replace("avena", "azul"))
            fail("tenia que fallar")
        } catch (e: Copia.FraseIncorrecta) {
        }
        assertEquals(2, gestor.triturarCopias(carpeta))
        assertEquals(0, carpeta.ficheros.size)
        assertEquals(0, gestor.ajustes.indice.size)
        assertEquals(0L, gestor.ajustes.ultimaCopia)
    }

    @Test
    fun recordatorioALosSieteDiasYProbarALosNoventa() {
        val dia = 24 * 3600L
        gestor.ajustes.configuradaEn = 1_000
        assertFalse(gestor.recordatorioToca((1_000 + 6 * dia) * 1000))
        assertTrue(gestor.recordatorioToca((1_000 + 8 * dia) * 1000))
        assertEquals(8, gestor.diasSinCopia((1_000 + 8 * dia) * 1000))
        gestor.ajustes.recordatorioEn = 1_000 + 8 * dia
        assertFalse("se repite cada 7, no cada dia", gestor.recordatorioToca((1_000 + 9 * dia) * 1000))
        assertTrue(gestor.recordatorioToca((1_000 + 16 * dia) * 1000))
        gestor.ajustes.ultimaCopia = 1_000 + 20 * dia
        assertFalse(gestor.recordatorioToca((1_000 + 22 * dia) * 1000))
        assertFalse(gestor.sugerirProbar((1_000 + 80 * dia) * 1000))
        assertTrue(gestor.sugerirProbar((1_000 + 95 * dia) * 1000))
        gestor.ajustes.probadaEn = 1_000 + 95 * dia
        assertFalse(gestor.sugerirProbar((1_000 + 100 * dia) * 1000))
    }

    @Test
    fun losAjustesDelAparatoNoViajanYLosDeLaIdentidadSi() {
        gestor.ajustes.frecuenciaHoras = 168
        gestor.ajustes.conservar = 5
        val r = gestor.hacer(carpeta, forzar = true) as ResultadoCopia.Hecha
        // La base de dentro de la copia: con la mitad publica y la frecuencia; sin carpeta ni indice.
        val tmp = File(raiz, "dentro")
        val m = Restaurador.extraer(Copia.Lector(carpeta.abrirLectura(r.nombre)!!, FRASE), tmp)
        assertEquals(1L, m.generacion)
        val db = AlmacenJdbc.abrir(File(tmp, "privchat.db").absolutePath, CLAVE)
        fun ajuste(k: String) = db.consultar("SELECT value FROM settings WHERE key = ?", arrayOf(k)).use { if (it.siguiente()) it.texto(0) else null }
        assertEquals(gestor.ajustes.publica!!.toHex(), ajuste(AjustesCopia.PUBLICA))
        assertEquals("168", ajuste(AjustesCopia.FRECUENCIA))
        assertEquals(null, ajuste(AjustesCopia.CARPETA))
        assertEquals(null, ajuste(AjustesCopia.INDICE))
        assertEquals(null, ajuste(AjustesCopia.ULTIMA))
        db.cerrar()
    }
}
