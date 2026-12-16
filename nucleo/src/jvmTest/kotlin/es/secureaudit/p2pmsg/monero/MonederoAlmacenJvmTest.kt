package es.secureaudit.p2pmsg.monero

import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.PuertaDeFicheros
import es.secureaudit.p2pmsg.comun.SumideroBytes
import es.secureaudit.p2pmsg.storage.Almacen
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.CambioDePin
import es.secureaudit.p2pmsg.storage.Copia
import es.secureaudit.p2pmsg.storage.DatabaseKey
import es.secureaudit.p2pmsg.storage.OperacionDeClaves
import es.secureaudit.p2pmsg.storage.PurgaCopia
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.storage.Sellado
import es.secureaudit.p2pmsg.storage.WrongPinException
import es.secureaudit.privchat.copia.DestinoCopia
import es.secureaudit.privchat.copia.FuentesCopia
import es.secureaudit.privchat.copia.GestorCopia
import es.secureaudit.privchat.copia.Restaurador
import es.secureaudit.privchat.copia.ResultadoCopia
import es.secureaudit.p2pmsg.comun.Fichero
import org.junit.After
import org.junit.Assert.assertArrayEquals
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
import java.security.MessageDigest

/**
 * Dónde vive el monedero y qué le pasa con el resto de la app
 * (docs/diseno-monedero-monero.md §3, fase 1), con wallet2 de verdad contra
 * un `monerod --regtest` local y las piezas reales del núcleo:
 *
 * 1. **Cambio de PIN** ([CambioDePin] con `monedero.clave` entre los ficheros
 *    críticos): la clave del monedero se recifra, los ficheros de wallet2 no
 *    se tocan (mismo hash) y el monedero abre igual con la clave nueva.
 * 2. **Copia y restauración** ([GestorCopia] → [Restaurador.extraer]): la copia
 *    lleva el monedero entero; restaurado en otra carpeta da la misma
 *    dirección, el mismo saldo, el mismo historial, la misma subdirección
 *    siguiente, y solo sincroniza el hueco.
 * 3. **Borrado**: la carpeta desaparece.
 */
class MonederoAlmacenJvmTest {

    private class SelladoFalso : Sellado {
        override fun sellar(alias: String, claro: ByteArray): ByteArray = ByteArray(claro.size) { (claro[it].toInt() xor 0x5A).toByte() }
        override fun abrir(alias: String, sellado: ByteArray): ByteArray = ByteArray(sellado.size) { (sellado[it].toInt() xor 0x5A).toByte() }
        override fun existe(alias: String): Boolean = true
        override fun destruir(alias: String) = Unit
    }

    private lateinit var raiz: File
    private lateinit var dir: File
    private lateinit var regtest: RegtestLocal
    private val FRASE = "abeja abril acero agua ala alba alto ambar ancla arbol arena arroz avena"

    @Before
    fun preparar() {
        regtest = RegtestLocal().arrancar()
        raiz = Files.createTempDirectory("privchat-monedero").toFile()
        dir = File(raiz, "perfil").also { it.mkdirs() }
    }

    @After
    fun limpiar() {
        if (::regtest.isInitialized) regtest.close()
        if (::raiz.isInitialized) raiz.deleteRecursively()
    }

    private fun hash(f: File) = MessageDigest.getInstance("SHA-256").digest(f.readBytes())

    private data class Foto(val direccion: String, val saldo: SaldoMonero, val historial: List<MovimientoMonero>, val altura: Long)

    private fun foto(m: Monedero) = Foto(m.direccion(), m.saldo(), m.historial().sortedBy { it.txid }, m.alturaSincronizada)

    /** Un monedero con movimientos: recibe 120 bloques, se paga 1 XMR a una subdirección «Ana» suya, y confirma. */
    private fun sembrar(almacen: AlmacenMonedero): Foto {
        val m = almacen.crear(MotorMoneroJni, RedMonero.REGTEST, 0, "English", regtest.tcp)
        try {
            m.conectar(regtest.nodo)
            regtest.minar(m.direccion(), 120)
            m.sincronizar()
            val (i, sub) = m.subdireccionNueva("Ana")
            assertEquals(1, i)
            m.prepararEnvio(sub, RedMonero.ATOMICAS_POR_XMR, 0)
            m.confirmarEnvio(sub, RedMonero.ATOMICAS_POR_XMR)
            regtest.minar(m.direccion(), 10)
            m.sincronizar()
            assertTrue("hay entradas y salidas", m.historial().any { it.entra } && m.historial().any { !it.entra })
            return foto(m)
        } finally {
            m.cerrar()
        }
    }

    @Test
    fun elCambioDePinRecifraLaClaveYNoTocaWallet2() {
        val claves = DatabaseKey(dir, SelladoFalso())
        var keys = claves.derive()
        val base = File(dir, "privchat.db")
        val storage = SecureStorage(AlmacenJdbc.abrir(base.absolutePath, keys.databasePassphrase))
        val almacen = AlmacenMonedero(File(dir, AlmacenMonedero.CARPETA)) { keys.contentKey }
        val antes = sembrar(almacen)
        val keysFich = File(dir, "monero/monedero.keys")
        val cache = File(dir, "monero/monedero")
        val hashKeys = hash(keysFich)
        val hashCache = hash(cache)
        val claveAntes = almacen.ficheroClave.let { File(it.absolutePath).readBytes() }
        val viejaClave = keys.contentKey.copyOf()

        val puerta = PuertaDeFicheros()
        try {
            OperacionDeClaves.ejecutar(OperacionDeClaves.Tipo.PONER_PIN) { p ->
                val viejas = keys
                CambioDePin(
                    material = claves,
                    ficherosCriticos = listOf(almacen.ficheroClave),
                    directorios = emptyList(),
                    bases = listOf(CambioDePin.Base(base, storage) { pass -> AlmacenJdbc.abrir(base.absolutePath, pass) as Almacen }),
                    pararEscritores = { b -> puerta.parados { b() } },
                    espacioLibre = { dir.usableSpace },
                ).poner("2468", viejas, p) { keys = it }
            }
        } finally {
            runCatching { storage.close() }
        }

        assertArrayEquals("wallet2 no se toca: .keys", hashKeys, hash(keysFich))
        assertArrayEquals("wallet2 no se toca: caché", hashCache, hash(cache))
        assertFalse("la clave del monedero se recifró", claveAntes.contentEquals(File(almacen.ficheroClave.absolutePath).readBytes()))
        val m = almacen.abrir(MotorMoneroJni, RedMonero.REGTEST, regtest.tcp)
        try {
            assertEquals("abre igual con la clave nueva", antes, foto(m))
        } finally {
            m.cerrar()
        }
        try {
            AlmacenMonedero(File(dir, AlmacenMonedero.CARPETA)) { viejaClave }.abrir(MotorMoneroJni, RedMonero.REGTEST, regtest.tcp).cerrar()
            fail("abrió con la clave de antes del PIN")
        } catch (e: WrongPinException) {
        }
    }

    /** La carpeta de la copia: un mapa en memoria. */
    private class Carpeta : DestinoCopia {
        val ficheros = LinkedHashMap<String, ByteArray>()
        override fun disponible() = true
        override fun descripcion() = "memoria"
        override fun abrir(nombre: String): SumideroBytes = object : ByteArrayOutputStream() {
            override fun close() { ficheros[nombre] = toByteArray() }
        }
        override fun abrirLectura(nombre: String): FuenteBytes? = ficheros[nombre]?.let { ByteArrayInputStream(it) }
        override fun borrar(nombre: String): Boolean = ficheros.remove(nombre) != null
        override fun listar(): List<String> = ficheros.keys.toList()
    }

    @Test
    fun laCopiaLlevaElMonederoEnteroYRestauradoNoSeNotaNada() {
        val contenido = ByteArray(32) { 4 }
        val almacen = AlmacenMonedero(File(dir, AlmacenMonedero.CARPETA)) { contenido }
        val antes = sembrar(almacen)
        val CLAVE = "clave-de-prueba".toCharArray()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "viva.db").absolutePath, CLAVE))
        val carpeta = Carpeta()
        try {
            val fuentes = object : FuentesCopia {
                override val versionApp = "2.25.0"
                override val plataforma = "prueba"
                override val peerId = "a1b2c3d4e5f60718a1b2c3d4e5f60718"
                override fun identidadSinAparato() = ByteArray(300) { 7 }
                override fun prekeysSinAparato() = ByteArray(5000) { 8 }
                override fun materialClave() = ByteArray(80) { 9 }
                override fun conPin() = false
                override val hsid: Fichero? = File(raiz, "tor_hsid.bin").also { it.writeBytes(ByteArray(64) { 1 }) }
                override val dirCanales: Fichero = File(raiz, "canales").also { it.mkdirs() }
                override val dirAdjuntos: Fichero = File(raiz, "attachments").also { it.mkdirs() }
                override val dirMonedero: Fichero = File(dir, AlmacenMonedero.CARPETA)
                override fun instantaneaBase(destino: Fichero): Copia.Recuento {
                    storage.instantaneaEn(destino)
                    val db = AlmacenJdbc.abrir(destino.absolutePath, CLAVE)
                    try {
                        return PurgaCopia.aplicar(db, peerDePrueba = "peer-de-prueba").recuento
                    } finally {
                        db.cerrar()
                    }
                }
                override fun ajustesAparatoJson() = "{}"
                override fun ultimaEscrituraMs() = 1_000L
            }
            val gestor = GestorCopia(storage, fuentes, File(raiz, "cache"))
            gestor.ajustes.publica = Copia.derivar(FRASE, ByteArray(16) { 5 }, Copia.ParametrosKdf(8 * 1024, 1, 1)).publica
            gestor.ajustes.carpeta = "memoria"
            gestor.ajustes.configuradaEn = 1_000
            val r = gestor.hacer(carpeta, ahoraMs = 2_000_000_000L * 1000) as ResultadoCopia.Hecha

            // El monedero entero en el manifiesto, y nada más de su carpeta.
            val temporal = File(raiz, "extraido")
            val m = Restaurador.extraer(carpeta.abrirLectura(r.nombre)!!, FRASE, temporal)
            assertEquals(
                setOf("monero/monedero.clave", "monero/monedero.keys", "monero/monedero"),
                m.ficheros.map { it.nombre }.filter { it.startsWith(Restaurador.MONEDERO) }.toSet(),
            )

            // En otra carpeta (otro aparato), con la misma clave de contenido (el material viaja).
            val otro = File(raiz, "otro/monero").also { it.mkdirs() }
            for (n in listOf("monedero.clave", "monedero.keys", "monedero")) File(temporal, "monero/$n").copyTo(File(otro, n))
            val restaurado = AlmacenMonedero(otro) { contenido }
            assertTrue(restaurado.existe())
            val w = restaurado.abrir(MotorMoneroJni, RedMonero.REGTEST, regtest.tcp)
            try {
                assertEquals("sin sincronizar, lo mismo que había", antes, foto(w))
                // La cadena sigue mientras la copia está guardada (a otro: el saldo no cambia).
                val minero = MotorMoneroJni.crear(File(raiz, "minero").absolutePath, "m".repeat(64).toByteArray(),
                    RedMonero.REGTEST, 0, "English", regtest.tcp)
                regtest.minar(minero.direccion(), 5)
                minero.cerrar()
                w.conectar(regtest.nodo)
                val hueco = w.sincronizar()
                assertTrue("solo el hueco: $hueco bloques", hueco in 1..10)
                // El total es el mismo; lo desbloqueado puede crecer: con 5 bloques
                // más maduran más recompensas de minado (60 bloques de bloqueo).
                assertEquals(antes.saldo.total, w.saldo().total)
                assertTrue(w.saldo().desbloqueado >= antes.saldo.desbloqueado)
                assertEquals(antes.historial, w.historial().sortedBy { it.txid }.map { it.copy(confirmaciones = it.confirmaciones - 5) })
                val (i, _) = w.subdireccionNueva("Bruno")
                assertEquals("la de Ana sigue dada: la siguiente es la 2", 2, i)
            } finally {
                w.cerrar()
            }
        } finally {
            runCatching { storage.close() }
        }
    }

    @Test
    fun borrarLoQuitaTodo() {
        val almacen = AlmacenMonedero(File(dir, AlmacenMonedero.CARPETA)) { ByteArray(32) { 2 } }
        almacen.crear(MotorMoneroJni, RedMonero.REGTEST, 0, "English", regtest.tcp).cerrar()
        assertTrue(almacen.existe())
        assertTrue(almacen.borrar())
        assertFalse(almacen.existe())
        assertFalse(File(dir, AlmacenMonedero.CARPETA).exists())
    }
}
