package es.secureaudit.p2pmsg.monero

import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.BeforeClass
import org.junit.FixMethodOrder
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runners.MethodSorters
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.nio.file.Files

/**
 * El monedero de punta a punta por la frontera JNI contra un `monerod
 * --regtest` local (docs/diseno-monedero-monero.md §11, fase 1): crear,
 * recibir, enviar, comprobar el pago con su clave, restaurar, contraseña mala,
 * cerrar en mitad de un refresco y el freno de red.
 *
 * Toda la red pasa por [TransporteMonero] (aquí TCP a 127.0.0.1, en la app
 * arti): la prueba cuenta las peticiones y comprueba que no hay otro destino.
 *
 * Solo regtest: cadena local, falsa y sin valor. Se omite (no falla) si no
 * están la biblioteca (`monero-jni/construir-linux.sh`) o `monerod`
 * (variable `MONEROD`, o `~/monero-fase0/bin/monerod`).
 */
@FixMethodOrder(MethodSorters.NAME_ASCENDING)
class MonederoRegtestTest {

    /** Un paso colgado es un fallo, no una prueba que no acaba. */
    @get:Rule
    val plazo: Timeout = Timeout.seconds(180)

    companion object {
        /** Traza de cada paso (`MONERO_TRAZA=fichero`), para ver dónde se para. */
        fun traza(t: String) {
            val f = System.getenv("MONERO_TRAZA") ?: return
            File(f).appendText("${System.currentTimeMillis()} $t\n")
        }
        private var monerod: Process? = null
        private var datos: File? = null
        private var puerto = 0
        private lateinit var dir: File
        val destinos = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val peticiones = java.util.concurrent.atomic.AtomicInteger()

        // Lo que se comparte entre los pasos (van en orden de nombre).
        var a: Monedero? = null
        var b: Monedero? = null
        var subB = ""
        var envio: EnvioMonero? = null
        var semillaB: ByteArray? = null
        val claveA = "a".repeat(64).toByteArray()
        val claveB = "b".repeat(64).toByteArray()

        private fun biblioteca(): Boolean {
            if (MoneroNativo.disponible) return true
            val so = System.getProperty("os.name").lowercase()
            val (carpeta, nombre) = when {
                so.startsWith("windows") -> "windows-x86_64" to "privchat_monero.dll"
                else -> "linux-x86_64" to "libprivchat_monero.so"
            }
            for (base in listOf("nativo/$carpeta", "../nativo/$carpeta")) {
                val f = File(base, nombre)
                if (f.isFile) {
                    MoneroNativo.ruta = f.absolutePath
                    if (MoneroNativo.cargar()) return true
                }
            }
            return false
        }

        private fun ejecutableMonerod(): File? {
            System.getenv("MONEROD")?.let { File(it) }?.takeIf { it.canExecute() }?.let { return it }
            return File(System.getProperty("user.home"), "monero-fase0/bin/monerod").takeIf { it.canExecute() }
        }

        @BeforeClass
        @JvmStatic
        fun arrancar() {
            traza("cargar")
            assumeTrue("privchat_monero no compilada en esta máquina", biblioteca())
            traza("cargada " + MoneroNativo.nativeVersion())
            dir = Files.createTempDirectory("regtest-monederos").toFile()
            // Uno que ya corre (en Windows: el de WSL, que reenvía localhost).
            System.getenv("MONERO_REGTEST_PUERTO")?.toIntOrNull()?.let { puerto = it; return }
            val exe = ejecutableMonerod()
            assumeTrue("sin monerod (MONEROD o ~/monero-fase0/bin/monerod)", exe != null)
            puerto = ServerSocket(0).use { it.localPort }
            datos = Files.createTempDirectory("regtest-datos").toFile()
            monerod = ProcessBuilder(
                exe!!.absolutePath, "--regtest", "--offline", "--fixed-difficulty", "1",
                "--data-dir", datos!!.absolutePath, "--rpc-bind-ip", "127.0.0.1",
                "--rpc-bind-port", puerto.toString(), "--p2p-bind-port", ServerSocket(0).use { it.localPort }.toString(),
                "--no-zmq", "--non-interactive", "--log-level", "0",
            ).redirectErrorStream(true).redirectOutput(File(dir, "monerod.log")).start()
            traza("monerod lanzado en $puerto, registro en $dir")
            val fin = System.currentTimeMillis() + 60_000
            while (System.currentTimeMillis() < fin) {
                if (runCatching { rpcGet("/get_height") }.isSuccess) { traza("monerod listo"); return }
                Thread.sleep(300)
            }
            fail("monerod --regtest no arrancó: " + File(dir, "monerod.log").readText().takeLast(2000))
        }

        @AfterClass
        @JvmStatic
        fun parar() {
            a?.cerrar(); b?.cerrar()
            monerod?.destroy()
            monerod?.waitFor()
            datos?.deleteRecursively()
            if (::dir.isInitialized) dir.deleteRecursively()
        }

        private fun rpcGet(ruta: String): String {
            val c = URL("http://127.0.0.1:$puerto$ruta").openConnection() as HttpURLConnection
            c.connectTimeout = 2000
            c.readTimeout = 10_000
            return c.inputStream.bufferedReader().readText()
        }

        fun minar(direccion: String, bloques: Int) {
            val c = URL("http://127.0.0.1:$puerto/json_rpc").openConnection() as HttpURLConnection
            c.requestMethod = "POST"
            c.doOutput = true
            c.outputStream.write(
                """{"jsonrpc":"2.0","id":"0","method":"generateblocks","params":{"amount_of_blocks":$bloques,"wallet_address":"$direccion"}}"""
                    .toByteArray(),
            )
            val r = c.inputStream.bufferedReader().readText()
            assertTrue("generateblocks: $r", r.contains("\"height\""))
        }

        /** TCP simple, solo a 127.0.0.1: el papel de arti en la app. */
        val fallos = java.util.concurrent.atomic.AtomicInteger()

        val tcp = TransporteMonero { host, port, peticion, plazoMs, _ ->
            destinos += "$host:$port"
            peticiones.incrementAndGet()
            if (host != "127.0.0.1" && host != "localhost") return@TransporteMonero null
            val r = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port.toInt()), 5000)
                    s.soTimeout = plazoMs.coerceAtLeast(1000)
                    s.getOutputStream().write(peticion)
                    s.getInputStream().readBytes()
                }
            }
            runCatching {
                traza("peticion ${Thread.currentThread().name} " +
                    String(peticion, 0, minOf(peticion.size, 40)).substringBefore('\r') +
                    " -> " + (r.exceptionOrNull()?.toString() ?: "${r.getOrNull()?.size} B"))
            }.onFailure { fallos.incrementAndGet() }
            if (r.isFailure) fallos.incrementAndGet()
            r.getOrNull()
        }

        fun nodo() = "127.0.0.1:$puerto"
        fun ruta(n: String) = File(dir, n).absolutePath
    }

    @Test
    fun a1_crear_y_minar_para_A() {
        traza("a1")
        val ma = MotorMoneroJni.crear(ruta("a"), claveA.copyOf(), RedMonero.REGTEST, 0, "English", tcp)
        a = ma
        traza("a1 creado")
        ma.conectar(nodo())
        traza("a1 conectado")
        val direccion = ma.direccion()
        assertEquals(1, MotorMoneroJni.validarDireccion(RedMonero.REGTEST, direccion))
        minar(direccion, 120)
        val traidos = ma.sincronizar()
        assertTrue("bloques traídos: $traidos", traidos >= 120)
        assertTrue("altura sincronizada", ma.alturaSincronizada >= 120)
        val s = ma.saldo()
        assertTrue("A tiene saldo: $s", s.total > 0 && s.desbloqueado > 0)
        val semilla = String(ma.semilla())
        assertEquals("25 palabras", 25, semilla.trim().split(Regex("\\s+")).size)
    }

    @Test
    fun a2_B_da_una_subdireccion_y_A_le_paga() {
        val mb = MotorMoneroJni.crear(ruta("b"), claveB.copyOf(), RedMonero.REGTEST, 0, "English", tcp)
        b = mb
        mb.conectar(nodo())
        mb.sincronizar()
        val (indice, sub) = mb.subdireccionNueva("Ana")
        assertEquals(1, indice)
        assertEquals(2, MotorMoneroJni.validarDireccion(RedMonero.REGTEST, sub))
        subB = sub
        val ma = a!!
        val importe = RedMonero.ATOMICAS_POR_XMR
        // Confirmar sin preparar: no emite nada.
        try { ma.confirmarEnvio(sub, importe); fail("confirmó sin preparar") } catch (e: MoneroExcepcion) {
            assertEquals(MoneroExcepcion.NO_PREPARADO, e.codigo)
        }
        val comision = ma.prepararEnvio(sub, importe, 0)
        assertTrue("comisión: $comision", comision > 0)
        // Preparado para otro importe: no se emite.
        try { ma.confirmarEnvio(sub, importe + 1); fail("confirmó otro importe") } catch (e: MoneroExcepcion) {
            assertEquals(MoneroExcepcion.NO_PREPARADO, e.codigo)
        }
        // Se prepara otra vez (preparar descarta lo anterior) y se emite.
        ma.prepararEnvio(sub, importe, 0)
        val e = ma.confirmarEnvio(sub, importe)
        assertEquals(64, e.txid.length)
        assertTrue("clave de la transacción: ${e.claveTx.length}", e.claveTx.length >= 64 && e.claveTx.length % 64 == 0)
        envio = e
        // Persona impaciente: el segundo toque no emite otra vez.
        try { ma.confirmarEnvio(sub, importe); fail("emitió dos veces") } catch (x: MoneroExcepcion) {
            assertEquals(MoneroExcepcion.NO_PREPARADO, x.codigo)
        }
    }

    @Test
    fun a3_B_comprueba_el_pago_con_la_clave_antes_de_sincronizar() {
        val e = envio!!
        val c = b!!.comprobarPago(e.txid, e.claveTx, subB)
        assertEquals(RedMonero.ATOMICAS_POR_XMR, c.recibido)
        assertTrue("en el pool", c.enPool)
        // Con otra dirección no sale nada.
        val otra = b!!.direccion()
        assertEquals(0L, b!!.comprobarPago(e.txid, e.claveTx, otra).recibido)
    }

    @Test
    fun a4_B_recibe_y_se_desbloquea() {
        minar(a!!.direccion(), 10)
        b!!.sincronizar()
        val s = b!!.saldo()
        assertEquals(RedMonero.ATOMICAS_POR_XMR, s.total)
        assertEquals(RedMonero.ATOMICAS_POR_XMR, s.desbloqueado)
        val h = b!!.historial()
        val entra = h.single()
        assertTrue(entra.entra)
        assertEquals(envio!!.txid, entra.txid)
        assertEquals(1, entra.subdireccion)
        assertTrue("confirmaciones: ${entra.confirmaciones}", entra.confirmaciones >= 9)
        a!!.sincronizar()
        val sale = a!!.historial().single { !it.entra }
        assertEquals(envio!!.txid, sale.txid)
        assertEquals(RedMonero.ATOMICAS_POR_XMR, sale.importe)
        assertTrue(sale.comision > 0 && !sale.pendiente)
        semillaB = b!!.semilla()
        // El detalle (§19.3): a dónde se pagó y la clave, la misma que dio el envío.
        assertEquals("destino del envío", subB, sale.destino)
        assertEquals("", entra.destino)
        assertEquals("", sale.nota)
        assertEquals(envio!!.claveTx, a!!.claveTx(envio!!.txid))
        // B no envió esa transacción: no tiene su clave.
        assertEquals(null, b!!.claveTx(envio!!.txid))
    }

    @Test
    fun a4b_la_nota_se_guarda_en_el_fichero_y_vuelve_al_reabrir() {
        val txid = envio!!.txid
        // Cualquier cosa: comas, comillas, dos puntos, llaves y un emoji (UTF-8 de verdad, no el modificado de JNI).
        val nota = "Alquiler, \"noviembre\": {sí} 🏠 — ñ"
        a!!.ponerNota(txid, nota)
        assertEquals(nota, a!!.historial().single { !it.entra }.nota)
        a!!.cerrar()
        a = MotorMoneroJni.abrir(ruta("a"), claveA.copyOf(), RedMonero.REGTEST, tcp).also { it.conectar(nodo()) }
        val sale = a!!.historial().single { !it.entra }
        assertEquals("la nota sobrevive a cerrar y abrir", nota, sale.nota)
        assertEquals("el destino también", subB, sale.destino)
        // La de B es suya: la nota de A no viaja con el pago.
        assertEquals("", b!!.historial().single().nota)
        // Una nota vacía la borra; una demasiado larga no se guarda.
        a!!.ponerNota(txid, "")
        assertEquals("", a!!.historial().single { !it.entra }.nota)
        try { a!!.ponerNota(txid, "x".repeat(1001)); fail("guardó una nota de 1001 bytes") } catch (e: MoneroExcepcion) {
            assertEquals(MoneroExcepcion.ERROR, e.codigo)
        }
        try { a!!.ponerNota("no-es-un-txid", "x"); fail("aceptó un txid malo") } catch (e: MoneroExcepcion) {
            assertEquals(MoneroExcepcion.ERROR, e.codigo)
        }
    }

    @Test
    fun a5_restaurar_B_desde_la_semilla() {
        val r = MotorMoneroJni.restaurar(ruta("b-restaurado"), claveB.copyOf(), RedMonero.REGTEST, semillaB!!, 1, tcp)
        try {
            r.conectar(nodo())
            r.sincronizar()
            assertEquals(b!!.direccion(), r.direccion())
            assertEquals(b!!.saldo(), r.saldo())
            assertEquals(1, r.historial().size)
        } finally {
            r.cerrar()
        }
    }

    @Test
    fun a6_contrasena_mala_no_abre() {
        // Uno cerrado (el restaurado de a5): en Windows wallet2 bloquea el
        // fichero de un monedero abierto y un segundo abrir falla antes de mirar
        // la contraseña (dos wallet2 sobre los mismos ficheros, nunca).
        fun huellas() = listOf("", ".keys").associateWith { File(ruta("b-restaurado") + it).readBytes().contentHashCode() }
        val antes = huellas()
        try {
            MotorMoneroJni.abrir(ruta("b-restaurado"), "mala".toByteArray(), RedMonero.REGTEST, tcp).cerrar()
            fail("abrió con otra contraseña")
        } catch (e: MoneroExcepcion) {
            assertEquals(MoneroExcepcion.CONTRASENA, e.codigo)
        }
        // Un intento fallido no escribe nada (fase 4: el cierre del fallido guardaba
        // un wallet2 sin cargar encima del monedero, y luego ya no abría).
        assertEquals("los ficheros siguen igual", antes, huellas())
    }

    @Test
    fun a7_cerrar_en_mitad_de_un_refresco() {
        // Uno nuevo desde la altura 1: tiene toda la cadena por delante.
        val c = MotorMoneroJni.crear(ruta("c"), claveA.copyOf(), RedMonero.REGTEST, 1, "English", tcp)
        c.conectar(nodo())
        val hilo = Thread { runCatching { c.sincronizar() } }
        hilo.start()
        Thread.sleep(30)
        c.parar()
        c.cerrar() // espera a que vuelva el refresco cortado
        hilo.join(30_000)
        assertTrue("el refresco volvió", !hilo.isAlive)
        try { c.saldo(); fail("usó un monedero cerrado") } catch (e: MoneroExcepcion) {
            assertEquals(MoneroExcepcion.ERROR, e.codigo)
        }
        // Y el fichero abre otra vez.
        MotorMoneroJni.abrir(ruta("c"), claveA.copyOf(), RedMonero.REGTEST, tcp).cerrar()
    }

    @Test
    fun a8_freno_en_regtest_y_un_solo_destino() {
        val c = MotorMoneroJni.abrir(ruta("c"), claveA.copyOf(), RedMonero.REGTEST, tcp)
        try {
            c.conectar("10.0.0.1:18081")
            fail("regtest habló con otro host")
        } catch (e: MoneroExcepcion) {
            assertEquals(MoneroExcepcion.ERROR, e.codigo)
        } finally {
            c.cerrar()
        }
        assertTrue("hubo peticiones", peticiones.get() > 0)
        assertEquals("peticiones que fallaron", 0, fallos.get())
        assertEquals("solo el nodo local", setOf(nodo()), destinos.toSet())
    }

    @Test
    fun a9_reabrir_conserva_subdirecciones_e_historial() {
        b!!.cerrar()
        b = null
        val r = MotorMoneroJni.abrir(ruta("b"), claveB.copyOf(), RedMonero.REGTEST, tcp)
        try {
            val (i, _) = r.subdireccionNueva("Olga")
            assertEquals("la de Ana sigue dada", 2, i)
            // Las direcciones creadas se pueden volver a ver, con una etiqueta de cualquier forma.
            val etiqueta = "Café, nº 1: \tñ"
            val (j, d) = r.subdireccionNueva(etiqueta)
            val lista = r.subdirecciones()
            assertEquals(listOf(1, 2, 3), lista.map { it.indice })
            assertEquals("Olga", lista[1].etiqueta)
            assertEquals(SubdireccionMonero(j, d, etiqueta), lista[2])
            assertEquals(1, r.historial().size)
            assertNotEquals(0L, r.alturaSincronizada)
            // La semilla también al reabrir (fase 4: el idioma no llegaba al .keys y no salía).
            assertEquals(String(semillaB!!), String(r.semilla()))
        } finally {
            r.cerrar()
        }
        val restaurado = MotorMoneroJni.abrir(ruta("b-restaurado"), claveB.copyOf(), RedMonero.REGTEST, tcp)
        try {
            assertEquals("y la del restaurado", String(semillaB!!), String(restaurado.semilla()))
            // De una semilla solo vuelven las que recibieron, y sin etiqueta.
            assertEquals(listOf(1), restaurado.subdirecciones().map { it.indice })
            assertEquals("", restaurado.subdirecciones()[0].etiqueta)
        } finally {
            restaurado.cerrar()
        }
    }

    @Test
    fun b1_stagenet_no_deja_la_direccion_en_claro() {
        // wallet2 escribe `<ruta>.address.txt` en claro en toda red que no sea
        // la principal; el envoltorio lo tritura (fase 2). Crear no necesita red.
        val ruta = ruta("stagenet")
        val m = MotorMoneroJni.crear(ruta, claveA.copyOf(), RedMonero.STAGENET, 2_000_000, "English", tcp)
        m.cerrar()
        assertTrue("existe el monedero", File("$ruta.keys").isFile)
        assertTrue("sin la dirección en claro", !File("$ruta.address.txt").exists())
    }

    @Test
    fun b3_la_semilla_no_espera_a_que_termine_de_sincronizar() {
        // Medido en la app: 75 s esperando a la sincronización, sin nada en pantalla.
        val retener = java.util.concurrent.atomic.AtomicBoolean(false)
        val entro = java.util.concurrent.CountDownLatch(1)
        val suelta = java.util.concurrent.CountDownLatch(1)
        val lento = TransporteMonero { h, p, q, ms, e ->
            if (retener.get()) { entro.countDown(); suelta.await() }
            tcp.peticion(h, p, q, ms, e)
        }
        val m = MotorMoneroJni.crear(ruta("lento"), claveA.copyOf(), RedMonero.REGTEST, 1, "English", lento)
        var palabras: String? = null
        try {
            m.conectar(nodo())
            retener.set(true)
            val sincroniza = Thread { runCatching { m.sincronizar() } }
            sincroniza.start()
            assertTrue("la sincronización está en una petición", entro.await(20, java.util.concurrent.TimeUnit.SECONDS))
            val lee = Thread { palabras = String(m.semilla()) }
            lee.start()
            lee.join(3000)
            val aTiempo = !lee.isAlive
            suelta.countDown()
            lee.join(30_000)
            sincroniza.join(60_000)
            assertTrue("la semilla esperó a la sincronización", aTiempo)
            assertEquals(25, palabras!!.trim().split(' ').size)
        } finally {
            suelta.countDown()
            m.cerrar()
        }
    }

    @Test
    fun c1_la_altura_avanza_en_mitad_de_una_sincronizacion() {
        // El contador «bloque X de Y» (§19.4) lee alturaSincronizada desde otro hilo
        // mientras sincronizar() corre. Con muchos bloques por delante y cada
        // petición frenada, wallet2 los pide en varias tandas: entre una y otra la
        // altura tiene que verse a medias, no solo al principio y al final.
        minar(a!!.direccion(), 2500)
        val frenado = TransporteMonero { h, p, q, ms, e -> Thread.sleep(150); tcp.peticion(h, p, q, ms, e) }
        val m = MotorMoneroJni.crear(ruta("contador"), claveA.copyOf(), RedMonero.REGTEST, 1, "English", frenado)
        try {
            m.conectar(nodo())
            val punta = m.alturaNodo()
            val vistas = java.util.concurrent.ConcurrentSkipListSet<Long>()
            val hilo = Thread { m.sincronizar() }
            hilo.start()
            while (hilo.isAlive) { vistas += m.alturaSincronizada; Thread.sleep(10) }
            hilo.join()
            val final = m.alturaSincronizada
            assertTrue("sincronizó hasta la punta ($final de $punta)", final >= punta)
            val intermedias = vistas.filter { it in 2 until final - 1 }
            assertTrue("vio alturas a medias: $vistas", intermedias.isNotEmpty())
        } finally {
            m.cerrar()
        }
    }

    @Test
    fun b2_la_principal_abre_y_no_admite_direcciones_de_otra_red() {
        // Crear no necesita red. La principal es la que lleva la app (fase 4).
        val ruta = ruta("principal")
        val m = MotorMoneroJni.crear(ruta, claveA.copyOf(), RedMonero.PRINCIPAL, 3_000_000, "English", tcp)
        val direccion = m.direccion()
        val semilla = String(m.semilla())
        m.cerrar()
        assertTrue("las de la principal empiezan por 4: $direccion", direccion.startsWith("4"))
        assertTrue("sin la dirección en claro", !File("$ruta.address.txt").exists())
        val otra = MotorMoneroJni.crear(ruta("otra-red"), claveA.copyOf(), RedMonero.STAGENET, 2_000_000, "English", tcp)
        val deStagenet = otra.direccion()
        otra.cerrar()
        assertEquals(1, MotorMoneroJni.validarDireccion(RedMonero.PRINCIPAL, direccion))
        assertEquals("una de stagenet no vale en la principal", 0, MotorMoneroJni.validarDireccion(RedMonero.PRINCIPAL, deStagenet))
        assertEquals("ni al revés", 0, MotorMoneroJni.validarDireccion(RedMonero.STAGENET, direccion))
        val r = MotorMoneroJni.abrir(ruta, claveA.copyOf(), RedMonero.PRINCIPAL, tcp)
        try {
            assertEquals(direccion, r.direccion())
            assertEquals(semilla, String(r.semilla()))
            assertEquals(3_000_000L, r.alturaInicio())
        } finally {
            r.cerrar()
        }
    }
}
