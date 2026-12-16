package es.secureaudit.p2pmsg.monero

import es.secureaudit.p2pmsg.transport.ArtiNative
import es.secureaudit.p2pmsg.transport.TorStatus
import es.secureaudit.p2pmsg.transport.TorTransport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.SecureRandom

/**
 * Fase 4 (docs/diseno-monedero-monero.md §11): **stagenet por Tor real** entre
 * dos monederos, A y B, que viven en una carpeta fuera del árbol y sobreviven
 * entre pasos (las monedas tardan en llegar y en desbloquearse: 10 bloques).
 * Stagenet: monedas de prueba sin valor; las semillas se guardan en claro en esa
 * carpeta a propósito.
 *
 *     MONERO_FASE4=crear     MONERO_FASE4_DIR=<carpeta>  gradlew :nucleo:jvmTest --tests '*Fase4StagenetTor*'
 *     MONERO_FASE4=estado    (sincroniza A y B y cuenta saldo e historial)
 *     MONERO_FASE4=enviar    MONERO_DE=A MONERO_PARA=B MONERO_XMR=0.1
 *     MONERO_FASE4=restaurar MONERO_QUIEN=A   (desde la semilla en otra carpeta: «otro aparato»)
 *
 * No corre sola: hace falta red y tarda minutos.
 */
class Fase4StagenetTorTest {

    private val nodos = (System.getenv("MONERO_NODOS")
        ?: "y7cwtar2aoie6gl4xr26p7i2ywaamvcqq2w3xvqb5g3t3nm5khcufmqd.onion:38089").split(' ', ',').filter { it.isNotBlank() }
    private val contrasena = "c".repeat(64).toByteArray()
    // Por defecto stagenet; MONERO_RED=principal para medir sin fondos la red de verdad.
    private val red = if (System.getenv("MONERO_RED") == "principal") RedMonero.PRINCIPAL else RedMonero.STAGENET
    private val recibidos = java.util.concurrent.atomic.AtomicLong()

    private fun nativa(nombre: String): File? {
        val so = System.getProperty("os.name").lowercase()
        val (carpeta, fichero) = when {
            so.startsWith("windows") -> "windows-x86_64" to "$nombre.dll"
            so.startsWith("mac") -> "macos-aarch64" to "lib$nombre.dylib"
            else -> "linux-x86_64" to "lib$nombre.so"
        }
        return listOf("nativo/$carpeta", "../nativo/$carpeta").map { File(it, fichero) }.firstOrNull { it.isFile }
    }

    private fun xmr(atomicas: Long) = "%d.%012d".format(atomicas / RedMonero.ATOMICAS_POR_XMR, atomicas % RedMonero.ATOMICAS_POR_XMR)

    @Test
    fun paso() {
        val paso = System.getenv("MONERO_FASE4")
        assumeTrue("solo con MONERO_FASE4", paso != null)
        val dir = File(System.getenv("MONERO_FASE4_DIR") ?: error("falta MONERO_FASE4_DIR")).apply { mkdirs() }
        val monero = nativa("privchat_monero")
        val arti = nativa("privchat_arti")
        assumeTrue("faltan las bibliotecas nativas", monero != null && arti != null)
        MoneroNativo.ruta = monero!!.absolutePath
        ArtiNative.ruta = arti!!.absolutePath

        val tor = TorTransport(
            stateDir = File(dir, "tor_state"),
            cacheDir = File(dir, "tor_cache"),
            onionKeyVault = File(dir, "tor_hsid.bin"),
            // La misma de un paso a otro: con ella se cifra la clave del onion guardada.
            contentKey = File(dir, "tor_clave.bin").let { f ->
                if (!f.isFile) f.writeBytes(ByteArray(32).also { SecureRandom().nextBytes(it) }); f.readBytes()
            },
        )
        try {
            val t0 = System.currentTimeMillis()
            val estado = tor.start()
            println(">>> arti: $estado en ${(System.currentTimeMillis() - t0) / 1000} s")
            assumeTrue("Tor no arrancó: $estado", estado is TorStatus.Online)
            val porTor = TransporteMoneroTor { tor }
            // Cada petición que falla, con lo que pedía y cuánto tardó: para saber
            // si el corte es del nodo, del plazo o del tamaño, y no suponerlo.
            val transporte = TransporteMonero { host, puerto, peticion, plazoMs, paraEmitir ->
                val t = System.currentTimeMillis()
                porTor.peticion(host, puerto, peticion, plazoMs, paraEmitir).also { r ->
                    recibidos.addAndGet((r?.size ?: 0).toLong())
                    val ms = System.currentTimeMillis() - t
                    val linea = peticion.decodeToString().substringBefore("\r\n")
                    if (r == null) println(">>> FALLA $linea (${peticion.size} B, plazo $plazoMs ms) tras $ms ms")
                    else if (ms > 30_000) println(">>> lenta $linea: ${r.size} B en $ms ms")
                }
            }
            if (paso == "nodos") {  // elegir la lista de la app: qué red dice ser, si está al día y qué versión lleva
                repeat((System.getenv("MONERO_RONDAS") ?: "2").toInt()) { ronda ->
                    for (n in nodos) {
                        val (host, puerto) = NodoMonero.partir(n)!!
                        val pide = "GET /get_info HTTP/1.1\r\nHost: $host:$puerto\r\nAccept: application/json\r\nConnection: close\r\n\r\n".encodeToByteArray()
                        val t1 = System.currentTimeMillis()
                        val r = transporte.peticion(host, puerto, pide, 60_000, false)?.decodeToString().orEmpty()
                        fun campo(k: String) = Regex("\"$k\"\\s*:\\s*\"?([^\",}\\s]*)").find(r)?.groupValues?.get(1)
                        println(">>> ronda ${ronda + 1} ${n.take(14)}… ${System.currentTimeMillis() - t1} ms: " +
                            if (r.isEmpty()) "NO CONTESTA" else "${r.substringBefore("\r\n")} status=${campo("status")} mainnet=${campo("mainnet")} " +
                                "sincronizado=${campo("synchronized")} altura=${campo("height")} objetivo=${campo("target_height")} " +
                                "version=${campo("version")} restringido=${campo("restricted")} ocupado=${campo("busy_syncing")}")
                    }
                }
                return
            }
            if (paso == "sondear") {  // ¿falla el nodo o falla el primer contacto tras arrancar Tor?
                repeat(10) { i ->
                    val t1 = System.currentTimeMillis()
                    val h = runCatching { NodoMonero.altura(transporte, nodos.first()) }.getOrNull()
                    println(">>> sondeo ${i + 1} a los ${(t1 - t0) / 1000} s de arrancar Tor: altura=$h en ${System.currentTimeMillis() - t1} ms")
                    Thread.sleep(5_000)
                }
                // Como una emisión: cada petición con un token de aislamiento nuevo (paraEmitir).
                val (host, puerto) = NodoMonero.partir(nodos.first())!!
                val pide = "GET /get_height HTTP/1.1\r\nHost: $host:$puerto\r\nConnection: close\r\n\r\n".encodeToByteArray()
                var bien = 0
                repeat(10) { i ->
                    val t1 = System.currentTimeMillis()
                    val r = transporte.peticion(host, puerto, pide, 60_000, true)
                    val ok = r?.decodeToString()?.startsWith("HTTP/1.1 200") == true
                    if (ok) bien++
                    println(">>> emisión ${i + 1} (token nuevo): ${if (ok) "contesta" else "FALLA"} en ${System.currentTimeMillis() - t1} ms")
                    Thread.sleep(3_000)
                }
                println(">>> emisiones que contestaron: $bien de 10")
                return
            }
            var altura: Long? = null
            val nodo = nodos.firstOrNull { n ->
                val t1 = System.currentTimeMillis()
                altura = runCatching { NodoMonero.altura(transporte, n) }.getOrNull()
                println(">>> $n: altura=$altura en ${(System.currentTimeMillis() - t1) / 1000.0} s")
                altura != null
            }
            assumeTrue("ningún nodo .onion de stagenet contestó", nodo != null)

            fun ruta(quien: String) = File(dir, "monedero-$quien").absolutePath
            fun abrir(quien: String): Monedero =
                MotorMoneroJni.abrir(ruta(quien), contrasena, red, transporte).also { it.conectar(nodo!!) }
            fun sincronizar(quien: String, m: Monedero) {
                val t = System.currentTimeMillis()
                val b = m.sincronizar()
                val s = m.saldo()
                println(">>> $quien: $b bloques en ${(System.currentTimeMillis() - t) / 1000} s, ${recibidos.get() / 1_000_000} MB por Tor en total; " +
                    "saldo ${xmr(s.total)} (desbloqueado ${xmr(s.desbloqueado)}), altura ${m.alturaSincronizada}")
            }
            fun contar(quien: String, m: Monedero) {
                for (mv in m.historial()) println(">>>   $quien ${if (mv.entra) "ENTRA" else "SALE "} ${xmr(mv.importe)} " +
                    "comisión ${xmr(mv.comision)} altura ${mv.altura} conf ${mv.confirmaciones}" +
                    (if (mv.pendiente) " PENDIENTE" else "") + (if (mv.fallida) " FALLIDA" else "") + " ${mv.txid}")
            }

            when (paso) {
                "crear" -> for (quien in listOf("A", "B")) {
                    if (File(dir, "$quien.semilla").isFile) { println(">>> $quien ya existe"); continue }
                    // Lo guardado, antes de sincronizar: el nodo puede caerse a mitad (y se cae).
                    val m = if (File(ruta(quien) + ".keys").isFile) abrir(quien) else
                        MotorMoneroJni.crear(ruta(quien), contrasena, red, altura!! - NodoMonero.MARGEN_INICIO,
                            "English", transporte).also { it.conectar(nodo!!) }
                    try {
                        File(dir, "$quien.semilla").writeBytes(m.semilla())
                        File(dir, "$quien.altura").writeText("${m.alturaInicio()}")
                        File(dir, "$quien.direccion").writeText(m.direccion())
                        println(">>> $quien: dirección ${m.direccion()} (inicio ${m.alturaInicio()})")
                        sincronizar(quien, m)
                    } finally { m.cerrar() }
                }
                "estado" -> for (quien in listOf("A", "B")) {
                    val m = abrir(quien)
                    try { sincronizar(quien, m); contar(quien, m) } finally { m.cerrar() }
                }
                "enviar" -> {
                    val de = System.getenv("MONERO_DE") ?: "A"
                    val para = System.getenv("MONERO_PARA") ?: "B"
                    val importe = (System.getenv("MONERO_XMR") ?: "0.1").toBigDecimal()
                        .multiply(RedMonero.ATOMICAS_POR_XMR.toBigDecimal()).longValueExact()
                    val destino = File(dir, "$para.direccion").readText().trim()
                    val m = abrir(de)
                    val envio = try {
                        sincronizar(de, m)
                        val comision = m.prepararEnvio(destino, importe, 0)
                        println(">>> $de → $para: ${xmr(importe)} con comisión ${xmr(comision)}")
                        m.confirmarEnvio(destino, importe).also {
                            println(">>> emitida: txid ${it.txid}")
                            File(dir, "ultimo-envio.txt").writeText("${it.txid}\n${it.claveTx}\n$destino\n$importe\n")
                        }
                    } finally { m.cerrar() }
                    // Lo que hace Bruno al recibir el `PAGO`/enviado: comprobar con la clave de la transacción.
                    val r = abrir(para)
                    try {
                        val c = r.comprobarPago(envio.txid, envio.claveTx, destino)
                        println(">>> $para comprueba: recibido ${xmr(c.recibido)}, en el pool ${c.enPool}, confirmaciones ${c.confirmaciones}")
                        assertEquals("el destino ve exactamente lo enviado", importe, c.recibido)
                    } finally { r.cerrar() }
                }
                "comprobar" -> {  // repetir la comprobación del último envío, más tarde
                    val (txid, clave, destino, imp) = File(dir, "ultimo-envio.txt").readLines()
                    val para = System.getenv("MONERO_PARA") ?: "B"
                    val r = abrir(para)
                    try {
                        val c = r.comprobarPago(txid, clave, destino)
                        println(">>> $para comprueba $txid: recibido ${xmr(c.recibido)}, en el pool ${c.enPool}, confirmaciones ${c.confirmaciones}")
                        assertEquals("el destino ve exactamente lo enviado", imp.toLong(), c.recibido)
                    } finally { r.cerrar() }
                }
                "restaurar" -> {
                    val quien = System.getenv("MONERO_QUIEN") ?: "A"
                    val semilla = File(dir, "$quien.semilla").readBytes()
                    val inicio = File(dir, "$quien.altura").readText().trim().toLong()
                    val otro = File(dir, "restaurado-$quien").apply { deleteRecursively(); mkdirs() }
                    val r = MotorMoneroJni.restaurar(File(otro, "monedero").absolutePath, contrasena, red,
                        semilla, inicio, transporte)
                    val o = abrir(quien)
                    try {
                        r.conectar(nodo!!)
                        sincronizar("$quien restaurado", r)
                        sincronizar(quien, o)
                        contar("$quien restaurado", r)
                        assertEquals("misma dirección", o.direccion(), r.direccion())
                        assertEquals("mismo saldo", o.saldo(), r.saldo())
                        assertEquals("mismas transacciones",
                            o.historial().map { it.txid to it.importe }.toSet(), r.historial().map { it.txid to it.importe }.toSet())
                        assertTrue("con algo dentro", r.historial().isNotEmpty())
                        println(">>> restaurado = original")
                    } finally { r.cerrar(); o.cerrar() }
                }
                else -> error("paso desconocido: $paso")
            }
        } finally {
            runCatching { tor.stop() }
        }
    }
}
