package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.transport.Cerca
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import kotlin.random.Random

/**
 * Dos PrivChat con sus nodos sobre una radio falsa (docs/diseno-meshtastic.md
 * §16): el sobre de Ana llega a Berta entero; con dos trozos perdidos
 * también; con tres, Berta pide los que faltan y le llegan; un extraño con
 * otra clave no ve nada; y sin interruptor no sale nada.
 */
class TransporteMallaJvmTest {

    /** Un nodo falso: contesta a la configuración y pasa a la radio lo que se le pide emitir. */
    private inner class NodoFalso(val numero: Long, val region: Int = Meshtastic.REGION_EU_868) : TuboMalla {
        lateinit var cliente: ClienteMalla
        val emitidos = CopyOnWriteArrayList<ByteArray>()   // cargas (tramas) que ha emitido
        /** Los canales cuya clave tiene este nodo: lo que llega por otro no lo puede abrir y lo tira (§21). */
        @Volatile var canales: Set<Int> = (0..7).toSet()
        override val activo = true

        override fun enviar(mensaje: ByteArray): Boolean {
            val l = LectorProto(mensaje)
            while (l.siguiente()) when (l.campo) {
                3 -> { // want_config_id → my_info, config(lora), config_complete
                    val id = l.varint()
                    val info = EscritorProto().apply { uint32(1, numero) }.resultado()
                    entregar(EscritorProto().apply { mensaje(3, info) }.resultado())
                    val lora = EscritorProto().apply { uint32(1, 1); uint32(2, 0); uint32(7, region.toLong()); uint32(8, 3); bool(9, true) }.resultado()
                    entregar(EscritorProto().apply { mensaje(5, EscritorProto().apply { mensaje(6, lora) }.resultado()) }.resultado())
                    entregar(EscritorProto().apply { uint32(7, id) }.resultado())
                }
                1 -> { // packet
                    val p = (Meshtastic.deRadio(EscritorProto().apply { mensaje(2, l.bytes()) }.resultado()) as Meshtastic.DelNodo.Paq).paquete
                    val carga = p.datos!!.carga
                    emitidos.add(carga)
                    // Como el firmware: un aviso de cola por cada paquete atendido.
                    val cola = EscritorProto().apply { uint32(2, 15); uint32(3, 16); uint32(4, p.id) }.resultado()
                    entregar(EscritorProto().apply { mensaje(11, cola) }.resultado())
                    radio.emitir(this, carga, p.canal)
                }
                else -> l.saltar()
            }
            return true
        }

        fun entregar(fromRadio: ByteArray) = cliente.recibir(fromRadio)

        /** Lo que llega por el aire de otro nodo. */
        fun oir(de: Long, carga: ByteArray, canal: Int = 0) {
            if (canal !in canales) return
            val datos = EscritorProto().apply { uint32(1, Meshtastic.PUERTO_PRIVADO.toLong()); bytes(2, carga) }.resultado()
            // Con saltos por gastar (campo 9), como un paquete real a un salto: el nodo lo repetira.
            val paquete = EscritorProto().apply { fixed32(1, de); fixed32(2, Meshtastic.DIFUSION); uint32(3, canal.toLong()); mensaje(4, datos); fixed32(6, 1); float(8, 6.5f); uint32(9, 2) }.resultado()
            entregar(EscritorProto().apply { mensaje(2, paquete) }.resultado())
        }

        /** El nodo dice que no ha podido emitir [id] por [razon] (un `Routing` por el puerto enrutado, como el firmware). */
        fun rechazar(id: Long, razon: Int) {
            val routing = EscritorProto().apply { uint32(3, razon.toLong()) }.resultado()
            val datos = EscritorProto().apply { uint32(1, Meshtastic.PUERTO_ENRUTADO.toLong()); bytes(2, routing); fixed32(6, id) }.resultado()
            val paquete = EscritorProto().apply { fixed32(1, numero); fixed32(2, numero); mensaje(4, datos); fixed32(6, 99) }.resultado()
            entregar(EscritorProto().apply { mensaje(2, paquete) }.resultado())
        }

        override fun cerrar() {}
    }

    /** El aire: reparte a los demás nodos lo que uno emite, perdiendo lo que diga [perder]. */
    private inner class RadioFalsa {
        val nodos = mutableListOf<NodoFalso>()
        var perder: (Int) -> Boolean = { false }
        private var contador = 0
        fun emitir(de: NodoFalso, carga: ByteArray, canal: Int = 0) {
            val n = contador++
            if (perder(n)) return
            for (otro in nodos) if (otro !== de) otro.oir(de.numero, carga, canal)
        }
    }

    private val radio = RadioFalsa()
    private val transportes = mutableListOf<TransporteMalla>()

    private fun extremo(peerId: String, numero: Long, region: Int = Meshtastic.REGION_EU_868): Pair<TransporteMalla, NodoFalso> {
        val nodo = NodoFalso(numero, region)
        radio.nodos.add(nodo)
        val cliente = ClienteMalla(nodo)
        nodo.cliente = cliente
        val t = TransporteMalla(peerId).also { transportes.add(it) }
        t.esperaFaltanMs = 200
        t.conectar(cliente)
        cliente.arrancar()
        return t to nodo
    }

    @After
    fun limpiar() = transportes.forEach { it.parar() }

    private fun espera(que: String, ms: Long = 10_000, cond: () -> Boolean) {
        val fin = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < fin) { if (cond()) return; Thread.sleep(50) }
        assertTrue("tiempo agotado: $que", cond())
    }

    private fun contacto(peerId: String, direccion: String, clave: ByteArray) =
        TransporteMalla.Contacto(peerId, direccion, { Cerca.ClavesDelPar.solo(clave) })

    private val claveAnaBerta = ByteArray(32) { (it * 3).toByte() }
    private val sobre = ByteArray(1201) { (it * 7).toByte() }

    private fun casa(): Triple<TransporteMalla, TransporteMalla, Pair<NodoFalso, NodoFalso>> {
        val (ana, nodoA) = extremo("ana", 1001)
        val (berta, nodoB) = extremo("berta", 1002)
        ana.contactos = { listOf(contacto("berta", "berta.onion", claveAnaBerta)) }
        berta.contactos = { listOf(contacto("ana", "ana.onion", claveAnaBerta)) }
        ana.encendido = true; berta.encendido = true
        espera("los nodos listos") { ana.nodoPuedeEmitir && berta.nodoPuedeEmitir }
        return Triple(ana, berta, nodoA to nodoB)
    }

    @Test
    fun elSobreDeAnaLlegaEnteroABerta() {
        val (ana, berta, nodos) = casa()
        val recibidos = LinkedBlockingQueue<ByteArray>()
        berta.listen { recibidos.add(it) }
        assertTrue(ana.send("berta.onion", sobre))
        val r = recibidos.poll(10, java.util.concurrent.TimeUnit.SECONDS)
        assertArrayEquals(sobre, r)
        espera("las 8 tramas (la paridad sale después de que Berta ya lo tenga)") { nodos.first.emitidos.size == 8 }
        nodos.first.emitidos.forEach { assertTrue(it.size <= Meshtastic.CARGA_MAXIMA) }
        assertEquals("ana", berta.ultimoOido?.first)      // a quién oyó Berta por última vez
        assertEquals(1001L, berta.ultimoOido?.second)     // y desde qué nodo
    }

    @Test
    fun conDosTrozosPerdidosLlegaIgual() {
        val (ana, berta, _) = casa()
        radio.perder = { it == 1 || it == 6 }
        val recibidos = LinkedBlockingQueue<ByteArray>()
        berta.listen { recibidos.add(it) }
        ana.send("berta.onion", sobre)
        assertArrayEquals(sobre, recibidos.poll(10, java.util.concurrent.TimeUnit.SECONDS))
    }

    @Test
    fun conTresPerdidosBertaPideLosQueFaltanYLlegan() {
        val (ana, berta, nodos) = casa()
        radio.perder = { it in setOf(0, 3, 7) }
        val recibidos = LinkedBlockingQueue<ByteArray>()
        berta.listen { recibidos.add(it) }
        ana.send("berta.onion", sobre)
        espera("las 8 tramas emitidas") { nodos.first.emitidos.size == 8 }
        Thread.sleep(100)
        assertNull(recibidos.poll())
        radio.perder = { false }
        // El latido de Berta: a los 200 ms sin trozos nuevos pide los que faltan.
        espera("el FALTAN sale de Berta") { berta.mantenimiento(); nodos.second.emitidos.isNotEmpty() }
        val faltan = TramaMalla.decodificar(nodos.second.emitidos.first())!!
        assertEquals(TramaMalla.FALTAN, faltan.tipo)
        assertEquals(listOf(0, 3, 7), faltan.datos.map { it.toInt() })
        assertArrayEquals(sobre, recibidos.poll(10, java.util.concurrent.TimeUnit.SECONDS))
        // Berta lo rehízo con el primer reenviado; los otros dos salen igual (Ana no sabe cuál le bastó).
        espera("los 3 reenviados") { nodos.first.emitidos.size == 8 + 3 }
    }

    // ---- 2.21.0: la espera del FALTAN sale del aire y de los saltos (docs/diseno-purga-buzon-y-reintentos-malla.md §2) ----

    private fun aireDeSobreMs(trozos: Int, datos: Int, modem: TiempoDeAire.Modem): Double =
        trozos * TiempoDeAire.msDeTrama(TramaMalla.CABECERA + datos, modem)

    @Test
    fun laEsperaDelFaltanSaleDelAireYDeLosSaltos() {
        val (ana, _, _) = casa()
        ana.esperaFaltanMs = null   // la de verdad, no la de las pruebas
        val longFast = TiempoDeAire.modemDePreajuste(0)
        val aire8 = aireDeSobreMs(8, TramaMalla.DATOS_MAX, longFast)
        // Un sobre de 8 trozos en LongFast: ~17 s de aire; a un salto, entre 30 y 60 s; a tres, más de 60 s.
        val unSalto = ana.esperaFaltan(aire8, 0)
        val tresSaltos = ana.esperaFaltan(aire8, 3)
        assertTrue("1 salto: $unSalto ms", unSalto >= 30_000 && unSalto < 60_000)
        assertTrue("3 saltos: $tresSaltos ms", tresSaltos > 60_000)
        assertTrue("más saltos, más espera", ana.esperaFaltan(aire8, 2) > unSalto)
        // Un módem rápido se queda en el mínimo de 30 s.
        val rapido = TiempoDeAire.modemDePreajuste(6)
        assertEquals(30_000L, ana.esperaFaltan(aireDeSobreMs(8, TramaMalla.DATOS_MAX, rapido), 0))
        // MeshCore: 12 trozos de 144 B suben la espera en proporción al aire.
        val aire12 = aireDeSobreMs(12, 144, longFast)
        assertTrue("12 trozos esperan más que 8", ana.esperaFaltan(aire12, 0) > unSalto)
        // Y el mínimo configurable manda cuando el aire es poco.
        ana.esperaMinimaMs = 45_000
        assertEquals(45_000L, ana.esperaFaltan(1_000.0, 0))
    }

    @Test
    fun aTresSaltosSoloSePideUnaRondaYNuncaDosFaltanSeguidosAlMismoContacto() {
        val (ana, berta, nodos) = casa()
        assertEquals(2, ana.rondasFaltan(0))
        assertEquals(2, ana.rondasFaltan(2))
        assertEquals(1, ana.rondasFaltan(3))
        assertEquals(1, ana.rondasFaltan(5))
        // El freno: dos sobres a medias del mismo contacto no provocan dos FALTAN en menos del freno.
        // El contador de la radio es global: 0-7 son las tramas del primer sobre y 8-15 las del segundo; a los dos les faltan tres.
        radio.perder = { it in setOf(0, 3, 7, 8, 11, 15) }
        val recibidos = LinkedBlockingQueue<ByteArray>()
        berta.listen { recibidos.add(it) }
        val sobre2 = ByteArray(sobre.size) { (it * 13 + 5).toByte() }   // distinto de `sobre`, o REEMISION_MS lo dedupe
        ana.send("berta.onion", sobre)
        espera("las 8 tramas del primero") { nodos.first.emitidos.size == 8 }
        ana.send("berta.onion", sobre2)
        espera("las 8 del segundo") { nodos.first.emitidos.size == 16 }
        radio.perder = { false }
        berta.frenoFaltanMs = 60_000
        espera("sale un FALTAN") { berta.mantenimiento(); nodos.second.emitidos.isNotEmpty() }
        Thread.sleep(600)
        berta.mantenimiento(); berta.mantenimiento()
        assertEquals("el segundo FALTAN espera al freno", 1, nodos.second.emitidos.count { TramaMalla.decodificar(it)?.tipo == TramaMalla.FALTAN })
        berta.frenoFaltanMs = 0
        espera("sin freno sale el otro") { berta.mantenimiento(); nodos.second.emitidos.count { TramaMalla.decodificar(it)?.tipo == TramaMalla.FALTAN } >= 2 }
    }

    @Test
    fun unExtranoNoVeNadaYSinInterruptorNoSaleNada() {
        val (ana, berta, _) = casa()
        val (carla, _) = extremo("carla", 1003)
        carla.contactos = { listOf(contacto("ana", "ana.onion", ByteArray(32) { 9 })) }
        carla.encendido = true
        val deCarla = LinkedBlockingQueue<ByteArray>()
        carla.listen { deCarla.add(it) }
        val deBerta = LinkedBlockingQueue<ByteArray>()
        berta.listen { deBerta.add(it) }
        ana.send("berta.onion", sobre)
        assertArrayEquals(sobre, deBerta.poll(10, java.util.concurrent.TimeUnit.SECONDS))
        assertNull(deCarla.poll(300, java.util.concurrent.TimeUnit.MILLISECONDS))
        assertNull(carla.ultimoOido)
        ana.encendido = false
        assertFalse(ana.send("berta.onion", sobre))
        ana.encendido = true
        assertFalse(ana.send("desconocida.onion", sobre))
        assertFalse(ana.enviarRelleno("berta.onion", sobre))
    }

    @Test
    fun sinRegionElNodoNoEmite() {
        val (ana, _) = extremo("ana", 1001, region = Meshtastic.REGION_SIN_PONER)
        ana.contactos = { listOf(contacto("berta", "berta.onion", claveAnaBerta)) }
        ana.encendido = true
        espera("nodo listo") { ana.nodoListo }
        assertFalse(ana.nodoPuedeEmitir)
        assertFalse(ana.send("berta.onion", sobre))
    }

    /** Fallo 103: el motor reintenta el mismo sobre a los 30 y 60 s; por radio no se vuelve a emitir. */
    @Test
    fun unReintentoDelMismoSobreNoVuelveAlAire() {
        val (ana, berta, nodos) = casa()
        val recibidos = CopyOnWriteArrayList<ByteArray>()
        berta.listen { recibidos.add(it) }
        assertTrue(ana.send("berta.onion", sobre))
        espera("8 tramas") { nodos.first.emitidos.size == 8 }
        espera("Berta lo rehace") { recibidos.size == 1 }
        Thread.sleep(300)
        assertTrue("el reintento se da por enviado", ana.send("berta.onion", sobre))
        assertTrue("otro sobre distinto si sale", ana.send("berta.onion", ByteArray(1201) { (it * 11).toByte() }))
        espera("solo las 8 del sobre nuevo") { nodos.first.emitidos.size == 16 }
        Thread.sleep(500)
        assertEquals("el reintento no anadio tramas", 16, nodos.first.emitidos.size)
        espera("y a Berta le llego cada sobre una vez") { recibidos.size == 2 }
    }

    /** Fallo 103: lo que el nodo de Berta repite de Ana es aire de Berta, y el firmware lo cuenta. */
    @Test
    fun loQueElNodoRepiteDeOtrosCuentaComoAirePropio() {
        val (ana, berta, nodos) = casa()
        assertEquals(0.0, berta.aire().first, 0.1)
        ana.send("berta.onion", sobre)
        espera("8 tramas") { nodos.first.emitidos.size == 8 }
        // En la radio falsa las 8 llegan en un instante: oídas + repetidas llenan el 25 % del minuto
        // (~15 s) con las 4 primeras; las demás su nodo ya no las repetiría (fallo 103 b).
        espera("Berta las oyo") { berta.aire().first > 6_000.0 }
        val (usadoBerta, _) = berta.aire()
        assertTrue("Berta cuenta las que su nodo repite: $usadoBerta", usadoBerta in 6_000.0..18_000.0)
    }

    /** Fallo 103 b: con el canal ocupado (más del 25 % en el último minuto) el nodo no repite, y la app no lo cuenta. */
    @Test
    fun conElCanalOcupadoLoOidoNoCuentaComoAire() {
        val (_, berta, nodos) = casa()
        val carga = ByteArray(220) { it.toByte() }
        repeat(40) { nodos.second.oir(1001, carga) }   // ~84 s de aire oídos en un instante: el canal se satura
        espera("todo oído") { berta.ocupacionCanal() > 1.0 }
        val (usado, _) = berta.aire()
        // Solo se cuentan las repeticiones de mientras el canal (oído + repetido) estaba por debajo
        // del 25 % del minuto: unos 15 s en total, la mitad de ellos repetidos.
        assertTrue("contado $usado ms", usado in 6_000.0..10_000.0)
        assertTrue("y lo oído sigue contando para la ocupación", berta.ocupacionCanal() > 1.0)
    }

    /** Fallo 105: por radio solo a los contactos marcados; al oir a uno se avisa para marcarlo. */
    @Test
    fun soloSeEnviaAQuienEstaMarcadoYSeMarcaAlOirle() {
        val (ana, berta, nodos) = casa()
        val marcados = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        ana.soloCon = { it in marcados }
        ana.alContactoOido = { marcados.add(it) }
        assertFalse("sin marcar, no sale", ana.send("berta.onion", sobre))
        Thread.sleep(300)
        assertEquals(0, nodos.first.emitidos.size)
        // Berta le escribe por radio: Ana la oye y queda marcada.
        assertTrue(berta.send("ana.onion", sobre))
        espera("Ana oye a Berta") { "berta" in marcados }
        assertTrue("marcada, ya sale", ana.send("berta.onion", ByteArray(1201) { (it * 5).toByte() }))
        espera("8 tramas de Ana") { nodos.first.emitidos.size == 8 }
    }

    /** Fallo 104: lo que espera en la cola mas de un periodo (10 min) sale con el sello de cuando se emite, y el otro lo acepta. */
    @Test
    fun unTrozoQueEsperaEnLaColaSaleConElSelloDeAhora() {
        val (ana, berta, nodos) = casa()
        var t = System.currentTimeMillis()
        ana.reloj = { t }; berta.reloj = { t }
        val recibidos = LinkedBlockingQueue<ByteArray>()
        berta.listen { recibidos.add(it) }
        // El nodo de Ana frena 1,5 s: lo encolado espera; mientras, el reloj salta 25 minutos (dos periodos y medio).
        ana.frenoMs = 1_500
        nodos.first.rechazar(1, Meshtastic.ERROR_LIMITE_EMISION)
        Thread.sleep(100)
        assertTrue(ana.send("berta.onion", sobre))
        Thread.sleep(300)
        assertEquals("frenado: nada en el aire aun", 0, nodos.first.emitidos.size)
        t += 25 * 60_000L
        val r = recibidos.poll(15, java.util.concurrent.TimeUnit.SECONDS)
        assertArrayEquals("Berta rehace el sobre aunque se troceo hace 25 min", sobre, r)
    }

    /** Fallo 103: si el nodo dice «limite de emision» (error 9), no se le pasa nada hasta que pase el freno. */
    @Test
    fun conElNodoFrenadoNoSeLePasanTramasHastaQuePaseElFreno() {
        val (ana, _, nodos) = casa()
        ana.frenoMs = 1_500
        nodos.first.rechazar(1234, Meshtastic.ERROR_LIMITE_EMISION)
        Thread.sleep(100)
        ana.send("berta.onion", sobre)
        Thread.sleep(700)
        assertEquals("frenado: nada en el aire", 0, nodos.first.emitidos.size)
        espera("pasado el freno salen las 8", 5_000) { nodos.first.emitidos.size == 8 }
    }

    @Test
    fun elAireSeCuentaYNoPasaDelTope() {
        val (ana, _, nodos) = casa()
        ana.send("berta.onion", sobre)
        espera("8 tramas") { nodos.first.emitidos.size == 8 }
        val (usado, tope) = ana.aire()
        assertTrue("usado $usado", usado in 12_000.0..22_000.0)   // 8 × ~2,2 s
        assertEquals(360_000.0, tope, 0.1)                           // 10 % de la hora
    }

    /**
     * §21.5, el caso del ROOT: Ana crea una malla propia (canal 1) y Berta no
     * la ha aceptado. Lo de Ana por el canal 1 no le llega; lo de Berta llega
     * por la de todos. Pasados diez minutos sin oírla por la propia, el aviso
     * dice que escribe por la de todos; al aceptarla, «ya la usa».
     */
    @Test
    fun laMallaPropiaSinAceptarAvisaYAceptadaSeVeQueLaUsa() {
        val raiz = java.nio.file.Files.createTempDirectory("privchat-propia").toFile()
        val storage = es.secureaudit.p2pmsg.storage.SecureStorage(
            es.secureaudit.p2pmsg.storage.AlmacenJdbc.abrir(java.io.File(raiz, "ana.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        try {
            val propias = MallasPropias(storage)
            val (indice, _) = propias.crear("Los dos", aparte = false)!!
            assertEquals(1, indice)
            propias.asignar("berta", indice)
            val (ana, _) = extremo("ana", 1001)
            val (berta, nodoB) = extremo("berta", 1002)
            ana.contactos = { listOf(TransporteMalla.Contacto("berta", "berta.onion", { Cerca.ClavesDelPar.solo(claveAnaBerta) }, canal = propias.canalDe("berta"))) }
            ana.alOidoEnCanal = { p, c -> propias.anotarOido(p, c) }
            var bertaCanal = 0
            berta.contactos = { listOf(TransporteMalla.Contacto("ana", "ana.onion", { Cerca.ClavesDelPar.solo(claveAnaBerta) }, canal = bertaCanal)) }
            nodoB.canales = setOf(0)   // el nodo de Berta no tiene la clave del canal 1
            ana.encendido = true; berta.encendido = true
            espera("los nodos listos") { ana.nodoPuedeEmitir && berta.nodoPuedeEmitir }
            val recibidosB = LinkedBlockingQueue<ByteArray>()
            berta.listen { recibidosB.add(it) }

            ana.send("berta.onion", sobre)
            espera("Ana emite por el canal 1") { ana.sinRespuestaDesde("berta", 1) != null }
            val ahora = System.currentTimeMillis()
            val luego = ahora + MallasPropias.SIN_RESPUESTA_MS + 60_000L
            assertEquals(MallasPropias.Uso.SIN_NOTICIAS, propias.uso("berta", ana, ahora))
            assertEquals(MallasPropias.Uso.SIN_RESPUESTA, propias.uso("berta", ana, luego))
            Thread.sleep(500)
            assertNull("a Berta no le llega nada por el canal 1", recibidosB.poll())

            // Berta escribe por la de todos: Ana la oye por el 0, no por el 1.
            berta.send("ana.onion", ByteArray(300) { 5 })
            espera("Ana oye a Berta por el canal 0") { ana.oidoPorCanal("berta", 0) != null }
            assertEquals(MallasPropias.Uso.POR_LA_DE_TODOS, propias.uso("berta", ana, luego))
            assertFalse(propias.laUsa("berta"))

            // Berta la acepta: su nodo tiene la clave y ella escribe por el canal 1.
            nodoB.canales = setOf(0, 1); bertaCanal = 1
            berta.send("ana.onion", ByteArray(300) { 6 })
            espera("Ana oye a Berta por el canal 1") { propias.laUsa("berta") }
            assertNull(ana.sinRespuestaDesde("berta", 1))
            assertEquals(MallasPropias.Uso.LA_USA, propias.uso("berta", ana, luego))
        } finally {
            runCatching { storage.close() }
            raiz.deleteRecursively()
        }
    }

    /**
     * Fallo 106 (implementacion.md §4.111): quien crea la malla propia sigue
     * enviando por la de todos hasta oír al otro por la nueva; si no, el
     * enlace para aceptarla salía por la malla nueva, que el otro no oye.
     * Quien la acepta pasa a ella en el acto.
     */
    @Test
    fun elCreadorSigueEnLaDeTodosHastaOirAlOtroPorLaNueva() {
        val raiz = java.nio.file.Files.createTempDirectory("privchat-pendiente").toFile()
        val storage = es.secureaudit.p2pmsg.storage.SecureStorage(
            es.secureaudit.p2pmsg.storage.AlmacenJdbc.abrir(java.io.File(raiz, "s.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        try {
            val propias = MallasPropias(storage)
            val (indice, malla) = propias.crear("Nueva", aparte = false)!!
            propias.asignarAlCrear("root", indice)
            assertEquals("asignada (para la pantalla)", indice, propias.canalAsignado("root"))
            assertEquals("pero se le envía por la de todos", 0, propias.canalDe("root"))
            assertEquals(malla.nombre, propias.propiaDe("root")?.malla?.nombre)
            propias.anotarOido("root", 0)
            assertEquals("oírle por la de todos no cambia nada", 0, propias.canalDe("root"))
            propias.anotarOido("root", indice)
            assertEquals("oído por la nueva: se pasa a ella", indice, propias.canalDe("root"))
            assertTrue(propias.laUsa("root"))

            // Quien acepta un enlace va por ella desde ya.
            val otra = MallaPropia.nueva("Suya", aparte = false)
            val (i2, _) = propias.usar("realme", otra.enlace())!!
            assertEquals(i2, propias.canalDe("realme"))
        } finally {
            runCatching { storage.close() }
            raiz.deleteRecursively()
        }
    }
}
