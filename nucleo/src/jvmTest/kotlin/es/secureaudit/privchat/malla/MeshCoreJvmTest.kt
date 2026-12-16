package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.transport.Cerca
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * PrivChat sobre **MeshCore** sin radio (docs/diseno-meshcore.md): un nodo
 * compañero falso que habla el protocolo de docs.meshcore.io (órdenes,
 * respuestas, avisos y la cola de mensajes) y un aire que reparte los
 * datagramas de grupo a los nodos que tienen el mismo secreto en algún canal,
 * como hace MeshCore. Lo que se prueba con los XIAO de verdad está en
 * [MallaMeshCoreSerieJvmTest].
 */
class MeshCoreJvmTest {

    /** El aire: cada datagrama llega a los demás nodos que tengan un canal con su secreto. */
    private inner class Aire {
        val nodos = CopyOnWriteArrayList<NodoFalso>()
        var perder: (Int) -> Boolean = { false }
        private var n = 0
        fun emitir(de: NodoFalso, secreto: ByteArray, dataType: Int, datos: ByteArray) {
            if (perder(n++)) return
            for (o in nodos) if (o !== de) o.oir(secreto, dataType, datos)
        }
    }

    private val aire = Aire()

    /** Un nodo MeshCore con el firmware compañero, de mentira: contesta como el de verdad (v1.17.1). */
    private inner class NodoFalso(val maxCanales: Int = 40, val cola: Int = 16, val sinFicha: Boolean = false) : TuboMalla {
        lateinit var cliente: RadioMalla
        override val activo = true
        override val red = RadioMalla.Red.MESHCORE
        val canales = HashMap<Int, Pair<String, ByteArray>>()
        val bandeja = ArrayDeque<ByteArray>()
        val emitidos = CopyOnWriteArrayList<ByteArray>()
        var llenaUnaVez = false
        private val hilo = java.util.concurrent.Executors.newSingleThreadExecutor()

        init { aire.nodos.add(this) }

        private fun responder(f: ByteArray) { hilo.execute { cliente.recibir(f) } }

        override fun enviar(mensaje: ByteArray): Boolean {
            when (mensaje[0].toInt()) {
                1 -> { // APP_START → SELF_INFO
                    val f = ByteArray(58 + 4)
                    f[0] = 5; f[1] = 1; f[2] = 22; f[3] = 22
                    for (i in 4 until 36) f[i] = (i * 7).toByte()
                    le32(f, 48, 869_618); le32(f, 52, 62_500); f[56] = 8; f[57] = 5
                    "Nodo".encodeToByteArray().copyInto(f, 58)
                    responder(f)
                }
                22 -> { // DEVICE_QUERY → DEVICE_INFO (o nada, como el nodo de ROOT alguna vez)
                    if (sinFicha) return true
                    val f = ByteArray(82); f[0] = 13; f[1] = 13; f[2] = 175.toByte(); f[3] = maxCanales.toByte()
                    "Xiao falso".encodeToByteArray().copyInto(f, 20); "v1.17.1".encodeToByteArray().copyInto(f, 60)
                    responder(f)
                }
                6 -> responder(byteArrayOf(0))
                32 -> { // SET_CHANNEL
                    val ranura = mensaje[1].toInt() and 0xFF
                    val nombre = mensaje.copyOfRange(2, 34).decodeToString().trimEnd('\u0000')
                    val secreto = mensaje.copyOfRange(34, 50)
                    if (ranura >= maxCanales) responder(byteArrayOf(1, 2)) else {
                        if (nombre.isEmpty()) canales.remove(ranura) else canales[ranura] = nombre to secreto
                        responder(byteArrayOf(0))
                    }
                }
                31 -> { // GET_CHANNEL
                    val ranura = mensaje[1].toInt() and 0xFF
                    if (ranura >= maxCanales) responder(byteArrayOf(1, 2)) else {
                        val (nombre, secreto) = canales[ranura] ?: ("" to ByteArray(16))
                        responder(byteArrayOf(18, ranura.toByte()) + nombre.encodeToByteArray().copyOf(32) + secreto)
                    }
                }
                62 -> { // SEND_CHANNEL_DATA
                    val ranura = mensaje[1].toInt() and 0xFF
                    val tipo = (mensaje[3].toInt() and 0xFF) or ((mensaje[4].toInt() and 0xFF) shl 8)
                    val datos = mensaje.copyOfRange(5, mensaje.size)
                    val canal = canales[ranura]
                    when {
                        canal == null -> responder(byteArrayOf(1, 2))
                        datos.size > ClienteMeshCore.DATOS_CANAL_MAX -> responder(byteArrayOf(1, 6))
                        llenaUnaVez -> { llenaUnaVez = false; responder(byteArrayOf(1, 3)) }
                        else -> { emitidos.add(datos); responder(byteArrayOf(0)); aire.emitir(this, canal.second, tipo, datos) }
                    }
                }
                10 -> responder(synchronized(bandeja) { bandeja.removeFirstOrNull() } ?: byteArrayOf(10))
                else -> responder(byteArrayOf(1, 1))
            }
            return true
        }

        /** Lo que llega por el aire: si tiene el canal, va a la bandeja y avisa (`PUSH_CODE_MSG_WAITING`). */
        fun oir(secreto: ByteArray, tipo: Int, datos: ByteArray) {
            // Como MeshCore: la primera ranura cuyo secreto descifra.
            val ranura = canales.entries.filter { it.value.second.contentEquals(secreto) }.minByOrNull { it.key }?.key ?: return
            val f = byteArrayOf(27, (9 * 4).toByte(), 0, 0, ranura.toByte(), 0xFF.toByte(), tipo.toByte(), (tipo ushr 8).toByte(), datos.size.toByte()) + datos
            synchronized(bandeja) { bandeja.addLast(f) }
            responder(byteArrayOf(0x83.toByte()))
        }

        override fun cerrar() { hilo.shutdown() }
    }

    private fun le32(b: ByteArray, p: Int, v: Int) { for (i in 0 until 4) b[p + i] = (v ushr (8 * i)).toByte() }

    private val transportes = mutableListOf<TransporteMalla>()

    @After
    fun limpiar() = transportes.forEach { it.parar() }

    private fun extremo(peerId: String, nodo: NodoFalso = NodoFalso()): Triple<TransporteMalla, ClienteMeshCore, NodoFalso> {
        val c = RadioMalla.para(nodo) as ClienteMeshCore
        nodo.cliente = c
        val t = TransporteMalla(peerId).also { transportes.add(it) }
        t.esperaFaltanMs = 200
        t.conectar(c)
        c.arrancar()
        return Triple(t, c, nodo)
    }

    private fun espera(que: String, ms: Long = 10_000, cond: () -> Boolean) {
        val fin = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < fin) { if (cond()) return; Thread.sleep(20) }
        assertTrue("tiempo agotado: $que", cond())
    }

    private val clave = ByteArray(32) { (it * 3).toByte() }
    private fun contacto(peerId: String, dir: String, canal: Int = 0) = TransporteMalla.Contacto(peerId, dir, { Cerca.ClavesDelPar.solo(clave) }, canal = canal)

    @Test
    fun elClienteLeeLaFichaDelNodoYPoneElCanalDePrivChatAlFinal() {
        val (t, c, nodo) = extremo("ana")
        espera("listo") { c.listo }
        assertEquals(869.618, c.frecuenciaMhz, 1e-6)
        assertEquals(62.5, c.anchoKhz, 1e-6)
        assertEquals(8, c.factorDispersion)
        assertEquals("Xiao falso", c.modelo)
        assertEquals(100, c.limiteDeEmisionPorMil)          // 869,4–869,65: 10 %
        assertEquals(ClienteMeshCore.DATOS_CANAL_MAX, c.cargaMaxima)
        // El canal 0 de PrivChat en la ranura 32 de 40, con el secreto común.
        assertEquals(ClienteMeshCore.NOMBRE_GENERAL, nodo.canales[32]?.first)
        assertArrayEquals(ClienteMeshCore.SECRETO_GENERAL, nodo.canales[32]?.second)
        assertTrue(t.nodoPuedeEmitir)
        assertNull("no es un nodo Meshtastic", t.nodo)
        assertEquals(c, t.nodoMeshCore)
    }

    @Test
    fun unSobreDeTextoCruzaEnTrozosDe144YSeRehace() {
        val (ana, _, nodoA) = extremo("ana")
        val (berta, cb, _) = extremo("berta")
        ana.contactos = { listOf(contacto("berta", "berta.onion")) }
        berta.contactos = { listOf(contacto("ana", "ana.onion")) }
        ana.encendido = true; berta.encendido = true
        espera("listos") { ana.nodoPuedeEmitir && berta.nodoPuedeEmitir }
        val recibidos = LinkedBlockingQueue<ByteArray>()
        berta.listen { recibidos.add(it) }
        val sobre = ByteArray(1201) { (it * 7).toByte() }
        assertTrue(ana.send("berta.onion", sobre))
        assertArrayEquals(sobre, recibidos.poll(10, TimeUnit.SECONDS))
        espera("las 12 tramas") { nodoA.emitidos.size == 12 }
        nodoA.emitidos.forEach { assertTrue("trama de ${it.size} B", it.size <= ClienteMeshCore.DATOS_CANAL_MAX) }
        assertEquals("ana", berta.ultimoOido?.first)
        assertTrue(berta.oidoPorCanal("ana", 0) != null)
        assertTrue(cb.listo)
    }

    @Test
    fun conTrozosPerdidosSePidenLosQueFaltanYLlegan() {
        val (ana, _, _) = extremo("ana")
        val (berta, _, _) = extremo("berta")
        ana.contactos = { listOf(contacto("berta", "berta.onion")) }
        berta.contactos = { listOf(contacto("ana", "ana.onion")) }
        ana.encendido = true; berta.encendido = true
        espera("listos") { ana.nodoPuedeEmitir && berta.nodoPuedeEmitir }
        aire.perder = { it in setOf(0, 2, 4, 6) }   // cuatro de los doce: más de lo que cubre la paridad
        val recibidos = LinkedBlockingQueue<ByteArray>()
        berta.listen { recibidos.add(it) }
        val sobre = ByteArray(1201) { (it * 5).toByte() }
        ana.send("berta.onion", sobre)
        var r: ByteArray? = null
        val fin = System.currentTimeMillis() + 15_000
        while (r == null && System.currentTimeMillis() < fin) { r = recibidos.poll(200, TimeUnit.MILLISECONDS); berta.mantenimiento(); ana.mantenimiento() }
        assertArrayEquals(sobre, r)
    }

    @Test
    fun conLaColaDelNodoLlenaSeReintentaSinPerderNada() {
        val (ana, _, nodoA) = extremo("ana")
        val (berta, _, _) = extremo("berta")
        ana.contactos = { listOf(contacto("berta", "berta.onion")) }
        berta.contactos = { listOf(contacto("ana", "ana.onion")) }
        ana.encendido = true; berta.encendido = true
        espera("listos") { ana.nodoPuedeEmitir && berta.nodoPuedeEmitir }
        nodoA.llenaUnaVez = true
        val recibidos = LinkedBlockingQueue<ByteArray>()
        berta.listen { recibidos.add(it) }
        val sobre = ByteArray(400) { it.toByte() }
        ana.send("berta.onion", sobre)
        assertArrayEquals(sobre, recibidos.poll(10, TimeUnit.SECONDS))
    }

    @Test
    fun unaMallaPropiaVaPorSuCanalYQuienNoLaTieneNoLaOye() {
        val (ana, ca, _) = extremo("ana")
        val (berta, cb, _) = extremo("berta")
        val (carla, _, _) = extremo("carla")
        espera("listos") { ana.nodoPuedeEmitir && berta.nodoPuedeEmitir && carla.nodoPuedeEmitir }
        val malla = MallaPropia.nueva("Los dos", aparte = false)
        var a = false; var b = false
        ca.ponerCanal(1, malla.nombre, malla.clave) { a = it }
        cb.ponerCanal(1, malla.nombre, malla.clave) { b = it }
        espera("canal 1 en los dos") { a && b }
        ana.contactos = { listOf(contacto("berta", "berta.onion", canal = 1)) }
        berta.contactos = { listOf(contacto("ana", "ana.onion", canal = 1)) }
        carla.contactos = { listOf(contacto("ana", "ana.onion")) }
        ana.encendido = true; berta.encendido = true; carla.encendido = true
        val aBerta = LinkedBlockingQueue<ByteArray>()
        val aCarla = LinkedBlockingQueue<ByteArray>()
        berta.listen { aBerta.add(it) }
        carla.listen { aCarla.add(it) }
        val sobre = ByteArray(600) { (it * 13).toByte() }
        ana.send("berta.onion", sobre)
        assertArrayEquals(sobre, aBerta.poll(10, TimeUnit.SECONDS))
        assertTrue("Berta la oye por el canal 1", berta.oidoPorCanal("ana", 1) != null)
        assertNull("Carla no tiene la malla: no oye nada", aCarla.poll(500, TimeUnit.MILLISECONDS))
        // Quitar la malla deja el canal libre en el nodo.
        var quitado = false
        ca.quitarCanal(1) { quitado = it }
        espera("quitada") { quitado }
    }

    @Test
    fun losDatagramasDeOtraAplicacionSeIgnoran() {
        val (berta, _, nodoB) = extremo("berta")
        espera("listo") { berta.nodoPuedeEmitir }
        val tramas = CopyOnWriteArrayList<ByteArray>()
        berta.nodoMeshCore!!.alTrama = { carga, _, _, _, _, _ -> tramas.add(carga) }
        nodoB.oir(ClienteMeshCore.SECRETO_GENERAL, 0x0100, ByteArray(20) { 1 })   // MeshCore Open, no es nuestro
        nodoB.oir(ClienteMeshCore.SECRETO_GENERAL, ClienteMeshCore.DATA_TYPE, ByteArray(20) { 2 })
        espera("solo el nuestro") { tramas.size == 1 }
        Thread.sleep(200)
        assertEquals(1, tramas.size)
        assertEquals(2, tramas[0][0].toInt())
    }

    @Test
    fun elCableDeMeshCoreSeparaTramasEntreRegistrosDeTexto() {
        val vistas = mutableListOf<ByteArray>()
        val d = CableMeshCore.Desenvolvedor { vistas.add(it) }
        val t1 = byteArrayOf(5, 1, 2, 3)
        val t2 = ByteArray(300) { it.toByte() }
        val cable = "INFO arranque\r\n".encodeToByteArray() + des(t1) + "más texto >".encodeToByteArray() + des(t2)
        // Llega a trozos, como por el puerto serie.
        cable.toList().chunked(7).forEach { d.recibir(it.toByteArray()) }
        assertEquals(2, vistas.size)
        assertArrayEquals(t1, vistas[0])
        assertArrayEquals(t2, vistas[1])
        assertArrayEquals(byteArrayOf(0x3C, 4, 0, 9, 8, 7, 6), CableMeshCore.envolver(byteArrayOf(9, 8, 7, 6)))
    }

    private fun des(t: ByteArray) = byteArrayOf(0x3E, t.size.toByte(), (t.size ushr 8).toByte()) + t

    @Test
    fun elLimiteDeEmisionDependeDeLaFrecuencia() {
        assertEquals(100, ClienteMeshCore.limitePorFrecuencia(869.618))
        assertEquals(10, ClienteMeshCore.limitePorFrecuencia(868.1))
        assertEquals(1000, ClienteMeshCore.limitePorFrecuencia(910.525))
        assertEquals(144, TramaMalla.datosPorTrozo(ClienteMeshCore.DATOS_CANAL_MAX))
        assertEquals(TramaMalla.DATOS_MAX, TramaMalla.datosPorTrozo(Meshtastic.CARGA_MAXIMA))
    }

    /**
     * Fallo 108, lo del nodo de ROOT del 12-10: la malla de todos estaba
     * también en la ranura 1; el nodo descifraba por ella y PrivChat tiraba el
     * trozo. Ahora lo reconoce por el secreto mientras tanto, y al conectar
     * quita la copia.
     */
    @Test
    fun unaCopiaDelCanalEnOtraRanuraSeReconoceYSeQuita() {
        val nodoRoot = NodoFalso()
        nodoRoot.canales[1] = ClienteMeshCore.NOMBRE_GENERAL to ClienteMeshCore.SECRETO_GENERAL   // la copia
        val (realme, _, _) = extremo("realme")
        val (root, _, _) = extremo("root", nodoRoot)
        realme.contactos = { listOf(contacto("root", "root.onion")) }
        root.contactos = { listOf(contacto("realme", "realme.onion")) }
        realme.encendido = true; root.encendido = true
        espera("listos") { realme.nodoPuedeEmitir && root.nodoPuedeEmitir }
        val recibidos = LinkedBlockingQueue<ByteArray>()
        root.listen { recibidos.add(it) }
        val sobre = ByteArray(500) { (it * 3).toByte() }
        realme.send("root.onion", sobre)
        assertArrayEquals("llega aunque el nodo descifre por la copia", sobre, recibidos.poll(10, TimeUnit.SECONDS))
        espera("la copia de la ranura 1 se quita") { nodoRoot.canales[1] == null }
        assertArrayEquals(ClienteMeshCore.SECRETO_GENERAL, nodoRoot.canales[32]?.second)
    }

    @Test
    fun sinSaberCuantosCanalesTieneElNodoNoSeLePoneNinguno() {
        val nodo = NodoFalso(sinFicha = true)
        val (t, c, _) = extremo("ana", nodo)
        Thread.sleep(16_500)   // tres plazos de 5 s de DEVICE_QUERY
        assertTrue("no queda listo", !c.listo && !t.nodoPuedeEmitir)
        assertTrue("ni un canal puesto", nodo.canales.isEmpty())
    }
}
