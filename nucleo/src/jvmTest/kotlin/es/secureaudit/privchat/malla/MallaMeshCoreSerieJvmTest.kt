package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.transport.Cerca
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * La malla por **MeshCore** con los dos XIAO por USB y el firmware compañero
 * (docs/diseno-meshcore.md): el tubo detecta solo la red, y dos transportes
 * de PrivChat se pasan sobres enteros por datagramas de grupo, por la malla
 * de todos y por una malla propia. No corre sola:
 *
 *     PRIVCHAT_MESHCORE_SERIE=COM6,COM7 gradlew :nucleo:jvmTest --tests '*MallaMeshCoreSerie*'
 */
class MallaMeshCoreSerieJvmTest {

    private fun extremo(peerId: String, puerto: String): Pair<TransporteMalla, RadioMalla> {
        val t = TransporteMalla(peerId)
        var cliente: RadioMalla? = null
        val tubo = TuboSerie.abrir(puerto) { cliente?.recibir(it) } ?: error("sin nodo en $puerto")
        assertEquals("el tubo de $puerto reconoce MeshCore", RadioMalla.Red.MESHCORE, tubo.detectar())
        val c = RadioMalla.para(tubo)
        assertTrue(c is ClienteMeshCore)
        cliente = c
        t.conectar(c)
        c.arrancar()
        return t to c
    }

    private fun esperarSobre(cola: LinkedBlockingQueue<ByteArray>, vararg t: TransporteMalla, segundos: Int): ByteArray? {
        val limite = System.currentTimeMillis() + segundos * 1000L
        while (System.currentTimeMillis() < limite) {
            cola.poll(1, TimeUnit.SECONDS)?.let { return it }
            t.forEach { it.mantenimiento() }
        }
        return null
    }

    @Test
    fun sobresEnterosPorMeshCoreEnLosDosSentidosYPorUnaMallaPropia() {
        val dirs = System.getenv("PRIVCHAT_MESHCORE_SERIE")
        assumeTrue("solo con PRIVCHAT_MESHCORE_SERIE", dirs != null)
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
        val (a, b) = dirs!!.split(",").map { it.trim() }
        val (ana, nodoA) = extremo("ana", a)
        val (berta, nodoB) = extremo("berta", b)
        try {
            val fin = System.currentTimeMillis() + 30_000
            while (System.currentTimeMillis() < fin && !(ana.nodoPuedeEmitir && berta.nodoPuedeEmitir)) Thread.sleep(200)
            assertTrue("los nodos MeshCore no están listos", ana.nodoPuedeEmitir && berta.nodoPuedeEmitir)
            val mcA = nodoA as ClienteMeshCore
            println(">>> nodo A: ${mcA.modelo} ${mcA.firmware}, ${mcA.frecuenciaMhz} MHz, ${mcA.anchoKhz} kHz, SF${mcA.factorDispersion}, ${mcA.maxCanales} canales; trozo de ${TramaMalla.datosPorTrozo(nodoA.cargaMaxima)} B")

            val clave = ByteArray(32) { (it * 5).toByte() }
            var canalAna = 0
            var canalBerta = 0
            ana.contactos = { listOf(TransporteMalla.Contacto("berta", "berta.onion", { Cerca.ClavesDelPar.solo(clave) }, canal = canalAna)) }
            berta.contactos = { listOf(TransporteMalla.Contacto("ana", "ana.onion", { Cerca.ClavesDelPar.solo(clave) }, canal = canalBerta)) }
            ana.encendido = true; berta.encendido = true
            val aBerta = LinkedBlockingQueue<ByteArray>()
            val aAna = LinkedBlockingQueue<ByteArray>()
            berta.listen { aBerta.add(it) }
            ana.listen { aAna.add(it) }

            // 1. La malla de todos: Ana → Berta, un sobre de texto entero.
            val sobre = ByteArray(1201) { (it * 7).toByte() }
            var t0 = System.currentTimeMillis()
            assertTrue(ana.send("berta.onion", sobre))
            assertArrayEquals("el sobre llega entero a Berta", sobre, esperarSobre(aBerta, ana, berta, segundos = 120))
            println(">>> 1 201 B Ana→Berta por la malla de todos en ${(System.currentTimeMillis() - t0) / 1000} s; aire de Ana ${ana.aire().first.toInt()} ms")
            assertNotNull(berta.oidoPorCanal("ana", 0))

            // 2. Y de vuelta.
            val respuesta = ByteArray(700) { (it * 3 + 1).toByte() }
            t0 = System.currentTimeMillis()
            assertTrue(berta.send("ana.onion", respuesta))
            assertArrayEquals("la respuesta llega entera a Ana", respuesta, esperarSobre(aAna, ana, berta, segundos = 120))
            println(">>> 700 B Berta→Ana en ${(System.currentTimeMillis() - t0) / 1000} s")

            // 3. Una malla propia en el canal 1 de los dos nodos (lo que hace «Usar esta malla»).
            val malla = MallaPropia.nueva("prueba", aparte = false)
            var puestoA = false; var puestoB = false
            nodoA.ponerCanal(1, malla.nombre, malla.clave) { puestoA = it }
            nodoB.ponerCanal(1, malla.nombre, malla.clave) { puestoB = it }
            val finCanal = System.currentTimeMillis() + 15_000
            while (System.currentTimeMillis() < finCanal && !(puestoA && puestoB)) Thread.sleep(200)
            assertTrue("canal 1 puesto en los dos nodos", puestoA && puestoB)
            canalAna = 1; canalBerta = 1
            val otro = ByteArray(900) { (it * 11).toByte() }
            t0 = System.currentTimeMillis()
            assertTrue(ana.send("berta.onion", otro))
            assertArrayEquals("el sobre llega por la malla propia", otro, esperarSobre(aBerta, ana, berta, segundos = 120))
            println(">>> 900 B por la malla propia en ${(System.currentTimeMillis() - t0) / 1000} s")
            assertNotNull("Berta oye a Ana por el canal 1", berta.oidoPorCanal("ana", 1))

            nodoA.quitarCanal(1) {}; nodoB.quitarCanal(1) {}
            Thread.sleep(2_000)
        } finally {
            ana.parar(); berta.parar()
        }
    }
}
