package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.transport.Cerca
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Una **malla propia** (docs/diseno-meshtastic.md §21) con los dos XIAO por
 * USB: se pone en los dos nodos un canal secundario con la misma clave
 * (`set_channel`, como hace «Crear malla propia»), y un sobre entre dos
 * contactos asignados a ese canal cruza por LoRa. No corre sola:
 *
 *     PRIVCHAT_MALLA_SERIE=COM4,COM5 gradlew :nucleo:jvmTest --tests '*MallaSeriePropia*'
 */
class MallaSeriePropiaJvmTest {

    private fun extremo(peerId: String, puerto: String): Pair<TransporteMalla, ClienteMalla> {
        val t = TransporteMalla(peerId)
        lateinit var cliente: ClienteMalla
        val tubo = TuboSerie.abrir(puerto) { cliente.recibir(it) } ?: error("sin nodo en $puerto")
        cliente = ClienteMalla(tubo)
        t.conectar(cliente)
        cliente.arrancar()
        return t to cliente
    }

    @Test
    fun unSobreCruzaPorUnCanalPrivadoPuestoDesdeLaApp() {
        val dirs = System.getenv("PRIVCHAT_MALLA_SERIE")
        assumeTrue("solo con PRIVCHAT_MALLA_SERIE", dirs != null)
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
        val (a, b) = dirs!!.split(",").map { it.trim() }
        val (ana, nodoA) = extremo("ana", a)
        val (berta, nodoB) = extremo("berta", b)
        try {
            val fin = System.currentTimeMillis() + 40_000
            while (System.currentTimeMillis() < fin && !(ana.nodoPuedeEmitir && berta.nodoPuedeEmitir)) Thread.sleep(200)
            assertTrue("los nodos no están listos", ana.nodoPuedeEmitir && berta.nodoPuedeEmitir)

            // La malla propia: el canal 1 de los dos nodos con la misma clave.
            val malla = MallaPropia.nueva("prueba", aparte = false)
            val indice = 1
            var puestoA = false; var puestoB = false
            nodoA.ponerCanal(indice, malla.nombre, malla.clave) { puestoA = it }
            nodoB.ponerCanal(indice, malla.nombre, malla.clave) { puestoB = it }
            val finCanal = System.currentTimeMillis() + 90_000
            while (System.currentTimeMillis() < finCanal && !(puestoA && puestoB)) { Thread.sleep(500); nodoA.mantenimiento(); nodoB.mantenimiento() }
            assertTrue("set_channel enviado a los dos nodos", puestoA && puestoB)
            println(">>> canal $indice «${malla.nombre}» puesto en los dos nodos; se espera a que lo guarden")
            Thread.sleep(20_000)

            val clave = ByteArray(32) { (it * 5).toByte() }
            ana.contactos = { listOf(TransporteMalla.Contacto("berta", "berta.onion", { Cerca.ClavesDelPar.solo(clave) }, canal = indice)) }
            berta.contactos = { listOf(TransporteMalla.Contacto("ana", "ana.onion", { Cerca.ClavesDelPar.solo(clave) }, canal = indice)) }
            ana.encendido = true; berta.encendido = true
            val recibidos = LinkedBlockingQueue<ByteArray>()
            berta.listen { recibidos.add(it) }
            val sobre = ByteArray(1201) { (it * 7).toByte() }
            val t0 = System.currentTimeMillis()
            assertTrue(ana.send("berta.onion", sobre))
            var r: ByteArray? = null
            val limite = System.currentTimeMillis() + 420_000
            while (System.currentTimeMillis() < limite && r == null) {
                r = recibidos.poll(1, TimeUnit.SECONDS)
                berta.mantenimiento(); ana.mantenimiento()
            }
            println(">>> sobre de 1 201 B por el canal $indice en ${(System.currentTimeMillis() - t0) / 1000} s; último oído por Berta: ${berta.ultimoOido}")
            assertArrayEquals(sobre, r)
            // Se deja el nodo como estaba.
            nodoA.quitarCanal(indice) {}; nodoB.quitarCanal(indice) {}
            Thread.sleep(5_000)
        } finally {
            ana.parar(); berta.parar()
        }
    }
}
