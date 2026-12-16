package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.transport.Cerca
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Lo mismo que [TransporteMallaJvmTest], pero por **radio LoRa de verdad**:
 * dos nodos Meshtastic, cada uno al otro lado de un puente serie↔TCP (o un
 * `meshtasticd`), docs/diseno-meshtastic.md §16. No corre sola:
 *
 *     PRIVCHAT_MALLA_TCP=127.0.0.1:4403,127.0.0.1:4404 gradlew :nucleo:jvmTest --tests '*MallaReal*'
 */
class MallaRealJvmTest {

    private fun extremo(peerId: String, hostPuerto: String): TransporteMalla {
        val (host, puerto) = hostPuerto.split(":")
        val t = TransporteMalla(peerId)
        lateinit var cliente: ClienteMalla
        val tubo = TuboTcp.conectar(host, puerto.toInt(), { cliente.recibir(it) }) ?: error("sin nodo en $hostPuerto")
        cliente = ClienteMalla(tubo)
        t.conectar(cliente)
        cliente.arrancar()
        return t
    }

    @Test
    fun unSobreCruzaPorRadioEntreDosNodosDeVerdad() {
        val dirs = System.getenv("PRIVCHAT_MALLA_TCP")
        assumeTrue("solo con PRIVCHAT_MALLA_TCP", dirs != null)
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
        val (a, b) = dirs!!.split(",")
        val ana = extremo("ana", a)
        val berta = extremo("berta", b)
        try {
            val clave = ByteArray(32) { (it * 5).toByte() }
            ana.contactos = { listOf(TransporteMalla.Contacto("berta", "berta.onion", { Cerca.ClavesDelPar.solo(clave) })) }
            berta.contactos = { listOf(TransporteMalla.Contacto("ana", "ana.onion", { Cerca.ClavesDelPar.solo(clave) })) }
            ana.encendido = true; berta.encendido = true
            val fin = System.currentTimeMillis() + 30_000
            while (System.currentTimeMillis() < fin && !(ana.nodoPuedeEmitir && berta.nodoPuedeEmitir)) Thread.sleep(200)
            assertTrue("los nodos no están listos (región puesta y radio activa)", ana.nodoPuedeEmitir && berta.nodoPuedeEmitir)
            println(">>> región ${ana.region}, modem de A: ${ana.let { "ok" }}")

            val recibidos = LinkedBlockingQueue<ByteArray>()
            berta.listen { recibidos.add(it) }
            val sobre = ByteArray(1201) { (it * 7).toByte() }
            val t0 = System.currentTimeMillis()
            assertTrue(ana.send("berta.onion", sobre))
            var r: ByteArray? = null
            val limite = System.currentTimeMillis() + 420_000   // por USB serie el nodo atiende una trama cada 15–20 s
            while (System.currentTimeMillis() < limite && r == null) {
                r = recibidos.poll(1, TimeUnit.SECONDS)
                berta.mantenimiento(); ana.mantenimiento()
            }
            println(">>> sobre de 1 201 B por LoRa en ${(System.currentTimeMillis() - t0) / 1000} s; último oído por Berta: ${berta.ultimoOido}")
            assertArrayEquals(sobre, r)
            val (usado, tope) = ana.aire()
            println(">>> aire usado por A: ${usado.toInt()} ms de ${tope.toInt()}")
        } finally {
            ana.parar(); berta.parar()
        }
    }
}
