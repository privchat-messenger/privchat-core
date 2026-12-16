package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.transport.Cerca
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Lo mismo que [MallaRealJvmTest], pero con los nodos **por USB serie
 * directo** ([TuboSerie], sin puente ni biblioteca): es el tubo del
 * escritorio y del bot (fase 3). No corre sola:
 *
 *     PRIVCHAT_MALLA_SERIE=COM4,COM5 gradlew :nucleo:jvmTest --tests '*MallaSerie*'
 *
 * Los nodos no pueden tener otro cliente a la vez (la app del teléfono por
 * Bluetooth, la herramienta de Meshtastic): un nodo atiende a uno solo.
 */
class MallaSerieJvmTest {

    private fun extremo(peerId: String, puerto: String): TransporteMalla {
        val t = TransporteMalla(peerId)
        lateinit var cliente: ClienteMalla
        val tubo = TuboSerie.abrir(puerto) { cliente.recibir(it) } ?: error("sin nodo en $puerto")
        cliente = ClienteMalla(tubo)
        t.conectar(cliente)
        cliente.arrancar()
        return t
    }

    @Test
    fun puertosSerieSeListan() {
        assumeTrue("solo con PRIVCHAT_MALLA_SERIE", System.getenv("PRIVCHAT_MALLA_SERIE") != null)
        val puertos = TuboSerie.puertos()
        println(">>> puertos serie: $puertos")
        assertTrue(puertos.isNotEmpty())
    }

    @Test
    fun unSobreCruzaPorRadioConLosNodosPorSerie() {
        val dirs = System.getenv("PRIVCHAT_MALLA_SERIE")
        assumeTrue("solo con PRIVCHAT_MALLA_SERIE", dirs != null)
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
        val (a, b) = dirs!!.split(",")
        val ana = extremo("ana", a.trim())
        val berta = extremo("berta", b.trim())
        try {
            val clave = ByteArray(32) { (it * 5).toByte() }
            ana.contactos = { listOf(TransporteMalla.Contacto("berta", "berta.onion", { Cerca.ClavesDelPar.solo(clave) })) }
            berta.contactos = { listOf(TransporteMalla.Contacto("ana", "ana.onion", { Cerca.ClavesDelPar.solo(clave) })) }
            ana.encendido = true; berta.encendido = true
            val fin = System.currentTimeMillis() + 40_000
            while (System.currentTimeMillis() < fin && !(ana.nodoPuedeEmitir && berta.nodoPuedeEmitir)) Thread.sleep(200)
            assertTrue("los nodos no están listos por serie (región puesta y radio activa)", ana.nodoPuedeEmitir && berta.nodoPuedeEmitir)
            assertNotNull(ana.nodo?.firmware)
            println(">>> región ${Meshtastic.nombreDeRegion(ana.region)}, firmware A ${ana.nodo?.firmware}, nombre ${ana.nodo?.nombreLargo}, batería ${ana.nodo?.bateria}")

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
            println(">>> sobre de 1 201 B por LoRa (serie) en ${(System.currentTimeMillis() - t0) / 1000} s; último oído por Berta: ${berta.ultimoOido}")
            assertArrayEquals(sobre, r)
        } finally {
            ana.parar(); berta.parar()
        }
    }
}
