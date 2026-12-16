package es.secureaudit.privchat.malla

import org.junit.Assume.assumeTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Medida de la fase 0 con el cliente de verdad: ráfagas de N paquetes del
 * puerto privado de A a B por LoRa, con distinto espacio entre ellos, y
 * cuántos llegan. No corre sola:
 *
 *     PRIVCHAT_MALLA_TCP=127.0.0.1:4403,127.0.0.1:4404 PRIVCHAT_RAFAGA=150,1000,2500 gradlew :nucleo:jvmTest --tests '*MallaRafaga*'
 */
class MallaRafagaJvmTest {

    private fun cliente(hostPuerto: String): ClienteMalla {
        val (host, puerto) = hostPuerto.split(":")
        lateinit var c: ClienteMalla
        val tubo = TuboTcp.conectar(host, puerto.toInt(), { c.recibir(it) }) ?: error("sin nodo en $hostPuerto")
        c = ClienteMalla(tubo)
        c.arrancar()
        return c
    }

    @Test
    fun rafagasDeAaB() {
        val dirs = System.getenv("PRIVCHAT_MALLA_TCP")
        assumeTrue("solo con PRIVCHAT_MALLA_TCP", dirs != null)
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
        val espacios = (System.getenv("PRIVCHAT_RAFAGA") ?: "150,1000,2500").split(",").map { it.trim().toLong() }
        val (da, db) = dirs!!.split(",")
        val a = cliente(da)
        val b = cliente(db)
        try {
            val fin = System.currentTimeMillis() + 30_000
            while (System.currentTimeMillis() < fin && !(a.puedeEmitir && b.puedeEmitir)) Thread.sleep(200)
            check(a.puedeEmitir && b.puedeEmitir) { "nodos no listos" }
            println(">>> A nodo ${a.miNodo}, B nodo ${b.miNodo}, región ${a.lora?.region}, huecos en cola de A: ${a.huecosEnCola}")
            val recibidos = CopyOnWriteArrayList<Triple<Long, Int, Float>>()
            b.alTrama = { carga, _, snr, _, _, _ -> recibidos.add(Triple(System.currentTimeMillis(), carga[0].toInt() and 0xFF, snr)) }
            for (espacio in espacios) {
                recibidos.clear()
                val n = 8
                val t0 = System.currentTimeMillis()
                val ids = mutableListOf<Long>()
                for (i in 0 until n) {
                    val carga = ByteArray(Meshtastic.CARGA_MAXIMA) { 0 }.also { it[0] = (100 + i).toByte() }
                    ids += a.emitir(carga)
                    Thread.sleep(espacio)
                }
                val sinId = ids.count { it == 0L }
                Thread.sleep(45_000)
                val indices = recibidos.map { it.second - 100 }.sorted()
                println(">>> espacio $espacio ms: enviados $n (${sinId} rechazados por el tubo), B recibió ${recibidos.size}: índices $indices; huecos en cola de A al final: ${a.huecosEnCola}")
                recibidos.forEach { println("    t+${(it.first - t0) / 1000.0} s índice ${it.second - 100} snr ${it.third}") }
            }
        } finally {
            a.cerrar(); b.cerrar()
        }
    }
}
