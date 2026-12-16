package es.secureaudit.p2pmsg.transport

import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue

/**
 * La mitad JVM (Android y escritorio) de la prueba cruzada con el iPhone
 * (docs/diseno-sin-internet.md §6.3, fase 2): en el Mac, este
 * proceso y el simulador de iOS se encuentran por la baliza de la red local
 * y se pasan un sobre en cada sentido. La otra mitad es `CruceJvmIosTest`.
 * Solo corre con `PRIVCHAT_CRUCE=1`; si no, se salta.
 */
class CruceIosJvmTest {

    @Test
    fun elSimuladorDeIosYLaJvmSeEncuentranYSeHablan() {
        assumeTrue(System.getenv("PRIVCHAT_CRUCE") == "1")
        val t = TransporteCerca("aaaa-cruce")
        t.anadirMedio(MedioRedLocal(periodoBalizaMs = 500, incluirBucleLocal = true))
        val recibidos = java.util.concurrent.CopyOnWriteArrayList<ByteArray>()
        t.listen { recibidos.add(it) }
        t.activarContacto("bbbb-cruce", "dir-ios", CLAVE_CRUCE, System.currentTimeMillis() + 300_000)
        try {
            val limite = System.currentTimeMillis() + 240_000
            while (System.currentTimeMillis() < limite && recibidos.isEmpty()) Thread.sleep(200)
            assertTrue("llega el sobre del iPhone", recibidos.isNotEmpty())
            assertArrayEquals(SOBRE_IOS, recibidos.first())
            assertTrue("sale la respuesta hacia el iPhone", t.send("dir-ios", SOBRE_JVM))
            Thread.sleep(5_000)
        } finally {
            t.parar()
        }
    }

    companion object {
        val CLAVE_CRUCE = ByteArray(32) { (it * 11 + 5).toByte() }
        val SOBRE_IOS = ByteArray(1200) { (it * 3).toByte() }
        val SOBRE_JVM = ByteArray(1200) { (it * 5 + 1).toByte() }
    }
}
