package es.secureaudit.p2pmsg.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * FALLO 71 — parar Tor mientras arrancaba no volvia nunca.
 *
 * `TorTransport.start()` sostenia el cerrojo durante todo `nativeStart`, que
 * bloquea hasta que la red Tor arranca: decenas de segundos con red buena y
 * **para siempre** si la red bloquea o intercepta Tor. `stop()` pide el mismo
 * cerrojo, asi que se quedaba esperando a un arranque que podia no terminar.
 *
 * A quien le tocaba: a quien pone puentes. «Aplicar» en esa pantalla es
 * `stop()` y `start()` seguidos (`PrivChatServices.guardarPuentes`), y el
 * vigilante del servicio hace lo mismo cada veinte minutos cuando el onion
 * deja de responder (`PrivChatService`). O sea que se colgaba justo la persona
 * que esta esquivando censura, que es la que menos puede permitirselo.
 *
 * Esto no se puede probar contra la biblioteca de verdad —un arranque que no
 * termina es una red censurada, y eso no se pide a voluntad—, asi que las
 * pruebas ponen un arti de mentira por la costura [FronteraArti]: su
 * `nativeStart` se queda colgado a proposito hasta que la prueba lo suelta. No
 * hay red, no hay espera de minutos y no hay suerte de por medio.
 *
 * Cada prueba que espera algo lo hace **con plazo**: si el fallo volviera, esto
 * falla en segundos en vez de dejar la suite colgada para siempre.
 */
class TorParadaTest {

    private companion object {
        /** Una `.onion` con la forma correcta; aqui solo importa que no este vacia. */
        const val DIRECCION = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"

        /** Primer identificador que reparte el arti de mentira. */
        const val PRIMER_NODO = 100L

        /** Plazo de las esperas cortas: lo que tarda en verse que algo no vuelve. */
        const val PLAZO_CORTO_S = 5L

        /** Plazo de las esperas largas, para hilos que tienen que terminar. */
        const val PLAZO_LARGO_S = 15L
    }

    /**
     * arti de mentira. Lo unico que imita de verdad es lo que importa aqui:
     * que `nativeStart` puede no volver, y que `nativeStop` se apunta.
     */
    private class ArtiDeMentira(
        /** Si el primer `nativeStart` se cuelga hasta que la prueba lo suelte. */
        private val cuelgaElPrimero: Boolean = true,
    ) : FronteraArti {

        /** Se abre cuando el primer `nativeStart` ya esta dentro. */
        val primeroEnMarcha = CountDownLatch(1)

        /** La prueba lo abre para que el primer `nativeStart` vuelva. */
        val suelta = CountDownLatch(1)

        /** Se abre cuando un segundo `nativeStart` empieza. */
        val segundoEnMarcha = CountDownLatch(1)

        /** Los puentes con los que se llamo a cada `nativeStart`, en orden. */
        val puentesVistos: MutableList<String> = Collections.synchronizedList(mutableListOf())

        /** Los nodos que se pararon, en orden. */
        val parados: MutableList<Long> = Collections.synchronizedList(mutableListOf())

        private val arranques = AtomicInteger()
        private val siguienteNodo = AtomicLong(PRIMER_NODO)

        override fun load(): Boolean = true

        override fun nativeStart(
            stateDir: String,
            cacheDir: String,
            hsSeed: ByteArray,
            logFilter: String,
            bridges: String,
            ptBinary: String,
            callback: ArtiCallback,
        ): Long {
            puentesVistos += bridges
            if (arranques.incrementAndGet() == 1) {
                primeroEnMarcha.countDown()
                // Lo que hace una red que censura Tor: no volver.
                if (cuelgaElPrimero) {
                    assertTrue(
                        "la prueba no solto el arranque colgado",
                        suelta.await(60, TimeUnit.SECONDS),
                    )
                }
            } else {
                segundoEnMarcha.countDown()
            }
            return siguienteNodo.getAndIncrement()
        }

        override fun nativeStop(handle: Long) {
            parados += handle
        }

        override fun nativeOnionAddress(handle: Long): String? = DIRECCION

        override fun nativeBridgesInUse(handle: Long): Int = 0

        override fun nativeTorHttpPost(
            handle: Long,
            host: String,
            port: Int,
            useTls: Boolean,
            path: String,
            contentType: String,
            body: String,
        ): String? = null

        override fun nativeTorHttpGet(handle: Long, host: String, port: Int, useTls: Boolean, path: String, accept: String, userAgent: String, tope: Int, plazoMs: Int): ByteArray? = null

        override fun nativeSend(handle: Long, address: String, data: ByteArray): Boolean = false

        override fun nativeAddChannelService(handle: Long, seed: ByteArray): String? = null

        override fun nativeRemoveChannelService(handle: Long, onion: String): Boolean = false

        override fun nativeChannelFetch(
            handle: Long,
            onion: String,
            request: ByteArray,
        ): ByteArray? = null
    }

    private fun transporte(arti: FronteraArti, puentes: () -> String = { "" }): TorTransport {
        val base = Files.createTempDirectory("torparada").toFile()
        return TorTransport(
            stateDir = File(base, "tor_state"),
            cacheDir = File(base, "tor_cache"),
            onionKeyVault = File(base, "tor_hsid.bin"),
            contentKey = null,
            bridges = puentes,
        ).also { it.arti = arti }
    }

    /** Lanza algo en un hilo de fondo con nombre, como en produccion. */
    private fun enUnHilo(nombre: String, cuerpo: () -> Unit): Thread =
        Thread(cuerpo, nombre).apply { isDaemon = true; start() }

    /** Espera a que [condicion] se cumpla, con plazo, sin dormir de mas. */
    private fun esperaA(que: String, segundos: Long = PLAZO_LARGO_S, condicion: () -> Boolean) {
        val limite = System.nanoTime() + segundos * 1_000_000_000L
        while (System.nanoTime() < limite) {
            if (condicion()) return
            Thread.sleep(10)
        }
        throw AssertionError("no se cumplio en $segundos s: $que")
    }

    /**
     * EL FALLO: parar mientras arranca tiene que volver, y lo que el arranque
     * levante tarde hay que soltarlo en vez de publicarlo.
     */
    @Test
    fun `parar no espera a un arranque que no termina`() {
        val arti = ArtiDeMentira()
        val t = transporte(arti)

        val arranque = enUnHilo("arranque") { t.start() }
        assertTrue(
            "nativeStart no llego a empezar",
            arti.primeroEnMarcha.await(PLAZO_LARGO_S, TimeUnit.SECONDS),
        )

        val parada = CountDownLatch(1)
        val paroDeVerdad = AtomicReference<Boolean>(null)
        val comienzo = System.nanoTime()
        enUnHilo("parada") {
            paroDeVerdad.set(t.stop())
            parada.countDown()
        }
        // Antes del arreglo esto no volvia NUNCA.
        assertTrue(
            "parar se quedo esperando al arranque: es el fallo 71",
            parada.await(PLAZO_CORTO_S, TimeUnit.SECONDS),
        )
        val ms = (System.nanoTime() - comienzo) / 1_000_000
        assertTrue("parar tardo $ms ms con un arranque en curso", ms < PLAZO_CORTO_S * 1000)
        assertEquals(TorStatus.Stopped, t.status.value)
        // Y lo dice: con un bootstrap en vuelo NO queda parado de verdad, que es
        // lo que decide si se puede borrar el estado de arti al aplicar puentes
        // (`PrivChatServices.guardarPuentes`). Borrarlo con un arti vivo no
        // limpia nada, porque sigue escribiendo.
        assertEquals(false, paroDeVerdad.get())

        // Y cuando el arranque colgado vuelve: suelta el nodo, no lo publica.
        arti.suelta.countDown()
        arranque.join(PLAZO_LARGO_S * 1000)
        assertFalse("el hilo del arranque sigue vivo", arranque.isAlive)
        assertEquals("el nodo que llego tarde no se solto", listOf(PRIMER_NODO), arti.parados.toList())
        assertEquals("se publico una direccion que nadie queria", "", t.myAddress())
        assertEquals(TorStatus.Stopped, t.status.value)
    }

    /**
     * Un arranque que se cuelga no puede dejar el transporte inservible: la
     * bandera de «arrancando» se limpia siempre, tambien por el camino malo.
     */
    @Test
    fun `tras parar durante el arranque el transporte vuelve a arrancar`() {
        val arti = ArtiDeMentira()
        val t = transporte(arti)

        enUnHilo("arranque") { t.start() }
        assertTrue(arti.primeroEnMarcha.await(PLAZO_LARGO_S, TimeUnit.SECONDS))
        t.stop()
        arti.suelta.countDown()
        esperaA("el arranque colgado suelta su nodo") { arti.parados.isNotEmpty() }

        assertEquals(TorStatus.Online(DIRECCION), t.start())
        assertEquals("deberia haber dos arranques: el colgado y el bueno", 2, arti.puentesVistos.size)
        assertEquals(DIRECCION, t.myAddress())
    }

    /**
     * «Aplicar» en la pantalla de puentes es `stop()` + `start()`. Con un
     * arranque colgado en medio, no se puede cancelar —`nativeStart` no
     * devuelve el handle hasta que el bootstrap acaba—, pero el arranque nuevo
     * **no se pierde**: se repite en cuanto el viejo vuelve, y con los puentes
     * de ahora, no con los de antes.
     */
    @Test
    fun `aplicar puentes mientras arranca repite con los puentes de ahora`() {
        val arti = ArtiDeMentira()
        val lineas = AtomicReference("puente viejo")
        val t = transporte(arti) { lineas.get() }

        enUnHilo("arranque") { t.start() }
        assertTrue(arti.primeroEnMarcha.await(PLAZO_LARGO_S, TimeUnit.SECONDS))

        lineas.set("puente nuevo")
        val aplicado = CountDownLatch(1)
        enUnHilo("aplicar") {
            t.stop()
            t.start()
            aplicado.countDown()
        }
        assertTrue(
            "«Aplicar» se quedo colgado con un arranque en curso",
            aplicado.await(PLAZO_CORTO_S, TimeUnit.SECONDS),
        )
        assertEquals("no puede haber un segundo nativeStart todavia", 1, arti.puentesVistos.size)

        arti.suelta.countDown()
        assertTrue(
            "el arranque no se repitio al volver el colgado",
            arti.segundoEnMarcha.await(PLAZO_LARGO_S, TimeUnit.SECONDS),
        )
        esperaA("el segundo arranque publica") { t.status.value is TorStatus.Online }

        assertEquals(listOf("puente viejo", "puente nuevo"), arti.puentesVistos.toList())
        assertEquals(TorStatus.Online(DIRECCION), t.status.value)
        assertEquals("el nodo del arranque viejo no se solto", listOf(PRIMER_NODO), arti.parados.toList())
    }

    /**
     * Un `start()` duplicado **sin** parada de por medio no es «Aplicar»: el
     * arranque en curso ya sirve, asi que no se tira ni se levanta otro nodo.
     */
    @Test
    fun `un arranque duplicado no levanta un segundo nodo`() {
        val arti = ArtiDeMentira()
        val t = transporte(arti)

        enUnHilo("arranque") { t.start() }
        assertTrue(arti.primeroEnMarcha.await(PLAZO_LARGO_S, TimeUnit.SECONDS))

        // Vuelve enseguida, y dice la verdad: se esta arrancando.
        assertEquals(TorStatus.Bootstrapping, t.start())

        arti.suelta.countDown()
        esperaA("el arranque publica") { t.status.value is TorStatus.Online }
        assertEquals("solo puede haber un nativeStart", 1, arti.puentesVistos.size)
        assertTrue("no habia nada que soltar", arti.parados.isEmpty())
        assertEquals(TorStatus.Online(DIRECCION), t.status.value)
    }

    /** El camino bueno no cambia: arranca, publica, para y vuelve a arrancar. */
    @Test
    fun `arrancar y parar con la red buena sigue igual`() {
        val arti = ArtiDeMentira(cuelgaElPrimero = false)
        val t = transporte(arti)

        assertEquals(TorStatus.Online(DIRECCION), t.start())
        assertEquals(DIRECCION, t.myAddress())

        assertTrue("sin arranque en vuelo, parar es de verdad", t.stop())
        assertEquals(TorStatus.Stopped, t.status.value)
        assertEquals(listOf(PRIMER_NODO), arti.parados.toList())
        assertEquals("", t.myAddress())

        // Y otra vez, con un nodo nuevo: el ejecutor de entrantes se repuso.
        assertEquals(TorStatus.Online(DIRECCION), t.start())
        assertEquals(2, arti.puentesVistos.size)
    }
}
