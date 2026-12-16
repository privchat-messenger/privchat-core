package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.protocol.Canal
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.TransporteCanales
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/**
 * O291 (29-11-2026), opción 1: «Actualizar» no se repite. Un sondeo a la vez por canal en [Canales.sondear], sin que
 * un sondeo que se cuelga o que lanza pueda dejar el canal sin sondear para siempre.
 *
 * Publicador y lector reales sobre SQLite, con las firmas y el cifrado de verdad; solo el transporte es un bus en
 * memoria, que aquí además cuenta las peticiones y puede **retener** una (como hace Tor durante unos segundos) o lanzar.
 */
class SondeoSinRepetirJvmTest {

    private class Bus : TransporteCanales {
        var servidor: ((String, ByteArray) -> ByteArray?)? = null
        val peticiones = AtomicInteger()
        /** La petición número [retener] (1 = la primera) se queda esperando a [soltar]; 0 = ninguna. */
        @Volatile var retener = 0
        @Volatile var lanzar = false
        val soltar = CountDownLatch(1)
        val dentro = CountDownLatch(1)

        override fun addChannelService(seed: ByteArray): String = "canal" + seed.take(8).joinToString("") { "%02x".format(it) } + ".onion"
        override fun removeChannelService(onion: String): Boolean = true
        override fun channelFetch(onion: String, request: ByteArray): ByteArray? {
            val n = peticiones.incrementAndGet()
            if (lanzar) throw IllegalStateException("el transporte ha lanzado")
            if (n == retener) {
                val entonces = servidor
                dentro.countDown()
                soltar.await()
                return entonces?.invoke(onion, request)
            }
            return servidor?.invoke(onion, request)
        }
    }

    private lateinit var raiz: File
    private lateinit var bus: Bus
    private lateinit var publicador: Canales
    private lateinit var lector: Canales
    private val almacenes = mutableListOf<SecureStorage>()
    private val hilos = mutableListOf<Thread>()

    private fun gestor(etiqueta: String, clave: ByteArray): Canales {
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        almacenes.add(storage)
        return Canales(File(raiz, "canales_$etiqueta"), storage, bus, clave)
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-sondeo").toFile()
        bus = Bus()
        publicador = gestor("pub", ByteArray(32) { 1 })
        lector = gestor("lec", ByteArray(32) { 2 })
        bus.servidor = publicador::servir
    }

    @After
    fun limpiar() {
        bus.soltar.countDown()
        for (h in hilos) h.join(10_000)
        for (a in almacenes) runCatching { a.close() }
        raiz.deleteRecursively()
    }

    /** Un canal con [publicaciones] publicaciones al que el lector está suscrito y aún no ha sondeado. */
    private fun canalSuscrito(nombre: String = "Avisos", publicaciones: Int = 2): String {
        val id = publicador.crearCanal(nombre, "de pruebas")
        repeat(publicaciones) { publicador.publicar(id, "publicación ${it + 1}") }
        lector.suscribirse(Canal.encodeInvitacion(publicador.invitacionDe(id)!!))
        return id
    }

    private fun enOtroHilo(bloque: () -> Unit): Thread = thread(start = true, isDaemon = true, block = bloque).also { hilos.add(it) }

    @Test
    fun aceptarElRecorteConUnSondeoEnMarchaNoDejaElCanalOtraVezRecortadoNiSinSondear() {
        val id = canalSuscrito(publicaciones = 5)
        assertEquals("la cabecera y las cinco", 6, lector.sondear(id))
        // Quien publica sigue y recorta su historia: al lector, que tenía la suya verificada, se le rompe la cadena.
        for (i in 6..8) publicador.publicar(id, "publicación $i")
        publicador.recortarHistoria(id, conservar = 1)
        assertEquals(0, lector.sondear(id))
        assertTrue("el canal sale como recortado, a la espera de que la persona lo acepte", lector.state.value.suscrito(id)!!.historiaRecortada)

        // El sondeo de segundo plano sale ahora, con el cursor de ANTES de aceptar, y su petición se queda en el transporte.
        bus.retener = bus.peticiones.get() + 1
        val deFondo = CopyOnWriteArrayList<Int>()
        val fondo = enOtroHilo { deFondo.add(lector.sondear(id)) }
        assertTrue("la petición de fondo sale", bus.dentro.await(10, TimeUnit.SECONDS))

        // La persona pulsa «Aceptar el recorte»: la pantalla acepta y sondea (MainActivity y PantallaCanales).
        lector.aceptarRecorte(id)
        val trasAceptar = lector.sondear(id)

        // Y entonces vuelve la petición de fondo.
        bus.soltar.countDown()
        fondo.join(10_000)

        val s = lector.state.value.suscrito(id)!!
        assertFalse("después de aceptarlo, el canal no vuelve a salir como recortado (sondeo tras aceptar: $trasAceptar; el de fondo: $deFondo)", s.historiaRecortada)
        assertEquals("y lo que quedó tras el recorte está leído, una vez", listOf("publicación 8"), s.posts.map { it.texto })
        assertTrue("el sondeo de después de aceptar sondeó de verdad: $trasAceptar", trasAceptar > 0)
        assertEquals("lo que traía el de fondo, pedido con el cursor viejo, se tira", listOf(SONDEO_EN_MARCHA), deFondo.toList())
        assertFalse("y no queda ningún turno cogido", id in lector.sondeando.value)
    }

    // ---------------- O301: sondear al abrir el canal, y repetir el sondeo de arranque ----------------

    private fun espera(que: String, ms: Long = 10_000, condicion: () -> Boolean) {
        val fin = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < fin) {
            if (condicion()) return
            Thread.sleep(20)
        }
        assertTrue("tiempo agotado esperando: $que", condicion())
    }

    @Test
    fun entrarYSalirDelCanalDiezVecesEsUnSondeoYPasadoElMinutoOtro() {
        val id = canalSuscrito()
        val reloj = AtomicLong(1_000_000)
        lector.relojSondeo = { reloj.get() }
        // La persona impaciente: entra y sale del canal diez veces seguidas.
        val entradas = (1..10).map { reloj.addAndGet(500); lector.sondearAlAbrir(id) }
        assertEquals("la primera entrada sondea (la cabecera y las dos publicaciones)", 3, entradas.first())
        assertEquals("las otras nueve no sacan nada a la red", List(9) { SONDEO_RECIENTE }, entradas.drop(1))
        assertEquals("diez entradas, UNA petición", 1, bus.peticiones.get())
        assertEquals(listOf("publicación 1", "publicación 2"), lector.state.value.suscrito(id)!!.posts.map { it.texto })

        // Quien publica saca otra. A los 59 s de aquel sondeo todavía no toca; pasado el minuto, sí, y llega.
        publicador.publicar(id, "publicación 3")
        reloj.set(1_000_500 + SONDEO_AL_ABRIR_MIN_MS - 1_000)
        assertEquals(SONDEO_RECIENTE, lector.sondearAlAbrir(id))
        assertEquals(1, bus.peticiones.get())
        reloj.addAndGet(2_000)
        assertEquals("pasado el minuto, abrir el canal trae lo nuevo", 1, lector.sondearAlAbrir(id))
        assertEquals(2, bus.peticiones.get())

        // «Actualizar» no tiene ese mínimo… y cuenta para él: abrir el canal justo después no repite.
        reloj.addAndGet(1_000)
        assertEquals(0, lector.sondear(id))
        assertEquals(3, bus.peticiones.get())
        reloj.addAndGet(1_000)
        assertEquals(SONDEO_RECIENTE, lector.sondearAlAbrir(id))
        assertEquals(3, bus.peticiones.get())
        // Un canal al que no estoy suscrito no se sondea.
        assertEquals(SONDEO_RECIENTE, lector.sondearAlAbrir("f".repeat(32)))
    }

    @Test
    fun siElUltimoSondeoNoContestoAbrirElCanalVuelveAIntentarloAntes() {
        val id = canalSuscrito()
        val reloj = AtomicLong(1_000_000)
        lector.relojSondeo = { reloj.get() }
        bus.servidor = null
        assertEquals("el canal no contesta", -1, lector.sondearAlAbrir(id))
        reloj.addAndGet(5_000)
        assertEquals("cinco segundos después no se insiste", SONDEO_RECIENTE, lector.sondearAlAbrir(id))
        assertEquals(1, bus.peticiones.get())
        // A los veinte segundos, sí (no al minuto: a quien publica no le costó nada, no le llegó).
        reloj.addAndGet(SONDEO_AL_ABRIR_TRAS_FALLO_MS)
        bus.servidor = publicador::servir
        assertEquals(3, lector.sondearAlAbrir(id))
        assertEquals(2, bus.peticiones.get())
    }

    @Test
    fun elCanalQueNoContestaAlArrancarSeReintentaSoloDosVecesYNoMas() {
        val a = canalSuscrito("Avisos")
        val b = canalSuscrito("Barrio")
        val onionB = publicador.invitacionDe(b)!!.onion
        val reloj = AtomicLong(1_000_000)
        lector.relojSondeo = { reloj.get() }
        // El onion de «Barrio» no contesta (acaba de encenderse, o Tor aún no llega a él); el de «Avisos», sí.
        var bContesta = false
        bus.servidor = { onion, peticion -> if (onion == onionB && !bContesta) null else publicador.servir(onion, peticion) }

        // El sondeo de abrir la app.
        assertEquals("lo de «Avisos»", 3, lector.sondearTodos(soloFondo = false))
        assertEquals(2, bus.peticiones.get())
        assertEquals("«Barrio» queda apuntado para reintentar; «Avisos», no", setOf(b), lector.reintentosPendientes())
        assertTrue(lector.state.value.suscrito(b)!!.inalcanzable)

        // Los ticks de 30 s de antes de los dos minutos no hacen nada (ninguno de los dos canales tiene el segundo plano).
        repeat(3) { reloj.addAndGet(30_000); lector.sondearTodos(soloFondo = true) }
        Thread.sleep(200)
        assertEquals(2, bus.peticiones.get())

        // A los dos minutos, el primer reintento, en su hilo: el tick no espera por él. Sigue sin contestar.
        reloj.set(1_000_000 + REINTENTOS_DE_ARRANQUE_MS[0] + 1_000)
        assertEquals("no avisa de nada", 0, lector.sondearTodos(soloFondo = true))
        espera("el primer reintento") { bus.peticiones.get() == 3 }
        espera("queda apuntado el segundo") { lector.reintentosPendientes() == setOf(b) }
        repeat(3) { reloj.addAndGet(30_000); lector.sondearTodos(soloFondo = true) }
        Thread.sleep(200)
        assertEquals("entre reintentos no se insiste", 3, bus.peticiones.get())

        // Cuatro minutos después, el segundo. Tampoco. Y ya no hay más: ni a los diez minutos ni a la hora.
        reloj.addAndGet(REINTENTOS_DE_ARRANQUE_MS[1])
        lector.sondearTodos(soloFondo = true)
        espera("el segundo reintento") { bus.peticiones.get() == 4 }
        espera("y no queda ninguno apuntado") { lector.reintentosPendientes().isEmpty() }
        repeat(4) { reloj.addAndGet(900_000); lector.sondearTodos(soloFondo = true) }
        Thread.sleep(300)
        assertEquals("tres intentos en total para «Barrio» (el de arranque y dos más), y uno para «Avisos»", 4, bus.peticiones.get())
        assertTrue(lector.state.value.suscrito(b)!!.posts.isEmpty())
    }

    @Test
    fun siElCanalVuelveElReintentoTraeLoSuyoYSiYaContestoAOtroNoSeReintenta() {
        val b = canalSuscrito("Barrio")
        val c = canalSuscrito("Club")
        val reloj = AtomicLong(1_000_000)
        lector.relojSondeo = { reloj.get() }
        bus.servidor = null
        assertEquals(0, lector.sondearTodos(soloFondo = false))
        assertEquals(setOf(b, c), lector.reintentosPendientes())
        bus.servidor = publicador::servir
        // «Club» lo abre la persona antes de los dos minutos: contesta, y su reintento sobra.
        reloj.addAndGet(30_000)
        assertEquals(3, lector.sondearAlAbrir(c))
        assertEquals(setOf(b), lector.reintentosPendientes())
        val antes = bus.peticiones.get()
        // «Barrio» vuelve solo, con el primer reintento.
        reloj.set(1_000_000 + REINTENTOS_DE_ARRANQUE_MS[0] + 1_000)
        lector.sondearTodos(soloFondo = true)
        espera("el reintento de «Barrio» trae sus publicaciones") { lector.state.value.suscrito(b)!!.posts.size == 2 }
        espera("y no queda nada apuntado") { lector.reintentosPendientes().isEmpty() }
        assertEquals("una petición: la de «Barrio»", antes + 1, bus.peticiones.get())
        assertFalse(lector.state.value.suscrito(b)!!.inalcanzable)
    }

    @Test
    fun siAlReintentoLeTocaConOtroSondeoEnMarchaYEseFallaElCanalNoPierdeSuReintento() {
        val b = canalSuscrito("Barrio")
        val reloj = AtomicLong(1_000_000)
        lector.relojSondeo = { reloj.get() }
        bus.servidor = null
        assertEquals(0, lector.sondearTodos(soloFondo = false))
        assertEquals(setOf(b), lector.reintentosPendientes())

        // A los dos minutos, justo cuando le toca su reintento, la persona ha pulsado «Actualizar»: ese sondeo está en
        // el transporte (el canal sigue sin contestar: tardará su minuto en fallar).
        reloj.set(1_000_000 + REINTENTOS_DE_ARRANQUE_MS[0] + 1_000)
        val antes = bus.peticiones.get()
        bus.retener = antes + 1
        val aMano = CopyOnWriteArrayList<Int>()
        enOtroHilo { aMano.add(lector.sondear(b)) }
        assertTrue("el sondeo a mano sale", bus.dentro.await(10, TimeUnit.SECONDS))
        // El tick: el reintento encuentra el turno cogido y no lanza otra petición encima.
        lector.sondearTodos(soloFondo = true)
        Thread.sleep(600)
        assertEquals("una sola petición en vuelo", antes + 1, bus.peticiones.get())
        // El sondeo a mano acaba sin respuesta.
        bus.soltar.countDown()
        espera("el de a mano falla") { aMano.toList() == listOf(-1) }
        assertEquals("el canal conserva su reintento: el que corría no era el suyo y ha fallado", setOf(b), lector.reintentosPendientes())

        // El canal vuelve. Pasados veinte segundos, el tick lo reintenta y trae lo suyo, sin que nadie pulse nada.
        bus.servidor = publicador::servir
        reloj.addAndGet(SONDEO_AL_ABRIR_TRAS_FALLO_MS + 1_000)
        lector.sondearTodos(soloFondo = true)
        espera("el reintento trae las publicaciones") { lector.state.value.suscrito(b)!!.posts.isNotEmpty() }
        espera("y ya no queda nada apuntado") { lector.reintentosPendientes().isEmpty() }
        assertEquals("tres peticiones: la de arranque, la de a mano y el reintento", antes + 2, bus.peticiones.get())
    }

    @Test
    fun siAlReintentoLeTocaConOtroSondeoEnMarchaYEseContestaNoQuedaNadaQueReintentar() {
        val b = canalSuscrito("Barrio")
        val reloj = AtomicLong(1_000_000)
        lector.relojSondeo = { reloj.get() }
        bus.servidor = null
        assertEquals(0, lector.sondearTodos(soloFondo = false))
        assertEquals(setOf(b), lector.reintentosPendientes())

        // El canal ya contesta; el sondeo a mano está en el transporte cuando al reintento le toca.
        bus.servidor = publicador::servir
        reloj.set(1_000_000 + REINTENTOS_DE_ARRANQUE_MS[0] + 1_000)
        val antes = bus.peticiones.get()
        bus.retener = antes + 1
        val aMano = CopyOnWriteArrayList<Int>()
        enOtroHilo { aMano.add(lector.sondear(b)) }
        assertTrue(bus.dentro.await(10, TimeUnit.SECONDS))
        lector.sondearTodos(soloFondo = true)
        Thread.sleep(600)
        bus.soltar.countDown()
        espera("el de a mano trae lo suyo") { aMano.toList() == listOf(3) }
        espera("contestó: no queda nada que reintentar") { lector.reintentosPendientes().isEmpty() }
        // Ni a los veinte segundos, ni a los minutos: ninguna petición más.
        repeat(4) { reloj.addAndGet(60_000); lector.sondearTodos(soloFondo = true) }
        Thread.sleep(400)
        assertEquals("una sola petición desde entonces: la de a mano", antes + 1, bus.peticiones.get())
    }

    @Test
    fun diezPulsacionesSeguidasSonUnSondeo() {
        val id = canalSuscrito()
        bus.retener = 1
        val resultados = CopyOnWriteArrayList<Int>()
        // La primera pulsación: su petición se queda en el transporte, como unos segundos por Tor.
        val primera = enOtroHilo { resultados.add(lector.sondear(id)) }
        assertTrue("la primera petición sale", bus.dentro.await(10, TimeUnit.SECONDS))
        assertTrue("y el canal consta con un sondeo en marcha: el botón se apaga", id in lector.sondeando.value)

        // Las otras nueve, mientras la primera sigue en marcha: vuelven en el acto y no lanzan nada.
        val antes = System.nanoTime()
        val otras = (1..9).map { lector.sondear(id) }
        val tardaronMs = (System.nanoTime() - antes) / 1_000_000
        assertEquals("las nueve dicen que ya hay uno en marcha", List(9) { SONDEO_EN_MARCHA }, otras)
        assertTrue("y vuelven en el acto ($tardaronMs ms)", tardaronMs < 2_000)
        assertEquals("diez pulsaciones, UNA petición", 1, bus.peticiones.get())

        bus.soltar.countDown()
        primera.join(10_000)
        assertEquals("la primera trae lo nuevo (la cabecera y las dos publicaciones)", listOf(3), resultados.toList())
        assertFalse("al acabar, el botón se enciende", id in lector.sondeando.value)
        publicador.refresh()
        assertEquals("quien publica ha servido un sondeo, no diez", 1, publicador.state.value.propio(id)!!.sondeos)

        // Y la siguiente pulsación, ya sin ninguno en marcha, sondea.
        publicador.publicar(id, "otra más")
        assertEquals(1, lector.sondear(id))
        assertEquals(2, bus.peticiones.get())
    }

    @Test
    fun elDeSegundoPlanoTambienCuentaYOtroCanalNoEspera() {
        val a = canalSuscrito("A")
        val b = canalSuscrito("B")
        lector.setSondeoFondo(a, true)
        bus.retener = 1
        // El sondeo de segundo plano (el del tick) se queda en el canal A.
        val fondo = enOtroHilo { lector.sondearTodos(soloFondo = true) }
        assertTrue(bus.dentro.await(10, TimeUnit.SECONDS))
        assertTrue("con el de segundo plano en marcha, el botón de A se apaga", a in lector.sondeando.value)
        assertEquals("y «Actualizar» en A no lanza otro", SONDEO_EN_MARCHA, lector.sondear(a))
        assertEquals(1, bus.peticiones.get())
        // El canal B no tiene nada que ver: sondea ya.
        assertFalse(b in lector.sondeando.value)
        assertEquals(3, lector.sondear(b))
        bus.soltar.countDown()
        fondo.join(10_000)
        assertTrue("al acabar no queda ninguno en marcha", lector.sondeando.value.isEmpty())
    }

    @Test
    fun siElSondeoLanzaElTurnoSeSuelta() {
        val id = canalSuscrito()
        bus.lanzar = true
        val fallo = runCatching { lector.sondear(id) }.exceptionOrNull()
        assertTrue("el fallo del transporte sale tal cual", fallo is IllegalStateException)
        assertFalse("y no deja el canal con un sondeo en marcha", id in lector.sondeando.value)
        assertEquals(0L, lector.loQueLeQuedaAlSondeoMs(id))
        bus.lanzar = false
        assertEquals("el siguiente sondea", 3, lector.sondear(id))
    }

    @Test
    fun unSondeoColgadoNoDejaElCanalSinSondearParaSiempre() {
        val id = canalSuscrito()
        val reloj = AtomicLong(1_000_000)
        lector.relojSondeo = { reloj.get() }
        bus.retener = 1
        val delColgado = CopyOnWriteArrayList<Int>()
        val colgado = enOtroHilo { delColgado.add(lector.sondear(id)) }
        assertTrue(bus.dentro.await(10, TimeUnit.SECONDS))

        // Un milisegundo antes del plazo todavía manda el que está en marcha.
        reloj.addAndGet(SONDEO_COLGADO_MS - 1)
        assertEquals(SONDEO_EN_MARCHA, lector.sondear(id))
        assertEquals("a la pantalla le queda un milisegundo para volver a encender el botón", 1L, lector.loQueLeQuedaAlSondeoMs(id))
        assertEquals(1, bus.peticiones.get())

        // Cumplido el plazo, se le da por colgado: el siguiente se queda el turno y sondea.
        reloj.addAndGet(1)
        assertEquals("la pantalla enciende el botón", 0L, lector.loQueLeQuedaAlSondeoMs(id))
        assertEquals("y el siguiente sondeo trae lo nuevo", 3, lector.sondear(id))
        assertEquals(2, bus.peticiones.get())
        assertFalse("sin dejar nada en marcha", id in lector.sondeando.value)

        // Si el colgado acaba despertando, no le quita el turno a quien lo tenga entonces.
        publicador.publicar(id, "otra más")
        val turnoDeOtro = CountDownLatch(1)
        val seguir = CountDownLatch(1)
        val servir = bus.servidor!!
        bus.servidor = { onion, peticion -> turnoDeOtro.countDown(); seguir.await(); servir(onion, peticion) }
        val tercero = enOtroHilo { lector.sondear(id) }
        assertTrue(turnoDeOtro.await(10, TimeUnit.SECONDS))
        val turno = lector.sondeando.value[id]
        bus.soltar.countDown()
        colgado.join(10_000)
        assertFalse("el colgado ha terminado", colgado.isAlive)
        assertEquals("lo que traía, con el cursor de antes, se descarta", listOf(SONDEO_EN_MARCHA), delColgado.toList())
        assertEquals("y el turno sigue siendo del que estaba sondeando", turno, lector.sondeando.value[id])
        seguir.countDown()
        tercero.join(10_000)
        assertTrue(lector.sondeando.value.isEmpty())
        assertEquals("y nada se ha guardado dos veces", 3, lector.state.value.suscrito(id)!!.posts.size)
    }
}
