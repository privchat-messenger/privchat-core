package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.protocol.Canal
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.TransporteCanales
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * `CanalesEngineTest` (androidTest) en la JVM: publicador y lector reales
 * sobre SQLCipher por JDBC, firmas y cifrado de verdad, y los mismos bytes
 * de peticion/respuesta que irian por Tor — solo el transporte es un bus en
 * memoria. Es ademas el arnes con el que se prueba el demonio de bots, que
 * usa este mismo gestor para publicar.
 */
class CanalesEngineJvmTest {

    private class BusCanales : TransporteCanales {
        var servidor: ((String, ByteArray) -> ByteArray?)? = null
        var corromper = false

        override fun addChannelService(seed: ByteArray): String =
            "canal" + seed.take(8).joinToString("") { "%02x".format(it) } + ".onion"

        override fun removeChannelService(onion: String): Boolean = true

        override fun channelFetch(onion: String, request: ByteArray): ByteArray? {
            val respuesta = servidor?.invoke(onion, request) ?: return null
            if (corromper && respuesta.size > 100) {
                respuesta[80] = (respuesta[80].toInt() xor 0x55).toByte()
            }
            return respuesta
        }
    }

    private lateinit var raiz: File
    private lateinit var bus: BusCanales
    private lateinit var publicador: Canales
    private lateinit var lector: Canales
    private val almacenes = mutableListOf<SecureStorage>()

    private fun crearGestor(etiqueta: String, clave: ByteArray): Canales {
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        almacenes.add(storage)
        return Canales(File(raiz, "canales_$etiqueta"), storage, bus, clave)
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-canales").toFile()
        bus = BusCanales()
        publicador = crearGestor("pub", ByteArray(32) { 1 })
        lector = crearGestor("lec", ByteArray(32) { 2 })
        bus.servidor = publicador::servir
    }

    @After
    fun limpiar() {
        for (a in almacenes) runCatching { a.close() }
        raiz.deleteRecursively()
    }

    @Test
    fun cicloCompletoDeUnCanal() {
        val canalId = publicador.crearCanal("Avisos", "Canal de pruebas")
        val propio = publicador.state.value.propio(canalId)
        assertNotNull(propio)
        assertNotNull(propio!!.onion)

        publicador.publicar(canalId, "primera")
        publicador.publicar(canalId, "segunda")
        publicador.publicar(canalId, "tercera")
        assertEquals(3, publicador.state.value.propio(canalId)!!.publicaciones.size)

        val invitacion = publicador.invitacionDe(canalId)
        assertNotNull(invitacion)
        val idSuscrito = lector.suscribirse(Canal.encodeInvitacion(invitacion!!))
        assertEquals(canalId, idSuscrito)

        assertEquals(4, lector.sondear(canalId))
        var suscrito = lector.state.value.suscrito(canalId)!!
        assertEquals("Avisos", suscrito.nombre)
        assertEquals(listOf("primera", "segunda", "tercera"), suscrito.posts.map { it.texto })
        assertEquals(3, suscrito.unread)

        lector.marcarLeido(canalId)
        assertEquals(0, lector.state.value.suscrito(canalId)!!.unread)

        publicador.refresh()
        assertEquals(1, publicador.state.value.propio(canalId)!!.sondeos)

        assertEquals(0, lector.sondear(canalId))
        publicador.publicar(canalId, "cuarta")
        publicador.publicar(canalId, "quinta")
        assertEquals(2, lector.sondear(canalId))
        suscrito = lector.state.value.suscrito(canalId)!!
        assertEquals(5, suscrito.posts.size)
        assertEquals(2, suscrito.unread)

        publicador.publicar(canalId, "sexta")
        bus.corromper = true
        assertEquals(1, lector.sondear(canalId))
        bus.corromper = false
        assertEquals("sexta", lector.state.value.suscrito(canalId)!!.posts.last().texto)

        bus.servidor = null
        assertEquals(-1, lector.sondear(canalId))
        assertEquals(6, lector.state.value.suscrito(canalId)!!.posts.size)
        bus.servidor = publicador::servir

        lector.borrarSuscripcion(canalId)
        assertNull(lector.state.value.suscrito(canalId))
        publicador.borrarCanal(canalId)
        assertNull(publicador.state.value.propio(canalId))
        assertNull(publicador.servir(propio.onion!!, Canal.encodePeticion(0)))
    }

    @Test
    fun materialIlegibleDegradaSinRomper() {
        val canalId = publicador.crearCanal("Fragil", "")
        publicador.publicar(canalId, "unica")
        val onion = publicador.state.value.propio(canalId)!!.onion!!

        publicador.actualizarContentKey(ByteArray(32) { 9 })
        publicador.publicar(canalId, "no debe entrar")
        assertNull(publicador.invitacionDe(canalId))
        assertNull(publicador.servir(onion, Canal.encodePeticion(0)))

        publicador.actualizarContentKey(ByteArray(32) { 1 })
        assertEquals(listOf("unica"), publicador.state.value.propio(canalId)!!.publicaciones.map { it.texto })
        assertNotNull(publicador.servir(onion, Canal.encodePeticion(0)))
    }

    @Test
    fun mediaConPieRecorteYMedidores() {
        val canalId = publicador.crearCanal("Guia", "")
        for (i in 1..5) publicador.publicar(canalId, "texto $i")
        val foto = ByteArray(20_000) { (it % 251).toByte() }
        publicador.publicarFoto(canalId, foto, "el pie de la guia")

        val inv = publicador.invitacionDe(canalId)!!
        lector.suscribirse(Canal.encodeInvitacion(inv))
        assertEquals(7, lector.sondear(canalId))
        val ultimo = lector.state.value.suscrito(canalId)!!.posts.last()
        assertEquals("el pie de la guia", ultimo.texto)
        assertEquals(Canal.CUERPO_FOTO, ultimo.tipoMedia)
        assertTrue(foto.contentEquals(ultimo.media!!))

        publicador.refresh()
        assertTrue(publicador.state.value.propio(canalId)!!.bytesServidos > 20_000)
        assertTrue(lector.state.value.suscrito(canalId)!!.bytesRecibidos > 20_000)

        publicador.recortarHistoria(canalId, conservar = 2)
        assertEquals(2, publicador.state.value.propio(canalId)!!.publicaciones.size)
        val lector2 = crearGestor("lec2", ByteArray(32) { 3 })
        lector2.suscribirse(Canal.encodeInvitacion(inv))
        // Cabecera de la seq 0, los dos conservados y la cabecera que el
        // recorte republica (2.0: lleva las claves, y un lector nuevo tiene
        // que encontrarla en su primera respuesta).
        assertEquals(4, lector2.sondear(canalId))
        assertEquals(listOf("texto 5", "el pie de la guia"), lector2.state.value.suscrito(canalId)!!.posts.map { it.texto })

        for (i in 7..9) publicador.publicar(canalId, "s$i")
        publicador.recortarHistoria(canalId, conservar = 1)
        assertEquals(0, lector.sondear(canalId))
        assertTrue(lector.state.value.suscrito(canalId)!!.historiaRecortada)
        lector.aceptarRecorte(canalId)
        // La cabecera republicada con las claves, la foto que quedo por debajo
        // del recorte (tambien se republica) y s9.
        assertEquals(3, lector.sondear(canalId))
        assertEquals(listOf("s9"), lector.state.value.suscrito(canalId)!!.posts.map { it.texto })

        bus.servidor = null
        assertEquals(-1, lector.sondear(canalId))
        assertTrue(lector.state.value.suscrito(canalId)!!.inalcanzable)
        bus.servidor = publicador::servir
        lector.sondear(canalId)
        assertTrue(!lector.state.value.suscrito(canalId)!!.inalcanzable)
        assertTrue(lector.state.value.suscrito(canalId)!!.ultimoOk != null)
    }

    @Test
    fun epocasEntreganHistorialLargoPorTramos() {
        val canalId = publicador.crearCanal("Largo", "")
        for (i in 1..40) publicador.publicar(canalId, "post $i")
        val invitacion = publicador.invitacionDe(canalId)!!
        lector.suscribirse(Canal.encodeInvitacion(invitacion))
        var total = 0
        var vuelta = 0
        while (vuelta < 10) {
            val nuevos = lector.sondear(canalId)
            assertTrue(nuevos >= 0)
            total += nuevos
            if (nuevos == 0) break
            vuelta++
        }
        assertEquals(41, total)
        val posts = lector.state.value.suscrito(canalId)!!.posts
        assertEquals(40, posts.size)
        assertEquals("post 40", posts.last().texto)
    }
}
