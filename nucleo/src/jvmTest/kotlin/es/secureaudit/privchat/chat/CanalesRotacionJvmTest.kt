package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.protocol.Canal
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.TransporteCanales
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Rotacion de clave de canales (docs/diseno-canales-rotacion.md) con dos
 * lectores reales sobre SQLCipher, firmas y cifrado de verdad, y los mismos
 * bytes que irian por Tor.
 *
 * Lo que se demuestra aqui es lo que el diseño promete y, tan importante,
 * lo que NO promete: una etapa cierra el pasado al que llega nuevo pero no
 * echa a nadie; solo el corte echa, y echa a todos.
 */
class CanalesRotacionJvmTest {

    private class BusCanales : TransporteCanales {
        var servidor: ((String, ByteArray) -> ByteArray?)? = null

        override fun addChannelService(seed: ByteArray): String =
            "canal" + seed.take(8).joinToString("") { "%02x".format(it) } + ".onion"

        override fun removeChannelService(onion: String): Boolean = true

        override fun channelFetch(onion: String, request: ByteArray): ByteArray? =
            servidor?.invoke(onion, request)
    }

    private lateinit var raiz: File
    private lateinit var bus: BusCanales
    private lateinit var publicador: Canales
    private lateinit var antiguo: Canales
    private lateinit var nuevo: Canales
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
        raiz = Files.createTempDirectory("privchat-rotacion").toFile()
        bus = BusCanales()
        publicador = crearGestor("pub", ByteArray(32) { 1 })
        antiguo = crearGestor("ant", ByteArray(32) { 2 })
        nuevo = crearGestor("nue", ByteArray(32) { 3 })
        bus.servidor = publicador::servir
    }

    @After
    fun limpiar() {
        for (a in almacenes) runCatching { a.close() }
        raiz.deleteRecursively()
    }

    private fun invitacion(canalId: String): String =
        Canal.encodeInvitacion(publicador.invitacionDe(canalId)!!)

    private fun textos(gestor: Canales, canalId: String): List<String> =
        gestor.state.value.suscrito(canalId)!!.posts.map { it.texto }

    /** El caso central: la etapa cierra el pasado a quien llega despues. */
    @Test
    fun unaEtapaCierraElPasadoAlQueLlegaNuevo() {
        val canalId = publicador.crearCanal("Boletin", "avisos")
        publicador.publicar(canalId, "uno")
        publicador.publicar(canalId, "dos")

        // El lector de siempre entra antes de rotar y lo ve todo.
        antiguo.suscribirse(invitacion(canalId))
        antiguo.sondear(canalId)
        assertEquals(listOf("uno", "dos"), textos(antiguo, canalId))

        assertTrue(publicador.empezarEtapa(canalId))
        assertEquals(1, publicador.state.value.propio(canalId)!!.etapa)
        publicador.publicar(canalId, "tres")

        // El de siempre sigue leyendo sin hacer nada: deriva la clave solo.
        antiguo.sondear(canalId)
        assertEquals(listOf("uno", "dos", "tres"), textos(antiguo, canalId))

        // El que llega ahora ve «tres» y NO ve «uno» ni «dos».
        nuevo.suscribirse(invitacion(canalId))
        nuevo.sondear(canalId)
        assertEquals(listOf("tres"), textos(nuevo, canalId))

        // Y sigue leyendo lo que venga, como cualquiera.
        publicador.publicar(canalId, "cuatro")
        nuevo.sondear(canalId)
        antiguo.sondear(canalId)
        assertEquals(listOf("tres", "cuatro"), textos(nuevo, canalId))
        assertEquals(listOf("uno", "dos", "tres", "cuatro"), textos(antiguo, canalId))
    }

    /** El nombre firmado y la foto sobreviven a la rotacion porque el canal
     * los vuelve a publicar: sin eso, el que entra ve un canal sin nombre. */
    @Test
    fun laIdentidadDelCanalSobreviveALaEtapa() {
        val canalId = publicador.crearCanal("Boletin", "avisos del barrio")
        publicador.setFotoCanal(canalId, ByteArray(64) { 0x7A })
        publicador.publicar(canalId, "uno")
        publicador.empezarEtapa(canalId)
        publicador.publicar(canalId, "dos")

        nuevo.suscribirse(invitacion(canalId))
        nuevo.sondear(canalId)
        val s = nuevo.state.value.suscrito(canalId)!!
        assertEquals("Boletin", s.nombreOficial)
        assertEquals("avisos del barrio", s.descripcion)
        assertNotNull(s.foto)
        // La cabecera republicada no es una publicacion que leer.
        assertEquals(listOf("dos"), s.posts.map { it.texto })
    }

    /** Un corte echa a todo el mundo, y solo se vuelve con otra invitacion. */
    @Test
    fun elCorteExpulsaATodosYSeVuelveConOtraInvitacion() {
        val canalId = publicador.crearCanal("Boletin", "avisos")
        publicador.publicar(canalId, "uno")
        antiguo.suscribirse(invitacion(canalId))
        antiguo.sondear(canalId)
        assertEquals(listOf("uno"), textos(antiguo, canalId))

        assertTrue(publicador.cortarCanal(canalId))
        publicador.publicar(canalId, "dos")

        // Con la clave vieja no se lee nada nuevo, y se dice.
        assertEquals(0, antiguo.sondear(canalId))
        assertTrue(antiguo.state.value.suscrito(canalId)!!.claveCaducada)
        // Lo ya leido no se toca: es del lector.
        assertEquals(listOf("uno"), textos(antiguo, canalId))

        // Con la invitacion nueva vuelve y lee lo de despues del corte. Lo
        // que ya habia leido sigue en su sitio: volver a suscribirse
        // reinicia el cursor, no la memoria del lector.
        antiguo.suscribirse(invitacion(canalId))
        antiguo.sondear(canalId)
        val s = antiguo.state.value.suscrito(canalId)!!
        assertFalse(s.claveCaducada)
        assertEquals(listOf("uno", "dos"), s.posts.map { it.texto })
    }

    /** Lo que un corte NO deja: servir lo anterior a quien acaba de echar. */
    @Test
    fun trasUnCorteNoSeSirveLoAnterior() {
        val canalId = publicador.crearCanal("Boletin", "avisos")
        publicador.publicar(canalId, "secreto")
        val onion = publicador.state.value.propio(canalId)!!.onion!!
        val antes = Canal.decodeRespuesta(publicador.servir(onion, Canal.encodePeticion(0))!!)
        assertEquals(2, antes.registros.size)

        publicador.cortarCanal(canalId)
        val despues = Canal.decodeRespuesta(publicador.servir(onion, Canal.encodePeticion(0))!!)
        // Solo la cabecera republicada bajo la clave nueva.
        assertEquals(1, despues.registros.size)
    }

    /** La cadena solo va hacia delante, que es de donde sale la propiedad. */
    @Test
    fun laCadenaDeEtapasSoloVaHaciaDelante() {
        val k0 = ByteArray(32) { 0x11 }
        val k1 = Canal.derivarEtapa(k0)
        val k2 = Canal.derivarEtapa(k1)
        assertFalse(k0.contentEquals(k1))
        assertFalse(k1.contentEquals(k2))
        // Determinista: dos derivaciones de la misma clave dan lo mismo.
        assertTrue(Canal.derivarEtapa(k0).contentEquals(k1))
        // No hay atajo hacia atras: derivar k1 nunca devuelve k0.
        assertFalse(Canal.derivarEtapa(k1).contentEquals(k0))

        // Y un registro de la etapa 1 no abre con la clave de la etapa 0.
        val firma = es.secureaudit.p2pmsg.crypto.CryptoPrimitives.generateEd25519()
        val pq = es.secureaudit.p2pmsg.crypto.MlDsa.generar()
        val identidad = Canal.IdentidadCanal(firma.publicKeyRaw, pq.publica)
        val post = Canal.firmarPost(
            firma.jcaPrivate, pq.semilla, identidad, 1, 60, Canal.HASH_GENESIS,
            "hola".toByteArray(Charsets.UTF_8),
        )
        val cifrado = Canal.cifrarPost(k1, identidad.canalHash, post)
        try {
            Canal.abrirPost(k0, identidad.canalHash, cifrado)
            throw AssertionError("la clave de la etapa anterior no deberia abrir")
        } catch (e: Canal.CanalInvalido) {
            // Correcto.
        }
        assertEquals(1, Canal.abrirPost(k1, identidad.canalHash, cifrado).seq)
    }

    /** Desde la 2.0 la invitacion lleva siempre `desde_seq` (v3): 0 mientras
     * el canal no rote, y la primera publicacion de la etapa despues. */
    @Test
    fun invitacionLlevaDesdeSeqSiempre() {
        val canalId = publicador.crearCanal("Boletin", "avisos")
        publicador.publicar(canalId, "uno")

        val v1 = Canal.encodeInvitacionBytes(publicador.invitacionDe(canalId)!!)
        assertEquals(Canal.VERSION_INVITACION, v1[3])

        publicador.empezarEtapa(canalId)
        val inv2 = publicador.invitacionDe(canalId)!!
        val v2 = Canal.encodeInvitacionBytes(inv2)
        assertEquals(Canal.VERSION_INVITACION, v2[3])
        assertEquals(2, inv2.desdeSeq)

        // Ida y vuelta de las dos formas.
        val leidaV1 = Canal.decodeInvitacion(String(v1, Charsets.ISO_8859_1))
        assertEquals(0, leidaV1.desdeSeq)
        val leidaV2 = Canal.decodeInvitacion(Canal.encodeInvitacion(inv2))
        assertEquals(2, leidaV2.desdeSeq)
        assertTrue(leidaV2.claveLectura.contentEquals(inv2.claveLectura))
        assertEquals(inv2.onion, leidaV2.onion)
    }

    /** Regalo de la cabecera republicable: un canal ya puede renombrarse. */
    @Test
    fun renombrarUnCanalLlegaAlLector() {
        val canalId = publicador.crearCanal("Provisional", "sin descripcion")
        publicador.publicar(canalId, "uno")
        antiguo.suscribirse(invitacion(canalId))
        antiguo.sondear(canalId)
        assertEquals("Provisional", antiguo.state.value.suscrito(canalId)!!.nombreOficial)

        assertTrue(publicador.renombrarCanal(canalId, "Definitivo", "ya con descripcion"))
        antiguo.sondear(canalId)
        val s = antiguo.state.value.suscrito(canalId)!!
        assertEquals("Definitivo", s.nombreOficial)
        assertEquals("ya con descripcion", s.descripcion)
        assertEquals("Definitivo", publicador.state.value.propio(canalId)!!.nombre)
        // Y no ha ensuciado el muro con una publicacion vacia.
        assertEquals(listOf("uno"), s.posts.map { it.texto })
    }

    /** Varias etapas seguidas: el lector deriva las que hagan falta. */
    @Test
    fun variasEtapasSeguidasSeDerivanSolas() {
        val canalId = publicador.crearCanal("Boletin", "avisos")
        antiguo.suscribirse(invitacion(canalId))
        antiguo.sondear(canalId)
        repeat(5) { i ->
            publicador.empezarEtapa(canalId)
            publicador.publicar(canalId, "post$i")
        }
        antiguo.sondear(canalId)
        assertEquals(listOf("post0", "post1", "post2", "post3", "post4"), textos(antiguo, canalId))
        assertEquals(5, publicador.state.value.propio(canalId)!!.etapa)

        // Y el que entra al final solo ve el ultimo.
        nuevo.suscribirse(invitacion(canalId))
        nuevo.sondear(canalId)
        assertEquals(listOf("post4"), textos(nuevo, canalId))
    }

    /** Un canal que nadie rota se comporta exactamente como en 1.21.0. */
    @Test
    fun sinRotarNoCambiaNada() {
        val canalId = publicador.crearCanal("Boletin", "avisos")
        publicador.publicar(canalId, "uno")
        publicador.publicar(canalId, "dos")
        antiguo.suscribirse(invitacion(canalId))
        assertEquals(3, antiguo.sondear(canalId))
        assertEquals(listOf("uno", "dos"), textos(antiguo, canalId))
        assertEquals(0, antiguo.sondear(canalId))
        assertFalse(antiguo.state.value.suscrito(canalId)!!.claveCaducada)
        assertEquals(0, publicador.state.value.propio(canalId)!!.etapa)
    }
}
