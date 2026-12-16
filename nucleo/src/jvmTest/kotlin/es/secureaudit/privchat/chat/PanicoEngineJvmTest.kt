package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.TextPayload
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Contactos de panico (docs/diseno-panico-y-voz.md §3, pruebas de §11) entre
 * motores de verdad con un transporte espia:
 *
 * 1. Dos marcados y uno no: salen exactamente dos sobres de 1 201 B con el bit,
 *    antes de que vuelva `avisarPanico`.
 * 2. Transporte que bloquea: `avisarPanico(2_000)` vuelve a los 2 s y no lanza;
 *    y el motor se cierra despues sin esperar a nadie (la trituracion no espera).
 * 3. Transporte que lanza: vuelve sin excepcion.
 * 4. Sin via viva: vuelve en el acto, sin tocar el transporte.
 * 5. El receptor pinta `esPanico`, marca `panicoRecibido`, retira «rehacer
 *    sesion» y lo que tenia en cola hacia el emisor pasa a `failed`.
 * 6. El bit 0x0800 ida y vuelta por vector fijo; un bit desconocido mas alto
 *    se ignora.
 * 7. Cinco contactos: el quinto `setAvisoPanico` lanza `TopePanico`.
 */
class PanicoEngineJvmTest {

    /** Sobre TEXT: 1201 bytes (auditoria-cadena-comunicacion.md). */
    private val SOBRE_TEXT = 1201

    private class TransporteEspia(private val interior: LoopbackTransport) : Transport {
        val enviados = CopyOnWriteArrayList<ByteArray>()

        @Volatile var bloqueaMs: Long = 0
        @Volatile var lanza: Boolean = false
        @Volatile var rechaza: Boolean = false
        @Volatile var viaViva: Boolean = true
        @Volatile var consultasVia = 0

        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            if (lanza) throw IllegalStateException("transporte roto a proposito")
            if (bloqueaMs > 0) Thread.sleep(bloqueaMs)
            if (rechaza) return false
            enviados.add(data.copyOf())
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
        override fun hayViaViva(address: String): Boolean {
            consultasVia++
            return viaViva
        }
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): Pair<ChatEngine, TransporteEspia> {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val espia = TransporteEspia(LoopbackTransport("loopback://${identity.peerId}"))
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = espia,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
        return engine to espia
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-panico").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, peer: String) = m.state.value.messages(peer)
    private fun contacto(m: ChatEngine, peer: String) = m.state.value.contact(peer)!!

    /** Sesion en los dos sentidos entre [a] y [b], con el saludo confirmado. */
    private fun emparejar(a: ChatEngine, b: ChatEngine, nombre: String) {
        b.addContactFromInvitation(a.createInvitation(nombre), nombre)
        b.sendText(a.peerId, "hola $nombre")
        espera("el saludo llega") { mensajes(a, b.peerId).any { it.body == "hola $nombre" } }
        a.sendText(b.peerId, "hola a ti")
        espera("la respuesta llega") { mensajes(b, a.peerId).any { it.body == "hola a ti" } }
        espera("confirmada") { mensajes(a, b.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED } }
    }

    @Test
    fun dosMarcadosYUnoNoSalenExactamenteDosSobresConElBit() {
        val (ana, espiaAna) = motor("ana")
        val (bruno, _) = motor("bruno")
        val (carla, _) = motor("carla")
        val (dani, _) = motor("dani")
        emparejar(ana, bruno, "b")
        emparejar(ana, carla, "c")
        emparejar(ana, dani, "d")
        ana.setAvisoPanico(bruno.peerId, true)
        ana.setAvisoPanico(carla.peerId, true)
        assertTrue(contacto(ana, bruno.peerId).avisoPanico)
        assertFalse(contacto(ana, dani.peerId).avisoPanico)
        ana.setTextoPanico("  me obligan  ")
        Thread.sleep(300)
        val antes = espiaAna.enviados.size

        val resumen = ana.avisarPanico(10_000, textoFabrica = "fabrica")

        assertNotNull(resumen)
        val nuevos = espiaAna.enviados.drop(antes)
        assertEquals("dos sobres, uno por marcado, antes de volver", 2, nuevos.size)
        assertTrue(nuevos.all { it.size == SOBRE_TEXT })
        assertEquals(2, resumen!!.sobres)
        assertEquals(2, resumen.entregados)
        espera("Bruno lo recibe") { mensajes(bruno, ana.peerId).any { it.esPanico } }
        espera("Carla lo recibe") { mensajes(carla, ana.peerId).any { it.esPanico } }
        assertEquals("me obligan", mensajes(bruno, ana.peerId).first { it.esPanico }.body)
        Thread.sleep(300)
        assertFalse("Dani no recibe nada", mensajes(dani, ana.peerId).any { it.esPanico })
        // Lo propio no se pinta como panico (es un texto normal del emisor).
        assertEquals(2, mensajes(ana, bruno.peerId).count { it.outgoing && it.body == "me obligan" } + mensajes(ana, carla.peerId).count { it.outgoing && it.body == "me obligan" })
    }

    @Test
    fun conElTransporteBloqueadoVuelveAlTopeYSeCierraSinEsperar() {
        val (ana, espiaAna) = motor("ana")
        val (bruno, _) = motor("bruno")
        emparejar(ana, bruno, "b")
        ana.setAvisoPanico(bruno.peerId, true)
        espiaAna.bloqueaMs = 60_000

        val comienzo = System.nanoTime()
        val resumen = ana.avisarPanico(2_000, "fabrica")
        val ms = (System.nanoTime() - comienzo) / 1_000_000
        assertTrue("volvio a los $ms ms (tope 2 000)", ms in 1_800..2_600)
        assertNotNull(resumen)
        assertEquals(1, resumen!!.sobres)
        assertEquals(0, resumen.entregados)

        // La trituracion viene justo despues: cerrar el motor no puede esperar
        // al hilo que sigue atascado en el transporte.
        val cierre = System.nanoTime()
        ana.close()
        motores.remove(ana)
        assertTrue("close() tardo ${(System.nanoTime() - cierre) / 1_000_000} ms", (System.nanoTime() - cierre) / 1_000_000 < 3_000)
    }

    @Test
    fun conElTransporteRotoVuelveSinExcepcion() {
        val (ana, espiaAna) = motor("ana")
        val (bruno, _) = motor("bruno")
        emparejar(ana, bruno, "b")
        ana.setAvisoPanico(bruno.peerId, true)
        espiaAna.lanza = true
        val resumen = try {
            ana.avisarPanico(2_000, "fabrica")
        } catch (e: Throwable) {
            fail("avisarPanico lanzo: $e"); null
        }
        assertNotNull(resumen)
        assertEquals(0, resumen!!.entregados)
    }

    @Test
    fun sinViaVivaVuelveEnElActoSinTocarElTransporte() {
        val (ana, espiaAna) = motor("ana")
        val (bruno, _) = motor("bruno")
        emparejar(ana, bruno, "b")
        ana.setAvisoPanico(bruno.peerId, true)
        Thread.sleep(300)
        espiaAna.viaViva = false
        espiaAna.bloqueaMs = 60_000
        val antes = espiaAna.enviados.size
        val comienzo = System.nanoTime()
        val resumen = ana.avisarPanico(10_000, "fabrica")
        val ms = (System.nanoTime() - comienzo) / 1_000_000
        assertNotNull(resumen)
        assertEquals(1, resumen!!.sobres)
        assertEquals(0, resumen.entregados)
        assertTrue("sin via viva tardo $ms ms", ms < 500)
        assertTrue(espiaAna.consultasVia >= 1)
        assertEquals("no se escribio nada en el transporte", antes, espiaAna.enviados.size)
    }

    @Test
    fun sinContactosMarcadosNoHaceNada() {
        val (ana, espiaAna) = motor("ana")
        val (bruno, _) = motor("bruno")
        emparejar(ana, bruno, "b")
        Thread.sleep(300)
        val antes = espiaAna.enviados.size
        assertNull(ana.avisarPanico(10_000, "fabrica"))
        assertEquals(antes, espiaAna.enviados.size)
    }

    @Test
    fun elReceptorPintaLaTarjetaMarcaAlContactoYDaPorFallidoLoQueEsperaba() {
        val (ana, espiaAna) = motor("ana")
        val (bruno, espiaBruno) = motor("bruno")
        emparejar(ana, bruno, "b")
        assertTrue(contacto(bruno, ana.peerId).puedoRehacerSesion)
        // Bruno tiene algo en cola hacia Ana que no sale (su transporte rechaza).
        espiaBruno.rechaza = true
        bruno.sendText(ana.peerId, "¿estas ahi?")
        espera("pendiente") { mensajes(bruno, ana.peerId).any { it.body == "¿estas ahi?" && it.state == MessageState.PENDING } }
        espiaBruno.rechaza = false

        ana.setAvisoPanico(bruno.peerId, true)
        val resumen = ana.avisarPanico(10_000, "fabrica")
        assertEquals(1, resumen!!.entregados)

        espera("Bruno recibe el aviso") { mensajes(bruno, ana.peerId).any { it.esPanico } }
        val aviso = mensajes(bruno, ana.peerId).first { it.esPanico }
        assertEquals("fabrica", aviso.body)
        assertFalse(aviso.outgoing)
        val c = contacto(bruno, ana.peerId)
        assertNotNull("panicoRecibido", c.panicoRecibido)
        assertFalse("sin rehacer sesion contra una identidad borrada", c.puedoRehacerSesion)
        espera("lo que esperaba pasa a failed") {
            mensajes(bruno, ana.peerId).first { it.body == "¿estas ahi?" }.state == MessageState.FAILED
        }
        // Lo que escriba despues tampoco sale: fallido en el acto, sin abrir circuito.
        val antes = espiaBruno.enviados.size
        bruno.sendText(ana.peerId, "lo siento")
        espera("fallido en el acto") { mensajes(bruno, ana.peerId).first { it.body == "lo siento" }.state == MessageState.FAILED }
        assertEquals(antes, espiaBruno.enviados.size)
        // «Ocultar» quita la banda y vuelve a poder rehacer.
        bruno.ocultarPanicoRecibido(ana.peerId)
        assertNull(contacto(bruno, ana.peerId).panicoRecibido)
        assertTrue(contacto(bruno, ana.peerId).puedoRehacerSesion)
    }

    @Test
    fun elBitIdaYVueltaPorVectorFijoYUnBitDesconocidoSeIgnora() {
        val codificado = TextPayload.encode("hola", esPanico = true)
        val flags = ((codificado[1].toInt() and 0xFF) shl 8) or (codificado[2].toInt() and 0xFF)
        assertEquals("el bit es el 0x0800", 0x0800, flags and 0x0800)
        val d = TextPayload.decode(codificado)
        assertEquals("hola", d.texto)
        assertTrue(d.esPanico)
        assertFalse(TextPayload.decode(TextPayload.encode("hola")).esPanico)

        // Vector fijo: version 3, flags 0x0800, texto. Lo que un 2.21 recibe es
        // esto mismo y lo pinta como texto a secas; aqui se comprueba que el
        // texto sale limpio y que la version y el bit son los acordados.
        val vector = byteArrayOf(3, 0x08, 0x00) + "hola".encodeToByteArray()
        val dv = TextPayload.decode(vector)
        assertEquals("hola", dv.texto)
        assertTrue(dv.esPanico)
        assertNull(dv.respuestaA)
        // Un bit mas alto que nadie conoce todavia: se ignora en silencio.
        val desconocido = byteArrayOf(3, 0x40, 0x00) + "hola".encodeToByteArray()
        val dd = TextPayload.decode(desconocido)
        assertEquals("hola", dd.texto)
        assertFalse(dd.esPanico)
    }

    @Test
    fun elQuintoContactoDePanicoLanzaTope() {
        val (ana, _) = motor("ana")
        val otros = (1..5).map { motor("otro$it").first }
        otros.forEachIndexed { i, o -> emparejar(ana, o, "o$i") }
        for (o in otros.take(4)) ana.setAvisoPanico(o.peerId, true)
        try {
            ana.setAvisoPanico(otros[4].peerId, true)
            fail("el quinto tenia que lanzar")
        } catch (e: TopePanico) {
            // esperado
        }
        // Volver a marcar a uno ya marcado no cuenta como quinto.
        ana.setAvisoPanico(otros[0].peerId, true)
        // Desmarcar uno deja hueco.
        ana.setAvisoPanico(otros[0].peerId, false)
        ana.setAvisoPanico(otros[4].peerId, true)
        assertEquals(4, ana.state.value.contacts.count { it.avisoPanico })
    }

    @Test
    fun sinSesionNoSePuedeMarcarYElTextoSeRecortaA200() {
        val (ana, _) = motor("ana")
        val (bruno, _) = motor("bruno")
        // Solo con la invitacion (sin saludo): Bruno tiene sesion con Ana, Ana no con Bruno.
        bruno.addContactFromInvitation(ana.createInvitation("b"), "b")
        try {
            bruno.setAvisoPanico(ana.peerId, true)
        } catch (e: SinSesion) {
            fail("Bruno si tiene sesion con Ana")
        }
        ana.setTextoPanico("x".repeat(300))
        assertEquals(200, ana.textoPanico().length)
        ana.setTextoPanico("   ")
        assertEquals("", ana.textoPanico())
    }
}
