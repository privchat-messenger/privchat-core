package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Buckets
import es.secureaudit.p2pmsg.protocol.Capacidades
import es.secureaudit.p2pmsg.protocol.Grupo
import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import es.secureaudit.p2pmsg.protocol.TextPayload
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * La fase 1 de las llamadas en grupo (docs/diseno-llamadas-grupo-y-directos.md
 * §8, §13 y §17): la **nota de voz de grupo** y las **capacidades**, con
 * motores reales sobre SQLite y el bus loopback.
 *
 * 1. El cable: `VOZ` en el hueco 0x08, el mapa en `LLAMADA` 16 y el bit
 *    0x8000 de `TextPayload`; lo que hace con cada uno un cliente que no los
 *    conoce.
 * 2. Los mapas se intercambian solos, una vez por contacto y sin peloteo, y
 *    nunca con quien no ha enseñado el bit.
 * 3. La nota llega a quien la oye como audio y a quien no, como un texto de
 *    aviso con el mismo id: **un miembro con la 2.31 no se rompe ni pierde
 *    nada**.
 * 4. Los topes por tamaño de grupo, el miembro sin sesion, la sesion rehecha,
 *    el permiso de escribir y el borrado.
 */
class NotaVozGrupoJvmTest {

    private lateinit var raiz: File

    private inner class Nodo(val etiqueta: String, val nombre: String = "", val antiguo: Boolean = false) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        var storage: SecureStorage = abrirAlmacen()
            private set
        var engine: ChatEngine = crear()
            private set

        private fun abrirAlmacen(): SecureStorage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )

        private fun crear(): ChatEngine = ChatEngine(
            identity = identity,
            prekeys = prekeys,
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = nombre,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also {
            it.direccionesLocalesPermitidas = true
            // «antiguo» = se porta como la 2.31: ni bit, ni mapa, ni VOZ.
            it.anunciaCapacidades = !antiguo
            it.start()
        }

        val peerId: String get() = identity.peerId
        val direccion: String get() = "loopback://$peerId"

        fun apagar() = LoopbackNetwork.unregister(direccion)

        private var escucha: Any? = null

        /** «Sin cobertura»: su direccion deja de contestar, pero el motor sigue vivo (no es un reinicio). */
        fun desconectar() {
            escucha = oyentes().remove(direccion)
        }

        fun reconectar() {
            escucha?.let { oyentes()[direccion] = it }
            escucha = null
        }

        /**
         * «Vuelve»: la misma base, motor nuevo. OJO: `close()` olvida las
         * claves de [identity] y [prekeys], que este arnes reutiliza, asi que
         * un nodo reiniciado sigue con sus sesiones (estan en la base) pero
         * **no puede abrir un handshake nuevo** («'encoding' fails hash
         * check», comprobado el 25-11-2026 con un texto 1:1 de control). Para
         * «sin cobertura un rato» esta [desconectar], que no reinicia.
         */
        fun reiniciar() {
            engine.close()
            storage = abrirAlmacen()
            engine = crear()
        }

        fun cerrar() {
            runCatching { engine.close() }
            runCatching { storage.close() }
        }
    }

    /** Los que escuchan en el bus de pruebas, por direccion (para quitar y reponer a uno sin reiniciarlo). */
    @Suppress("UNCHECKED_CAST")
    private fun oyentes(): MutableMap<String, Any> =
        LoopbackNetwork::class.java.getDeclaredField("listeners").apply { isAccessible = true }
            .get(LoopbackNetwork) as MutableMap<String, Any>

    private val nodos = mutableListOf<Nodo>()

    private fun nodo(etiqueta: String, nombre: String = "", antiguo: Boolean = false): Nodo =
        Nodo(etiqueta, nombre, antiguo).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-notavoz").toFile()
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, segundos: Long = 90, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + segundos * 1000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    /**
     * Como [espera], empujando la cola de [nodos] cada dos segundos: aqui no
     * hay servicio que de el tick, y lo que se quedo sin entregar a alguien
     * que estaba apagado solo sale cuando alguien vuelve a intentarlo.
     */
    private fun esperaEmpujando(descripcion: String, nodos: List<Nodo>, segundos: Long = 90, condicion: () -> Boolean) {
        var ultimo = 0L
        espera(descripcion, segundos) {
            val ahora = System.currentTimeMillis()
            if (ahora - ultimo >= 2000) {
                ultimo = ahora
                for (n in nodos) {
                    runCatching { n.engine.processRetryTick() }
                    // Con pocos nodos, ademas, cada uno insiste a los demas.
                    if (nodos.size <= 4) for (otro in nodos) if (otro !== n) runCatching { n.engine.retryNow(otro.peerId, todo = true) }
                }
            }
            condicion()
        }
    }

    private fun mensajes(n: Nodo, chat: String) = n.engine.state.value.messages(chat)

    private fun presentar(a: Nodo, b: Nodo) {
        b.engine.addContactFromInvitation(a.engine.createInvitation(b.etiqueta), a.etiqueta)
        b.engine.sendText(a.peerId, "hola ${a.etiqueta}")
        espera("saludo a ${a.etiqueta}") { mensajes(a, b.peerId).any { it.body == "hola ${a.etiqueta}" } }
        a.engine.sendText(b.peerId, "hola de vuelta")
        espera("respuesta de ${a.etiqueta}") { mensajes(b, a.peerId).any { it.body == "hola de vuelta" } }
    }

    /** Un grupo activo con [admin] y [otros], todos en lista; sin esperar a que los otros se presenten entre si. */
    private fun grupoCon(admin: Nodo, otros: List<Nodo>): String {
        for (o in otros) presentar(admin, o)
        espera("el admin conoce a todos") { admin.engine.state.value.contacts.size == otros.size }
        val gid = admin.engine.createGroup("Grupo", otros.map { it.peerId })
        for (o in otros) {
            espera("${o.etiqueta} ve la invitacion") { o.engine.state.value.grupo(gid)?.pendienteAceptar == true }
            o.engine.acceptGroupInvitation(gid)
        }
        espera("todos activos", 120) { admin.engine.state.value.grupo(gid)?.miembrosActivos == otros.size + 1 }
        espera("y todos en lista", 120) {
            otros.all { it.engine.state.value.grupo(gid)?.let { g -> g.enLista && g.miembrosActivos == otros.size + 1 } == true }
        }
        return gid
    }

    private fun conSesion(a: Nodo, b: Nodo, gid: String): Boolean =
        a.engine.state.value.grupo(gid)?.miembros?.firstOrNull { it.peerId == b.peerId }?.tieneSesion == true

    /** Tres nuevos, todos con sesion entre si y con los mapas de capacidades cruzados. */
    private fun grupoDeTres(brunoAntiguo: Boolean = false): Cuatro {
        val admin = nodo("admin", "Admin")
        val ana = nodo("ana", "Ana")
        val bruno = nodo("bruno", "Bruno", antiguo = brunoAntiguo)
        val gid = grupoCon(admin, listOf(ana, bruno))
        espera("Ana y Bruno con sesion entre si", 120) { conSesion(ana, bruno, gid) && conSesion(bruno, ana, gid) }
        // Ana y Bruno solo se conocen por el grupo: se enseñan el bit al
        // escribir en el, y con eso se cruzan los mapas.
        ana.engine.sendGroupText(gid, "hola, soy Ana")
        bruno.engine.sendGroupText(gid, "hola, soy Bruno")
        espera("los saludos llegan") {
            listOf(admin, ana, bruno).all { n -> mensajes(n, gid).count { it.body.startsWith("hola, soy") } == 2 }
        }
        return Cuatro(admin, ana, bruno, gid)
    }

    private data class Cuatro(val admin: Nodo, val ana: Nodo, val bruno: Nodo, val gid: String)

    /** Un «Ogg» de mentira: el motor no toca audio, solo lo lleva. */
    private fun audio(bytes: Int, semilla: Int = 7): ByteArray =
        "OggS".toByteArray() + ByteArray(bytes - 4) { ((it * 31 + semilla) and 0xFF).toByte() }

    private val aviso get() = TextosMotor.reserva(TextosMotor.Clave.AVISO_NOTA_VOZ_GRUPO, emptyList())

    // ---------------- 1. El cable ----------------

    @Test
    fun elCableDeLaNotaDeVozYLoQueHaceQuienNoLoConoce() {
        val gid = "ab".repeat(16)
        val id = "cd".repeat(16)
        val sonido = audio(12_000)
        val marco = Grupo.encode(Grupo.Subtipo.VOZ, gid, Grupo.encodeVoz(id, 7_500, sonido))
        // gversion | 0x08 | group_id | id | duracion | marcas | audio
        assertEquals(0x08, marco[1].toInt())
        assertEquals(2 + 16 + 16 + 4 + 1 + sonido.size, marco.size)
        val frame = Grupo.decode(marco)
        assertEquals(Grupo.Subtipo.VOZ, frame.subtipo)
        val v = Grupo.decodeVoz(frame.cuerpo)!!
        assertEquals(id, v.grupoMsgId)
        assertEquals(7_500, v.duracionMs)
        assertEquals(0, v.marcas)
        assertArrayEquals(sonido, v.audio)

        // Un bit de marcas que hoy no existe se ignora, no rompe.
        assertEquals(0x80, Grupo.decodeVoz(Grupo.encodeVoz(id, 1_000, sonido, marcas = 0x80))!!.marcas)
        // Lo que no cuadra da null: se confirma y se ignora.
        assertNull(Grupo.decodeVoz(ByteArray(Grupo.VOZ_CABECERA_BYTES)))
        assertNull(Grupo.decodeVoz(ByteArray(40) { 0xFF.toByte() }))
        val demasiado = Grupo.encodeVoz(id, 1_000, sonido).also { it[16] = 0x7F }
        assertNull("una duracion imposible no se acepta", Grupo.decodeVoz(demasiado))

        // Los topes del §8.1: dos minutos hasta 16 miembros, ocho segundos despues.
        assertEquals(120_000, Grupo.vozTopeMs(2))
        assertEquals(120_000, Grupo.vozTopeMs(16))
        assertEquals(8_000, Grupo.vozTopeMs(17))
        assertEquals(8_000, Grupo.vozTopeMs(200))
        // El audio mas largo que cabe en UN sobre de cada cuanto.
        assertEquals(Buckets.TEXT_LARGE - 26 - 18 - 21, Grupo.vozAudioMaximo("TEXT_LARGE"))
        assertEquals(Buckets.ATTACHMENT_SMALL - 26 - 18 - 21, Grupo.vozAudioMaximo("ATTACHMENT_SMALL"))
        // Opus a 12 kbit/s son 1 500 B/s: ocho segundos caben en 16 KB y dos minutos en 256 KB.
        assertTrue(8 * 1_500 * 1.2 < Grupo.vozAudioMaximo("TEXT_LARGE"))
        assertTrue(120 * 1_500 * 1.2 < Grupo.vozAudioMaximo("ATTACHMENT_SMALL"))
    }

    @Test
    fun elMapaDeCapacidadesVaEnLlamada16YUnClienteAnteriorLoTira() {
        val idLlamada = ByteArray(16) { it.toByte() }
        val bytes = LlamadaPayload.encodeCapacidades(idLlamada, Capacidades.PROPIAS)
        assertEquals(2 + 16 + 8, bytes.size)
        assertEquals(16, bytes[1].toInt())
        assertEquals(Capacidades.PROPIAS, LlamadaPayload.decodeCapacidades(bytes))
        // Un mapa con bits que hoy no existen se lee igual.
        val futuro = Capacidades.PROPIAS or (1L shl 40) or Long.MIN_VALUE
        assertEquals(futuro, LlamadaPayload.decodeCapacidades(LlamadaPayload.encodeCapacidades(idLlamada, futuro)))
        // El `decode` de siempre —el de la 2.31— le da null: confirma y tira.
        assertNull(LlamadaPayload.decode(bytes))
        // Y un mensaje de llamada de verdad no es un mapa.
        assertNull(LlamadaPayload.decodeCapacidades(LlamadaPayload.encode(LlamadaPayload.Timbre(idLlamada))))
        assertNull(LlamadaPayload.decodeCapacidades(LlamadaPayload.encode(LlamadaPayload.Aviso(idLlamada, true, 5L))))
        assertNull(LlamadaPayload.decodeCapacidades(bytes + 0))

        // Se anuncian la nota de voz de grupo y, desde la fase 2, las salas.
        assertTrue(Capacidades.tiene(Capacidades.PROPIAS, Capacidades.NOTA_VOZ_GRUPO))
        assertTrue(Capacidades.tiene(Capacidades.PROPIAS, Capacidades.SALAS))
        assertFalse("sin mapa, antiguo", Capacidades.tiene(null, Capacidades.NOTA_VOZ_GRUPO))
    }

    @Test
    fun elBit8000ViajaEnCualquierTextoYNoCambiaNadaMas() {
        val con = TextPayload.encode("hola")
        val sin = TextPayload.encode("hola", anunciaCapacidades = false)
        assertEquals(con.size, sin.size)
        // flags(2) tras la version: solo cambia el bit alto.
        assertEquals(0x80, (con[1].toInt() xor sin[1].toInt()) and 0xFF)
        assertEquals(con[2], sin[2])
        assertTrue(TextPayload.decode(con).anunciaCapacidades)
        assertFalse(TextPayload.decode(sin).anunciaCapacidades)
        assertEquals("hola", TextPayload.decode(con).texto)
        // Tambien en una reaccion y con cita.
        val cita = "ef".repeat(16)
        assertTrue(TextPayload.decode(TextPayload.encode("👍", cita, esReaccion = true)).anunciaCapacidades)
    }

    // ---------------- 2. Las capacidades se cruzan solas ----------------

    @Test
    fun losMapasSeCruzanUnaVezPorContactoYNuncaConUnClienteAnterior() {
        val ana = nodo("ana", "Ana")
        val bruno = nodo("bruno", "Bruno")
        val viejo = nodo("viejo", "Viejo", antiguo = true)
        presentar(ana, bruno)
        espera("Ana y Bruno conocen el mapa del otro") {
            ana.engine.oyeNotaVozGrupo(bruno.peerId) && bruno.engine.oyeNotaVozGrupo(ana.peerId)
        }
        assertEquals(Capacidades.PROPIAS, ana.engine.capacidadesDe(bruno.peerId))
        assertEquals(Capacidades.PROPIAS, ana.storage.capacidadesEnviadas(bruno.peerId))
        assertEquals(Capacidades.PROPIAS, bruno.storage.capacidadesEnviadas(ana.peerId))

        // Mas textos no mandan mas mapas: la cola de avisos se queda vacia.
        repeat(3) { ana.engine.sendText(bruno.peerId, "otro $it") }
        espera("llegan") { mensajes(bruno, ana.peerId).count { it.body.startsWith("otro") } == 3 }
        espera("nada pendiente de Ana a Bruno") { ana.storage.salientesEnCola(bruno.peerId).isEmpty() }
        espera("ni de Bruno a Ana") { bruno.storage.salientesEnCola(ana.peerId).isEmpty() }

        // Con la 2.31: no enseña el bit, asi que no se le manda nada; y el
        // no manda nada aunque Ana lo enseñe.
        presentar(ana, viejo)
        Thread.sleep(1500)
        assertNull("al antiguo no se le manda el mapa", ana.storage.capacidadesEnviadas(viejo.peerId))
        assertNull("y de el no llega ninguno", ana.engine.capacidadesDe(viejo.peerId))
        assertFalse(ana.engine.oyeNotaVozGrupo(viejo.peerId))
        assertNull(viejo.storage.capacidadesEnviadas(ana.peerId))
        assertNull(viejo.engine.capacidadesDe(ana.peerId))
        // La conversacion con el sigue como siempre.
        viejo.engine.sendText(ana.peerId, "sigo aqui")
        espera("el antiguo escribe") { mensajes(ana, viejo.peerId).any { it.body == "sigo aqui" } }

        // El antiguo actualiza: enseña el bit, y los mapas se cruzan.
        viejo.engine.anunciaCapacidades = true
        viejo.engine.sendText(ana.peerId, "ya he actualizado")
        espera("tras actualizar se cruzan") {
            ana.engine.oyeNotaVozGrupo(viejo.peerId) && viejo.engine.oyeNotaVozGrupo(ana.peerId)
        }
    }

    // ---------------- 3. La nota, y el miembro con la 2.31 ----------------

    @Test
    fun laNotaLlegaATodosComoAudioConSuEntregaYEnElCuantoMinimo() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        espera("el admin sabe que los dos la oyen") {
            admin.engine.oyeNotaVozGrupo(ana.peerId) && admin.engine.oyeNotaVozGrupo(bruno.peerId)
        }
        val sonido = audio(11_800)
        // Dos copias de 16 KB: 33 KB, muy por debajo del megabyte que pide aviso.
        val coste = admin.engine.costeNotaVozGrupo(gid, sonido.size)
        assertEquals(2, coste.personas)
        assertEquals(2L * 16_561, coste.bytes)
        assertFalse(coste.hayQueAvisar)
        assertEquals(120_000, admin.engine.topeNotaVozGrupoMs(gid))

        val antes = admin.storage.group(gid)!!.bytesEnviados
        val id = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-20261125-101500.opus", sonido, 7_800)
        assertEquals("cada copia ocupa un sobre de 16 KB", 2L * 16_561, admin.storage.group(gid)!!.bytesEnviados - antes)

        for (n in listOf(ana, bruno)) {
            espera("${n.etiqueta} recibe la nota") { mensajes(n, gid).any { it.id == id } }
            val m = mensajes(n, gid).first { it.id == id }
            assertNotNull("es un adjunto de audio", m.attachment)
            assertTrue(m.attachment!!.name.startsWith("nota-voz-") && m.attachment!!.name.endsWith(".opus"))
            assertEquals(admin.peerId, m.remitente)
            assertFalse(m.outgoing)
            assertArrayEquals("el audio llega byte a byte", sonido, n.engine.readAttachment(id))
            assertEquals(7_800, n.storage.duracionVoz(id))
            assertEquals(sonido.size.toLong(), m.attachment!!.sizeBytes)
        }
        // El emisor ve su nota como adjunto propio, con «entregado a 2 de 2».
        espera("el admin la ve entregada a los dos") { mensajes(admin, gid).first { it.id == id }.entrega == (2 to 2) }
        val propia = mensajes(admin, gid).first { it.id == id }
        assertTrue(propia.outgoing)
        assertEquals("nota-voz-20261125-101500.opus", propia.attachment!!.name)
        assertArrayEquals(sonido, admin.engine.readAttachment(id))
        espera("y confirmada") { mensajes(admin, gid).first { it.id == id }.state == MessageState.ACKED }

        // Una nota corta cabe en el cuanto de 1 KB: el minimo que la contenga.
        val antes2 = admin.storage.group(gid)!!.bytesEnviados
        val corta = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-20261125-101600.opus", audio(700), 600)
        assertEquals(2L * (1024 + 177), admin.storage.group(gid)!!.bytesEnviados - antes2)
        espera("la corta llega") { mensajes(ana, gid).any { it.id == corta } && mensajes(bruno, gid).any { it.id == corta } }

        // Se puede reaccionar a ella como a un texto.
        ana.engine.reaccionarEnGrupo(gid, id, "👍")
        espera("la reaccion de Ana se ve en la nota del admin") {
            mensajes(admin, gid).first { it.id == id }.reacciones.any { it.emoji == "👍" }
        }
    }

    @Test
    fun unMiembroConLa231RecibeElTextoDeAvisoYNoSeRompe() {
        val (admin, ana, bruno, gid) = grupoDeTres(brunoAntiguo = true)
        espera("el admin sabe que Ana la oye") { admin.engine.oyeNotaVozGrupo(ana.peerId) }
        assertFalse("Bruno, con la 2.31, no ha dicho nada", admin.engine.oyeNotaVozGrupo(bruno.peerId))
        assertNull(admin.storage.capacidadesEnviadas(bruno.peerId))

        val sonido = audio(11_800)
        // Una copia de 16 KB (Ana) y una de 1 KB (el aviso de Bruno).
        assertEquals(16_561L + 1_201L, admin.engine.costeNotaVozGrupo(gid, sonido.size).bytes)
        val id = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-20261125-101500.opus", sonido, 7_800)

        espera("Ana la oye") { mensajes(ana, gid).any { it.id == id && it.attachment != null } }
        assertArrayEquals(sonido, ana.engine.readAttachment(id))

        // Bruno: un texto normal, con el mismo id, de su autor de verdad.
        espera("Bruno recibe el aviso") { mensajes(bruno, gid).any { it.id == id } }
        val enBruno = mensajes(bruno, gid).first { it.id == id }
        assertNull("para el no es un adjunto", enBruno.attachment)
        assertEquals(aviso, enBruno.body)
        assertEquals(admin.peerId, enBruno.remitente)
        assertFalse("y no hay ningun fichero suyo", File(raiz, "att_bruno/$id").exists())

        // El emisor cuenta las dos copias como entregadas.
        espera("entregada a los dos") { mensajes(admin, gid).first { it.id == id }.entrega == (2 to 2) }

        // Bruno no se rompe: sigue escribiendo y recibiendo, y puede reaccionar al aviso.
        bruno.engine.sendGroupText(gid, "no la oigo, pero aqui sigo")
        espera("lo de Bruno llega a los dos") {
            mensajes(admin, gid).any { it.body == "no la oigo, pero aqui sigo" } &&
                mensajes(ana, gid).any { it.body == "no la oigo, pero aqui sigo" }
        }
        bruno.engine.reaccionarEnGrupo(gid, id, "👍")
        espera("su reaccion cae en la nota del admin") {
            mensajes(admin, gid).first { it.id == id }.reacciones.any { it.emoji == "👍" }
        }
        admin.engine.sendGroupText(gid, "vale")
        espera("y sigue recibiendo") { mensajes(bruno, gid).any { it.body == "vale" } }

        // Una VOZ que le llegara de todos modos (Ana no la filtra si un dia
        // creyera que la oye): la confirma y la ignora, como subtipo desconocido.
        ana.storage.setCapacidades(bruno.peerId, Capacidades.PROPIAS)
        val deAna = ana.engine.enviarNotaVozGrupo(gid, "nota-voz-20261125-101700.opus", audio(3_000), 2_000)
        espera("el admin la recibe") { mensajes(admin, gid).any { it.id == deAna && it.attachment != null } }
        espera("la copia de Bruno queda confirmada") { mensajes(ana, gid).first { it.id == deAna }.entrega == (2 to 2) }
        assertFalse("Bruno no pinta nada", mensajes(bruno, gid).any { it.id == deAna })
        bruno.engine.sendGroupText(gid, "todo bien")
        espera("y sigue vivo") { mensajes(ana, gid).any { it.body == "todo bien" } }

        // Bruno actualiza: enseña el bit al escribir, los mapas se cruzan y la siguiente ya la oye.
        ana.storage.setCapacidades(bruno.peerId, 0)
        bruno.engine.anunciaCapacidades = true
        bruno.engine.sendGroupText(gid, "ya he actualizado")
        espera("el admin aprende que Bruno la oye") { admin.engine.oyeNotaVozGrupo(bruno.peerId) }
        val otra = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-20261125-101800.opus", sonido, 7_800)
        espera("Bruno oye la siguiente") { mensajes(bruno, gid).any { it.id == otra && it.attachment != null } }
        assertArrayEquals(sonido, bruno.engine.readAttachment(otra))
    }

    // ---------------- 4. Topes, sesiones, permisos y borrado ----------------

    @Test
    fun elTopeDeDosMinutosYElDelCuantoSeRechazanAntesDeEncolarNada() {
        val (admin, ana, _, gid) = grupoDeTres()
        fun rechaza(sonido: ByteArray, ms: Int): NotaVozDemasiadoLarga? = try {
            admin.engine.enviarNotaVozGrupo(gid, "nota-voz-x.opus", sonido, ms)
            null
        } catch (e: NotaVozDemasiadoLarga) {
            e
        }
        val filas = mensajes(admin, gid).size
        assertEquals(120_000, rechaza(audio(20_000), 125_000)?.topeMs)
        assertNotNull("lo que no cabe en 256 KB tampoco", rechaza(audio(Grupo.vozAudioMaximo("ATTACHMENT_SMALL") + 1), 60_000))
        assertEquals("no queda ninguna burbuja", filas, mensajes(admin, gid).size)
        assertTrue("ni ningun fichero de mas", (File(raiz, "att_admin").listFiles()?.size ?: 0) == 0)

        // El margen del codificador: 120,4 s se aceptan y viajan como 120 s.
        val justo = audio(Grupo.vozAudioMaximo("ATTACHMENT_SMALL"))
        val id = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-larga.opus", justo, 120_400)
        espera("la de dos minutos llega") { mensajes(ana, gid).any { it.id == id && it.attachment != null } }
        assertEquals(120_000, ana.storage.duracionVoz(id))
        assertArrayEquals(justo, ana.engine.readAttachment(id))
        // Dos copias de 256 KB: medio mega, todavia sin aviso de coste.
        assertEquals(2L * 262_321, admin.engine.costeNotaVozGrupo(gid, justo.size).bytes)
    }

    @Test
    fun enUnGrupoDeMasDe16ElTopeSonOchoSegundosYElAvisoDeCosteSaleConElMegabyte() {
        val admin = nodo("admin", "Admin")
        val otros = (1..16).map { nodo("m$it", "M$it") }
        val gid = grupoCon(admin, otros)
        assertTrue(admin.storage.group(gid)!!.grande)
        assertEquals(8_000, admin.engine.topeNotaVozGrupoMs(gid))
        espera("el admin conoce el mapa de los 16") { otros.all { admin.engine.oyeNotaVozGrupo(it.peerId) } }

        var rechazada: NotaVozDemasiadoLarga? = null
        try {
            admin.engine.enviarNotaVozGrupo(gid, "nota-voz-x.opus", audio(14_000), 9_500)
        } catch (e: NotaVozDemasiadoLarga) {
            rechazada = e
        }
        assertEquals(8_000, rechazada?.topeMs)
        try {
            rechazada = null
            admin.engine.enviarNotaVozGrupo(gid, "nota-voz-x.opus", audio(Grupo.vozAudioMaximo("TEXT_LARGE") + 1), 7_000)
        } catch (e: NotaVozDemasiadoLarga) {
            rechazada = e
        }
        assertNotNull("lo que no cabe en 16 KB no sale en un grupo grande", rechazada)

        val sonido = audio(12_100)
        // 16 copias de 16 KB: 265 KB, sin aviso; con 200 serian 3,3 MB.
        val coste = admin.engine.costeNotaVozGrupo(gid, sonido.size)
        assertEquals(16, coste.personas)
        assertEquals(16L * 16_561, coste.bytes)
        assertFalse(coste.hayQueAvisar)
        assertTrue(CosteNotaVoz(199, 199L * 16_561).hayQueAvisar)

        val id = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-ocho.opus", sonido, 8_000)
        // Con 17 motores en una JVM (y, en la tanda completa, detras de cien
        // clases mas) los plazos van holgados y se empuja la cola, que es lo
        // que en la app hace el tick del servicio.
        val todos = otros + admin
        esperaEmpujando("los 16 la oyen", todos, 300) { otros.all { o -> mensajes(o, gid).any { it.id == id && it.attachment != null } } }
        esperaEmpujando("entregada a 16 de 16", todos, 300) { mensajes(admin, gid).first { it.id == id }.entrega == (16 to 16) }
        // En el regimen grande la nota es un eslabon de la cadena: el texto
        // que la sigue no deja hueco en nadie.
        admin.engine.sendGroupText(gid, "despues de la nota")
        esperaEmpujando("el texto siguiente llega sin hueco", todos, 300) {
            otros.all { o -> mensajes(o, gid).firstOrNull { it.body == "despues de la nota" }?.hueco == false }
        }
    }

    @Test
    fun aUnMiembroSinSesionLaCopiaLeEsperaYSeDecideAlCifrarla() {
        val admin = nodo("admin", "Admin")
        val ana = nodo("ana", "Ana")
        val bruno = nodo("bruno", "Bruno")
        presentar(admin, ana)
        presentar(admin, bruno)
        val gid = admin.engine.createGroup("Grupo", listOf(ana.peerId, bruno.peerId))
        espera("ven la invitacion") {
            ana.engine.state.value.grupo(gid)?.pendienteAceptar == true && bruno.engine.state.value.grupo(gid)?.pendienteAceptar == true
        }
        // Ana entra; el admin se apaga antes de que entre Bruno, asi que no
        // puede hacer de estafeta: Ana y Bruno se quedan sin sesion.
        ana.engine.acceptGroupInvitation(gid)
        espera("Ana en lista") { ana.engine.state.value.grupo(gid)?.enLista == true }
        bruno.engine.acceptGroupInvitation(gid)
        espera("los tres activos para Ana", 120) { ana.engine.state.value.grupo(gid)?.miembrosActivos == 3 }
        admin.apagar()
        if (conSesion(ana, bruno, gid)) return // La presentacion se adelanto: este caso no se puede montar asi.

        val sonido = audio(5_000)
        val id = ana.engine.enviarNotaVozGrupo(gid, "nota-voz-espera.opus", sonido, 3_000)
        assertEquals("una copia en cola y otra a la espera de sesion", 0 to 2, ana.storage.groupCopyProgress(id))
        assertFalse(mensajes(bruno, gid).any { it.id == id })

        // El admin vuelve, presenta, la sesion nace y la copia se cifra: Ana
        // no conoce el mapa de Bruno (no se han escrito), asi que le sale el aviso.
        admin.reiniciar()
        val todos = listOf(admin, ana, bruno)
        esperaEmpujando("el admin la oye", todos) { mensajes(admin, gid).any { it.id == id && it.attachment != null } }
        esperaEmpujando("Bruno recibe lo que le esperaba", todos, 180) { mensajes(bruno, gid).any { it.id == id } }
        assertEquals(aviso, mensajes(bruno, gid).first { it.id == id }.body)
        esperaEmpujando("entregada a los dos", todos, 120) { mensajes(ana, gid).first { it.id == id }.entrega == (2 to 2) }

        // En cuanto Bruno escribe en el grupo se cruzan los mapas, y la siguiente ya es audio.
        bruno.engine.sendGroupText(gid, "aqui Bruno")
        espera("Ana aprende que Bruno la oye", 120) { ana.engine.oyeNotaVozGrupo(bruno.peerId) }
        val otra = ana.engine.enviarNotaVozGrupo(gid, "nota-voz-ya.opus", sonido, 3_000)
        espera("Bruno la oye") { mensajes(bruno, gid).any { it.id == otra && it.attachment != null } }
    }

    @Test
    fun trasRehacerLaSesionLaCopiaSeRecifraComoAudioYElMapaVuelveASalir() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        espera("Ana conoce los dos mapas") { ana.engine.oyeNotaVozGrupo(admin.peerId) && ana.engine.oyeNotaVozGrupo(bruno.peerId) }
        espera("y ha mandado el suyo al admin") { ana.storage.capacidadesEnviadas(admin.peerId) == Capacidades.PROPIAS }
        espera("sin nada en cola hacia el admin") { ana.storage.salientesEnCola(admin.peerId).isEmpty() }

        admin.desconectar()
        val sonido = audio(9_000)
        val id = ana.engine.enviarNotaVozGrupo(gid, "nota-voz-rehacer.opus", sonido, 6_000)
        espera("Bruno la oye") { mensajes(bruno, gid).any { it.id == id && it.attachment != null } }
        assertFalse(mensajes(admin, gid).any { it.id == id })

        // La sesion con el admin se rehace con la copia todavia en la cola: se
        // reconstruye desde la fila logica y su fichero, y sigue siendo el audio.
        assertTrue(ana.engine.rehacerSesion(admin.peerId))
        assertNull("el mapa propio queda para repetir", ana.storage.capacidadesEnviadas(admin.peerId))
        admin.reconectar()
        val todos = listOf(admin, ana, bruno)
        esperaEmpujando("el admin la oye tras rehacer", todos, 120) { mensajes(admin, gid).any { it.id == id && it.attachment != null } }
        assertArrayEquals(sonido, admin.engine.readAttachment(id))
        assertEquals(6_000, admin.storage.duracionVoz(id))
        esperaEmpujando("y Ana la ve entregada a los dos", todos, 120) { mensajes(ana, gid).first { it.id == id }.entrega == (2 to 2) }

        // Con el siguiente texto del admin, el mapa de Ana le vuelve a salir.
        admin.engine.sendText(ana.peerId, "ya estoy")
        esperaEmpujando("el mapa de Ana sale otra vez", todos, 120) { ana.storage.capacidadesEnviadas(admin.peerId) == Capacidades.PROPIAS }
        assertTrue(admin.engine.oyeNotaVozGrupo(ana.peerId))
    }

    @Test
    fun eliminarParaTodosDejaLaNotaComoLapidaYSinFicheroTambienEnQuienSoloTieneElAviso() {
        val (admin, ana, bruno, gid) = grupoDeTres(brunoAntiguo = true)
        espera("el admin sabe que Ana la oye") { admin.engine.oyeNotaVozGrupo(ana.peerId) }
        val id = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-borrar.opus", audio(4_000), 2_500)
        espera("Ana la oye") { mensajes(ana, gid).any { it.id == id && it.attachment != null } }
        espera("Bruno tiene el aviso") { mensajes(bruno, gid).any { it.id == id } }
        assertTrue(File(raiz, "att_ana/$id").exists() && File(raiz, "att_admin/$id").exists())

        admin.engine.eliminarParaTodos(gid, id)
        espera("lapida en Ana") { mensajes(ana, gid).first { it.id == id }.borradoRemoto }
        espera("y en Bruno, sobre su texto de aviso") { mensajes(bruno, gid).first { it.id == id }.borradoRemoto }
        assertTrue(mensajes(admin, gid).first { it.id == id }.borradoRemoto)
        assertFalse("el fichero de Ana se va", File(raiz, "att_ana/$id").exists())
        assertFalse("y el del autor", File(raiz, "att_admin/$id").exists())
    }

    @Test
    fun unaNotaQueLlegaAntesQueLaListaEsperaHuerfanaYSePintaAlLlegarLaLista() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        espera("mapas") { admin.engine.oyeNotaVozGrupo(ana.peerId) && admin.engine.oyeNotaVozGrupo(bruno.peerId) }
        val carla = nodo("carla", "Carla")
        presentar(admin, carla)

        // Para Ana, el admin todavia no esta respaldado por ninguna lista
        // (como si la nota se adelantara a la lista que lo mete).
        val direccionAdmin = ana.storage.groupMembers(gid).first { it.peerId == admin.peerId }.onion
        ana.storage.upsertGroupMember(gid, admin.peerId, direccionAdmin, "invitado")
        val sonido = audio(6_000)
        val id = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-huerfana.opus", sonido, 4_000)
        espera("Bruno la oye") { mensajes(bruno, gid).any { it.id == id && it.attachment != null } }
        espera("Ana la confirma") { mensajes(admin, gid).first { it.id == id }.entrega == (2 to 2) }
        assertFalse("pero no la pinta: espera huerfana", mensajes(ana, gid).any { it.id == id })
        assertEquals(1, ana.storage.groupOrphans(gid).size)
        assertFalse(File(raiz, "att_ana/$id").exists())

        // Entra Carla: el admin publica lista nueva, y con ella la nota de Ana sale de la espera.
        admin.engine.addMembersToGroup(gid, listOf(carla.peerId))
        espera("Carla ve la invitacion") { carla.engine.state.value.grupo(gid)?.pendienteAceptar == true }
        carla.engine.acceptGroupInvitation(gid)
        espera("la lista nueva llega a Ana", 120) { ana.engine.state.value.grupo(gid)?.miembrosActivos == 4 }
        espera("y la nota aparece") { mensajes(ana, gid).any { it.id == id && it.attachment != null } }
        assertArrayEquals(sonido, ana.engine.readAttachment(id))
        assertEquals(admin.peerId, mensajes(ana, gid).first { it.id == id }.remitente)
        assertEquals(4_000, ana.storage.duracionVoz(id))
        assertTrue(ana.storage.groupOrphans(gid).isEmpty())
    }

    @Test
    fun enSoloLecturaNoSeMandaYLoQueLlegaDeQuienNoPuedeEscribirSeIgnora() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        espera("mapas cruzados") { ana.engine.oyeNotaVozGrupo(admin.peerId) && ana.engine.oyeNotaVozGrupo(bruno.peerId) }
        admin.engine.setSoloLectura(gid, ana.peerId, true)
        espera("Ana se entera") { ana.engine.state.value.grupo(gid)?.soloLectura == true }
        var lanzo = false
        try {
            ana.engine.enviarNotaVozGrupo(gid, "nota-voz-x.opus", audio(2_000), 1_000)
        } catch (e: SoloLectura) {
            lanzo = true
        }
        assertTrue("en solo lectura no se graba para el grupo", lanzo)

        // El admin cierra «escribir» a admin y moderadores: Bruno ya no puede.
        admin.engine.setSoloLectura(gid, ana.peerId, false)
        admin.engine.setPermisosGrupo(gid, Grupo.PERMISO_ESCRIBIR)
        espera("Bruno ve el permiso cerrado") { bruno.engine.state.value.grupo(gid)?.permisos == Grupo.PERMISO_ESCRIBIR }
        lanzo = false
        try {
            bruno.engine.enviarNotaVozGrupo(gid, "nota-voz-x.opus", audio(2_000), 1_000)
        } catch (e: SinPermiso) {
            lanzo = true
        }
        assertTrue(lanzo)
        // El admin si puede.
        val id = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-admin.opus", audio(2_000), 1_000)
        espera("la del admin llega") { mensajes(bruno, gid).any { it.id == id && it.attachment != null } }
    }

    @Test
    fun borrarLaNotaOElGrupoSeLlevaElFicheroYLaDistorsionEsPorGrupo() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        espera("mapas") { admin.engine.oyeNotaVozGrupo(ana.peerId) && admin.engine.oyeNotaVozGrupo(bruno.peerId) }

        // El interruptor «Voz distorsionada» del grupo: local, por grupo.
        assertFalse(admin.engine.vozDistorsionada(gid))
        admin.engine.setVozDistorsionada(gid, true)
        assertTrue(admin.engine.vozDistorsionada(gid))
        assertTrue(admin.engine.state.value.grupo(gid)!!.vozDistorsionada)
        assertFalse("no toca a los contactos", admin.engine.vozDistorsionada(ana.peerId))
        assertFalse("ni viaja", ana.engine.vozDistorsionada(gid))
        admin.engine.setVozDistorsionada(gid, false)
        assertFalse(admin.engine.state.value.grupo(gid)!!.vozDistorsionada)

        val a = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-a.opus", audio(3_000, 1), 2_000)
        val b = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-b.opus", audio(3_000, 2), 2_000)
        espera("llegan a Ana") { mensajes(ana, gid).count { it.attachment != null } == 2 }
        val enAna = File(raiz, "att_ana")
        assertTrue(File(enAna, a).exists() && File(enAna, b).exists())
        // El fichero va cifrado en disco, como cualquier adjunto.
        assertFalse(String(File(enAna, a).readBytes(), Charsets.ISO_8859_1).contains("OggS"))

        // Borrar una nota en este aparato se lleva su fichero.
        ana.engine.deleteMessage(a)
        assertFalse(File(enAna, a).exists())
        assertTrue(File(enAna, b).exists())
        // Y borrar el grupo, los que queden.
        ana.engine.leaveGroup(gid)
        ana.engine.deleteGroupLocal(gid)
        assertFalse(File(enAna, b).exists())
        assertNull(ana.engine.state.value.grupo(gid))
    }
}
