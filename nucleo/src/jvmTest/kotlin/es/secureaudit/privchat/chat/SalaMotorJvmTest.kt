package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Capacidades
import es.secureaudit.p2pmsg.protocol.Grupo
import es.secureaudit.p2pmsg.protocol.SalaPayload
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.llamada.BusSala
import es.secureaudit.privchat.llamada.ClaseSala
import es.secureaudit.privchat.llamada.EntrarSala
import es.secureaudit.privchat.llamada.EstadoEnlace
import es.secureaudit.privchat.llamada.EstadoSala
import es.secureaudit.privchat.llamada.FinSala
import es.secureaudit.privchat.llamada.GestorSala
import es.secureaudit.privchat.llamada.MediosDePrueba
import es.secureaudit.privchat.llamada.PedirPalabra
import es.secureaudit.privchat.llamada.SenalizacionSala
import es.secureaudit.privchat.llamada.SenalizacionSalaMotor
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * La fase 2 de las llamadas en grupo (docs/diseno-llamadas-grupo-y-directos.md
 * §5, §6 y §17) con **motores de mensajes de verdad**: grupos reales sobre
 * SQLite y el bus loopback, los `SALA_*` por el ratchet de cada par, el
 * anuncio por el abanico y la tarjeta en el chat. El transporte de la voz es
 * un bus en memoria y los medios, de mentira: lo que se prueba aquí es que la
 * sala y el motor encajan.
 */
class SalaMotorJvmTest {

    private companion object {
        val PLAZOS = GestorSala.Plazos(
            pingCadaMs = 500, enlaceMudoMs = 6_000, unirseMs = 8_000, enlaceMs = 8_000, soloMs = 1_500,
            entradaMinimaMs = 300, presentacionCadaMs = 1_000, graciaEnlazarMs = 800, reintentoEnlazarMs = 3_000,
            repasoMs = 200, cederFinMs = 3_000,
        )
    }

    private lateinit var raiz: File
    private val bus = BusSala()

    private inner class Nodo(val etiqueta: String, tono: Int, val antiguo: Boolean = false) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val avisos = CopyOnWriteArrayList<Pair<String, String>>()
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = etiqueta,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also {
            it.direccionesLocalesPermitidas = true
            // «antiguo» = se porta como la 2.31: ni mapa, ni anuncio de sala, ni SALA_*.
            it.anunciaCapacidades = !antiguo
            it.anunciaLlamadas = true
            it.onIncomingText = { chat, texto -> avisos.add(chat to texto) }
            it.start()
        }
        val peerId: String get() = identity.peerId
        val medios = MediosDePrueba(tono)
        val estados = CopyOnWriteArrayList<EstadoSala>()
        val timbres = CopyOnWriteArrayList<Triple<String, String, String>>()

        /** Lo que le llega por el ratchet a su gestor de salas, en orden: para decir qué pasó cuando algo no cuadra. */
        val salaRecibidos = CopyOnWriteArrayList<String>()

        /** Los `TERMINA` que este nodo ha anunciado al grupo (los que su gestor le pidió al motor). */
        val finesAnunciados = CopyOnWriteArrayList<String>()
        val senal: SenalizacionSala = object : SenalizacionSala by SenalizacionSalaMotor(engine) {
            private val motor = SenalizacionSalaMotor(engine)
            override fun anunciar(groupId: String, idSala: ByteArray, accion: Int, marcas: Int) {
                if (accion == Grupo.SALA_TERMINA) finesAnunciados.add(idSala.joinToString("") { "%02x".format(it) })
                motor.anunciar(groupId, idSala, accion, marcas)
            }
        }
        val sala = GestorSala(senal, bus.transporte(peerId), { medios }, plazos = PLAZOS).also { g ->
            g.alCambiar = {
                estados.add(it)
                salaRecibidos.add("${System.currentTimeMillis() % 100_000} ESTADO ${if (it is EstadoSala.Activa) "Activa(${it.participantes.map { p -> p.estado }})" else it::class.simpleName + ((it as? EstadoSala.Terminada)?.motivo?.let { m -> "($m)" } ?: "")}")
            }
            g.alEvento = { ev -> salaRecibidos.add("${System.currentTimeMillis() % 100_000} EVENTO ${ev::class.simpleName}") }
            g.alTimbre = { grupo, id, de, _ -> timbres.add(Triple(grupo, id, de)) }
            // El control del arreglo de O213: con PRIVCHAT_O213_CONTROL=1 todos se portan como antes de él, y las pruebas de O213 tienen que salir rojas.
            if (System.getenv("PRIVCHAT_O213_CONTROL") == "1") g.pruebaComoAntesDeO213 = true
            if (!antiguo) {
                engine.alSala = { de, m ->
                    salaRecibidos.add("${System.currentTimeMillis() % 100_000} ${m::class.simpleName}" + ((m as? SalaPayload.DirectoAviso)?.let { "(${it.accion},${it.marcas})" } ?: "") + " de ${de.take(4)}")
                    g.alRecibir(de, m)
                }
                engine.salaConGente = g::conGente
            }
        }

        private var escucha: Any? = null

        /** «Sin cobertura»: su dirección deja de contestar, pero el motor sigue vivo. */
        fun desconectar() {
            escucha = oyentes().remove("loopback://$peerId")
        }

        fun activa() = sala.estado as? EstadoSala.Activa
        fun enCurso(): Set<String> = activa()?.participantes?.filter { it.estado == EstadoEnlace.EN_CURSO }?.map { it.peerId }?.toSet() ?: emptySet()
        fun estadoDe(otro: Nodo) = activa()?.participantes?.firstOrNull { it.peerId == otro.peerId }?.estado
        fun fin() = estados.filterIsInstance<EstadoSala.Terminada>().lastOrNull()?.motivo
        fun tarjetas(gid: String): List<SalaUi> = engine.state.value.messages(gid).mapNotNull { it.sala }

        fun cerrar() {
            runCatching { sala.salir() }
            runCatching { engine.close() }
            runCatching { storage.close() }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun oyentes(): MutableMap<String, Any> =
        LoopbackNetwork::class.java.getDeclaredField("listeners").apply { isAccessible = true }.get(LoopbackNetwork) as MutableMap<String, Any>

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(etiqueta: String, tono: Int, antiguo: Boolean = false) = Nodo(etiqueta, tono, antiguo).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-sala").toFile()
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, segundos: Long = 60, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + segundos * 1000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(n: Nodo, chat: String) = n.engine.state.value.messages(chat)

    private fun presentar(a: Nodo, b: Nodo) {
        b.engine.addContactFromInvitation(a.engine.createInvitation(b.etiqueta), a.etiqueta)
        b.engine.sendText(a.peerId, "hola ${a.etiqueta}")
        espera("saludo a ${a.etiqueta}") { mensajes(a, b.peerId).any { it.body == "hola ${a.etiqueta}" } }
        a.engine.sendText(b.peerId, "hola de vuelta")
        espera("respuesta de ${a.etiqueta}") { mensajes(b, a.peerId).any { it.body == "hola de vuelta" } }
    }

    private fun conSesion(a: Nodo, b: Nodo, gid: String): Boolean =
        a.engine.state.value.grupo(gid)?.miembros?.firstOrNull { it.peerId == b.peerId }?.tieneSesion == true

    /** Un grupo activo con [admin] y [otros], todos en lista. */
    private fun grupoCon(admin: Nodo, otros: List<Nodo>): String {
        for (o in otros) presentar(admin, o)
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

    private data class Tres(val admin: Nodo, val ana: Nodo, val bruno: Nodo, val gid: String)

    /** Tres con sesión entre sí, todos con las llamadas activadas en el grupo. */
    private fun grupoDeTres(brunoAntiguo: Boolean = false): Tres {
        val admin = nodo("admin", 1)
        val ana = nodo("ana", 2)
        val bruno = nodo("bruno", 4, antiguo = brunoAntiguo)
        val gid = grupoCon(admin, listOf(ana, bruno))
        espera("Ana y Bruno con sesion entre si", 120) { conSesion(ana, bruno, gid) && conSesion(bruno, ana, gid) }
        for (n in listOf(admin, ana, bruno)) n.engine.activarLlamadasGrupo(gid, true)
        return Tres(admin, ana, bruno, gid)
    }

    private fun unirsePorTarjeta(n: Nodo, gid: String): EntrarSala {
        val t = n.tarjetas(gid).last { it.activa(System.currentTimeMillis()) }
        return n.sala.unirse(gid, t.idSala, listOfNotNull(t.autor))
    }

    // ---------------- La llamada entera ----------------

    @Test
    fun unaLlamadaDeGrupoEnteraDesdeLaTarjetaDelChat() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        val sinLeerAntes = ana.engine.state.value.grupo(gid)!!.unread
        assertTrue(admin.engine.puedeEmpezarLlamadaGrupo(gid))
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid))

        // La tarjeta: en mi chat, «Has empezado una llamada»; en el de los demás, de quién, con su aviso sin sonar.
        espera("la tarjeta llega a Ana y a Bruno") { ana.tarjetas(gid).size == 1 && bruno.tarjetas(gid).size == 1 }
        val mia = admin.tarjetas(gid).single()
        assertNull("la mía no tiene autor: fui yo", mia.autor)
        val suya = ana.tarjetas(gid).single()
        assertEquals(admin.peerId, suya.autor)
        assertEquals(mia.idSala, suya.idSala)
        assertTrue(suya.activa(System.currentTimeMillis()))
        assertEquals("cuenta como un mensaje sin leer", sinLeerAntes + 1, ana.engine.state.value.grupo(gid)!!.unread)
        assertEquals(listOf(gid to TextoAviso.deSala()), ana.avisos.filter { it.second == TextoAviso.deSala() })
        assertTrue("el aviso no lleva nombres", ana.avisos.none { it.second.contains("admin") })
        assertTrue("nadie timbra si no se elige a nadie", ana.timbres.isEmpty() && bruno.timbres.isEmpty())
        assertEquals("la lista de chats dice que hay una llamada", TextoAviso.deSala(), ana.engine.state.value.grupo(gid)!!.lastMessage)

        // Los dos pulsan «Unirse» a la vez: sus entradas se cruzan y acaban enlazados una sola vez.
        assertEquals(EntrarSala.HECHO, unirsePorTarjeta(ana, gid))
        assertEquals(EntrarSala.HECHO, unirsePorTarjeta(bruno, gid))
        espera("los tres se ven") {
            admin.enCurso() == setOf(ana.peerId, bruno.peerId) && ana.enCurso() == setOf(admin.peerId, bruno.peerId) &&
                bruno.enCurso() == setOf(admin.peerId, ana.peerId)
        }
        assertEquals(1, bus.conexiones.count { setOf(it.first, it.second) == setOf(ana.peerId, bruno.peerId) })
        espera("y se oyen") {
            admin.medios.oido == MediosDePrueba.oye(2, 4) && ana.medios.oido == MediosDePrueba.oye(1, 4) && bruno.medios.oido == MediosDePrueba.oye(1, 2)
        }

        // Con sesión entre todos desde antes de entrar, «Aún no os oís» no se ha pintado en ningún momento.
        for (n in listOf(admin, ana, bruno)) {
            assertTrue(
                "${n.etiqueta} vio «aún no os oís» con la sesión ya hecha",
                n.estados.filterIsInstance<EstadoSala.Activa>().none { a -> a.participantes.any { it.estado == EstadoEnlace.SIN_SESION } },
            )
        }

        // Sale Ana: los otros dos siguen y nadie dice que haya terminado.
        ana.sala.salir()
        espera("los otros siguen") { admin.enCurso() == setOf(bruno.peerId) && bruno.enCurso() == setOf(admin.peerId) }
        assertFalse(admin.tarjetas(gid).single().terminada)
        // Ana puede volver por la misma tarjeta.
        Thread.sleep(PLAZOS.entradaMinimaMs + 100)
        assertEquals(EntrarSala.HECHO, unirsePorTarjeta(ana, gid))
        espera("Ana vuelve") { ana.enCurso() == setOf(admin.peerId, bruno.peerId) }

        // Se van todos; el último lo dice al grupo y la tarjeta se cierra con su duración.
        ana.sala.salir()
        bruno.sala.salir()
        espera("el admin se queda solo") { admin.enCurso().isEmpty() }
        admin.sala.salir()
        espera("la tarjeta se cierra en los tres") { listOf(admin, ana, bruno).all { it.tarjetas(gid).single().terminada } }
        assertTrue(ana.tarjetas(gid).single().segundos >= 0)
        assertFalse(ana.tarjetas(gid).single().activa(System.currentTimeMillis()))

        // En la base queda una fila por sala: el grupo, quién la empezó y cuánto duró. No quién estuvo (§12).
        val fila = ana.storage.storedMessage(suya.idSala)!!
        assertEquals(TIPO_SALA, fila.msgType)
        assertFalse("la fila guarda a quién estuvo", fila.body.contains(bruno.peerId) || fila.body.contains(ana.peerId))
        // Y la señalización no deja nada pintado en ningún chat.
        for (n in listOf(admin, ana, bruno)) for (otro in listOf(admin, ana, bruno)) {
            if (n !== otro) assertTrue(mensajes(n, otro.peerId).none { it.body.startsWith("sala_") })
        }
    }

    // ---------------- Expulsar de la llamada y del grupo ----------------

    @Test
    fun quitarDeLaLlamadaYExpulsarDelGrupoAMitad() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid))
        espera("tarjetas") { ana.tarjetas(gid).size == 1 && bruno.tarjetas(gid).size == 1 }
        unirsePorTarjeta(ana, gid)
        espera("Ana dentro") { ana.enCurso() == setOf(admin.peerId) }
        unirsePorTarjeta(bruno, gid)
        espera("los tres") { bruno.enCurso() == setOf(admin.peerId, ana.peerId) && ana.enCurso() == setOf(admin.peerId, bruno.peerId) }

        // Ana no modera: no puede quitar a nadie. El admin sí: a Bruno le dice por qué, y Ana cierra su enlace con él.
        assertFalse(ana.sala.quitar(bruno.peerId))
        assertTrue(admin.sala.quitar(bruno.peerId))
        espera("a Bruno le quitan") { bruno.fin() == FinSala.EXPULSADO }
        espera("los otros siguen sin él") { admin.enCurso() == setOf(ana.peerId) && ana.enCurso() == setOf(admin.peerId) }
        assertFalse("quitar a alguien no termina la llamada", ana.tarjetas(gid).single().terminada)

        // Es de esta llamada, no del grupo: puede volver a entrar.
        Thread.sleep(PLAZOS.entradaMinimaMs + 100)
        assertEquals(EntrarSala.HECHO, unirsePorTarjeta(bruno, gid))
        espera("Bruno vuelve") { bruno.enCurso() == setOf(admin.peerId, ana.peerId) }

        // Ahora el admin lo expulsa del grupo: llega la lista nueva y cada uno cierra su enlace con él, sin SALA_FUERA.
        admin.engine.expelMember(gid, bruno.peerId)
        espera("Bruno ya no está en el grupo y se cae de la llamada", 60) { bruno.fin() == FinSala.FUERA_DEL_GRUPO }
        espera("los otros siguen") { admin.enCurso() == setOf(ana.peerId) && ana.enCurso() == setOf(admin.peerId) }
        espera("y se oyen") { ana.medios.oido == MediosDePrueba.oye(1) && admin.medios.oido == MediosDePrueba.oye(2) }
    }

    // ---------------- Un miembro con la 2.31 ----------------

    @Test
    fun unMiembroConLa231NiSuenaNiVeNadaNiSeRompe() {
        val (admin, ana, bruno, gid) = grupoDeTres(brunoAntiguo = true)
        // Bruno no ha mandado mapa: no entiende las salas, y la pantalla no lo ofrece para el timbre.
        admin.engine.sendGroupText(gid, "hola")
        ana.engine.sendGroupText(gid, "hola")
        espera("el admin y Ana se cruzan los mapas") { admin.engine.entiendeSalas(ana.peerId) && ana.engine.entiendeSalas(admin.peerId) }
        assertFalse(admin.engine.entiendeSalas(bruno.peerId))
        assertEquals(Capacidades.PROPIAS, admin.engine.capacidadesDe(ana.peerId))

        espera("a Bruno le llegan los dos saludos") { mensajes(bruno, gid).size == 2 }
        val antesBruno = mensajes(bruno, gid).map { it.id }
        // Aun así le llegan el anuncio (va a todo el grupo) y, a la fuerza, un timbre y un SALA_ENTRO.
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid, timbrar = listOf(ana.peerId, bruno.peerId)))
        espera("Ana ve la tarjeta y le suena") { ana.tarjetas(gid).size == 1 && ana.timbres.size == 1 }
        val idSala = ana.tarjetas(gid).single().idSala
        assertEquals(Triple(gid, idSala, admin.peerId), ana.timbres.single())
        assertTrue(admin.engine.enviarSala(bruno.peerId, SalaPayload.Entro(idSala.hexABytes(), SalaPayload.huellaGrupo(gid), 1, ByteArray(32) { 1 }, ByteArray(32) { 2 }, "a".repeat(56))))

        // Lo confirma todo (nada se queda reintentando) y no pinta nada: ni tarjeta, ni línea, ni timbre.
        espera("el admin no tiene nada en cola hacia Bruno") { admin.storage.salientesEnCola(bruno.peerId).isEmpty() }
        assertTrue(bruno.tarjetas(gid).isEmpty())
        assertTrue(bruno.timbres.isEmpty())
        assertTrue(bruno.avisos.none { it.second == TextoAviso.deSala() })
        assertEquals("en su chat del grupo, lo de antes y nada más", antesBruno, mensajes(bruno, gid).map { it.id })
        assertTrue(mensajes(bruno, admin.peerId).none { it.body.startsWith("sala") })
        assertEquals(EstadoSala.Libre, bruno.sala.estado)

        // Y sigue recibiendo y escribiendo como siempre, mientras los otros dos hablan.
        unirsePorTarjeta(ana, gid)
        espera("Ana y el admin hablan") { ana.enCurso() == setOf(admin.peerId) && admin.enCurso() == setOf(ana.peerId) }
        admin.engine.sendGroupText(gid, "seguimos por aquí")
        espera("Bruno lo lee") { mensajes(bruno, gid).any { it.body == "seguimos por aquí" } }
        bruno.engine.sendGroupText(gid, "vale")
        espera("y contesta") { mensajes(admin, gid).any { it.body == "vale" } && mensajes(ana, gid).any { it.body == "vale" } }
        ana.sala.salir()
        admin.sala.salir()
        espera("se cierra la tarjeta") { ana.tarjetas(gid).single().terminada }
        espera("sin nada en cola hacia Bruno al final") { admin.storage.salientesEnCola(bruno.peerId).isEmpty() }
        assertTrue(bruno.tarjetas(gid).isEmpty())
    }

    // ---------------- O173: quien solo lee también enseña su mapa ----------------

    @Test
    fun alActivarLasLlamadasDelGrupoElMapaSaleUnaVezACadaMiembroAunqueNadieHayaEscrito() {
        val admin = nodo("admin", 1)
        val ana = nodo("ana", 2)
        val carla = nodo("carla", 3)
        val bruno = nodo("bruno", 4, antiguo = true)
        val gid = grupoCon(admin, listOf(ana, carla, bruno))
        espera("Ana, Carla y Bruno con sesion entre si", 120) {
            conSesion(ana, carla, gid) && conSesion(carla, ana, gid) && conSesion(ana, bruno, gid) && conSesion(bruno, ana, gid)
        }
        // Ana y Carla solo se conocen por el grupo y ninguna ha escrito en él: ninguna ha enseñado el bit a la otra.
        assertEquals(null, ana.engine.capacidadesDe(carla.peerId))
        assertEquals(null, carla.engine.capacidadesDe(ana.peerId))
        assertFalse(carla.engine.entiendeSalas(ana.peerId))

        ana.engine.activarLlamadasGrupo(gid, true)

        // Carla, que no ha escrito nada, sabe ya que Ana entiende las salas; y como quien manda su mapa entiende
        // el de los demás, a Ana le vuelve el de Carla.
        espera("Carla tiene el mapa de Ana") { carla.engine.capacidadesDe(ana.peerId) == Capacidades.PROPIAS }
        espera("y a Ana le vuelve el de Carla") { ana.engine.entiendeSalas(carla.peerId) }
        // A Bruno, que se porta como la 2.31, le llega también: lo confirma (nada se queda reintentando), lo tira
        // y no pinta nada.
        espera("nada en cola de Ana hacia Bruno") { ana.storage.salientesEnCola(bruno.peerId).isEmpty() }
        assertEquals(Capacidades.PROPIAS, ana.storage.capacidadesEnviadas(bruno.peerId))
        assertFalse(ana.engine.entiendeSalas(bruno.peerId))
        assertEquals(null, bruno.engine.capacidadesDe(ana.peerId))
        assertTrue(mensajes(bruno, ana.peerId).isEmpty())
        assertTrue(mensajes(bruno, gid).isEmpty())

        // Una sola vez: con Bruno sin cobertura (lo que saliera hacia él se quedaría en cola), apagarlas y volver a
        // encenderlas no manda nada más.
        espera("nada en cola de Ana hacia Carla") { ana.storage.salientesEnCola(carla.peerId).isEmpty() }
        bruno.desconectar()
        ana.engine.activarLlamadasGrupo(gid, false)
        ana.engine.activarLlamadasGrupo(gid, true)
        Thread.sleep(1500)
        assertTrue(ana.storage.salientesEnCola(bruno.peerId).isEmpty())
        assertTrue(ana.storage.salientesEnCola(carla.peerId).isEmpty())

        // Y sigue todo como siempre: un texto del grupo llega, y ese sí se queda en cola hacia quien no tiene cobertura
        // (el control de la comprobación de arriba).
        ana.engine.sendGroupText(gid, "hola")
        espera("el texto llega") { listOf(admin, carla).all { n -> mensajes(n, gid).any { it.body == "hola" } } }
        assertTrue(ana.storage.salientesEnCola(bruno.peerId).isNotEmpty())
    }

    // ---------------- Consentimiento por grupo y permiso de llamadas ----------------

    @Test
    fun elConsentimientoEsPorGrupoYElPermisoDeLlamadasLoFijaElAdmin() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        // Ana las desactiva en este grupo: ni empieza ni se une, y a quien le pregunta le dice que no las tiene.
        ana.engine.activarLlamadasGrupo(gid, false)
        assertFalse(ana.engine.state.value.grupo(gid)!!.llamadasActivas)
        assertEquals(EntrarSala.SIN_ACTIVAR, ana.sala.empezar(gid))
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid))
        espera("la tarjeta le llega igual") { ana.tarjetas(gid).size == 1 }
        assertEquals(EntrarSala.SIN_ACTIVAR, unirsePorTarjeta(ana, gid))
        assertEquals(EstadoSala.Libre, ana.sala.estado)
        // Con el apagado general de Ajustes tampoco, aunque el grupo las tenga activadas.
        ana.engine.activarLlamadasGrupo(gid, true)
        assertTrue(ana.engine.state.value.grupo(gid)!!.llamadasActivas)
        ana.engine.anunciaLlamadas = false
        assertFalse(ana.engine.llamadasGrupoActivas(gid))
        assertEquals(EntrarSala.SIN_ACTIVAR, unirsePorTarjeta(ana, gid))
        ana.engine.anunciaLlamadas = true
        // Activarlas en el grupo no es activarlas con nadie por privado (§6.3, 4).
        assertFalse(ana.engine.aceptoLlamadasDe(admin.peerId))
        assertEquals(EntrarSala.HECHO, unirsePorTarjeta(ana, gid))
        espera("ahora sí") { ana.enCurso() == setOf(admin.peerId) }
        ana.sala.salir()
        admin.sala.salir()
        espera("termina") { bruno.tarjetas(gid).single().terminada }

        // El admin deja las llamadas en «solo admin y moderadores».
        admin.engine.setPermisosGrupo(gid, Grupo.PERMISO_LLAMADAS)
        espera("el permiso llega") { ana.engine.state.value.grupo(gid)!!.permisos and Grupo.PERMISO_LLAMADAS != 0 }
        assertFalse(ana.engine.puedeEmpezarLlamadaGrupo(gid))
        assertTrue(admin.engine.puedeEmpezarLlamadaGrupo(gid))
        // Ana no puede empezar: ni llamada, ni anuncio, ni tarjeta en ningún sitio.
        assertEquals(EntrarSala.SIN_PERMISO, ana.sala.empezar(gid))
        assertEquals(EstadoSala.Libre, ana.sala.estado)
        assertEquals(1, ana.tarjetas(gid).size)
        // Y un anuncio suyo a la fuerza (un cliente que no respeta el permiso: aquí se le borra
        // el permiso solo en SU base) se confirma y se ignora.
        ana.storage.group(gid)!!.let { g -> ana.storage.saveGroupPermisos(gid, g.permisosVersion, 0, g.permisosFirmados!!) }
        ana.engine.anunciarSala(gid, ByteArray(16) { 5 }, Grupo.SALA_EMPIEZA, 0)
        espera("sale") { ana.storage.salientesEnCola(bruno.peerId).isEmpty() && ana.storage.salientesEnCola(admin.peerId).isEmpty() }
        Thread.sleep(500)
        assertEquals("Bruno no pinta la llamada de quien no puede empezarla", 1, bruno.tarjetas(gid).size)
        assertEquals(1, admin.tarjetas(gid).size)
        // Unirse sí puede cualquiera: el permiso es de empezar.
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid))
        espera("la del admin sí llega") { bruno.tarjetas(gid).size == 2 }
        assertEquals(EntrarSala.HECHO, unirsePorTarjeta(bruno, gid))
        espera("Bruno entra") { bruno.enCurso() == setOf(admin.peerId) }

        // En solo lectura no se habla, pero se sigue dentro, escuchando (§6.1): a Bruno le llega su rol y pasa a escuchar.
        espera("se oyen") { bruno.medios.oido == MediosDePrueba.oye(1) && admin.medios.oido == MediosDePrueba.oye(4) }
        admin.engine.setSoloLectura(gid, bruno.peerId, true)
        espera("a Bruno le llega su rol y pasa a escuchar") { bruno.activa()?.hablo == false && !bruno.medios.conMicro }
        espera("el admin deja de oírle y Bruno sigue oyendo al admin") { admin.medios.oido == 0 && bruno.medios.oido == MediosDePrueba.oye(1) }
        assertEquals(setOf(bruno.peerId), admin.enCurso())
        assertEquals(false, admin.activa()!!.participantes.single().hablante)
        assertEquals(null, bruno.fin())
        assertFalse(bruno.activa()!!.puedoPedirPalabra)
        // Empezar una llamada, no: ni otra, ni un directo.
        assertFalse(bruno.engine.puedeEmpezarLlamadaGrupo(gid))
        bruno.sala.salir()
        espera("Bruno sale") { bruno.sala.estado == EstadoSala.Libre }
        assertEquals(EntrarSala.SOLO_LECTURA, bruno.sala.empezar(gid))
        assertEquals(EntrarSala.SOLO_LECTURA, bruno.sala.empezar(gid, directo = true))
        // Y volver a entrar a escuchar, sí.
        Thread.sleep(PLAZOS.entradaMinimaMs + 100)
        assertEquals(EntrarSala.HECHO, unirsePorTarjeta(bruno, gid))
        espera("Bruno vuelve a escuchar") { bruno.enCurso() == setOf(admin.peerId) && bruno.medios.oido == MediosDePrueba.oye(1) }
        assertEquals(false, bruno.activa()!!.hablo)
    }

    // ---------------- El timbre y el TERMINA de quien se quedó sin red ----------------

    @Test
    fun elTimbreDejaLaTarjetaYUnTerminaAjenoNoCierraUnaLlamadaConGente() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        admin.engine.sendGroupText(gid, "hola")
        ana.engine.sendGroupText(gid, "hola")
        bruno.engine.sendGroupText(gid, "hola")
        espera("mapas") { admin.engine.entiendeSalas(ana.peerId) && admin.engine.entiendeSalas(bruno.peerId) }
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid, timbrar = listOf(ana.peerId)))
        espera("a Ana le suena, y solo a ella") { ana.timbres.size == 1 && ana.tarjetas(gid).size == 1 && bruno.tarjetas(gid).size == 1 }
        assertTrue(bruno.timbres.isEmpty())
        // Contestar es pulsar «Unirse», preguntando a quien timbró.
        val (g, id, de) = ana.timbres.single()
        assertEquals(EntrarSala.HECHO, ana.sala.unirse(g, id, listOf(de)))
        espera("Ana dentro") { ana.enCurso() == setOf(admin.peerId) }

        // Bruno manda un TERMINA de esa sala (creyó ser el último sin haber entrado nunca): quien está dentro
        // con gente no cierra la tarjeta. Solo se fía de sí mismo.
        bruno.engine.anunciarSala(gid, id.hexABytes(), Grupo.SALA_TERMINA, 0)
        espera("sale") { bruno.storage.salientesEnCola(ana.peerId).isEmpty() && bruno.storage.salientesEnCola(admin.peerId).isEmpty() }
        Thread.sleep(500)
        assertFalse(ana.tarjetas(gid).single().terminada)
        assertFalse(admin.tarjetas(gid).single().terminada)
        assertEquals(setOf(admin.peerId), ana.enCurso())
        // Cuando de verdad acaba, se cierra.
        ana.sala.salir()
        admin.sala.salir()
        espera("termina") { ana.tarjetas(gid).single().terminada && admin.tarjetas(gid).single().terminada }
    }

    // ---------------- El fin cuando los últimos cuelgan a la vez (O213) ----------------

    /**
     * Cuelgan en el mismo instante: cada uno, al salir, tiene a los demás
     * dentro. El adiós que va por el enlace tarda (como por Tor), así que
     * ninguno ha visto irse a otro antes de colgar.
     */
    private fun cuelganALaVez(vararg quienes: Nodo) {
        bus.retrasoMs = 400
        val salida = java.util.concurrent.CountDownLatch(1)
        val hilos = quienes.map { n -> kotlin.concurrent.thread { salida.await(); n.sala.salir() } }
        salida.countDown()
        hilos.forEach { it.join() }
    }

    @Test
    fun siLosTresCuelganALaVezLaTarjetaSeCierraEnTodosYElFinSeDiceUnaVez() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid))
        espera("tarjetas") { ana.tarjetas(gid).size == 1 && bruno.tarjetas(gid).size == 1 }
        unirsePorTarjeta(ana, gid)
        espera("Ana dentro") { ana.enCurso() == setOf(admin.peerId) }
        unirsePorTarjeta(bruno, gid)
        espera("los tres") {
            admin.enCurso() == setOf(ana.peerId, bruno.peerId) && ana.enCurso() == setOf(admin.peerId, bruno.peerId) && bruno.enCurso() == setOf(admin.peerId, ana.peerId)
        }
        val id = admin.tarjetas(gid).single().idSala

        cuelganALaVez(admin, ana, bruno)
        for (n in listOf(admin, ana, bruno)) assertEquals(FinSala.SALIDA, n.fin())
        espera("la tarjeta se cierra en los tres", 30) { listOf(admin, ana, bruno).all { it.tarjetas(gid).single().terminada } }
        // Pasado el turno de todos, el fin se ha dicho una vez (y a nadie se le ha quedado nada en cola).
        Thread.sleep(PLAZOS.cederFinMs * 2 + 1_000)
        assertEquals("anunciaron el fin: " + listOf(admin, ana, bruno).joinToString { it.etiqueta + "=" + it.finesAnunciados.size }, 1, listOf(admin, ana, bruno).sumOf { it.finesAnunciados.size })
        // Con la tarjeta cerrada no hay a qué unirse ni a qué volver: el botón del grupo ofrece empezar otra.
        val ahora = System.currentTimeMillis()
        for (n in listOf(admin, ana, bruno)) {
            assertTrue(n.tarjetas(gid).none { it.activa(ahora) })
            assertFalse(n.sala.puedoVolver(id))
        }
        assertEquals(EntrarSala.HECHO, bruno.sala.empezar(gid))
        espera("la llamada nueva tiene su propia tarjeta") { ana.tarjetas(gid).size == 2 && ana.tarjetas(gid).last().activa(System.currentTimeMillis()) }
    }

    @Test
    fun quienLlegaAUnaSalaVaciaConLaTarjetaVivaLaVeCerrarseYPuedeEmpezarOtra() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid))
        espera("tarjetas") { ana.tarjetas(gid).size == 1 && bruno.tarjetas(gid).size == 1 }
        unirsePorTarjeta(ana, gid)
        espera("hablan") { ana.enCurso() == setOf(admin.peerId) && admin.enCurso() == setOf(ana.peerId) }
        // Al admin y a Ana se les cierra la app a mitad: nadie anuncia el fin, y al volver sus gestores no saben nada de esa sala.
        for (n in listOf(admin, ana)) {
            val nuevo = GestorSala(SenalizacionSalaMotor(n.engine), bus.transporte(n.peerId), { n.medios }, plazos = PLAZOS)
            n.engine.alSala = { de, m -> nuevo.alRecibir(de, m) }
            n.engine.salaConGente = nuevo::conGente
        }
        assertTrue("la tarjeta de Bruno sigue viva", bruno.tarjetas(gid).single().activa(System.currentTimeMillis()))

        // Bruno llega después y pulsa: se le dice que no hay nadie, y su tarjeta se cierra en su aparato.
        assertEquals(EntrarSala.HECHO, unirsePorTarjeta(bruno, gid))
        espera("a Bruno se le dice que ha terminado", 6) { bruno.fin() == FinSala.TERMINADA }
        espera("y su tarjeta se cierra") { bruno.tarjetas(gid).single().terminada }
        assertFalse(bruno.sala.sinRespuesta(bruno.tarjetas(gid).single().idSala))
        assertTrue("no anuncia nada al grupo: lo sabe de oídas", bruno.finesAnunciados.isEmpty())
        Thread.sleep(500)
        assertFalse("la de los demás no la toca", ana.tarjetas(gid).single().terminada)
        // Ya no hay llamada viva a la que el botón del grupo pueda unirle: empieza otra.
        assertTrue(bruno.tarjetas(gid).none { it.activa(System.currentTimeMillis()) })
        assertEquals(EntrarSala.HECHO, bruno.sala.empezar(gid))
        espera("la llamada nueva llega a Ana con su tarjeta") { ana.tarjetas(gid).size == 2 }
    }

    @Test
    fun conUnoDelArbolDeAntesYOtroConLa231ColgarALaVezNoRompeNada() {
        // El admin lleva el arreglo; Ana, el árbol de antes (no anuncia nada si cuelga a la vez); Bruno, la 2.31.
        val (admin, ana, bruno, gid) = grupoDeTres(brunoAntiguo = true)
        ana.sala.pruebaComoAntesDeO213 = true
        admin.engine.sendGroupText(gid, "hola")
        espera("a Bruno le llega el saludo") { mensajes(bruno, gid).size == 1 }
        val antesBruno = mensajes(bruno, gid).map { it.id }
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid))
        espera("tarjeta") { ana.tarjetas(gid).size == 1 }
        unirsePorTarjeta(ana, gid)
        espera("hablan") { ana.enCurso() == setOf(admin.peerId) && admin.enCurso() == setOf(ana.peerId) }

        cuelganALaVez(admin, ana)
        // Lo dice el admin: enseguida si va delante, o cuando pasa el turno de Ana sin que ella diga nada.
        espera("la tarjeta se cierra en los dos", 30) { admin.tarjetas(gid).single().terminada && ana.tarjetas(gid).single().terminada }
        Thread.sleep(PLAZOS.cederFinMs + 1_000)
        assertEquals(1, admin.finesAnunciados.size + ana.finesAnunciados.size)
        // A Bruno le llega ese anuncio como le llegaba el de siempre: lo confirma, no pinta nada y sigue como estaba.
        espera("nada en cola hacia Bruno") { admin.storage.salientesEnCola(bruno.peerId).isEmpty() && ana.storage.salientesEnCola(bruno.peerId).isEmpty() }
        assertTrue(bruno.tarjetas(gid).isEmpty())
        assertEquals(antesBruno, mensajes(bruno, gid).map { it.id })
        bruno.engine.sendGroupText(gid, "sigo aquí")
        espera("y escribe como siempre") { mensajes(admin, gid).any { it.body == "sigo aquí" } && mensajes(ana, gid).any { it.body == "sigo aquí" } }
    }

    // ---------------- Dos sin sesión 1:1 ----------------

    @Test
    fun dosSinSesionSePresentanPorQuienEstaEnLaLlamada() {
        val admin = nodo("admin", 1)
        val ana = nodo("ana", 2)
        val bruno = nodo("bruno", 4)
        val carla = nodo("carla", 8)
        val gid = grupoCon(admin, listOf(ana, bruno, carla))
        val todos = listOf(admin, ana, bruno, carla)
        espera("todos con sesion entre si", 180) { todos.all { a -> todos.all { b -> a === b || conSesion(a, b, gid) } } }
        // Ana y Bruno se pierden el uno al otro (los dos borran el contacto, como tras reinstalar): siguen
        // en el grupo, pero sin sesión 1:1, y con la presentación de antes ya gastada. Y el admin, que es
        // la estafeta de siempre, se queda sin cobertura.
        ana.engine.deleteContact(bruno.peerId)
        bruno.engine.deleteContact(ana.peerId)
        admin.desconectar()
        assertFalse(ana.engine.haySesionCon(bruno.peerId) || bruno.engine.haySesionCon(ana.peerId))
        for (n in listOf(ana, bruno, carla)) {
            n.engine.activarLlamadasGrupo(gid, true)
            // Para forzar el orden: mientras esto no baje, la presentación gastada NO se repite y la
            // sesión entre Ana y Bruno no puede nacer. Así «Aún no os oís» se mira con calma, sin
            // depender de quién llega antes.
            n.engine.repetirPresentacionSalaS = 1e9
        }

        assertEquals(EntrarSala.HECHO, carla.sala.empezar(gid))
        espera("tarjetas") { ana.tarjetas(gid).size == 1 && bruno.tarjetas(gid).size == 1 }
        unirsePorTarjeta(ana, gid)
        espera("Ana dentro") { ana.enCurso() == setOf(carla.peerId) }
        assertEquals(EntrarSala.HECHO, unirsePorTarjeta(bruno, gid))
        // Bruno oye a Carla. Con Ana no hay por dónde negociar: «Aún no os oís», en los dos lados.
        fun vio(n: Nodo, otro: Nodo, estado: EstadoEnlace) =
            n.estados.filterIsInstance<EstadoSala.Activa>().any { a -> a.participantes.any { it.peerId == otro.peerId && it.estado == estado } }
        fun historia(n: Nodo) = n.estados.filterIsInstance<EstadoSala.Activa>()
            .map { a -> a.participantes.map { it.peerId.take(4) + ":" + it.estado } }.distinct().takeLast(8)
        fun nombres() = listOf(admin, ana, bruno, carla).joinToString { it.etiqueta + "=" + it.peerId.take(4) }
        runCatching {
            espera("Bruno dentro con Carla; a Ana la ve «aún no os oís»", 30) {
                carla.peerId in bruno.enCurso() && vio(bruno, ana, EstadoEnlace.SIN_SESION)
            }
        }.onFailure {
            throw AssertionError(
                "Bruno no llegó a verlo. ${nombres()}; Bruno: ${historia(bruno)} fin=${bruno.fin()}; Carla: ${historia(carla)}; " +
                    "sesión Bruno–Carla=${bruno.engine.haySesionCon(carla.peerId)} Bruno–Ana=${bruno.engine.haySesionCon(ana.peerId)}; " +
                    "puede hablar Carla según Bruno=${bruno.engine.puedeHablarEnGrupo(gid, carla.peerId)}",
            )
        }
        // Ana no ha recibido nada de Bruno (no hay por dónde): se entera por Carla, que le dice a quién
        // tiene dentro, y lo pinta igual.
        runCatching { espera("Ana lo ve igual", 30) { ana.estadoDe(bruno) == EstadoEnlace.SIN_SESION } }
            .onFailure { throw AssertionError("Ana no llegó a verlo. ${nombres()}; Ana: ${historia(ana)}; Bruno: ${historia(bruno)}") }
        // Y se queda así mientras no haya sesión: los dos oyen a Carla y no se oyen entre ellos.
        Thread.sleep(3000)
        assertEquals(EstadoEnlace.SIN_SESION, ana.estadoDe(bruno))
        assertEquals(EstadoEnlace.SIN_SESION, bruno.estadoDe(ana))
        assertFalse(ana.engine.haySesionCon(bruno.peerId) || bruno.engine.haySesionCon(ana.peerId))
        assertEquals(setOf(carla.peerId), ana.enCurso())
        assertEquals(MediosDePrueba.oye(8), ana.medios.oido)
        assertEquals(MediosDePrueba.oye(8), bruno.medios.oido)
        // Ahora sí se deja repetir la presentación (en producción, al minuto y medio).
        for (n in listOf(ana, bruno, carla)) n.engine.repetirPresentacionSalaS = 0.5
        // La presentación sale por Carla, que está en la llamada y conoce a los dos; la sesión nace y se enlazan solos.
        espera("Ana y Bruno acaban con sesión, con el admin sin cobertura", 90) { ana.engine.haySesionCon(bruno.peerId) && bruno.engine.haySesionCon(ana.peerId) }
        espera("y se enlazan y se oyen", 60) {
            ana.enCurso() == setOf(carla.peerId, bruno.peerId) && bruno.enCurso() == setOf(carla.peerId, ana.peerId)
        }
        espera("oídos") { ana.medios.oido == MediosDePrueba.oye(4, 8) && bruno.medios.oido == MediosDePrueba.oye(2, 8) }
        assertNotNull(carla.activa())
    }

    // ---------------- Fase 3: el directo, con motores de verdad (§10) ----------------

    @Test
    fun unDirectoParaElGrupoDesdeSuTarjetaConLaPalabraPedidaYDada() {
        val (admin, ana, bruno, gid) = grupoDeTres()
        assertEquals(EntrarSala.HECHO, admin.sala.empezar(gid, directo = true))
        // La tarjeta dice que es un directo, y avisa como un mensaje, sin sonar.
        espera("Ana y Bruno ven la tarjeta del directo") { ana.tarjetas(gid).size == 1 && bruno.tarjetas(gid).size == 1 }
        val tarjeta = ana.tarjetas(gid).single()
        assertTrue(tarjeta.directo)
        assertEquals(admin.peerId, tarjeta.autor)
        assertTrue(admin.tarjetas(gid).single().let { it.directo && it.autor == null })
        assertTrue(ana.avisos.contains(gid to TextoAviso.deDirecto()))
        assertTrue(ana.timbres.isEmpty() && bruno.timbres.isEmpty())

        // Entran a escuchar por la tarjeta: un enlace cada uno, con quien emite; su micro no se abre.
        for (n in listOf(ana, bruno)) assertEquals(EntrarSala.HECHO, n.sala.unirse(gid, tarjeta.idSala, listOfNotNull(tarjeta.autor), tarjeta.autor))
        espera("los dos oyen a quien emite") { ana.medios.oido == MediosDePrueba.oye(1) && bruno.medios.oido == MediosDePrueba.oye(1) }
        assertEquals(setOf(admin.peerId), ana.enCurso())
        assertEquals(setOf(admin.peerId), bruno.enCurso())
        assertFalse(ana.medios.conMicro)
        assertEquals(ClaseSala.DIRECTO_GRUPO, ana.activa()!!.clase)
        espera("se ven escuchando") { ana.estadoDe(bruno) == EstadoEnlace.ESCUCHA && bruno.estadoDe(ana) == EstadoEnlace.ESCUCHA }

        // Ana pide la palabra, el admin se la da, y hasta que Ana no pulsa su micro sigue cerrado.
        assertEquals(PedirPalabra.PEDIDA, ana.sala.pedirPalabra())
        espera("el admin ve la petición") { admin.activa()!!.participantes.first { it.peerId == ana.peerId }.pidePalabra }
        assertTrue(admin.sala.darPalabra(ana.peerId))
        espera("Ana tiene la palabra") { ana.activa()!!.tengoPalabra }
        Thread.sleep(400)
        assertFalse(ana.medios.conMicro)
        assertEquals(PedirPalabra.HABLANDO, ana.sala.pedirPalabra())
        espera("Bruno oye a los dos y el admin a Ana", 30) { bruno.medios.oido == MediosDePrueba.oye(1, 2) && admin.medios.oido == MediosDePrueba.oye(2) }
        assertEquals(setOf(admin.peerId, ana.peerId), bruno.enCurso())

        // Quien emite termina: se acaba para los dos (aunque sigan enlazados entre sí) y la tarjeta se cierra en los tres.
        admin.sala.salir()
        espera("a los dos se les acaba el directo") { ana.fin() == FinSala.TERMINADA && bruno.fin() == FinSala.TERMINADA }
        espera("la tarjeta se cierra en los tres") { listOf(admin, ana, bruno).all { it.tarjetas(gid).single().terminada } }
        assertTrue(ana.tarjetas(gid).single().directo)
    }

    @Test
    fun unDirectoParaContactosAvisaPorElChatDeCadaUnoYElConsentimientoEsElDeLasLlamadas() {
        val admin = nodo("admin", 1)
        val bruno = nodo("bruno", 2)
        val carla = nodo("carla", 4)
        val dani = nodo("dani", 8, antiguo = true)
        val eva = nodo("eva", 16)
        // Cada uno conoce al admin y solo al admin: no hay grupo, ni sesión entre ellos.
        for (o in listOf(bruno, carla, dani, eva)) presentar(admin, o)
        // Las llamadas, activadas en los dos lados con Bruno, Carla y Dani (que se porta como la 2.31). Con Eva, solo en el suyo.
        for (o in listOf(bruno, carla, dani)) {
            admin.engine.activarLlamadas(o.peerId, true)
            o.engine.activarLlamadas(admin.peerId, true)
        }
        eva.engine.activarLlamadas(admin.peerId, true)
        admin.engine.prepararDirectos()
        espera("el admin puede avisar a Bruno y a Carla") { admin.engine.contactosParaDirecto().toSet() == setOf(bruno.peerId, carla.peerId) }
        // A Dani no: tiene las llamadas, pero no ha dicho que entienda las salas. A Eva tampoco: el admin no las tiene activadas con ella.
        assertFalse(admin.engine.llamadasCon(dani.peerId))
        assertFalse(admin.engine.llamadasCon(eva.peerId))
        espera("nada en cola hacia Dani") { admin.storage.salientesEnCola(dani.peerId).isEmpty() }
        val antesDani = mensajes(dani, admin.peerId).map { it.id }

        assertEquals(EntrarSala.HECHO, admin.sala.empezarDirecto(listOf(bruno.peerId, carla.peerId, dani.peerId, eva.peerId)))
        espera("Bruno y Carla ven la tarjeta en su chat con el admin") {
            listOf(bruno, carla).all { n -> mensajes(n, admin.peerId).mapNotNull { it.sala }.singleOrNull()?.let { it.directo && it.autor == admin.peerId } == true }
        }
        val idSala = mensajes(bruno, admin.peerId).mapNotNull { it.sala }.single().idSala
        assertTrue(bruno.avisos.contains(admin.peerId to TextoAviso.deDirecto()))
        assertTrue(bruno.timbres.isEmpty())
        // El admin, una tarjeta en el chat de cada avisado, y ninguna en los otros dos.
        assertTrue(listOf(bruno, carla).all { n -> mensajes(admin, n.peerId).mapNotNull { it.sala }.singleOrNull()?.let { it.directo && it.autor == null && it.idSala == idSala } == true })
        assertTrue(listOf(dani, eva).all { n -> mensajes(admin, n.peerId).none { it.sala != null } })
        // A Dani y a Eva no les ha llegado nada.
        Thread.sleep(800)
        assertEquals(antesDani, mensajes(dani, admin.peerId).map { it.id })
        assertTrue(mensajes(eva, admin.peerId).none { it.sala != null })

        // Entran: cada uno ve solo al admin.
        assertEquals(EntrarSala.HECHO, bruno.sala.unirseADirecto(admin.peerId, idSala))
        assertEquals(EntrarSala.HECHO, carla.sala.unirseADirecto(admin.peerId, idSala))
        espera("los dos oyen al admin") { bruno.medios.oido == MediosDePrueba.oye(1) && carla.medios.oido == MediosDePrueba.oye(1) }
        assertEquals(listOf(admin.peerId), bruno.activa()!!.participantes.map { it.peerId })
        assertEquals(listOf(admin.peerId), carla.activa()!!.participantes.map { it.peerId })
        assertEquals(ClaseSala.DIRECTO_CONTACTOS, bruno.activa()!!.clase)
        assertEquals(PedirPalabra.NO_SE_PUEDE, bruno.sala.pedirPalabra())
        // Eva, que no fue avisada, no entra ni sabiendo el identificador: ella sí tiene las llamadas con el admin, pero él no con ella.
        assertEquals(EntrarSala.SIN_LLAMADAS, eva.sala.unirseADirecto(admin.peerId, idSala))

        // El admin quita a Bruno: se le acaba, y la tarjeta se cierra en su chat y en el del admin con él
        // (por Tor, el 26-11, las dos se quedaban «en directo»). Vuelve a entrar más abajo no puede: ya no está avisado.
        val frank = nodo("frank", 32)
        presentar(admin, frank)
        admin.engine.activarLlamadas(frank.peerId, true)
        frank.engine.activarLlamadas(admin.peerId, true)
        // Frank no estaba avisado de este directo: no tiene tarjeta, y a mano no entra.
        espera("el admin podría avisar a Frank") { admin.engine.llamadasCon(frank.peerId) && frank.engine.llamadasCon(admin.peerId) }
        assertEquals(EntrarSala.HECHO, frank.sala.unirseADirecto(admin.peerId, idSala))
        espera("a Frank, que no fue avisado, se le dice que no") { frank.fin() == FinSala.TERMINADA }
        val antesDeQuitar = "antes de quitar (${System.currentTimeMillis() % 100_000}): Bruno ${bruno.sala.estado::class.simpleName}, fin=${bruno.fin()}, llamadasCon=${admin.engine.llamadasCon(bruno.peerId)}, disp=${admin.engine.disponibilidadLlamada(bruno.peerId)}, salas=${admin.engine.entiendeSalas(bruno.peerId)}"
        assertTrue(admin.sala.quitar(bruno.peerId))
        // Le llegan dos cosas, el SALA_FUERA y el aviso de fin que cierra su tarjeta, en el orden que sea:
        // sin la marca «quitado» en el aviso, dos de cada siete pasadas veía «el directo ha terminado».
        runCatching { espera("a Bruno se le quita", 15) { bruno.fin() != null } }
        assertEquals(
            "a Bruno se le quita, llegue antes el SALA_FUERA o el aviso. $antesDeQuitar. BRUNO: ${bruno.salaRecibidos.takeLast(14)}; ADMIN: ${admin.salaRecibidos.takeLast(14)}; sus estados: " +
                bruno.estados.takeLast(4).map { if (it is EstadoSala.Activa) "Activa(${it.participantes.map { p -> p.estado }})" else it.toString() } + " a las ${System.currentTimeMillis() % 100_000}",
            FinSala.EXPULSADO, bruno.fin(),
        )
        espera("y su tarjeta se cierra en los dos chats") {
            mensajes(bruno, admin.peerId).mapNotNull { it.sala }.single().terminada && mensajes(admin, bruno.peerId).mapNotNull { it.sala }.single().terminada
        }
        assertFalse("la de Carla sigue viva", mensajes(carla, admin.peerId).mapNotNull { it.sala }.single().terminada)
        assertEquals(MediosDePrueba.oye(1), carla.medios.oido)

        // El consentimiento es el de las llamadas de ese chat: Carla las apaga con el admin, y sale del directo.
        carla.engine.activarLlamadas(admin.peerId, false)
        espera("Carla, fuera del directo") { carla.fin() != null && admin.enCurso().isEmpty() }

        // El admin termina: las tarjetas que quedaban vivas se cierran.
        admin.sala.salir()
        espera("tarjetas cerradas") {
            listOf(bruno, carla).all { n ->
                mensajes(n, admin.peerId).mapNotNull { it.sala }.single().terminada && mensajes(admin, n.peerId).mapNotNull { it.sala }.single().terminada
            }
        }
    }

    private fun String.hexABytes(): ByteArray = ByteArray(length / 2) { substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
