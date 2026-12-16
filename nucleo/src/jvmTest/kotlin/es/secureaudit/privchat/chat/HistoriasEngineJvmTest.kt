package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Reels
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Historias del perfil (2.9.0, docs/diseno-reels.md) entre motores de verdad:
 *
 * 1. A quien no ha enseñado FLAG_REELS no le llega nada; al enseñarlo, le
 *    llega lo vivo (§5.1). El clip se ve en el carrusel, «visto» es local y
 *    el autor solo ve la entrega.
 * 2. La cadena: mismo reel_id, indices seguidos, tope de cuatro (§4.3).
 * 3. «Quitar» retira el clip en el otro movil (§6.4).
 * 4. La caducidad se cumple en los dos lados, borra el fichero y RETIRA de
 *    la cola las copias que no salieron; «Ahora» no las revive (§6).
 * 5. Un clip que llega ya caducado se confirma y no se guarda (§4.3).
 * 6. Responder y reaccionar citan el clip; el autor ve la reaccion (§8).
 * 7. «Solo con Wi-Fi» hace esperar al clip y a nada mas (§3.4).
 * 8. Al rehacer la sesion, la copia en cola se recifra y llega (fallo 79).
 * 9. Vaciar la conversacion no toca las historias; borrar el contacto si.
 */
class HistoriasEngineJvmTest {

    private lateinit var raiz: File

    private inner class Nodo(val etiqueta: String) {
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
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also {
            // Esta clase prueba el camino manual de siempre; la cura automatica de la 2.24.0 se apaga aqui.
            it.curacionAutomatica = false
            it.start()
        }

        val peerId: String get() = identity.peerId
        val adjuntos: File get() = File(raiz, "att_$etiqueta")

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

    private val nodos = mutableListOf<Nodo>()

    private fun nodo(etiqueta: String): Nodo = Nodo(etiqueta).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-historias").toFile()
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(n: Nodo, peer: String) = n.engine.state.value.messages(peer)
    private fun contacto(n: Nodo, peer: String) = n.engine.state.value.contacts.first { it.peerId == peer }
    private fun historiasDe(n: Nodo, autor: String) = n.engine.state.value.historias.firstOrNull { it.peerId == autor }
    private fun mias(n: Nodo) = n.engine.state.value.misHistorias

    /** Un «clip» de prueba: bytes cualesquiera, que el motor no mira. */
    private fun clip(bytes: Int = 200_000) = ByteArray(bytes) { (it * 7).toByte() }

    /** Ana invita, Bruno acepta, y los dos se escriben (asi los dos enseñan el bit). */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        espera("los dos saben que el otro recibe historias") {
            contacto(ana, bruno.peerId).soportaReels && contacto(bruno, ana.peerId).soportaReels
        }
        return ana to bruno
    }

    @Test
    fun sinElBitNoLlegaNadaYAlEnseñarloLlegaLoVivo() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        // Bruno escribe como un cliente anterior a la 2.9.0: sin el bit.
        bruno.engine.anunciaReels = false
        bruno.engine.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        assertFalse("Ana no sabe que Bruno reciba historias", contacto(ana, bruno.peerId).soportaReels)
        assertEquals(0 to 0L, ana.engine.costeReel())
        val id = ana.engine.publicarReel("reel.mp4", clip(), "primera")
        assertEquals("sin audiencia, sin copias", null, mias(ana).first().entrega)
        assertTrue(File(ana.adjuntos, id).exists())
        Thread.sleep(500)
        assertTrue("a Bruno no le llega nada", historiasDe(bruno, ana.peerId) == null)
        assertTrue("y no hay nada en cola hacia el", ana.storage.pendingOutgoingIds(bruno.peerId).isEmpty())

        // Bruno actualiza y escribe: enseña el bit, y le llega lo que Ana tiene vivo.
        bruno.engine.anunciaReels = true
        bruno.engine.sendText(ana.peerId, "hola otra vez")
        espera("Ana aprende que Bruno recibe historias") { contacto(ana, bruno.peerId).soportaReels }
        espera("y el clip llega a Bruno") { historiasDe(bruno, ana.peerId)?.clips?.size == 1 }
        val h = historiasDe(bruno, ana.peerId)!!
        assertTrue("con anillo: sin ver", h.sinVer)
        assertEquals("primera", h.clips[0].pie)
        assertEquals(0, h.clips[0].indice)
        assertFalse("no es un mensaje de la conversacion", mensajes(bruno, ana.peerId).any { it.attachment != null })
        assertEquals("ni cuenta como no leido", 0, contacto(bruno, ana.peerId).unread)
        assertTrue("el fichero esta", File(bruno.adjuntos, h.clips[0].id).exists())
        assertTrue("y se lee entero", bruno.engine.readAttachment(h.clips[0].id).contentEquals(clip()))
        espera("Ana ve la copia entregada") { mias(ana).first().entrega == (1 to 1) }
        assertEquals("la lista de Ana no dice nada de «visto»", 0, mias(ana).first().reacciones.size)

        bruno.engine.marcarReelVisto(h.clips[0].id)
        assertFalse("visto es local", historiasDe(bruno, ana.peerId)!!.sinVer)
        assertEquals(1 to 1, mias(ana).first().entrega)
    }

    @Test
    fun laCadenaEncadenaCuatroYNoMas() {
        val (ana, bruno) = emparejados()
        val ids = (0 until Reels.MAX_CLIPS).map { ana.engine.publicarReel("reel-$it.mp4", clip(50_000), "clip $it") }
        val misClips = mias(ana)
        assertEquals(Reels.MAX_CLIPS, misClips.size)
        assertEquals("misma cadena", 1, misClips.map { it.reelId }.toSet().size)
        assertEquals(listOf(0, 1, 2, 3), misClips.map { it.indice })
        val quinto = runCatching { ana.engine.publicarReel("reel-5.mp4", clip(50_000)) }.exceptionOrNull()
        assertTrue("el quinto no entra", quinto is ChatEngine.DemasiadosClips)
        espera("Bruno recibe los cuatro") { historiasDe(bruno, ana.peerId)?.clips?.size == Reels.MAX_CLIPS }
        assertEquals(listOf("clip 0", "clip 1", "clip 2", "clip 3"), historiasDe(bruno, ana.peerId)!!.clips.map { it.pie })
        espera("todas las copias confirmadas") { mias(ana).all { it.entrega == (1 to 1) } }
        assertEquals(ids.size, ana.storage.reelsVivos(System.currentTimeMillis()).count { it.outgoing })
    }

    /**
     * 2.24.1, la construcción del fallo 114 para las historias: la pantalla
     * elige el id, pinta la provisional al momento y el motor publica la fila
     * con ESE id, así que la provisional se funde con la guardada sin saltos.
     * Un id que no lo parece, o que ya existe, no se acepta: el motor elige otro.
     */
    @Test
    fun laHistoriaSePublicaConElIdDeLaProvisional() {
        val (ana, _) = emparejados()
        val id = nuevoIdDeMensaje()
        val provisional = clipProvisional(id, ana.peerId, " al momento ", System.currentTimeMillis())
        assertEquals("la provisional sale sola mientras no hay fila", listOf(id), fusionarClips(mias(ana), listOf(provisional)).map { it.id })
        assertEquals("al momento", provisional.pie)
        assertTrue(provisional.propio)
        val devuelto = ana.engine.publicarReel("reel.mp4", clip(), "al momento", clipId = id)
        assertEquals("el motor usa el id de fuera", id, devuelto)
        assertEquals("la fila guardada lleva ese id", listOf(id), mias(ana).map { it.id })
        assertEquals("y se funde con la provisional: una sola burbuja", listOf(id), fusionarClips(mias(ana), listOf(provisional)).map { it.id })
        assertEquals("con lo guardado, no con lo provisional", "al momento", fusionarClips(mias(ana), listOf(provisional)).single().pie)

        val malo = ana.engine.publicarReel("reel2.mp4", clip(50_000), clipId = "no-es-un-id")
        assertFalse(malo == "no-es-un-id")
        assertTrue("el motor elige uno bien formado", esIdDeMensaje(malo))
        val repetido = ana.engine.publicarReel("reel3.mp4", clip(50_000), clipId = id)
        assertFalse("un id que ya existe no se reutiliza", repetido == id)
        assertEquals(3, mias(ana).map { it.id }.toSet().size)
    }

    @Test
    fun unClipDemasiadoGrandeNoSePublica() {
        val (ana, _) = emparejados()
        val error = runCatching { ana.engine.publicarReel("gordo.mp4", clip(1_100_000)) }.exceptionOrNull()
        assertTrue("mas de un fragmento no es una historia", error is DemasiadoGrande)
        assertTrue(mias(ana).isEmpty())
    }

    @Test
    fun quitarLoRetiraEnElOtroMovil() {
        val (ana, bruno) = emparejados()
        val id = ana.engine.publicarReel("reel.mp4", clip(), "se va")
        espera("llega a Bruno") { historiasDe(bruno, ana.peerId) != null }
        val enBruno = historiasDe(bruno, ana.peerId)!!.clips[0].id
        espera("y esta confirmado") { mias(ana).first().entrega == (1 to 1) }

        ana.engine.quitarReel(id)
        assertTrue("en Ana desaparece al momento", mias(ana).isEmpty())
        assertFalse(File(ana.adjuntos, id).exists())
        espera("y en Bruno tambien") { historiasDe(bruno, ana.peerId) == null }
        assertFalse("con su fichero", File(bruno.adjuntos, enBruno).exists())
        assertFalse("y sin dejar una burbuja", mensajes(bruno, ana.peerId).any { it.borradoRemoto })
    }

    @Test
    fun caducaEnLosDosLadosYRetiraDeLaColaLoQueNoSalio() {
        val (ana, bruno) = emparejados()
        val id = ana.engine.publicarReel("reel.mp4", clip(), "fugaz", vidaMs = 1_500)
        espera("llega a Bruno antes de caducar") { historiasDe(bruno, ana.peerId) != null }
        val enBruno = historiasDe(bruno, ana.peerId)!!.clips[0].id
        Thread.sleep(1_700)
        ana.engine.purgeEphemeral()
        bruno.engine.purgeEphemeral()
        assertTrue("Ana ya no la tiene", mias(ana).isEmpty())
        assertFalse(File(ana.adjuntos, id).exists())
        assertTrue("Bruno tampoco", historiasDe(bruno, ana.peerId) == null)
        assertFalse(File(bruno.adjuntos, enBruno).exists())

        // Bruno se va; la copia de un clip breve se queda en cola y caduca alli.
        bruno.engine.close()
        val breve = ana.engine.publicarReel("reel2.mp4", clip(), "no llega", vidaMs = 1_000)
        espera("la copia esta en cola") { ana.storage.pendingOutgoingIds(bruno.peerId).isNotEmpty() }
        Thread.sleep(1_200)
        ana.engine.purgeEphemeral()
        assertTrue("fuera de la cola, no «failed»", ana.storage.pendingOutgoingIds(bruno.peerId).isEmpty())
        assertTrue(ana.storage.copiasDeReel(breve).isEmpty())
        ana.engine.retryNow(bruno.peerId, todo = true)
        assertTrue("y «Ahora» no la revive", ana.storage.pendingOutgoingIds(bruno.peerId).isEmpty())
        assertFalse(File(ana.adjuntos, breve).exists())
    }

    @Test
    fun unClipQueLlegaCaducadoSeConfirmaYNoSeGuarda() {
        val (ana, bruno) = emparejados()
        // Caduca antes de nacer: llega, se confirma y no se guarda.
        val id = ana.engine.publicarReel("reel.mp4", clip(), "tarde", vidaMs = -1_000)
        assertEquals("sale una copia", 1, ana.storage.copiasDeReel(id).size)
        espera("Ana ve la copia confirmada") { ana.storage.copiasDeReel(id).all { it.state == "acked" } }
        Thread.sleep(300)
        assertTrue("Bruno no la guarda", historiasDe(bruno, ana.peerId) == null)
        assertTrue("ni deja fichero", bruno.adjuntos.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun responderYReaccionarCitanElClip() {
        val (ana, bruno) = emparejados()
        ana.engine.publicarReel("reel.mp4", clip(), "¿que os parece?")
        espera("llega a Bruno") { historiasDe(bruno, ana.peerId) != null }
        val enBruno = historiasDe(bruno, ana.peerId)!!.clips[0].id

        bruno.engine.reaccionar(ana.peerId, enBruno, "🔥")
        espera("Ana ve la reaccion en su historia") { mias(ana).first().reacciones.any { it.peerId == bruno.peerId && it.emoji == "🔥" } }
        bruno.engine.reaccionar(ana.peerId, enBruno, "🔥")
        espera("quitarla la quita") { mias(ana).first().reacciones.isEmpty() }

        bruno.engine.sendText(ana.peerId, "me encanta", replyTo = enBruno)
        espera("Ana recibe la respuesta privada") { mensajes(ana, bruno.peerId).any { it.body == "me encanta" } }
        val enAna = mensajes(ana, bruno.peerId).first { it.body == "me encanta" }
        assertTrue("con la cita a la historia", enAna.cita?.historia == true)
        assertEquals("¿que os parece?", enAna.cita?.texto)
        assertTrue("y es mia", enAna.cita?.mia == true)
        val propia = mensajes(bruno, ana.peerId).first { it.body == "me encanta" }
        assertTrue(propia.cita?.historia == true && propia.cita?.mia == false)
        espera("el autor cuenta la respuesta") { mias(ana).first().respuestas == 1 }
    }

    @Test
    fun soloConWifiHaceEsperarAlClipYANadaMas() {
        val (ana, bruno) = emparejados()
        ana.engine.setReelsSoloWifi(true)
        ana.engine.redMedida = { true }
        ana.engine.publicarReel("reel.mp4", clip(), "espera")
        ana.engine.sendText(bruno.peerId, "esto si sale")
        espera("el texto llega") { mensajes(bruno, ana.peerId).any { it.body == "esto si sale" } }
        Thread.sleep(500)
        assertTrue("el clip espera", historiasDe(bruno, ana.peerId) == null)
        assertTrue(mias(ana).first().entrega == (0 to 1))
        ana.engine.redMedida = { false }
        ana.engine.processRetryTick()
        espera("con Wi-Fi sale") { historiasDe(bruno, ana.peerId) != null }
    }

    @Test
    fun laAudienciaRespetaExcluidosYSoloVerificados() {
        val (ana, bruno) = emparejados()
        assertEquals(1, ana.engine.audienciaReels().size)
        ana.engine.setReelsExcluido(bruno.peerId, true)
        assertTrue(ana.engine.audienciaReels().isEmpty())
        assertTrue(contacto(ana, bruno.peerId).reelsExcluido)
        ana.engine.setReelsExcluido(bruno.peerId, false)
        ana.engine.setReelsSoloVerificados(true)
        assertTrue("sin verificar, fuera", ana.engine.audienciaReels().isEmpty())
        ana.storage.setVerified(bruno.peerId, true)
        assertEquals(1, ana.engine.audienciaReels().size)
        assertEquals(1 to Reels.BYTES_EN_CABLE * 2, ana.engine.costeReel(2))

        // Ocultar las de un contacto es local: se reciben, no se pintan.
        ana.engine.publicarReel("reel.mp4", clip(), "oculta")
        espera("llega a Bruno") { historiasDe(bruno, ana.peerId) != null }
        bruno.engine.setReelsOcultos(ana.peerId, true)
        assertTrue(historiasDe(bruno, ana.peerId) == null)
        assertEquals("pero sigue guardada", 1, bruno.storage.reelsVivos(System.currentTimeMillis()).size)
        bruno.engine.setReelsOcultos(ana.peerId, false)
        assertTrue(historiasDe(bruno, ana.peerId) != null)
    }

    @Test
    fun vaciarNoTocaLasHistoriasYBorrarElContactoSi() {
        val (ana, bruno) = emparejados()
        ana.engine.publicarReel("reel.mp4", clip(), "queda")
        espera("llega a Bruno") { historiasDe(bruno, ana.peerId) != null }
        val id = historiasDe(bruno, ana.peerId)!!.clips[0].id
        bruno.engine.clearConversation(ana.peerId)
        assertTrue("la conversacion se vacia", mensajes(bruno, ana.peerId).isEmpty())
        assertTrue("la historia sigue", historiasDe(bruno, ana.peerId) != null)
        assertTrue(File(bruno.adjuntos, id).exists())
        bruno.engine.deleteContact(ana.peerId)
        assertTrue("con el contacto se va", bruno.engine.state.value.historias.isEmpty())
        assertFalse(File(bruno.adjuntos, id).exists())
    }

    /** Igual que en ColaTrasRehacerSesionJvmTest: un estado ajeno encima y reinicio. */
    private fun romperSesion(quien: Nodo, peer: String) {
        val ajeno = nodo("intruso")
        ajeno.engine.addContactFromInvitation(quien.engine.createInvitation("x"), "X")
        val estadoAjeno = ajeno.storage.loadRatchetStateJson(quien.peerId)!!
        quien.storage.saveRatchetState(peer, estadoAjeno)
        quien.reiniciar()
    }

    @Test
    fun alRehacerLaSesionLaCopiaEnColaSeRecifraYLlega() {
        val (ana, bruno) = emparejados()
        romperSesion(bruno, ana.peerId)
        repeat(FALLOS_SESION_ROTA) { i -> ana.engine.sendText(bruno.peerId, "ilegible $i") }
        espera("Bruno marca la sesion como rota") { contacto(bruno, ana.peerId).sesionRota }

        // Bruno publica con la sesion rota: la copia sale cifrada con ella y Ana no la abre.
        val id = bruno.engine.publicarReel("reel.mp4", clip(), "tras la rotura")
        espera("la copia salio sin confirmar") {
            bruno.storage.copiasDeReel(id).any { it.state != "acked" } && bruno.storage.pendingOutgoingIds(ana.peerId).isNotEmpty()
        }
        Thread.sleep(400)
        assertTrue("Ana no la tiene", historiasDe(ana, bruno.peerId) == null)

        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        espera("recifrada, llega a Ana") { historiasDe(ana, bruno.peerId)?.clips?.firstOrNull()?.pie == "tras la rotura" }
        espera("y se confirma con su id de siempre") { bruno.storage.copiasDeReel(id).all { it.state == "acked" } }
        // El estado de la interfaz se refresca despues del ACK (17-10-2026: fallaba
        // a veces con (0, 1) al leerlo justo tras la condicion del almacen).
        espera("y la entrega llega a la interfaz") { mias(bruno).firstOrNull()?.entrega == (1 to 1) }
        assertEquals(1 to 1, mias(bruno).first().entrega)
    }
}
