package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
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
 * Fallo 79 (18-09-2026): lo que estaba en la cola cuando la sesión se rehace.
 *
 * Visto con dos móviles: «perfecto» y «que?» salieron cifrados
 * con la sesión rota, así que llegaban («enviado, sin confirmar») pero el otro
 * no los podía abrir y nunca los confirmaba. Rehacer la sesión arreglaba lo
 * nuevo y dejaba esos dos como zombis: los reintentos mandaban los mismos
 * bytes, la banda «sin confirmar» no se iba, y en cuanto el contacto escribía
 * algo la señal simétrica de la auditoría (C-1c) volvía a encender «no puede
 * leerme», con la sesión ya bien.
 *
 * Aquí se comprueba que al rehacer (desde cualquiera de los dos lados) lo que
 * esperaba se vuelve a cifrar con la sesión nueva, llega, se confirma con su
 * id de siempre, y las dos bandas se apagan; y que lo que no se puede
 * reconstruir (la foto de un solo uso) queda como «perdido», terminal, sin
 * seguir alimentando las bandas.
 */
class ColaTrasRehacerSesionJvmTest {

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
        raiz = Files.createTempDirectory("privchat-cola-rehacer").toFile()
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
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

    private fun mensajes(n: Nodo, peer: String) = n.engine.state.value.messages(peer)

    private fun contacto(n: Nodo, peer: String) =
        n.engine.state.value.contacts.first { it.peerId == peer }

    private fun ahora() = System.currentTimeMillis() / 1000.0

    /** Las dos bandas de la pantalla del chat, tal como las calcula la interfaz. */
    private fun bandaSinConfirmar(n: Nodo, peer: String) = mensajes(n, peer).any { it.entregaEnDuda(ahora()) }
    private fun bandaNoPuedeLeerme(n: Nodo, peer: String) = contacto(n, peer).sesionRota

    /** Ana invita, Bruno acepta: Bruno es quien guarda la invitación. */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        return ana to bruno
    }

    /**
     * Igual que en RecuperacionSesionJvmTest: un estado ajeno encima y reinicio.
     * Ojo al orden en las pruebas: aqui se rompe la sesion ENTERA, claves de
     * cabecera incluidas en cuanto Bruno cifra algo con ella, y a partir de
     * ahi Bruno no abre ningun sobre de Ana. Por eso la deteccion se provoca
     * antes de encolar nada. En el caso real (las capturas del 18-09) solo
     * estaba roto un sentido y el otro seguia leyendo.
     */
    private fun romperSesion(quien: Nodo, peer: String) {
        val ajeno = nodo("intruso")
        ajeno.engine.addContactFromInvitation(quien.engine.createInvitation("x"), "X")
        val estadoAjeno = ajeno.storage.loadRatchetStateJson(quien.peerId)!!
        assertFalse(quien.storage.loadRatchetStateJson(peer) == estadoAjeno)
        quien.storage.saveRatchetState(peer, estadoAjeno)
        quien.reiniciar()
    }

    /** Ana manda lo suficiente para que Bruno marque la sesión como rota. */
    private fun anaProvocaLaDeteccion(ana: Nodo, bruno: Nodo) {
        repeat(FALLOS_SESION_ROTA) { i -> ana.engine.sendText(bruno.peerId, "ilegible $i") }
        espera("Bruno marca la sesion como rota") { contacto(bruno, ana.peerId).sesionRota }
    }

    /** El caso de las capturas: dos textos y una reacción en cola, cifrados con la sesión rota. */
    @Test
    fun loQueEsperabaEnColaSeRecifraLlegaYSeConfirma() {
        val (ana, bruno) = emparejados()
        val saludoDeAna = mensajes(bruno, ana.peerId).first { it.body == "hola a ti" }.id
        romperSesion(bruno, ana.peerId)
        anaProvocaLaDeteccion(ana, bruno)

        bruno.engine.sendText(ana.peerId, "perfecto")
        bruno.engine.sendText(ana.peerId, "que?")
        bruno.engine.reaccionar(ana.peerId, saludoDeAna, "👍")
        espera("los tres salieron sin confirmar") {
            mensajes(bruno, ana.peerId).count { it.outgoing && it.state == MessageState.SENT_UNCONFIRMED } >= 2
        }
        // Llegaron pero Ana no los pudo abrir: en Bruno, entregados sin ACK.
        assertFalse(mensajes(ana, bruno.peerId).any { it.body == "perfecto" || it.body == "que?" })
        val idPerfecto = mensajes(bruno, ana.peerId).first { it.body == "perfecto" }.id
        assertTrue(mensajes(bruno, ana.peerId).filter { it.body == "perfecto" || it.body == "que?" }.all { it.state != MessageState.ACKED })

        assertTrue(bruno.engine.rehacerSesion(ana.peerId))

        // Sin que nadie escriba nada nuevo: lo que esperaba llega en orden…
        espera("Ana lee lo que esperaba en cola") {
            mensajes(ana, bruno.peerId).map { it.body }.let { "perfecto" in it && "que?" in it }
        }
        val cuerpos = mensajes(ana, bruno.peerId).map { it.body }
        assertTrue("el orden se conserva", cuerpos.indexOf("perfecto") < cuerpos.indexOf("que?"))
        espera("y la reaccion tambien") {
            mensajes(ana, bruno.peerId).first { it.body == "hola a ti" }.reacciones.any { it.emoji == "👍" }
        }
        // …con su id de siempre, así que el ACK confirma la fila original.
        espera("Bruno ve confirmado el mismo mensaje") {
            mensajes(bruno, ana.peerId).first { it.id == idPerfecto }.state == MessageState.ACKED
        }
        espera("todo lo de Bruno confirmado") {
            mensajes(bruno, ana.peerId).filter { it.outgoing }.all { it.state == MessageState.ACKED }
        }
        assertFalse("la banda «sin confirmar» se apaga", bandaSinConfirmar(bruno, ana.peerId))
        assertFalse("la banda «no puede leerme» se apaga", bandaNoPuedeLeerme(bruno, ana.peerId))
        assertFalse(contacto(bruno, ana.peerId).pending)
    }

    /**
     * La señal simétrica (C-1c) tal como se disparó en las capturas: un mensaje
     * mío con tres intentos sin ACK y el contacto escribiendo después. Rehacer
     * tiene que apagarla, y no puede volver cuando el contacto siga hablando.
     */
    @Test
    fun laSenalSimetricaSeApagaAlRehacerYNoVuelve() {
        val (ana, bruno) = emparejados()
        romperSesion(bruno, ana.peerId)
        bruno.engine.sendText(ana.peerId, "perfecto")
        val id = mensajes(bruno, ana.peerId).first { it.body == "perfecto" }.id
        // Tres intentos entregados sin respuesta (el backoff real tarda horas).
        repeat(INTENTOS_SIN_ACK) { bruno.storage.markAttempt(id, 0.0) }
        // Y algo suyo posterior en la conversación, como el «me alegro» de la captura:
        // es una señal de vida posterior a la última entrega (S1 de la 2.24.0, §10.4).
        bruno.storage.enqueueMessage(
            msgId = "a".repeat(32), peerId = ana.peerId, direction = "incoming",
            ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = "me alegro", msgType = "text",
        )
        Thread.sleep(20)
        // Pasado el margen de S1 (60 s desde la última entrega), como en la captura.
        bruno.storage.anotarSenalDeVida(ana.peerId, System.currentTimeMillis() / 1000.0 + bruno.storage.s1MargenS + 1)
        bruno.engine.refresh()
        assertTrue("la señal simetrica enciende la banda", bandaNoPuedeLeerme(bruno, ana.peerId))
        assertTrue(mensajes(bruno, ana.peerId).first { it.id == id }.attemptCount >= INTENTOS_SIN_ACK)

        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        // Nada más rehacer: la cuenta de intentos vuelve a cero y la banda cae.
        // Desde la 2.22.1 (fallo 111) el estado publicado es siempre el más
        // reciente: el reenvío que `rehacerSesion` lanza en segundo plano puede
        // haber gastado ya su primer intento con la sesión nueva, y esa foto
        // gana a la de «recién rehecha». Lo que importa es que la cuenta vieja
        // (tres sin ACK) se ha ido.
        assertTrue(mensajes(bruno, ana.peerId).first { it.id == id }.attemptCount <= 1)
        assertFalse("la banda cae al rehacer", bandaNoPuedeLeerme(bruno, ana.peerId))

        espera("«perfecto» llega a Ana con la sesion nueva") { mensajes(ana, bruno.peerId).any { it.body == "perfecto" } }
        espera("y Bruno lo ve confirmado") { mensajes(bruno, ana.peerId).first { it.id == id }.state == MessageState.ACKED }
        // El contacto vuelve a escribir: es justo lo que antes reencendía la banda.
        ana.engine.sendText(bruno.peerId, "hola")
        espera("Bruno lee a Ana") { mensajes(bruno, ana.peerId).any { it.body == "hola" } }
        assertFalse("y la banda no vuelve", bandaNoPuedeLeerme(bruno, ana.peerId))
        assertFalse(bandaSinConfirmar(bruno, ana.peerId))
    }

    /** El lado que NO rehace también tenía cola: se recifra al adoptar el handshake. */
    @Test
    fun elOtroExtremoRecifraSuColaAlAdoptarElHandshake() {
        val (ana, bruno) = emparejados()
        romperSesion(bruno, ana.peerId)
        // Lo de Ana hacia Bruno es lo que Bruno no descifra: son sus zombis.
        anaProvocaLaDeteccion(ana, bruno)
        assertFalse(mensajes(bruno, ana.peerId).any { it.body.startsWith("ilegible") })
        assertTrue(mensajes(ana, bruno.peerId).filter { it.body.startsWith("ilegible") }.none { it.state == MessageState.ACKED })

        assertTrue(bruno.engine.rehacerSesion(ana.peerId))

        // Ana no hace nada: adopta el handshake del relleno de Bruno y, con la
        // sesión nueva, vuelve a mandar lo que esperaba.
        espera("Bruno lee por fin lo que Ana tenia en cola") {
            (0 until FALLOS_SESION_ROTA).all { i -> mensajes(bruno, ana.peerId).any { it.body == "ilegible $i" } }
        }
        espera("y Ana lo ve confirmado") {
            mensajes(ana, bruno.peerId).filter { it.body.startsWith("ilegible") }.all { it.state == MessageState.ACKED }
        }
        assertFalse(bandaSinConfirmar(ana, bruno.peerId))
        espera("la marca de rota se cae en Bruno") { !bandaNoPuedeLeerme(bruno, ana.peerId) }
    }

    /** Un adjunto pequeño se reconstruye desde la copia local y llega entero. */
    @Test
    fun unAdjuntoEnColaSeRecifraDesdeLaCopiaLocal() {
        val (ana, bruno) = emparejados()
        romperSesion(bruno, ana.peerId)
        anaProvocaLaDeteccion(ana, bruno)
        val contenido = ByteArray(3000) { (it % 251).toByte() }
        bruno.engine.sendAttachment(ana.peerId, "foto.jpg", contenido, "un pie")
        // La fila del adjunto no cambia hasta que se confirman todos sus
        // fragmentos: es el fragmento el que sale «sin confirmar».
        val idAdjunto = mensajes(bruno, ana.peerId).first { it.attachment?.name == "foto.jpg" }.id
        espera("el fragmento salio sin confirmar") { bruno.storage.messageState("$idAdjunto-0") == "sent_unconfirmed" }
        assertFalse(mensajes(ana, bruno.peerId).any { it.attachment != null })

        assertTrue(bruno.engine.rehacerSesion(ana.peerId))

        espera("Ana recibe el adjunto") { mensajes(ana, bruno.peerId).any { it.attachment?.name == "foto.jpg" } }
        val recibido = mensajes(ana, bruno.peerId).first { it.attachment?.name == "foto.jpg" }
        assertTrue("el contenido es el mismo", ana.engine.readAttachment(recibido.attachment!!.id).contentEquals(contenido))
        espera("y en Bruno queda confirmado") {
            mensajes(bruno, ana.peerId).first { it.attachment?.name == "foto.jpg" }.state == MessageState.ACKED
        }
        assertFalse(bandaSinConfirmar(bruno, ana.peerId))
        assertFalse(bandaNoPuedeLeerme(bruno, ana.peerId))
    }

    /**
     * La foto de un solo uso no deja copia local a propósito: no se puede
     * volver a cifrar. Se da por perdida y se dice, y eso no enciende nada.
     */
    @Test
    fun laFotoDeUnSoloUsoSeDaPorPerdidaYNoAlimentaLasBandas() {
        val (ana, bruno) = emparejados()
        romperSesion(bruno, ana.peerId)
        anaProvocaLaDeteccion(ana, bruno)
        bruno.engine.sendAttachment(ana.peerId, "una.jpg", ByteArray(500) { 7 }, "", unaVez = true)
        bruno.engine.sendText(ana.peerId, "te la mando")
        espera("salieron sin confirmar") { mensajes(bruno, ana.peerId).any { it.body == "te la mando" && it.state == MessageState.SENT_UNCONFIRMED } }

        assertTrue(bruno.engine.rehacerSesion(ana.peerId))

        espera("el texto si llega") { mensajes(ana, bruno.peerId).any { it.body == "te la mando" } }
        espera("la foto queda como perdida") {
            mensajes(bruno, ana.peerId).first { it.attachment?.name == "una.jpg" }.state == MessageState.PERDIDO
        }
        espera("y el texto confirmado") { mensajes(bruno, ana.peerId).first { it.body == "te la mando" }.state == MessageState.ACKED }
        assertFalse("perdido no es «sin confirmar»", bandaSinConfirmar(bruno, ana.peerId))
        assertFalse(bandaNoPuedeLeerme(bruno, ana.peerId))
        assertFalse(contacto(bruno, ana.peerId).pending)
        // Ni «Ahora» ni que el contacto hable lo reviven: es terminal.
        bruno.engine.retryNow(ana.peerId, todo = true)
        assertEquals(MessageState.PERDIDO, mensajes(bruno, ana.peerId).first { it.attachment?.name == "una.jpg" }.state)
        ana.engine.sendText(bruno.peerId, "y la foto?")
        espera("Bruno lee a Ana") { mensajes(bruno, ana.peerId).any { it.body == "y la foto?" } }
        assertEquals(MessageState.PERDIDO, mensajes(bruno, ana.peerId).first { it.attachment?.name == "una.jpg" }.state)
        assertFalse(bandaNoPuedeLeerme(bruno, ana.peerId))
    }

    /**
     * Copia de grupo: Ana escribe al grupo con la sesión hacia el admin rota.
     * La copia del admin es un zombi (la de Bruno llega). Al rehacer con el
     * admin, la copia se reconstruye desde la fila lógica, el admin la lee y
     * la fila lógica de Ana queda confirmada.
     */
    @Test
    fun laCopiaDeGrupoSeRecifraDesdeSuFilaLogica() {
        val admin = nodo("admin")
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        for (m in listOf(ana, bruno)) {
            m.engine.addContactFromInvitation(admin.engine.createInvitation("m"), "Admin")
            m.engine.sendText(admin.peerId, "hola")
        }
        espera("el admin conoce a los dos") { admin.engine.state.value.contacts.size == 2 }
        for (m in listOf(ana, bruno)) {
            admin.engine.sendText(m.peerId, "hola a ti")
            espera("la respuesta del admin llega") { mensajes(m, admin.peerId).any { it.body == "hola a ti" } }
        }
        // Ana y Bruno con sesion directa, para que la copia de Ana a Bruno no
        // dependa de la presentacion del admin (que en loopback no corre).
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola ana")
        espera("Ana lee a Bruno") { mensajes(ana, bruno.peerId).any { it.body == "hola ana" } }
        ana.engine.sendText(bruno.peerId, "hola bruno")
        espera("Bruno lee a Ana") { mensajes(bruno, ana.peerId).any { it.body == "hola bruno" } }
        val ids = admin.engine.state.value.contacts.map { it.peerId }
        admin.engine.createGroup("Grupo", ids)
        espera("los dos tienen el grupo") {
            ana.engine.state.value.grupos.isNotEmpty() && bruno.engine.state.value.grupos.isNotEmpty()
        }
        val gid = admin.engine.state.value.grupos.first().groupId
        ana.engine.acceptGroupInvitation(gid)
        bruno.engine.acceptGroupInvitation(gid)
        espera("los tres activos en todos") {
            listOf(admin, ana, bruno).all { it.engine.state.value.grupo(gid)?.miembrosActivos == 3 }
        }
        espera("y los dos en lista") {
            ana.engine.state.value.grupo(gid)?.enLista == true && bruno.engine.state.value.grupo(gid)?.enLista == true
        }

        romperSesion(ana, admin.peerId)
        repeat(FALLOS_SESION_ROTA) { i -> admin.engine.sendText(ana.peerId, "ilegible $i") }
        espera("Ana marca rota la sesion con el admin") { contacto(ana, admin.peerId).sesionRota }

        ana.engine.sendGroupText(gid, "para todos")
        espera("Bruno lo lee") { mensajes(bruno, gid).any { it.body == "para todos" } }
        assertFalse("el admin no puede abrir su copia", mensajes(admin, gid).any { it.body == "para todos" })
        assertTrue(mensajes(ana, gid).first { it.body == "para todos" }.state != MessageState.ACKED)

        assertTrue(ana.engine.rehacerSesion(admin.peerId))
        espera("el admin lo lee tras rehacer") { mensajes(admin, gid).any { it.body == "para todos" } }
        espera("y la fila logica de Ana queda confirmada") {
            mensajes(ana, gid).first { it.body == "para todos" }.state == MessageState.ACKED
        }
        assertFalse(bandaSinConfirmar(ana, gid))
        espera("la marca de rota con el admin se cae") { !contacto(ana, admin.peerId).sesionRota }
    }
}
