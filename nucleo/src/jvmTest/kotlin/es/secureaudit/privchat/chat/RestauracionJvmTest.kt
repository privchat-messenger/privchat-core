package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.IdentityStore
import es.secureaudit.p2pmsg.storage.PrekeyStore
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.storage.Sellado
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Restaurar una copia en un aparato limpio (docs/diseno-copia-periodica.md
 * §2 y §10.2), con la divergencia provocada **como pasa en la vida**: copia
 * de la base de Ana; Ana y Bruno siguen hablando (varios pasos DH); Carla y
 * Ana tambien, pero Carla fue quien añadio a Ana; y Dani solo le escribe a
 * Ana. Ana pierde el telefono (su motor se cierra), le escriben mientras, y
 * se restaura la copia en un motor nuevo.
 *
 * Lo que se afirma es la regla central: **un ratchet restaurado nunca
 * cifra**. Y que la conversacion vuelve por los dos caminos: rehecha sola
 * donde Ana tiene la invitacion (Bruno) y con el toque donde no (Carla).
 */
class RestauracionJvmTest {

    private lateinit var raiz: File

    /** Cuenta lo que sale por el transporte, por direccion de destino. */
    private class Espia(private val interior: LoopbackTransport) : Transport {
        val enviados = CopyOnWriteArrayList<Pair<String, ByteArray>>()
        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            enviados.add(address to data.copyOf())
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
        fun hacia(direccion: String) = enviados.count { it.first == direccion }
        fun stop() = interior.stop()
    }

    /** Sellado de mentira: aqui no hay Keystore, y no hace falta. */
    private class SelladoFalso : Sellado {
        override fun sellar(alias: String, claro: ByteArray): ByteArray = ByteArray(claro.size) { (claro[it].toInt() xor 0x5A).toByte() }
        override fun abrir(alias: String, sellado: ByteArray): ByteArray = ByteArray(sellado.size) { (sellado[it].toInt() xor 0x5A).toByte() }
        override fun existe(alias: String): Boolean = true
        override fun destruir(alias: String) {}
    }

    /**
     * Un aparato: identidad y prekeys EN DISCO (como la app), porque cerrar el
     * motor borra las claves en memoria (lote de endurecimiento) y un motor
     * nuevo tiene que releerlas, igual que al abrir la app.
     */
    private inner class Nodo(val etiqueta: String) {
        val dir = File(raiz, etiqueta).also { it.mkdirs() }
        private val clave = ByteArray(32) { 1 }
        val identity: IdentityKeyPair get() = IdentityStore(dir, SelladoFalso(), contentKey = clave).loadOrCreate()
        val peerId: String = identity.peerId
        val db = File(dir, "privchat.db")
        lateinit var storage: SecureStorage
        lateinit var engine: ChatEngine
        lateinit var espia: Espia
        var abierto = false

        val direccion: String get() = "loopback://$peerId"

        init { abrir() }

        private fun abrirAlmacen(): SecureStorage =
            SecureStorage(AlmacenJdbc.abrir(db.absolutePath, "clave-de-prueba".toCharArray()))

        fun abrir() {
            storage = abrirAlmacen()
            espia = Espia(LoopbackTransport(direccion))
            val id = identity
            engine = ChatEngine(
                identity = id, prekeys = PrekeyStore(dir, SelladoFalso(), contentKey = clave).cargar(id), storage = storage, transport = espia,
                displayName = etiqueta, attachmentsDir = File(dir, "attachments"), contentKey = clave.copyOf(),
            ).also {
                // Esta clase prueba la restauracion de siempre (rehacer y toque); la cura automatica de la 2.24.0 se apaga aqui.
                it.curacionAutomatica = false
                it.start()
            }
            abierto = true
        }

        /** El telefono se pierde: nada mas suyo sale ni entra. */
        fun perder() {
            if (!abierto) return
            runCatching { engine.close() }
            runCatching { espia.stop() }
            abierto = false
        }

        fun copia(): File = File(raiz, "$etiqueta-copia.db").also { storage.instantaneaEn(it) }

        /** Un aparato limpio con la copia colocada y la marca de restauracion. */
        fun restaurarDesde(copia: File) {
            perder()
            for (s in listOf("", "-wal", "-shm", "-journal")) File(dir, "privchat.db$s").delete()
            copia.copyTo(db)
            val s = abrirAlmacen()
            s.setSetting(Restauracion.PENDIENTE, Restauracion.FASE_COLOCADA)
            s.setSetting(Restauracion.FECHA, "1792000000")
            s.setSetting(Restauracion.GENERACION, "3")
            s.close()
            abrir()
        }
    }

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(etiqueta: String): Nodo = Nodo(etiqueta).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-restauracion").toFile()
    }

    @After
    fun limpiar() {
        for (n in nodos) n.perder()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, limiteMs: Long = 30_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + limiteMs
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(n: Nodo, peer: String) = n.engine.state.value.messages(peer)
    private fun cuerpos(n: Nodo, peer: String) = mensajes(n, peer).map { it.body }
    private fun contacto(n: Nodo, peer: String) = n.engine.state.value.contacts.first { it.peerId == peer }

    /** [quien] añade a [aQuien] con su invitacion: quien guarda el bundle del otro es [quien]. */
    private fun anade(quien: Nodo, aQuien: Nodo) {
        quien.engine.addContactFromInvitation(aQuien.engine.createInvitation(quien.etiqueta), aQuien.etiqueta)
        quien.engine.sendText(aQuien.peerId, "hola de ${quien.etiqueta}")
        espera("el saludo de ${quien.etiqueta} llega a ${aQuien.etiqueta}") {
            cuerpos(aQuien, quien.peerId).contains("hola de ${quien.etiqueta}")
        }
    }

    private fun charla(a: Nodo, b: Nodo, rondas: Int, marca: String) {
        repeat(rondas) { i ->
            a.engine.sendText(b.peerId, "$marca a$i")
            espera("$marca a$i llega") { cuerpos(b, a.peerId).contains("$marca a$i") }
            b.engine.sendText(a.peerId, "$marca b$i")
            espera("$marca b$i llega") { cuerpos(a, b.peerId).contains("$marca b$i") }
        }
    }

    /**
     * El escenario entero de §10.2, en una sola prueba porque los cuatro
     * contactos comparten la misma copia y la misma restauracion.
     */
    @Test
    fun laCopiaDeAnaSeRestauraYLaConversacionVuelvePorLosDosCaminos() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        val carla = nodo("carla")
        val dani = nodo("dani")
        anade(ana, bruno)      // Ana tiene el bundle de Bruno
        anade(carla, ana)      // Carla tiene el bundle de Ana; Ana no tiene el de Carla
        anade(dani, ana)       // Dani tiene el bundle de Ana
        charla(ana, bruno, 2, "antes")
        charla(ana, carla, 1, "antes")
        val invitacionAbierta = ana.engine.createInvitation("abierta")
        assertTrue(invitacionAbierta.isNotEmpty())

        // Dia 0: la copia.
        val copia = ana.copia()

        // Dias 1-3: todos siguen hablando (varios pasos DH con Bruno y Carla).
        charla(ana, bruno, 3, "despues")
        charla(ana, carla, 2, "despues")
        val ratchetCarlaVivo = ana.storage.loadRatchetStateJson(carla.peerId)!!

        // Dia 3: Ana pierde el telefono. Le escriben mientras no esta.
        ana.perder()
        bruno.engine.sendText(ana.peerId, "pendiente 1 de bruno")
        bruno.engine.sendText(ana.peerId, "pendiente 2 de bruno")
        dani.engine.sendText(ana.peerId, "pendiente de dani")
        Thread.sleep(300)
        assertTrue("lo de Bruno se queda en su cola", mensajes(bruno, ana.peerId).filter { it.outgoing }.any { it.body == "pendiente 2 de bruno" })

        // Se restaura la copia del dia 0 en un aparato limpio.
        ana.restaurarDesde(copia)
        // Los demas reintentan su cola al verla volver (en la vida, el backoff
        // de 30 s; aqui se adelanta para no esperar).
        bruno.engine.retryEverythingNow()
        dani.engine.retryEverythingNow()

        // --- La parte local, nada mas arrancar ---
        assertEquals("las tres sesiones en cuarentena", setOf(bruno.peerId, carla.peerId, dani.peerId), ana.engine.cuarentenas())
        assertEquals(Restauracion.FASE_LOCAL, Restauracion.fase(ana.storage))
        assertTrue("la invitacion abierta se revoco", ana.storage.listInvitations().filter { it.usedBy == null }.all { it.revoked })
        assertTrue("las usadas no se tocan", ana.storage.listInvitations().any { it.usedBy != null && !it.revoked })
        val tarjeta = ana.engine.state.value.restauracion
        assertNotNull(tarjeta)
        assertEquals(3, tarjeta!!.total)
        assertEquals(1792000000L, tarjeta.fechaCopiaSegundos)
        // La copia era de antes del ultimo tramo: el ratchet con Carla es el viejo.
        val ratchetCarlaRestaurado = ana.storage.loadRatchetStateJson(carla.peerId)!!
        assertFalse(ratchetCarlaRestaurado == ratchetCarlaVivo)

        // --- Un ratchet restaurado NUNCA cifra ---
        val enviadosAntes = ana.espia.enviados.size
        ana.engine.sendText(carla.peerId, "esto espera")
        ana.engine.sendText(bruno.peerId, "esto tambien espera")
        assertFalse(ana.engine.sendDummy(carla.peerId))
        ana.engine.processRetryTick()
        Thread.sleep(300)
        assertEquals("ni un sobre con la sesion vieja", enviadosAntes, ana.espia.enviados.size)
        assertEquals("el ratchet con Carla no se movio (nSend intacto)", ratchetCarlaRestaurado, ana.storage.loadRatchetStateJson(carla.peerId))
        assertTrue("el texto espera sin cifrar", ana.storage.textosDiferidos(carla.peerId).map { it.body } == listOf("esto espera"))
        assertEquals("y la cola de reintentos no lo tiene", 0, ana.storage.dueForRetry(carla.peerId).size)

        // --- Con red: rehacer donde hay invitacion, tocar donde no ---
        ana.engine.retryEverythingNow()

        // (a) Bruno: Ana tiene su invitacion -> rehecha sola; Bruno adopta el
        //     handshake, recifra su cola y lo pendiente llega.
        espera("la cuarentena con Bruno se levanta") { bruno.peerId !in ana.engine.cuarentenas() }
        espera("lo pendiente de Bruno llega recifrado") {
            cuerpos(ana, bruno.peerId).containsAll(listOf("pendiente 1 de bruno", "pendiente 2 de bruno"))
        }
        espera("y lo que Ana escribio esperando sale") { cuerpos(bruno, ana.peerId).contains("esto tambien espera") }
        ana.engine.sendText(bruno.peerId, "vuelta")
        espera("dos sentidos con Bruno") { cuerpos(bruno, ana.peerId).contains("vuelta") }

        // (b) Carla: Ana no tiene su invitacion -> tres toques; Carla ve el boton.
        espera("Carla marca la sesion rota") { contacto(carla, ana.peerId).sesionRota }
        assertTrue("y puede rehacerla ella", contacto(carla, ana.peerId).puedoRehacerSesion)
        assertEquals("exactamente los tres toques, nada mas, hacia Carla", FALLOS_SESION_ROTA, ana.espia.hacia(carla.direccion))
        assertTrue("Ana sigue en cuarentena con Carla", carla.peerId in ana.engine.cuarentenas())
        assertEquals("y su ratchet sigue sin moverse", ratchetCarlaRestaurado, ana.storage.loadRatchetStateJson(carla.peerId))
        assertTrue("la tarjeta dice a quien hay que avisar", ana.engine.state.value.restauracion!!.esperando.contains("carla"))

        // (c) Carla pulsa: su handshake llega, Ana lo adopta, y lo diferido sale.
        assertTrue(carla.engine.rehacerSesion(ana.peerId))
        espera("la cuarentena con Carla se levanta") { carla.peerId !in ana.engine.cuarentenas() }
        espera("el texto que esperaba llega a Carla") { cuerpos(carla, ana.peerId).contains("esto espera") }
        carla.engine.sendText(ana.peerId, "te leo otra vez")
        espera("dos sentidos con Carla") { cuerpos(ana, carla.peerId).contains("te leo otra vez") }
        espera("y la marca de rota se cae") { !contacto(carla, ana.peerId).sesionRota }

        // (d) Dani, una epoca: lo que mando mientras Ana no estaba SE LEE con la
        //     cuarentena (su cadena no avanzo mas de una epoca).
        espera("lo de Dani se lee en cuarentena") { cuerpos(ana, dani.peerId).contains("pendiente de dani") }
        assertTrue("sin que la cuarentena con Dani se levante", dani.peerId in ana.engine.cuarentenas())

        espera("la parte de red termina") { ana.engine.state.value.restauracion?.redHecha == true }
        assertEquals("ni un ACK ni nada hacia Dani salvo los toques", FALLOS_SESION_ROTA, ana.espia.hacia(dani.direccion))
        assertTrue("y sigue en cuarentena: solo Dani puede rehacer", dani.peerId in ana.engine.cuarentenas())
        val fin = ana.engine.state.value.restauracion!!
        assertEquals(2, fin.rehechas)
        assertEquals(listOf("dani"), fin.esperando)
        ana.engine.cerrarTarjetaRestauracion()
        assertEquals(null, ana.engine.state.value.restauracion)
    }

    /** Dos epocas por delante: lo que Dani mando ya no se lee, y Dani acaba viendo el boton. */
    @Test
    fun dosEpocasPorDelanteNoSeLeenYElOtroVeElBoton() {
        val ana = nodo("ana")
        val dani = nodo("dani")
        anade(dani, ana)
        val copia = ana.copia()
        // Dos pasos DH despues de la copia: Dani escribe, Ana contesta, Dani escribe.
        charla(dani, ana, 2, "epocas")
        ana.perder()
        dani.engine.sendText(ana.peerId, "ya no se lee")
        ana.restaurarDesde(copia)
        dani.engine.retryEverythingNow()
        ana.engine.retryEverythingNow()
        espera("Dani ve la sesion rota") { contacto(dani, ana.peerId).sesionRota }
        Thread.sleep(500)
        assertFalse(cuerpos(ana, dani.peerId).contains("ya no se lee"))
        assertTrue(contacto(dani, ana.peerId).puedoRehacerSesion)
        assertTrue(dani.engine.rehacerSesion(ana.peerId))
        espera("la cuarentena se levanta") { dani.peerId !in ana.engine.cuarentenas() }
        // Lo que Dani tenia en cola vuelve recifrado (fallo 79).
        espera("lo pendiente vuelve") { cuerpos(ana, dani.peerId).contains("ya no se lee") }
    }

    /** Lo que recibio el telefono viejo y confirmo no vuelve: la copia es vieja y la pantalla lo dice con la fecha. */
    @Test
    fun loConfirmadoDespuesDeLaCopiaNoVuelve() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        anade(ana, bruno)
        val copia = ana.copia()
        charla(ana, bruno, 1, "perdido")
        ana.restaurarDesde(copia)
        assertFalse(cuerpos(ana, bruno.peerId).any { it.startsWith("perdido") })
        assertTrue(cuerpos(bruno, ana.peerId).any { it.startsWith("perdido") })
        assertEquals(1792000000L, ana.engine.state.value.restauracion!!.fechaCopiaSegundos)
    }
}
