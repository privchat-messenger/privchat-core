package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro
import es.secureaudit.p2pmsg.SumideroConsola
import es.secureaudit.p2pmsg.crypto.AlmacenPrekeys
import es.secureaudit.p2pmsg.crypto.ClavePrivadaX25519
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.protocol.PeticionPaqueteV3
import es.secureaudit.p2pmsg.protocol.ToqueSesion
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.AtiendeInvitaciones
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import es.secureaudit.p2pmsg.transport.TransporteInvitaciones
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
import java.util.Collections
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread

/**
 * La recuperación invisible (2.24.0, docs/diseno-recuperacion-invisible.md),
 * pieza a pieza y con dos motores reales sobre el bus local: las pruebas de
 * §7.1 y §10 que son JVM. Las de diagnóstico (`RecuperacionInvisibleDiagnosticoJvmTest`,
 * `RehacerOlgaDiagnosticoJvmTest`, `RevisionIndependienteRecuperacionJvmTest`)
 * cubren lo que describía la 2.23.1 y ahora pasa a verde.
 *
 * Papeles: Ana invita, Bruno usa la invitación. Quién es «el que rehace» (el de
 * `peer_id` menor, §4.3) lo decide el azar de las identidades: las pruebas
 * que lo necesitan lo miran y eligen el lado.
 */
class RecuperacionInvisibleJvmTest {

    private lateinit var raiz: File

    private class Espia(private val dentro: LoopbackTransport) :
        Transport by dentro, TransporteInvitaciones by dentro, AtiendeInvitaciones by dentro {
        val intentos: MutableList<Pair<String, ByteArray>> = Collections.synchronizedList(mutableListOf())
        /** Direcciones a las que no se entrega nada (el onion no contesta), aunque su `PCIF` sí se atienda. */
        val sordos: MutableSet<String> = Collections.synchronizedSet(mutableSetOf())
        override fun send(address: String, data: ByteArray): Boolean {
            intentos.add(address to data.copyOf())
            if (address in sordos) return false
            return dentro.send(address, data)
        }
        override fun enviarRelleno(address: String, data: ByteArray): Boolean = send(address, data)
    }

    /** Prekeys que rotan como `PrekeyStore` (una generación nueva delante, cuatro como mucho). */
    private class PrekeysQueRotan(private val identity: IdentityKeyPair) : AlmacenPrekeys {
        val gens = mutableListOf(PrekeyBundle.generate(identity, numOneTime = 0))
        private val otps = LinkedHashMap<String, ClavePrivadaX25519>()
        private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        @Synchronized fun rotar() {
            gens.add(0, PrekeyBundle.generate(identity, numOneTime = 0))
            while (gens.size > 4) gens.removeAt(gens.size - 1)
        }
        @Synchronized override fun vigente() = gens.first()
        @Synchronized override fun generaciones() = gens.toList()
        @Synchronized override fun nuevaOtp(inviteId: String): ByteArray {
            val par = CryptoPrimitives.generateX25519()
            otps[hex(par.publicKey)] = par.jcaPrivate
            return par.publicKey
        }
        @Synchronized fun otpsVivas(): Int = otps.size
        @Synchronized override fun otpPrivada(publica: ByteArray) = otps[hex(publica)]
        @Synchronized override fun consumirOtp(publica: ByteArray) { otps.remove(hex(publica)) }
        override fun mantenimiento(ahoraMs: Long) = false
        override fun rotarAhora(): Boolean { rotar(); return true }
        override fun olvidarClaves() {}
    }

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeysQueRotan(identity)
        val direccion = "loopback://${identity.peerId}"
        val espia = Espia(LoopbackTransport(direccion))
        var storage = abrir()
        var engine = crear()
        val peerId: String get() = identity.peerId
        private fun abrir() = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave".toCharArray()))
        private fun crear() = ChatEngine(identity, prekeys, storage, espia, "", File(raiz, "att_$etiqueta"), ByteArray(32) { 1 }).also {
            it.esperaToqueS = 3.0
            it.start()
        }
        /** El proceso muere y vuelve: el motor relee la base (ratchets, curaciones, cola). */
        fun reiniciar() {
            engine.close(); storage = abrir(); engine = crear()
        }
        fun cerrar() { runCatching { engine.close() }; runCatching { storage.close() } }
    }

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(e: String) = Nodo(e).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-invisible-2").toFile()
        Registro.sumidero = SumideroConsola(Registro.Nivel.INFO)
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
        Registro.sumidero = SumideroConsola(Registro.Nivel.AVISO)
    }

    private fun llega(ms: Long = 20_000, c: () -> Boolean): Boolean {
        val fin = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < fin) { if (c()) return true; Thread.sleep(100) }
        return c()
    }

    private fun lee(n: Nodo, de: Nodo, t: String) = n.engine.state.value.messages(de.peerId).any { it.body == t && !it.outgoing }

    private fun confirmado(n: Nodo, a: Nodo, t: String) =
        n.engine.state.value.messages(a.peerId).any { it.body == t && it.outgoing && it.state == MessageState.ACKED }

    private fun idNuevo() = CryptoPrimitives.randomBytes(16).joinToString("") { "%02x".format(it) }

    /** Ana invita, Bruno la usa, y hablan en los dos sentidos con confirmación. */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("Bruno"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        assertTrue(llega { lee(ana, bruno, "hola") })
        ana.engine.sendText(bruno.peerId, "hola a ti")
        assertTrue(llega { lee(bruno, ana, "hola a ti") })
        assertTrue(llega { confirmado(ana, bruno, "hola a ti") })
        assertTrue(llega { confirmado(bruno, ana, "hola") })
        Thread.sleep(500)
        return ana to bruno
    }

    private fun hablanEnLosDosSentidos(ana: Nodo, bruno: Nodo, etiqueta: String, ms: Long = 20_000): Boolean {
        bruno.engine.sendText(ana.peerId, "de Bruno $etiqueta")
        ana.engine.sendText(bruno.peerId, "de Ana $etiqueta")
        val anaLee = llega(ms) { lee(ana, bruno, "de Bruno $etiqueta") }
        val brunoLee = llega(ms) { lee(bruno, ana, "de Ana $etiqueta") }
        val anaConfirmada = llega(ms) { confirmado(ana, bruno, "de Ana $etiqueta") }
        val brunoConfirmado = llega(ms) { confirmado(bruno, ana, "de Bruno $etiqueta") }
        System.err.println("RESULTADO $etiqueta: Ana lee=$anaLee, Bruno lee=$brunoLee, Ana confirmada=$anaConfirmada, Bruno confirmado=$brunoConfirmado")
        return anaLee && brunoLee && anaConfirmada && brunoConfirmado
    }

    /** El de `peer_id` menor y el mayor, en ese orden. */
    private fun menorYMayor(a: Nodo, b: Nodo): Pair<Nodo, Nodo> = if (a.peerId < b.peerId) a to b else b to a

    private fun rehacenALaVez(x: Nodo, y: Nodo) {
        val listos = CountDownLatch(2)
        val hilos = listOf(
            thread { listos.countDown(); listos.await(); assertTrue(x.engine.rehacerSesion(y.peerId)) },
            thread { listos.countDown(); listos.await(); assertTrue(y.engine.rehacerSesion(x.peerId)) },
        )
        hilos.forEach { it.join() }
    }

    // ---------------- §4.4 con §10.1: el desempate del cruce ----------------

    /** Los dos en la 2.24.0 rehacen a la vez (cada uno pide el paquete fresco del otro por C-3): una sola sesión al final. */
    @Test
    fun losDosNuevosRehacenALaVezYConvergen() {
        val (ana, bruno) = emparejados()
        rehacenALaVez(ana, bruno)
        Thread.sleep(2_000)
        val primera = hablanEnLosDosSentidos(ana, bruno, "tras el cruce de dos nuevos")
        Thread.sleep(1_000)
        val segunda = hablanEnLosDosSentidos(ana, bruno, "segunda tanda")
        System.err.println("RESULTADO cruce nuevo/nuevo: primera=$primera segunda=$segunda")
        assertTrue("con los dos rehaciendo a la vez la conversación no vuelve en los dos sentidos", primera && segunda)
    }

    /** El menor es 2.24.0 y rechaza el apretón del mayor (2.23.1), que adopta el del menor por candidata. */
    @Test
    fun menorNuevoYMayorViejoRehacenALaVezYConvergen() {
        val (ana, bruno) = emparejados()
        val (menor, mayor) = menorYMayor(ana, bruno)
        mayor.engine.compatibilidad2231 = true
        // El viejo no pide ni sirve C-3: los dos rehacen con la invitación guardada del otro.
        mayor.storage.setPeerBundle(menor.peerId, Invitation.encode(idNuevo(), menor.direccion, "", menor.prekeys.vigente().bundle))
        menor.storage.setPeerBundle(mayor.peerId, Invitation.encode(idNuevo(), mayor.direccion, "", mayor.prekeys.vigente().bundle))
        rehacenALaVez(menor, mayor)
        Thread.sleep(2_000)
        val primera = hablanEnLosDosSentidos(ana, bruno, "tras el cruce menor nuevo / mayor viejo")
        Thread.sleep(1_000)
        val segunda = hablanEnLosDosSentidos(ana, bruno, "segunda tanda")
        assertTrue("el cruce con el mayor viejo no converge", primera && segunda)
    }

    /** El menor es 2.23.1 y rehace él (su botón); el mayor nuevo, que esperaba, adopta lo suyo. */
    @Test
    fun menorViejoRehaceYElMayorNuevoAdopta() {
        val (ana, bruno) = emparejados()
        val (menor, mayor) = menorYMayor(ana, bruno)
        menor.engine.compatibilidad2231 = true
        val inviteId = idNuevo()
        menor.storage.setPeerBundle(mayor.peerId, Invitation.encode(inviteId, mayor.direccion, "", mayor.prekeys.vigente().bundle))
        assertTrue(menor.engine.rehacerSesion(mayor.peerId))
        Thread.sleep(1_500)
        assertTrue("el mayor nuevo no adoptó la sesión del menor viejo", hablanEnLosDosSentidos(ana, bruno, "menor viejo rehace"))
    }

    /**
     * T1 en los DOS aparatos (§6 del diseño: «al cerrar un intento con éxito,
     * una vez por intento, en los dos aparatos»). El menor pulsa «Arreglar la
     * conversación» y rehace; el mayor no tenía ningún intento abierto y solo
     * adopta lo del otro. Visto por Tor real el 29-10: la línea salía solo en
     * el que rehizo.
     */
    @Test
    fun laLineaRestablecidaSaleEnLosDosAparatos() {
        val (ana, bruno) = emparejados()
        val (menor, mayor) = menorYMayor(ana, bruno)
        fun restablecida(n: Nodo, otro: Nodo): Double? {
            n.engine.refresh()
            return n.engine.state.value.contacts.firstOrNull { it.peerId == otro.peerId }?.curacion?.restablecidaEn
        }
        assertNull("antes no hay línea en el mayor", restablecida(mayor, menor))
        assertTrue("el menor no pudo arreglar la conversación", menor.engine.arreglarConversacion(mayor.peerId))
        // Con la suite entera (más de una hora de CPU ocupada) los 20 s de
        // siempre no bastaban: el plazo es holgado porque lo que se prueba es
        // que la línea sale, no lo deprisa que sale.
        assertTrue("tras arreglar", hablanEnLosDosSentidos(ana, bruno, "tras arreglar", ms = 60_000))
        val enLosDos = llega(90_000) {
            menor.engine.processRetryTick()
            mayor.engine.processRetryTick()
            Thread.sleep(200)
            restablecida(menor, mayor) != null && restablecida(mayor, menor) != null
        }
        System.err.println("RESULTADO T1: menor=${restablecida(menor, mayor)} mayor=${restablecida(mayor, menor)}")
        assertTrue("la línea «restablecida» no salió en los dos aparatos", enLosDos)
    }

    /**
     * 2.24.1: un sobre suyo que se cruza con mi apretón llega por la sesión
     * anterior aunque él adopte la nueva enseguida. Si después habla por la
     * nueva, la tiene: no hay segundo apretón ni segunda «restablecida» en su
     * lado (en la 2.24.0 sí, pasado `esperaToqueS`, si la conversación callaba).
     */
    @Test
    fun unSobreCruzadoPorLaAnteriorNoPideUnSegundoApreton() {
        val (ana, bruno) = emparejados()
        val (menor, mayor) = menorYMayor(ana, bruno)
        // Mi apretón no llega todavía; lo suyo a mí, sí.
        menor.espia.sordos.add(mayor.direccion)
        assertTrue(menor.engine.arreglarConversacion(mayor.peerId))
        assertTrue("el menor rehízo", llega { menor.storage.getPendingHandshake(mayor.peerId) != null })
        mayor.engine.sendText(menor.peerId, "cruzado")
        assertTrue("lo cruzado llega por la anterior", llega { lee(menor, mayor, "cruzado") })
        // Ahora sí llega el apretón: el mayor adopta y contesta por la nueva.
        menor.espia.sordos.remove(mayor.direccion)
        menor.engine.sendText(mayor.peerId, "por la nueva")
        menor.engine.retryNow(mayor.peerId, todo = true)
        assertTrue("el mayor lee por la nueva", llega { lee(mayor, menor, "por la nueva") })
        assertTrue("el ACK vuelve por la nueva", llega { confirmado(menor, mayor, "por la nueva") })
        // Pasa la espera del toque con la conversación callada.
        Thread.sleep(((menor.engine.esperaToqueS + 1.5) * 1000).toLong())
        repeat(5) { menor.engine.processRetryTick(); Thread.sleep(200) }
        Thread.sleep(1_000)
        val ui = curacionUi(menor, mayor)
        assertTrue("no hubo segundo apretón: ${ui?.apretones}", (ui?.apretones ?: 0) <= 1)
        assertEquals("el mayor restableció una sola vez", 1, curacionUi(mayor, menor)?.vecesEstaSemana)
        assertTrue("y siguen hablando", hablanEnLosDosSentidos(ana, bruno, "tras el cruce", ms = 60_000))
    }

    // ---------------- C-4 (§3.2, §4.1, §10.2) ----------------

    /** El paquete llega por el ratchet, se guarda, y con él rehace quien NO invitó (Ana) aunque el otro no conteste. */
    @Test
    fun elPaqueteC4LlegaYSirveParaRehacerAQuienNoInvito() {
        val (ana, bruno) = emparejados()
        // Bruno rota y anuncia su generación nueva con un retardo de como mucho 1 s.
        bruno.engine.retardoClavesMaxS = 1.0
        bruno.prekeys.rotar()
        bruno.engine.processRetryTick()
        Thread.sleep(1_500)
        bruno.engine.processRetryTick()
        assertTrue("Ana no recibió el paquete de claves de Bruno", llega { ana.storage.clavesVigentes(bruno.peerId) != null })
        assertTrue("Ana puede rehacer con el paquete C-4", ana.engine.puedoRehacerSesion(bruno.peerId))
        assertNull("Ana no tiene invitación guardada de Bruno", ana.storage.peerBundle(bruno.peerId))
        // Bruno desaparece: C-3 no contesta, y Ana rehace con el paquete C-4.
        LoopbackNetwork.unregister(bruno.direccion)
        assertTrue("Ana no pudo rehacer con el paquete que Bruno le mandó por el ratchet", ana.engine.rehacerSesion(bruno.peerId))
        bruno.espia.listen { bruno.engine.onWire(it) }
        ana.engine.sendText(bruno.peerId, "con tu paquete")
        ana.engine.retryNow(bruno.peerId, todo = true)
        assertTrue("Bruno no leyó a Ana tras rehacer ella con C-4", llega { lee(bruno, ana, "con tu paquete") })
        assertTrue("tras rehacer con C-4", hablanEnLosDosSentidos(ana, bruno, "tras C-4"))
    }

    /** La fila `claves` nace programada: ni un relleno entregado ni `retryNow` la sacan antes de su hora. */
    @Test
    fun elPaqueteC4NaceProgramadoYNoLoAdelantaNiElRellenoNiRetryNow() {
        val (ana, bruno) = emparejados()
        bruno.engine.retardoClavesMaxS = 600.0
        bruno.prekeys.rotar()
        bruno.engine.processRetryTick()
        val programadas = bruno.storage.programadosVencidos(System.currentTimeMillis() / 1000.0 + 700).filter { it.msgType == TIPO_CLAVES }
        assertEquals("una fila de claves programada para Ana", 1, programadas.size)
        repeat(3) { assertTrue(bruno.engine.sendDummy(ana.peerId)) }
        bruno.engine.retryNow(ana.peerId, todo = true)
        bruno.engine.processRetryTick(ana.peerId)
        Thread.sleep(1_500)
        assertEquals("la fila sigue programada", "programado", bruno.storage.messageState(programadas[0].id))
        assertNull("Ana no debe tener aún el paquete", ana.storage.clavesVigentes(bruno.peerId))
        assertTrue("hablan como siempre", hablanEnLosDosSentidos(ana, bruno, "con el paquete esperando su hora"))
    }

    // ---------------- C-3 (§3.1, §10.5) ----------------

    /** Un contacto obtiene el paquete fresco con una OTP; un tercero con las claves públicas, un MAC inventado o una repetición, «no disponible» del mismo tamaño. */
    @Test
    fun laPeticionC3SeSirveAlContactoYNoAUnTerceroNiRepetida() {
        val (ana, bruno) = emparejados()
        val deAna = ana.identity.publicBundle().x25519Public
        val k3 = PeticionPaqueteV3.clave(bruno.identity.x25519.jcaPrivate, deAna, bruno.peerId, ana.peerId)
        val ahora = System.currentTimeMillis() / 1000
        val buena = PeticionPaqueteV3.encode(k3, emisor = bruno.peerId, receptor = ana.peerId, ahoraSegundos = ahora)
        val respuesta = LoopbackNetwork.fetchInvitation(ana.direccion, buena)!!
        assertEquals("la respuesta mide lo de siempre", Invitation.RESPUESTA_BYTES, respuesta.size)
        val servida = Invitation.decodeRespuesta(respuesta)
        assertNotNull("Ana no sirvió el paquete a su contacto", servida)
        val parsed = Invitation.decode(Invitation.asPastableText(String(servida!!, Charsets.ISO_8859_1)))
        assertEquals("una OTP nueva", 1, parsed.bundle.oneTimePrekeysPublic.size)
        assertEquals(ana.peerId, parsed.peerId)
        // Repetida tal cual: no.
        val repetida = LoopbackNetwork.fetchInvitation(ana.direccion, buena)!!
        assertEquals(Invitation.RESPUESTA_BYTES, repetida.size)
        assertNull("una petición repetida no se sirve", Invitation.decodeRespuesta(repetida))
        // Un tercero con la identidad pública de Ana y el peer_id de Bruno: sin K3 no hay MAC.
        val mallory = nodo("mallory")
        val k3Falsa = PeticionPaqueteV3.clave(mallory.identity.x25519.jcaPrivate, deAna, bruno.peerId, ana.peerId)
        val falsa = PeticionPaqueteV3.encode(k3Falsa, emisor = bruno.peerId, receptor = ana.peerId, ahoraSegundos = ahora)
        val resp3 = LoopbackNetwork.fetchInvitation(ana.direccion, falsa)!!
        assertEquals(Invitation.RESPUESTA_BYTES, resp3.size)
        assertNull("un tercero obtuvo el paquete", Invitation.decodeRespuesta(resp3))
        // Alguien que no es contacto, con una clave cualquiera: tampoco, y sin fallar.
        val ajena = PeticionPaqueteV3.encode(k3Falsa, emisor = mallory.peerId, receptor = ana.peerId, ahoraSegundos = ahora)
        assertNull(Invitation.decodeRespuesta(LoopbackNetwork.fetchInvitation(ana.direccion, ajena)!!))
        // Y con el reloj 20 h mal, el contacto sigue sirviéndose (§2.7).
        val atrasada = PeticionPaqueteV3.encode(k3, emisor = bruno.peerId, receptor = ana.peerId, ahoraSegundos = ahora - 20 * 3600)
        assertNotNull("con 20 h de desviación no se sirve", Invitation.decodeRespuesta(LoopbackNetwork.fetchInvitation(ana.direccion, atrasada)!!))
        // Freno de tres por contacto y día: la cuarta válida no se sirve.
        val tercera = PeticionPaqueteV3.encode(k3, emisor = bruno.peerId, receptor = ana.peerId, ahoraSegundos = ahora)
        assertNotNull(Invitation.decodeRespuesta(LoopbackNetwork.fetchInvitation(ana.direccion, tercera)!!))
        val cuarta = PeticionPaqueteV3.encode(k3, emisor = bruno.peerId, receptor = ana.peerId, ahoraSegundos = ahora)
        assertNull("la cuarta en un día pasó el freno", Invitation.decodeRespuesta(LoopbackNetwork.fetchInvitation(ana.direccion, cuarta)!!))
    }

    /** El toque C-1 vale con el reloj hasta 24 h mal, y no más (§2.7). */
    @Test
    fun elToqueValeConElRelojVeinticuatroHorasMal() {
        val a = IdentityKeyPair.generate()
        val b = IdentityKeyPair.generate()
        val clave = ToqueSesion.clave(a.x25519.jcaPrivate, b.publicBundle().x25519Public, a.peerId, b.peerId)
        val ahora = System.currentTimeMillis() / 1000
        val toque = ToqueSesion.fabricar(clave, a.peerId, b.peerId, 200, ahora)
        assertNotNull(ToqueSesion.verificar(clave, a.peerId, b.peerId, toque, ahora + 23 * 3600))
        assertNotNull(ToqueSesion.verificar(clave, a.peerId, b.peerId, toque, ahora - 23 * 3600))
        assertNull(ToqueSesion.verificar(clave, a.peerId, b.peerId, toque, ahora + 26 * 3600))
    }

    // ---------------- §4.5: la sesión anterior en lectura ----------------

    /** Quien rehace sigue leyendo y confirmando lo que el otro manda por la sesión de antes, hasta que adopta la nueva. */
    @Test
    fun laSesionAnteriorEnLecturaLeeYConfirmaMientrasElOtroNoAdopta() {
        val (ana, bruno) = emparejados()
        // Bruno rehace con el onion de Ana sin contestar (ella sí le escribe): su apretón no llega.
        bruno.espia.sordos.add(ana.direccion)
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        assertTrue("Bruno conserva la anterior", bruno.storage.candidatas(ana.peerId).any { it.anterior })
        // Ana, que sigue en la sesión de antes, le escribe: Bruno lo lee por la anterior y lo confirma por ella
        // (el ACK no sale porque Ana no contesta: se guarda para el primer reintento hacia ella).
        val intentosAntes = bruno.espia.intentos.count { it.first == ana.direccion }
        ana.engine.sendText(bruno.peerId, "sigo en la de antes")
        assertTrue("Bruno no leyó por la sesión anterior", llega { lee(bruno, ana, "sigo en la de antes") })
        assertTrue("Bruno no intentó confirmar por la anterior", llega { bruno.espia.intentos.count { it.first == ana.direccion } > intentosAntes })
        // Y nada de contenido sale por la anterior: lo de Bruno espera en su cola hacia Ana.
        bruno.engine.sendText(ana.peerId, "por la nueva")
        Thread.sleep(1_000)
        assertFalse(lee(ana, bruno, "por la nueva"))
        // Ana vuelve a contestar: le llegan el ACK guardado (por la anterior), el apretón y lo pendiente; adopta y los dos leen.
        bruno.espia.sordos.remove(ana.direccion)
        bruno.engine.retryNow(ana.peerId, todo = true)
        assertTrue("Ana no recibió la confirmación por la anterior", llega { confirmado(ana, bruno, "sigo en la de antes") })
        assertTrue("Ana no adoptó la sesión nueva de Bruno", llega { lee(ana, bruno, "por la nueva") })
        assertTrue("tras adoptar", hablanEnLosDosSentidos(ana, bruno, "tras la anterior"))
        // La nueva se demuestra «por los dos» (§10.8) con el siguiente paquete de Ana por ella
        // (en la app, su siguiente relleno): entonces la anterior se olvida.
        Thread.sleep(500)
        assertTrue("segunda tanda por la nueva", hablanEnLosDosSentidos(ana, bruno, "segunda tanda por la nueva"))
        assertTrue("la anterior se olvida al demostrarse la nueva", llega { bruno.storage.candidatas(ana.peerId).none { it.anterior } })
    }

    // ---------------- 2.24.1: T2 dice quién no puede leer ----------------

    private fun curacionUi(n: Nodo, otro: Nodo): CuracionUi? {
        n.engine.refresh()
        return n.engine.state.value.contacts.firstOrNull { it.peerId == otro.peerId }?.curacion
    }

    /**
     * Yo SÍ le leo (lo suyo abre por la sesión de antes) y la conversación no se
     * cura: quien no puede leer es él. La banda T2 tiene que decirlo así, y el
     * dato sobrevive a que el proceso muera.
     */
    @Test
    fun noMeLeeCuandoLeoLoSuyoDuranteElIntento() {
        val (ana, bruno) = emparejados()
        val (menor, mayor) = menorYMayor(ana, bruno)
        // El mayor sirve C-3 pero no recibe nada: el apretón del menor no llega y el mayor sigue en la de antes.
        menor.espia.sordos.add(mayor.direccion)
        assertTrue(menor.engine.curar(mayor.peerId))
        assertTrue(llega { menor.storage.getPendingHandshake(mayor.peerId) != null })
        assertEquals("sin leer nada todavía", false, curacionUi(menor, mayor)?.noMeLee)
        mayor.engine.sendText(menor.peerId, "te escribo por la de antes")
        assertTrue("el menor no leyó por la sesión anterior", llega { lee(menor, mayor, "te escribo por la de antes") })
        val ui = curacionUi(menor, mayor)
        assertNotNull("el intento sigue abierto", ui)
        assertTrue("leo lo suyo y no se cura: es él quien no me lee", ui!!.noMeLee)
        menor.reiniciar()
        menor.espia.sordos.add(mayor.direccion)
        assertEquals("tras reiniciar", true, curacionUi(menor, mayor)?.noMeLee)
    }

    /** El otro no da ninguna señal (inalcanzable) y no he leído nada suyo: T2 dice que «no le llega», no que no me lee. */
    @Test
    fun noMeLeeEsFalsoSiNoHeLeidoNadaSuyo() {
        val (ana, bruno) = emparejados()
        val (menor, mayor) = menorYMayor(ana, bruno)
        LoopbackNetwork.unregister(mayor.direccion)
        menor.storage.setPeerBundle(mayor.peerId, Invitation.encode(idNuevo(), mayor.direccion, "", mayor.prekeys.vigente().bundle))
        assertTrue(menor.engine.curar(mayor.peerId))
        repeat(3) { menor.engine.processRetryTick() }
        Thread.sleep(1_000)
        val ui = curacionUi(menor, mayor)
        assertNotNull("la interfaz ve el intento", ui)
        assertFalse("sin leer nada suyo no se puede decir que no me lee", ui!!.noMeLee)
    }

    // ---------------- §4.3, §5.4: el freno y las fases ----------------

    /** Un intento por contacto cada 24 h y como mucho un apretón sin paquete fresco: tres «curar» seguidos son un apretón. */
    @Test
    fun elFrenoDejaUnIntentoAlDiaYUnApretonSinPaqueteFresco() {
        val (ana, bruno) = emparejados()
        val (menor, mayor) = menorYMayor(ana, bruno)
        // El mayor desaparece: C-3 no contesta y el menor rehace con la copia que tenga.
        LoopbackNetwork.unregister(mayor.direccion)
        val inviteId = idNuevo()
        menor.storage.setPeerBundle(mayor.peerId, Invitation.encode(inviteId, mayor.direccion, "", mayor.prekeys.vigente().bundle))
        assertTrue(menor.engine.curar(mayor.peerId))
        assertFalse("un segundo curar dentro de las 24 h no abre otro intento", menor.engine.curar(mayor.peerId))
        assertFalse(menor.engine.curar(mayor.peerId))
        repeat(3) { menor.engine.processRetryTick() }
        menor.engine.refresh()
        val ui = menor.engine.state.value.contacts.first { it.peerId == mayor.peerId }.curacion
        assertNotNull("la interfaz ve el intento", ui)
        assertEquals("un apretón, el de la copia guardada", 1, ui!!.apretones)
        assertEquals(CuracionUi.ESTADO_RESTABLECIENDO, ui.estado)
        assertNotNull("el apretón queda pendiente hacia el otro", menor.storage.getPendingHandshake(mayor.peerId))
        // Lo manual salta el freno una vez por hora: un apretón más, y no otro.
        assertTrue(menor.engine.arreglarConversacion(mayor.peerId))
        assertFalse(menor.engine.arreglarConversacion(mayor.peerId))
    }

    /** Un apretón con OTP que lleva más de cinco días sin entregarse se olvida y se vuelve a pedir paquete (§10.6). */
    @Test
    fun unApretonConOtpDeCincoDiasSinEntregarSeOlvida() {
        val (ana, bruno) = emparejados()
        val (menor, mayor) = menorYMayor(ana, bruno)
        // El mayor atiende la petición C-3 (sirve el paquete con OTP) pero no recibe nada: el apretón no llega.
        menor.espia.sordos.add(mayor.direccion)
        assertTrue(menor.engine.curar(mayor.peerId))
        assertTrue(llega { menor.storage.getPendingHandshake(mayor.peerId) != null })
        assertNotNull("el apretón quedó pendiente de salir", menor.engine.apretonPendienteDe(mayor.peerId))
        // Como si hubieran pasado seis días: el estado del intento, envejecido.
        val clave = PREFIJO_CURACION + mayor.peerId
        val partes = menor.storage.getSetting(clave)!!.split(';').toMutableList()
        val haceSeisDias = System.currentTimeMillis() / 1000.0 - 6 * 86400
        partes[4] = haceSeisDias.toString()
        partes[5] = "1"
        menor.storage.setSetting(clave, partes.joinToString(";"))
        // El proceso vuelve (relee el intento) y la revisión olvida el apretón y vuelve a pedir paquete.
        menor.reiniciar()
        menor.espia.sordos.add(mayor.direccion)
        menor.engine.processRetryTick()
        assertNull("el apretón con OTP de seis días sigue pendiente", menor.storage.getPendingHandshake(mayor.peerId))
    }

    // ---------------- §4.8: señales de vida ----------------

    /** Lo rendido se revive con una señal de vida del contacto, como mucho una vez por hora: cinco señales seguidas no son cinco envíos. */
    @Test
    fun unaSenalDeVidaReviveLoRendidoUnaVezPorHora() {
        val (ana, bruno) = emparejados()
        LoopbackNetwork.unregister(bruno.direccion)
        val id = idNuevo()
        ana.engine.sendText(bruno.peerId, "rendido", msgId = id)
        Thread.sleep(300)
        ana.storage.debugSeedTimes(id, System.currentTimeMillis() / 1000.0 - 25 * 3600, 0.0)
        ana.engine.processRetryTick(bruno.peerId)
        assertEquals("failed", ana.storage.messageState(id))
        // Bruno sigue sin estar; cinco rellenos suyos llegan a Ana (señales de vida).
        repeat(5) { assertTrue(bruno.engine.sendDummy(ana.peerId)); Thread.sleep(200) }
        Thread.sleep(1_000)
        ana.engine.processRetryTick(bruno.peerId)
        val fila = ana.storage.storedMessage(id)!!
        System.err.println("RESULTADO revivir: estado=${fila.state} intentos=${fila.attemptCount}")
        assertTrue("lo rendido no se revivió", fila.state != "failed")
        assertTrue("cinco señales en segundos no son cinco envíos (intentos=${fila.attemptCount})", fila.attemptCount <= 2)
        // Bruno vuelve y escribe: la señal de vida nueva (de verdad) lo lleva.
        bruno.espia.listen { bruno.engine.onWire(it) }
        bruno.engine.sendText(ana.peerId, "ya estoy")
        assertTrue(llega { lee(ana, bruno, "ya estoy") })
        assertTrue("lo rendido de hace un día no llegó", llega { lee(bruno, ana, "rendido") })
    }

    /** El relleno se reparte lejos de los mudos: con un contacto vivo y otro sin señal en 24 h, el relleno va al vivo. */
    @Test
    fun elRellenoEvitaAlContactoSinSenalDeVida() {
        val (ana, bruno) = emparejados()
        val carla = nodo("carla")
        carla.engine.addContactFromInvitation(ana.engine.createInvitation("Carla"), "Ana")
        carla.engine.sendText(ana.peerId, "hola")
        assertTrue(llega { lee(ana, carla, "hola") })
        Thread.sleep(500)
        // Carla lleva «un día» callada: su señal, envejecida en la base de Ana.
        ana.storage.anotarSenalDeVida(carla.peerId, System.currentTimeMillis() / 1000.0 - 25 * 3600)
        ana.storage.anotarSenalDeVida(carla.peerId, System.currentTimeMillis() / 1000.0 - 25 * 3600)
        ana.espia.intentos.clear()
        repeat(20) { assertTrue(ana.engine.sendDummyToRandomContact()) }
        val aCarla = ana.espia.intentos.count { it.first == carla.direccion }
        val aBruno = ana.espia.intentos.count { it.first == bruno.direccion }
        System.err.println("RESULTADO relleno: a Bruno=$aBruno, a Carla=$aCarla")
        assertEquals("el relleno fue a la contacto muda", 0, aCarla)
        assertEquals(20, aBruno)
    }

    // ---------------- §4.7: convivencia con una 2.23.1 ----------------

    /** Con una 2.23.1 al otro lado nada se rompe: C-4 se confirma y se tira, C-3 no se contesta, y siguen hablando. */
    @Test
    fun unaVersionAnteriorAlOtroLadoNoSeRompe() {
        val (ana, bruno) = emparejados()
        bruno.engine.compatibilidad2231 = true
        ana.engine.retardoClavesMaxS = 1.0
        ana.prekeys.rotar()
        ana.engine.processRetryTick()
        Thread.sleep(1_500)
        ana.engine.processRetryTick()
        // Bruno confirma el paquete (Ana lo ve confirmado) y no lo guarda.
        assertTrue("la fila de claves no se confirmó", llega { ana.storage.salientesEnCola(bruno.peerId).none { it.msgType == TIPO_CLAVES } })
        assertNull(bruno.storage.clavesVigentes(ana.peerId))
        // C-3 de Ana a Bruno: una 2.23.1 cierra el flujo sin contestar; Ana no tiene paquete de Bruno.
        assertFalse("Ana no debería poder rehacer sin paquete de Bruno", ana.engine.puedoRehacerSesion(bruno.peerId))
        assertFalse(ana.engine.rehacerSesion(bruno.peerId))
        assertTrue("siguen hablando", hablanEnLosDosSentidos(ana, bruno, "con una 2.23.1 al otro lado"))
    }
}
