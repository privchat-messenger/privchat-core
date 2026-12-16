package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro
import es.secureaudit.p2pmsg.SumideroConsola
import es.secureaudit.p2pmsg.crypto.AlmacenPrekeys
import es.secureaudit.p2pmsg.crypto.ClavePrivadaX25519
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.AtiendeInvitaciones
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import es.secureaudit.p2pmsg.transport.TransporteInvitaciones
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Collections
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread

/**
 * DIAGNÓSTICO para `docs/diseno-recuperacion-invisible.md` (27-10-2026). No
 * arregla nada: mide lo que el diseño necesita saber del motor tal como está
 * (2.23.1). Cada prueba afirma lo que el diseño da por supuesto; si una falla,
 * el documento lo recoge como hecho medido, no como suposición.
 *
 * Papeles: **Ana** (invitó), **Bruno**
 * (usó la invitación de Ana y guarda `peer_bundle`).
 *
 * 1. **Una sesión que funciona no caduca por estar parada.** Las prekeys rotan
 *    cada semana y se conservan cuatro generaciones; la invitación caduca a los
 *    28 días. Nada de eso toca el Double Ratchet de una sesión ya establecida:
 *    tras OCHO rotaciones en cada lado (dos meses) y un reinicio de los dos
 *    motores (estado leído del disco), los dos sentidos siguen leyéndose y
 *    confirmándose.
 * 2. **Los dos rehaciendo a la vez.** Con el cable C-4 del diseño los DOS lados
 *    tendrán la invitación del otro, así que los dos podrán rehacer. Aquí se
 *    mide qué hace el motor de la 2.23.1 cuando los dos rehacen a la vez (cada
 *    uno con la invitación del otro): si las candidatas y la prueba de frescura
 *    convergen en una sesión común o si cada lado se queda con la suya.
 * 3. **Rehacer dos veces seguidas desde lados distintos** (Bruno primero, se
 *    asienta, y después Ana): lo que pasaría con un rehacer automático sin
 *    regla de desempate cuando los dos detectan la rotura con minutos de
 *    diferencia.
 * 4-5. **El horizonte de 24 h de la cola** (ver el diseño, §2.8).
 * 6-8. **El teléfono con PIN puesto y el proceso muerto** (recepción bloqueada
 *    de la 1.25.0, `RecepcionBloqueada`): acepta y guarda sin abrir hasta 512
 *    sobres, no contesta nada, y al teclear el PIN los entrega en orden.
 *    Hasta la 2.23.1 el servicio los entregaba **después** de que
 *    `engine.start()` hubiera hecho el mantenimiento de prekeys; desde la
 *    2.24.0 entran por `engine.start(retenidos)`, **antes** (§4.8 regla 5),
 *    y aquí `desbloquear` modela eso: el motor se recrea con lo retenido,
 *    como hace `PrivChatServices.create`. Se mide: si el
 *    relleno (cada 20-90 s) lo llena y lo de después se pierde (6); qué ve
 *    el que escribe —repeticiones y «fallido» a las 24 h— aunque el sobre
 *    esté en el buzón (7); y si un apretón con OTP que esperó más de una
 *    semana se acepta al desbloquear (8).
 */
class RecuperacionInvisibleDiagnosticoJvmTest {

    private lateinit var raiz: File

    private class Espia(private val dentro: LoopbackTransport) :
        Transport by dentro, TransporteInvitaciones by dentro, AtiendeInvitaciones by dentro {
        val intentos: MutableList<Pair<String, ByteArray>> = Collections.synchronizedList(mutableListOf())

        /**
         * Direcciones «bloqueadas con el PIN» (pruebas 6-8): el proceso murió y
         * el servicio arrancó en recepción bloqueada (`RecepcionBloqueada`,
         * 1.25.0): acepta el flujo, guarda el sobre **sin abrirlo** y no
         * contesta nada. Tope de 512 y, lleno, se descarta el que llega
         * (`RecepcionBloqueada.guardar`). Para quien envía es una entrega.
         */
        val bloqueados: MutableSet<String> = Collections.synchronizedSet(mutableSetOf())
        val buzon: MutableMap<String, MutableList<ByteArray>> = Collections.synchronizedMap(mutableMapOf())
        val descartados = java.util.concurrent.atomic.AtomicInteger()

        override fun send(address: String, data: ByteArray): Boolean {
            intentos.add(address to data.copyOf())
            if (address in bloqueados) {
                val b = buzon.getOrPut(address) { Collections.synchronizedList(mutableListOf()) }
                if (b.size >= 512) descartados.incrementAndGet() else b.add(data.copyOf())
                return true
            }
            return dentro.send(address, data)
        }
        override fun enviarRelleno(address: String, data: ByteArray): Boolean = send(address, data)
    }

    /** Prekeys que rotan como `PrekeyStore` (una generación nueva delante, cuatro como mucho). */
    private class PrekeysQueRotan(private val identity: IdentityKeyPair) : AlmacenPrekeys {
        val gens = mutableListOf(PrekeyBundle.generate(identity, numOneTime = 0))
        private val otps = LinkedHashMap<String, ClavePrivadaX25519>()
        @Synchronized fun rotar() {
            gens.add(0, PrekeyBundle.generate(identity, numOneTime = 0))
            while (gens.size > 4) gens.removeAt(gens.size - 1)
        }
        @Synchronized override fun vigente() = gens.first()
        @Synchronized override fun generaciones() = gens.toList()
        @Synchronized override fun nuevaOtp(inviteId: String): ByteArray {
            val par = CryptoPrimitives.generateX25519()
            otps[par.publicKey.joinToString("") { "%02x".format(it) }] = par.jcaPrivate
            return par.publicKey
        }
        @Synchronized override fun otpPrivada(publica: ByteArray) = otps[publica.joinToString("") { "%02x".format(it) }]
        @Synchronized override fun consumirOtp(publica: ByteArray) { otps.remove(publica.joinToString("") { "%02x".format(it) }) }
        private var otpsViejas = false
        /** Las OTP tienen más de 7 días (`OTP_VIVE_MS`): `mantenimiento` las purgará, como hace `PrekeyStore`. */
        @Synchronized fun caducarOtps() { otpsViejas = true }
        @Synchronized override fun mantenimiento(ahoraMs: Long): Boolean {
            if (!otpsViejas) return false
            otps.clear()
            otpsViejas = false
            return true
        }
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
        private fun crear(retenidos: List<ByteArray> = emptyList()) =
            ChatEngine(identity, prekeys, storage, espia, "", File(raiz, "att_$etiqueta"), ByteArray(32) { 1 }).also { it.start(retenidos) }
        fun reiniciar(retenidos: List<ByteArray> = emptyList()) {
            engine.close(); storage = abrir(); engine = crear(retenidos)
        }
        fun cerrar() { runCatching { engine.close() }; runCatching { storage.close() } }
    }

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(e: String) = Nodo(e).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-invisible").toFile()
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

    /** Ana invita, Bruno (Olga) la usa, y hablan en los dos sentidos. */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("Olga"), "Daniel")
        bruno.engine.sendText(ana.peerId, "hola")
        assertTrue(llega { lee(ana, bruno, "hola") })
        ana.engine.sendText(bruno.peerId, "hola a ti")
        assertTrue(llega { lee(bruno, ana, "hola a ti") })
        assertTrue(llega { confirmado(ana, bruno, "hola a ti") })
        Thread.sleep(500)
        return ana to bruno
    }

    /**
     * Lo que haría el cable C-4 del diseño: que Ana tenga también la invitación
     * vigente de Bruno (su paquete de prekeys firmado). Aquí se le da a mano.
     * El `invite_id` no es de ninguna invitación de Bruno: desde la 2.22.2 (H3)
     * eso solo vale para rehacer con un contacto que ya existe, que es el caso.
     */
    private fun darleLaInvitacionDe(a: Nodo, de: Nodo) {
        val inviteId = CryptoPrimitives.randomBytes(16).joinToString("") { "%02x".format(it) }
        a.storage.setPeerBundle(de.peerId, Invitation.encode(inviteId, de.direccion, "", de.prekeys.vigente().bundle))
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

    /** El teléfono de [n] se queda con el PIN puesto y el proceso muerto: lo que [desde] le mande se guarda sin abrir. */
    private fun bloquear(desde: Nodo, n: Nodo) { desde.espia.bloqueados.add(n.direccion) }

    /**
     * Teclea el PIN: el proceso se recrea y el motor arranca con lo guardado,
     * en el orden en que llegó y ANTES del mantenimiento de prekeys, como hace
     * `PrivChatServices.create` con `RecepcionBloqueada.sacar` (2.24.0, §4.8
     * regla 5). Devuelve cuántos sobres había.
     */
    private fun desbloquear(desde: Nodo, n: Nodo): Int {
        desde.espia.bloqueados.remove(n.direccion)
        val guardados = desde.espia.buzon.remove(n.direccion)?.toList().orEmpty()
        n.reiniciar(guardados)
        return guardados.size
    }

    private fun enElBuzon(desde: Nodo, n: Nodo): Int = desde.espia.buzon[n.direccion]?.size ?: 0

    private fun idNuevo() = CryptoPrimitives.randomBytes(16).joinToString("") { "%02x".format(it) }

    /** 1. Ocho rotaciones en cada lado (dos meses) y reinicio: la sesión establecida sigue viva. */
    @Test
    fun unaSesionQueFuncionaNoCaducaAunqueRotenLasPrekeysOchoVeces() {
        val (ana, bruno) = emparejados()
        repeat(8) { ana.prekeys.rotar(); bruno.prekeys.rotar() }
        ana.reiniciar()
        bruno.reiniciar()
        assertTrue("la sesión parada dejó de leerse tras rotar las prekeys", hablanEnLosDosSentidos(ana, bruno, "tras 8 rotaciones"))
        // Y otra vuelta más, con todo lo anterior ya gastado.
        repeat(4) { ana.prekeys.rotar(); bruno.prekeys.rotar() }
        assertTrue("segunda vuelta", hablanEnLosDosSentidos(ana, bruno, "tras 12 rotaciones"))
        // Rehacer sigue siendo posible desde Bruno con la invitacion guardada
        // NO: Ana ya no conserva esa generacion. Lo que se mide aqui es que no
        // hace falta: la sesion que funciona no necesita rehacerse.
    }

    /** 2. Los dos rehacen a la vez, cada uno con la invitación del otro. */
    @Test
    fun losDosRehacenALaVezYLaConversacionVuelveEnLosDosSentidos() {
        val (ana, bruno) = emparejados()
        darleLaInvitacionDe(ana, bruno)
        val listos = CountDownLatch(2)
        val hilos = listOf(
            thread { listos.countDown(); listos.await(); assertTrue(bruno.engine.rehacerSesion(ana.peerId)) },
            thread { listos.countDown(); listos.await(); assertTrue(ana.engine.rehacerSesion(bruno.peerId)) },
        )
        hilos.forEach { it.join() }
        Thread.sleep(2_000)
        val primera = hablanEnLosDosSentidos(ana, bruno, "tras rehacer los dos a la vez")
        // Segunda tanda: si la primera fue por candidatas a medio demostrar, aqui se ve si converge.
        Thread.sleep(2_000)
        val segunda = hablanEnLosDosSentidos(ana, bruno, "segunda tanda")
        System.err.println("RESULTADO los dos a la vez: primera=$primera segunda=$segunda; candidatas en Ana=${ana.storage.candidatas(bruno.peerId).size}, en Bruno=${bruno.storage.candidatas(ana.peerId).size}")
        assertTrue("con los dos rehaciendo a la vez la conversación no vuelve en los dos sentidos", primera && segunda)
    }

    /** 3. Bruno rehace, se asienta, y después rehace Ana (con minutos de diferencia). */
    @Test
    fun rehacerDesdeUnLadoYDespuesDesdeElOtroDejaUnaSolaSesionQueFunciona() {
        val (ana, bruno) = emparejados()
        darleLaInvitacionDe(ana, bruno)
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        assertTrue("tras rehacer Bruno", hablanEnLosDosSentidos(ana, bruno, "tras rehacer Bruno"))
        Thread.sleep(1_000)
        assertTrue(ana.engine.rehacerSesion(bruno.peerId))
        assertTrue("tras rehacer Ana despues", hablanEnLosDosSentidos(ana, bruno, "tras rehacer Ana despues"))
        Thread.sleep(1_000)
        assertTrue("tanda final", hablanEnLosDosSentidos(ana, bruno, "tanda final"))
        System.err.println("RESULTADO secuencial: candidatas en Ana=${ana.storage.candidatas(bruno.peerId).size}, en Bruno=${bruno.storage.candidatas(ana.peerId).size}")
    }

    /**
     * 4. **El horizonte de 24 h de la cola.** Un texto escrito hace más de un
     * día con el otro apagado: cuando el otro vuelve y nos escribe (`retryNow`),
     * ¿sale? `processRetryTick` marca `failed` todo lo que tenga más de
     * `GIVE_UP_SECONDS` desde `created_at`, y ni `retryNow` ni `scheduleNow`
     * tocan `created_at`. El diseño promete que nada de lo escrito se pierde:
     * aquí se mide si hoy es verdad para un contacto apagado más de un día.
     */
    @Test
    fun unTextoDeMasDeUnDiaSaleCuandoElOtroVuelve() {
        val (ana, bruno) = emparejados()
        LoopbackNetwork.unregister(ana.direccion)
        val id = CryptoPrimitives.randomBytes(16).joinToString("") { "%02x".format(it) }
        bruno.engine.sendText(ana.peerId, "viejo", msgId = id)
        Thread.sleep(300)
        // Como si se hubiera escrito hace 25 h y le tocara ya.
        bruno.storage.debugSeedTimes(id, System.currentTimeMillis() / 1000.0 - 25 * 3600, 0.0)
        ana.espia.listen { ana.engine.onWire(it) }
        // Ana vuelve y escribe: es la señal que revive la cola de Bruno (retryNow).
        ana.engine.sendText(bruno.peerId, "ya estoy")
        assertTrue(llega { lee(bruno, ana, "ya estoy") })
        bruno.engine.retryNow(ana.peerId, todo = true)
        val llego = llega(8_000) { lee(ana, bruno, "viejo") }
        val estado = bruno.engine.state.value.messages(ana.peerId).firstOrNull { it.body == "viejo" }?.state
        System.err.println("RESULTADO horizonte 24h: llego=$llego estado en Bruno=$estado")
        assertTrue("un texto de mas de 24 h no vuelve a salir aunque el otro escriba (estado=$estado)", llego)
    }

    /** 5. Lo mismo, pero con un rehacer de por medio: la cola se recifra (fallo 79) y ¿sale lo de más de 24 h? */
    @Test
    fun unTextoDeMasDeUnDiaSaleTrasRecifrarloAlRehacer() {
        val (ana, bruno) = emparejados()
        LoopbackNetwork.unregister(ana.direccion)
        val id = CryptoPrimitives.randomBytes(16).joinToString("") { "%02x".format(it) }
        bruno.engine.sendText(ana.peerId, "viejo", msgId = id)
        Thread.sleep(300)
        bruno.storage.debugSeedTimes(id, System.currentTimeMillis() / 1000.0 - 25 * 3600, 0.0)
        ana.espia.listen { ana.engine.onWire(it) }
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        val llego = llega(8_000) { lee(ana, bruno, "viejo") }
        val estado = bruno.engine.state.value.messages(ana.peerId).firstOrNull { it.body == "viejo" }?.state
        System.err.println("RESULTADO horizonte 24h tras rehacer: llego=$llego estado en Bruno=$estado")
        assertTrue("lo recifrado al rehacer con mas de 24 h no sale (estado=$estado)", llego)
    }
    /**
     * 6. El teléfono de Bruno está bloqueado con el PIN. Ana le manda 512
     * rellenos (con un solo contacto son unas ocho horas; con tres, un día) y
     * después un texto, que el buzón lleno descarta aunque Ana lo vea
     * «entregado». Bruno teclea el PIN antes de 24 h. El texto tiene que
     * llegar igual. Desde la 2.24.0 lo que lo salva es la señal de vida: al
     * vaciar lo retenido, Bruno manda un relleno a quien le escribió (§4.8
     * regla 3), y con esa señal la cola de Ana vuelve a mandar lo entregado
     * sin confirmar, una vez (regla 2 con §10.4).
     */
    @Test
    fun unTextoQueLlegaAUnTelefonoBloqueadoDespuesDeQueElRellenoLleneSuBuzonNoSePierde() {
        val (ana, bruno) = emparejados()
        bloquear(ana, bruno)
        var rellenos = 0
        repeat(512) { if (ana.engine.sendDummy(bruno.peerId)) rellenos++ }
        // Cada relleno entregado adelanta lo que espera ACK (`entregarRelleno` →
        // `adelantarPendientes`), en un hilo aparte: se deja que ese rezago pase.
        Thread.sleep(3_000)
        val id = idNuevo()
        ana.engine.sendText(bruno.peerId, "¿sigues ahí?", msgId = id)
        ana.engine.processRetryTick(bruno.peerId)
        assertTrue(llega { ana.storage.messageState(id) == "sent_unconfirmed" })
        val estadoEnAna = ana.storage.messageState(id)
        val descartados = ana.espia.descartados.get()
        val guardados = desbloquear(ana, bruno)
        val comienzo = System.currentTimeMillis()
        // El tick del servicio (cada 30 s en Android): aquí cada 5 s hasta que llegue.
        var llego = false
        while (!llego && System.currentTimeMillis() - comienzo < 90_000) {
            ana.engine.processRetryTick(bruno.peerId)
            llego = llega(5_000) { lee(bruno, ana, "¿sigues ahí?") }
        }
        val tardo = (System.currentTimeMillis() - comienzo) / 1000
        System.err.println("RESULTADO 6: rellenos=$rellenos guardados=$guardados descartados=$descartados estado en Ana=$estadoEnAna llego=$llego tras ${tardo}s")
        assertTrue("el texto se perdió en el buzón lleno aunque Ana lo vio «$estadoEnAna» (descartados=$descartados)", llego)
    }

    /**
     * 7. Lo que ve el que escribe a un teléfono bloqueado: cada vez que vence
     * el plazo del ACK (`requeueExpiredUnconfirmed`) el mismo sobre vuelve a
     * salir y vuelve a ser «entregado»; y a las 24 h de `created_at` pasa a
     * fallido (`processRetryTick`, CE:2256) aunque esté en el buzón del otro.
     * Lo que debe pasar: una sola copia, nunca «fallido», y confirmado al
     * desbloquear.
     */
    @Test
    fun unTextoEntregadoAUnTelefonoBloqueadoSaleUnaVezYSeConfirmaAlDesbloquear() {
        val (ana, bruno) = emparejados()
        bloquear(ana, bruno)
        val id = idNuevo()
        ana.engine.sendText(bruno.peerId, "viejo", msgId = id)
        ana.engine.processRetryTick(bruno.peerId)
        assertTrue(llega { ana.storage.messageState(id) == "sent_unconfirmed" })
        assertTrue(llega { enElBuzon(ana, bruno) >= 1 })
        // Cinco rellenos «entregados» al bloqueado: cada uno adelanta lo que
        // espera ACK (`entregarRelleno` → `adelantarPendientes`, que incluye
        // `sent_unconfirmed`) y el tick lo vuelve a mandar.
        repeat(5) {
            val antes = enElBuzon(ana, bruno)
            ana.engine.sendDummy(bruno.peerId)
            llega(5_000) { enElBuzon(ana, bruno) >= antes + 2 }
        }
        val trasRellenos = enElBuzon(ana, bruno) - 5
        val ahora = System.currentTimeMillis() / 1000.0
        // Tres ticks con el plazo del ACK vencido, como los del servicio cada 30 s.
        repeat(3) {
            val antes = enElBuzon(ana, bruno)
            ana.storage.debugSeedTimes(id, ahora - 2 * 3600, ahora - 1)
            ana.engine.processRetryTick(bruno.peerId)
            llega(5_000) { enElBuzon(ana, bruno) >= antes + 1 }
        }
        val copias = enElBuzon(ana, bruno) - 5
        // El tick de pasadas 24 h desde que se escribió.
        ana.storage.debugSeedTimes(id, ahora - 25 * 3600, ahora - 1)
        ana.engine.processRetryTick(bruno.peerId)
        val estadoALas24h = ana.storage.messageState(id)
        desbloquear(ana, bruno)
        val llego = llega(10_000) { lee(bruno, ana, "viejo") }
        llega(10_000) { ana.storage.messageState(id) == "acked" }
        val estadoFinal = ana.storage.messageState(id)
        System.err.println("RESULTADO 7: copias del texto en el buzón=$copias (tras 5 rellenos: $trasRellenos) estado a las 24 h=$estadoALas24h llego=$llego estado final en Ana=$estadoFinal")
        assertTrue(
            "copias=$copias (debe ser 1), a las 24 h=$estadoALas24h (no debe ser failed), llego=$llego, final=$estadoFinal (debe ser acked)",
            llego && copias == 1 && estadoALas24h != "failed" && estadoFinal == "acked",
        )
    }

    /**
     * 8. Bruno sirve a Ana su invitación compacta nueva (está abierto) y se
     * bloquea justo después: el apretón de Ana, con OTP, aterriza en su buzón.
     * Pasa más de una semana. Al teclear el PIN, `engine.start()` hace el
     * mantenimiento de prekeys (tira las OTP de más de 7 días) ANTES de que el
     * servicio vacíe el buzón. Lo que debe pasar: el apretón se acepta y Bruno
     * lee a Ana.
     */
    @Test
    fun unApretonConOtpQueEsperoEnElBuzonBloqueadoMasDeUnaSemanaSeAceptaAlDesbloquear() {
        val (ana, bruno) = emparejados()
        bruno.engine.createInvitation("Daniel otra vez")
        val inv = bruno.storage.listInvitations().first { it.label == "Daniel otra vez" }
        val compacta = bruno.engine.invitationQrPayload(inv.inviteId)
        bloquear(ana, bruno)
        val r = ana.engine.anadirOReemparejar(compacta, "")
        assertTrue("no se tomó como rehacer: $r", r is ChatEngine.ResultadoAnadir.Rehecha || r is ChatEngine.ResultadoAnadir.Rehaciendo)
        ana.engine.processRetryTick()
        assertTrue("el apretón no llegó al buzón", llega { enElBuzon(ana, bruno) >= 1 })
        val enBuzon = enElBuzon(ana, bruno)
        bruno.prekeys.caducarOtps()
        desbloquear(ana, bruno)
        ana.engine.sendText(bruno.peerId, "después del PIN")
        ana.engine.processRetryTick(bruno.peerId)
        val llego = llega(10_000) { lee(bruno, ana, "después del PIN") }
        System.err.println("RESULTADO 8: sobres en el buzón=$enBuzon llego=$llego")
        assertTrue("Bruno no lee a Ana tras desbloquear: el apretón con OTP se descartó", llego)
    }
}
