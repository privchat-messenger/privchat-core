package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.privchat.chat.ChatEngine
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
 * Las prekeys de la 2.2 (docs/diseno-cierre-criptografia.md §5): generaciones
 * que rotan cada semana y se conservan cuatro, OTP de un solo uso que nacen
 * con cada respuesta por Tor y se borran al usarse, y un blob de 2.0/2.1 que
 * se convierte en una generacion descartando las OTP compartidas. Y, con dos
 * motores de verdad, que un handshake iniciado con la generacion anterior
 * sigue respondiendose y que la OTP servida se consume.
 */
class PrekeyStoreJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    /** Sellado de mentira: aqui no hay Keystore, y no hace falta. */
    private class SelladoFalso : Sellado {
        override fun sellar(alias: String, claro: ByteArray): ByteArray = ByteArray(claro.size) { (claro[it].toInt() xor 0x5A).toByte() }
        override fun abrir(alias: String, sellado: ByteArray): ByteArray = ByteArray(sellado.size) { (sellado[it].toInt() xor 0x5A).toByte() }
        override fun existe(alias: String): Boolean = true
        override fun destruir(alias: String) {}
    }

    private val DIA = 24L * 60 * 60 * 1000

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-prekeys").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun almacen(dir: File = raiz) = PrekeyStore(dir, SelladoFalso())

    @Test
    fun naceConUnaGeneracionSinOtpYLaReleeIgual() {
        val id = IdentityKeyPair.generate()
        val s = almacen().cargar(id, ahoraMs = 1_000L * DIA)
        assertEquals(1, s.generaciones().size)
        assertTrue("sin OTP compartidas", s.vigente().bundle.oneTimePrekeysPublic.isEmpty())
        assertTrue("con firma v3 y capacidad", s.vigente().bundle.verifyV3() && s.vigente().bundle.abreSobreHibrido())
        val otra = almacen().cargar(id)
        assertArrayEquals("la misma spk tras releer", s.vigente().bundle.signedPrekeyPublic, otra.vigente().bundle.signedPrekeyPublic)
        assertArrayEquals("la misma kem", s.vigente().bundle.kemPublic, otra.vigente().bundle.kemPublic)
        assertEquals("y la misma fecha", s.vigente().creada, otra.vigente().creada)
    }

    @Test
    fun rotaCadaSemanaYConservaCuatro() {
        val id = IdentityKeyPair.generate()
        val t0 = 1_000L * DIA
        val s = almacen().cargar(id, ahoraMs = t0)
        assertFalse("a los 6 dias no toca", s.mantenimiento(t0 + 6 * DIA))
        assertTrue("a los 7 si", s.mantenimiento(t0 + 7 * DIA))
        assertEquals(2, s.generaciones().size)
        val primera = s.generaciones().last().bundle.signedPrekeyPublic
        assertArrayEquals("la vigente es la nueva", s.generaciones().first().bundle.signedPrekeyPublic, s.vigente().bundle.signedPrekeyPublic)
        s.mantenimiento(t0 + 14 * DIA)
        s.mantenimiento(t0 + 21 * DIA)
        assertEquals(4, s.generaciones().size)
        assertArrayEquals("la primera sigue: cuatro conservadas", primera, s.generaciones().last().bundle.signedPrekeyPublic)
        s.mantenimiento(t0 + 28 * DIA)
        assertEquals("nunca mas de cuatro", 4, s.generaciones().size)
        assertFalse("la primera se fue", s.generaciones().any { it.bundle.signedPrekeyPublic.contentEquals(primera) })
        // Y por disco, igual.
        assertEquals(4, almacen().cargar(id).generaciones().size)
        assertEquals("de la mas nueva a la mas vieja", s.generaciones().first().creada, almacen().cargar(id).generaciones().first().creada)
    }

    @Test
    fun lasOtpNacenPorRespuestaSeConsumenYCaducan() {
        val id = IdentityKeyPair.generate()
        val t0 = 1_000L * DIA
        val s = almacen().cargar(id, ahoraMs = t0)
        val pub = s.nuevaOtp("0123456789abcdef0123456789abcdef")
        assertNotNull("servida: se guarda", s.otpPrivada(pub))
        assertNotNull("y sobrevive al disco", almacen().cargar(id).otpPrivada(pub))
        s.consumirOtp(pub)
        assertNull("usada: se borra", s.otpPrivada(pub))
        assertNull("tambien en disco", almacen().cargar(id).otpPrivada(pub))
        val vieja = s.nuevaOtp("0123456789abcdef0123456789abcdef")
        assertTrue(s.mantenimiento(System.currentTimeMillis() + 8 * DIA))
        assertNull("una OTP que nadie uso en una semana caduca", s.otpPrivada(vieja))
    }

    @Test
    fun unBlobDe21SeConvierteEnUnaGeneracionYDescartaLasOtp() {
        val id = IdentityKeyPair.generate()
        val vieja = PrekeyBundle.generate(id, numOneTime = 10)
        // El formato v3 tal cual lo escribia la 2.1.
        val campos = mutableListOf(
            vieja.bundle.signedPrekeyPublic,
            CryptoPrimitives.x25519PrivateToPkcs8(vieja.signedPrekeyPrivateJca),
            vieja.bundle.kemPublic,
            vieja.kemPrivate,
            vieja.bundle.firma,
        )
        for (pub in vieja.bundle.oneTimePrekeysPublic) {
            campos.add(pub)
            campos.add(CryptoPrimitives.x25519PrivateToPkcs8(vieja.oneTimePrekeysPrivate.getValue(pub.joinToString("") { "%02x".format(it) })))
        }
        val blob = ContentVault.wrap(null, SelladoFalso().sellar("privchat_prekeys_master_v1", Fields.encode("PCPK".toByteArray(), 3, campos)))
        File(raiz, "prekeys.bin").writeBytes(blob)

        val s = almacen().cargar(id)
        assertEquals("una generacion", 1, s.generaciones().size)
        assertArrayEquals("la misma spk", vieja.bundle.signedPrekeyPublic, s.vigente().bundle.signedPrekeyPublic)
        assertArrayEquals("la misma kem", vieja.bundle.kemPublic, s.vigente().bundle.kemPublic)
        assertTrue("verifica con la v2 de siempre y con la v3 nueva", s.vigente().bundle.verifyV2() && s.vigente().bundle.verifyV3())
        for (pub in vieja.bundle.oneTimePrekeysPublic) assertNull("las OTP compartidas se descartan", s.otpPrivada(pub))
        assertEquals("y ya esta escrito como v4", 1, almacen().cargar(id).generaciones().size)
    }

    // ---------------- Con dos motores de verdad ----------------

    private val almacenes = HashMap<String, SecureStorage>()

    private fun motor(etiqueta: String, prekeys: PrekeyStore? = null): Pair<ChatEngine, IdentityKeyPair> {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val engine = if (prekeys != null) {
            ChatEngine(
                identity = identity,
                prekeys = prekeys.cargar(identity),
                storage = storage,
                transport = LoopbackTransport("loopback://${identity.peerId}"),
                displayName = "",
                attachmentsDir = File(raiz, "att_$etiqueta"),
                contentKey = ByteArray(32) { 1 },
            )
        } else {
            ChatEngine(
                identity = identity,
                prekeys = PrekeyBundle.generate(identity),
                storage = storage,
                transport = LoopbackTransport("loopback://${identity.peerId}"),
                displayName = "",
                attachmentsDir = File(raiz, "att_$etiqueta"),
                contentKey = ByteArray(32) { 1 },
            )
        }
        engine.direccionesLocalesPermitidas = true
        engine.start()
        motores.add(engine)
        almacenes[identity.peerId] = storage
        return engine to identity
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    /**
     * Bruno da su invitacion (texto, v5, sin OTP), rota **antes** de que Ana
     * escriba, y aun asi responde: prueba la generacion anterior. Y despues
     * la conversacion va en los dos sentidos.
     */
    @Test
    fun unHandshakeConLaGeneracionAnteriorSeResponde() {
        val almacenBruno = almacen(File(raiz, "bruno").also { it.mkdirs() })
        val (bruno, _) = motor("bruno", almacenBruno)
        val (ana, _) = motor("ana")
        val texto = bruno.createInvitation("Ana") // createInvitation ya devuelve el texto
        val brunoId = ana.addContactFromInvitation(texto, "Bruno")
        // Bruno rota dos veces: la de la invitacion ya no es la vigente.
        assertTrue(almacenBruno.mantenimiento(System.currentTimeMillis() + 8 * DIA))
        assertTrue(almacenBruno.mantenimiento(System.currentTimeMillis() + 15 * DIA))
        assertEquals(3, almacenBruno.generaciones().size)

        ana.sendText(brunoId, "hola con la generacion vieja")
        espera("Bruno recibe") { bruno.state.value.contacts.any { it.peerId == ana.peerId } && bruno.state.value.messages(ana.peerId).any { it.body == "hola con la generacion vieja" } }
        bruno.sendText(ana.peerId, "y contesto")
        espera("Ana recibe") { ana.state.value.messages(brunoId).any { it.body == "y contesto" } }
    }

    /** Un transporte cuyas peticiones de invitacion esperan a juntarse de dos en dos tras obtener la respuesta: las dos pasadas siguen a la vez. */
    private class TransporteDeCita(private val interior: LoopbackTransport) :
        es.secureaudit.p2pmsg.transport.Transport by interior, es.secureaudit.p2pmsg.transport.TransporteInvitaciones {
        val cita = java.util.concurrent.CountDownLatch(2)
        override fun invitationFetch(onion: String, request: ByteArray): ByteArray? {
            val r = interior.invitationFetch(onion, request)
            cita.countDown()
            cita.await(5, java.util.concurrent.TimeUnit.SECONDS)
            return r
        }
    }

    /**
     * 2.24.1: dos pasadas de `completarPendientes` a la vez (el escaneo y el
     * tick) piden la misma invitacion; la que llega segunda ya no tiene nada
     * que completar. Antes salia un AVISO «No se pudo completar … YA_EXISTE»
     * en cada emparejamiento por QR; ahora es silencioso y el contacto queda
     * completo, uno solo y sin rechazar.
     */
    @Test
    fun dosPasadasALaVezNoAvisanDeYaExiste() {
        val (bruno, brunoIdentidad) = motor("bruno4")
        val compacta = bruno.invitationQrPayload(Invitation.decode(bruno.createInvitation("Ana")).inviteId)
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "ana4.db").absolutePath, "clave-de-prueba".toCharArray()))
        val transporte = TransporteDeCita(LoopbackTransport("loopback://${identity.peerId}"))
        val ana = ChatEngine(identity, PrekeyBundle.generate(identity), storage, transporte, "", File(raiz, "att_ana4"), ByteArray(32) { 1 })
        ana.direccionesLocalesPermitidas = true
        ana.start()
        motores.add(ana)
        val avisos = java.util.Collections.synchronizedList(mutableListOf<String>())
        val antes = es.secureaudit.p2pmsg.Registro.sumidero
        es.secureaudit.p2pmsg.Registro.sumidero = object : es.secureaudit.p2pmsg.Registro.Sumidero {
            override fun escribir(nivel: es.secureaudit.p2pmsg.Registro.Nivel, tag: String, mensaje: String, error: Throwable?) {
                if (nivel.ordinal >= es.secureaudit.p2pmsg.Registro.Nivel.AVISO.ordinal) avisos.add("$tag: $mensaje")
                antes.escribir(nivel, tag, mensaje, error)
            }
        }
        try {
            ana.addContactFromInvitation(compacta, "Bruno")
            val hilos = List(2) { kotlin.concurrent.thread { ana.completarPendientes() } }
            hilos.forEach { it.join(30_000) }
            espera("Ana completa las claves") { ana.state.value.contacts.any { it.peerId == brunoIdentidad.peerId && !it.pendienteClaves && it.tieneSesion } }
            Thread.sleep(500)
        } finally {
            es.secureaudit.p2pmsg.Registro.sumidero = antes
        }
        val contactos = storage.listContacts().filter { it.peerId == brunoIdentidad.peerId }
        assertEquals("un solo contacto", 1, contactos.size)
        assertFalse("completo", contactos[0].pendiente)
        assertFalse("y no rechazado", contactos[0].pendienteRechazada)
        assertTrue("avisos de una carrera que no es un fallo: $avisos", avisos.none { "No se pudo completar" in it || "YA_EXISTE" in it })
    }

    /** Un transporte que deja sin respuesta las primeras [fallos] peticiones de invitacion, como un Tor con un mal dia. */
    private class TransporteQueTropieza(private val interior: LoopbackTransport, @Volatile var fallos: Int) :
        es.secureaudit.p2pmsg.transport.Transport by interior, es.secureaudit.p2pmsg.transport.TransporteInvitaciones {
        override fun invitationFetch(onion: String, request: ByteArray): ByteArray? {
            if (fallos > 0) { fallos--; return null }
            return interior.invitationFetch(onion, request)
        }
    }

    private fun motorQueTropieza(etiqueta: String, fallos: Int): Pair<ChatEngine, TransporteQueTropieza> {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val transporte = TransporteQueTropieza(LoopbackTransport("loopback://${identity.peerId}"), fallos)
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = transporte,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        )
        engine.direccionesLocalesPermitidas = true
        engine.start()
        motores.add(engine)
        almacenes[identity.peerId] = storage
        return engine to transporte
    }

    /**
     * Fallo 66 (Tor real, 09-09-2026): un solo tropiezo de Tor al pedir con
     * v2 no puede bajar la peticion a v1, porque a un invitador 2.2 eso le
     * saca PCI v4: primer sobre clasico y sin OTP. Hacen falta dos fallos
     * separados en el tiempo; con uno, la siguiente peticion sigue en v2 y
     * llega la v5. Y con dos, si baja (una 2.1 de verdad no contesta nunca).
     */
    @Test
    fun unTropiezoDeTorNoRebajaLaPeticionAV1() {
        val (bruno, brunoIdentidad) = motor("bruno3")
        val compacta = bruno.invitationQrPayload(Invitation.decode(bruno.createInvitation("Ana")).inviteId)

        // Un tropiezo: la primera peticion no obtiene respuesta.
        val (ana, _) = motorQueTropieza("ana3", fallos = 1)
        ana.addContactFromInvitation(compacta, "Bruno")
        for (i in 0 until 6) {
            if (ana.state.value.contacts.any { it.peerId == brunoIdentidad.peerId && !it.pendienteClaves }) break
            Thread.sleep(300)
            ana.completarPendientes()
        }
        espera("Ana completa las claves tras el tropiezo") { ana.state.value.contacts.any { it.peerId == brunoIdentidad.peerId && !it.pendienteClaves && it.tieneSesion } }
        val servida = Invitation.decode(almacenes.getValue(ana.peerId).peerBundle(brunoIdentidad.peerId)!!)
        assertEquals("sigue pidiendo v2 y le llega la v5", 5, servida.version)
        assertEquals("con su OTP", 1, servida.bundle.oneTimePrekeysPublic.size)

        // Dos tropiezos separados en el tiempo (aqui, cero de espera): baja a v1.
        // Desde la 2.3 un invitador no sirve v4 (auditoria M-4), asi que la
        // bajada no da nada; caduca (aqui, al instante) y la siguiente v2 entra.
        val compacta2 = bruno.invitationQrPayload(Invitation.decode(bruno.createInvitation("Eva")).inviteId)
        val (eva, _) = motorQueTropieza("eva3", fallos = 2)
        eva.segundoFalloV2Ms = 0
        es.secureaudit.privchat.chat.pedirV1Ms = 0
        try {
            eva.addContactFromInvitation(compacta2, "Bruno")
            for (i in 0 until 10) {
                if (eva.state.value.contacts.any { it.peerId == brunoIdentidad.peerId && !it.pendienteClaves }) break
                Thread.sleep(300)
                eva.completarPendientes()
            }
            espera("Eva completa las claves con v2 tras caducar la bajada") { eva.state.value.contacts.any { it.peerId == brunoIdentidad.peerId && !it.pendienteClaves && it.tieneSesion } }
            val servida2 = Invitation.decode(almacenes.getValue(eva.peerId).peerBundle(brunoIdentidad.peerId)!!)
            assertEquals("lo que llega es la v5, nunca una v4", 5, servida2.version)
        } finally {
            es.secureaudit.privchat.chat.pedirV1Ms = 60 * 60_000L
        }
    }

    /** La OTP que se sirve por Tor (aqui por el bus local) se consume con el handshake. */
    @Test
    fun laOtpServidaPorLaPeticionSeConsumeAlUsarse() {
        val almacenBruno = almacen(File(raiz, "bruno2").also { it.mkdirs() })
        val (bruno, brunoIdentidad) = motor("bruno2", almacenBruno)
        val (ana, _) = motor("ana2")
        val inviteId = Invitation.decode(bruno.createInvitation("Ana")).inviteId
        // El QR compacto: Ana pide el resto por el bus, y la respuesta trae UNA OTP nueva.
        val compacta = bruno.invitationQrPayload(inviteId)
        val anaId = ana.peerId
        ana.addContactFromInvitation(compacta, "Bruno")
        espera("Ana completa las claves") { ana.state.value.contacts.any { it.peerId == brunoIdentidad.peerId && !it.pendienteClaves && it.tieneSesion } }
        val guardada = Invitation.decode(almacenes.getValue(anaId).peerBundle(brunoIdentidad.peerId)!!)
        assertEquals("una OTP en la respuesta", 1, guardada.bundle.oneTimePrekeysPublic.size)
        assertEquals("y la invitacion servida es v5", 5, guardada.version)
        val otp = guardada.bundle.oneTimePrekeysPublic.first()
        assertNotNull("Bruno la tiene guardada", almacenBruno.otpPrivada(otp))

        ana.sendText(brunoIdentidad.peerId, "primer mensaje")
        espera("Bruno recibe") { bruno.state.value.messages(ana.peerId).any { it.body == "primer mensaje" } }
        assertNull("consumida al usarse", almacenBruno.otpPrivada(otp))
        // El texto copiado no lleva ninguna.
        assertTrue(Invitation.decode(bruno.invitationText(inviteId)).bundle.oneTimePrekeysPublic.isEmpty())
    }

    /** Tras restaurar una copia (docs/diseno-copia-periodica.md §2.6): una generacion nueva delante, la de la copia detras, sin OTP. */
    @Test
    fun rotarAhoraPoneUnaGeneracionNuevaDelanteYTiraLasOtp() {
        val identity = es.secureaudit.p2pmsg.crypto.IdentityKeyPair.generate()
        val a = almacen().also { it.cargar(identity) }
        val vieja = a.vigente().bundle.signedPrekeyPublic
        a.nuevaOtp("00112233445566778899aabbccddeeff")
        assertTrue(a.rotarAhora())
        assertEquals(2, a.generaciones().size)
        assertFalse(a.vigente().bundle.signedPrekeyPublic.contentEquals(vieja))
        assertTrue("la de la copia sigue detras", a.generaciones()[1].bundle.signedPrekeyPublic.contentEquals(vieja))
        assertEquals("sin OTP", null, a.otpPrivada(ByteArray(32)))
        // Y lo que se relee del disco es lo mismo.
        val b = almacen().also { it.cargar(identity) }
        assertEquals(2, b.generaciones().size)
        assertTrue(b.vigente().bundle.signedPrekeyPublic.contentEquals(a.vigente().bundle.signedPrekeyPublic))
    }
}
