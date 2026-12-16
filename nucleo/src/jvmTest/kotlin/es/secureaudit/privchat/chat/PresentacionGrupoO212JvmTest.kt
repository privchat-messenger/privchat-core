package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Grupo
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
 * **O212, demostrado sin Tor**: las dos maneras en que dos miembros que solo
 * se conocen por el grupo se quedan sin sesión entre sí, con motores de
 * mensajes de verdad sobre el bus loopback
 * (docs/diseno-llamadas-grupo-y-directos.md §19, O212;
 * docs/mediciones/llamadas-grupo-o212-o213-2026-11/).
 *
 * La presentación de un par es de un solo tiro: quien tiene el `peer_id`
 * mayor manda una invitación al otro por el admin, **una vez** (no se repite
 * hasta 48 h después), y quien la recibe manda su saludo en un relleno,
 * **una vez** (un relleno no pasa por la cola de reintentos). Si cualquiera
 * de los dos tiros falla, el par se queda como está.
 *
 * Las dos primeras pruebas afirman **lo que debe pasar**. Salían ROJAS hasta
 * el arreglo de O225 (27-11-2026, `implementacion.md` §4.159): el saludo sale
 * ahora con la escalera de reintentos del apretón, y la presentación que
 * llega antes que su lista espera a que llegue. Las otras dos son **el
 * control**: lo mismo con `pruebaComoAntesDeO225` en quien inicia el par, que
 * es el código de antes, y el par se queda como se quedaba.
 */
class PresentacionGrupoO212JvmTest {

    private lateinit var raiz: File

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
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
            it.start()
        }
        val peerId: String get() = identity.peerId
        private var escucha: Any? = null

        /** «Sin cobertura»: su dirección deja de contestar, pero el motor sigue vivo y puede mandar. */
        fun desconectar() {
            escucha = oyentes().remove("loopback://$peerId")
        }

        fun reconectar() {
            escucha?.let { oyentes()["loopback://$peerId"] = it }
            escucha = null
        }

        fun cerrar() {
            runCatching { engine.close() }
            runCatching { storage.close() }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun oyentes(): MutableMap<String, Any> =
        LoopbackNetwork::class.java.getDeclaredField("listeners").apply { isAccessible = true }.get(LoopbackNetwork) as MutableMap<String, Any>

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(etiqueta: String) = Nodo(etiqueta).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-o212").toFile()
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        if (::raiz.isInitialized) raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, segundos: Long = 30, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + segundos * 1000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(50)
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

    private fun activos(n: Nodo, gid: String) = n.engine.state.value.grupo(gid)?.miembrosActivos

    /** El tick de 30 s de la app, unas cuantas veces, en los tres. Lo que la app haría sola en varios minutos. */
    private fun ticks(vararg quienes: Nodo, veces: Int = 6) {
        repeat(veces) {
            for (n in quienes) n.engine.processRetryTick()
            Thread.sleep(200)
        }
    }

    private data class Trio(val admin: Nodo, val menor: Nodo, val mayor: Nodo, val gid: String)

    /** El admin conoce a los dos; ellos, solo al admin. El grupo está creado y los dos ven la invitación. `menor` es quien inicia el par. */
    private fun trio(comoAntes: Boolean = false): Trio {
        val admin = nodo("admin")
        val a = nodo("ana")
        val b = nodo("bruno")
        if (comoAntes) for (n in listOf(admin, a, b)) n.engine.pruebaComoAntesDeO225 = true
        presentar(admin, a)
        presentar(admin, b)
        val gid = admin.engine.createGroup("Grupo", listOf(a.peerId, b.peerId))
        for (o in listOf(a, b)) espera("${o.etiqueta} ve la invitacion") { o.engine.state.value.grupo(gid)?.pendienteAceptar == true }
        val (menor, mayor) = if (Grupo.iniciaElPar(a.peerId, b.peerId)) a to b else b to a
        return Trio(admin, menor, mayor, gid)
    }

    @Test
    fun siLaPresentacionLlegaAntesQueLaListaElParTieneQueAcabarConSesion() {
        val (menor, mayor) = laPresentacionLlegaAntesQueLaLista(comoAntes = false)
        assertTrue(
            "el par acaba con sesión: menor→mayor=${menor.engine.haySesionCon(mayor.peerId)}, mayor→menor=${mayor.engine.haySesionCon(menor.peerId)}",
            menor.engine.haySesionCon(mayor.peerId) && mayor.engine.haySesionCon(menor.peerId),
        )
    }

    /** El control: con el código de antes, la presentación adelantada se tira y el par se queda sin nada en los dos lados. */
    @Test
    fun controlConElCodigoDeAntesLaPresentacionAdelantadaSePierde() {
        val (menor, mayor) = laPresentacionLlegaAntesQueLaLista(comoAntes = true)
        assertFalse("sin sesión en ningún lado", menor.engine.haySesionCon(mayor.peerId) || mayor.engine.haySesionCon(menor.peerId))
    }

    private fun laPresentacionLlegaAntesQueLaLista(comoAntes: Boolean): Pair<Nodo, Nodo> {
        val (admin, menor, mayor, gid) = trio(comoAntes)
        // Acepta el menor; el admin publica la lista con él.
        menor.engine.acceptGroupInvitation(gid)
        espera("el menor, activo y con su lista") { activos(admin, gid) == 2 && menor.engine.state.value.grupo(gid)?.enLista == true }

        // El menor pierde la cobertura un momento, justo cuando acepta el mayor: la lista nueva (la que
        // trae al mayor) no le llega al primer intento y se queda esperando su turno (30 s).
        menor.desconectar()
        // Que el mayor no presente todavía (en la app: su onion aún no estaba publicado; aquí, el interruptor de las pruebas).
        mayor.engine.direccionesLocalesPermitidas = false
        mayor.engine.acceptGroupInvitation(gid)
        espera("el mayor, activo y con la lista de los tres") { activos(admin, gid) == 3 && activos(mayor, gid) == 3 && mayor.engine.state.value.grupo(gid)?.enLista == true }
        espera("la lista nueva hacia el menor, en cola") { admin.storage.salientesEnCola(menor.peerId).isNotEmpty() }
        assertEquals("al menor no le ha llegado la lista con el mayor", 2, activos(menor, gid))
        menor.reconectar()

        // Ahora el mayor presenta: su invitación va al admin, y el admin se la entrega al menor EN EL ACTO,
        // por delante de la lista, que sigue esperando su turno.
        mayor.engine.direccionesLocalesPermitidas = true
        mayor.engine.processRetryTick()
        espera("la presentación del mayor sale (marcada como hecha)") { mayor.storage.groupMembers(gid).first { it.peerId == menor.peerId }.presentado }

        // Y después llega la lista (el menor confirma la presentación, y con esa señal de vida el admin le manda lo que tenía esperando).
        espera("el menor ya tiene la lista de los tres") { activos(menor, gid) == 3 }
        admin.engine.retryNow(menor.peerId)

        // Lo que la app haría sola en los minutos siguientes.
        ticks(admin, menor, mayor)
        if (!comoAntes) espera("el par se cierra solo", 15) { menor.engine.haySesionCon(mayor.peerId) && mayor.engine.haySesionCon(menor.peerId) }
        return menor to mayor
    }

    @Test
    fun siElSaludoDeQuienIniciaNoLlegaALaPrimeraElParTieneQueAcabarConSesion() {
        val (admin, menor, mayor) = elSaludoNoLlegaALaPrimera(comoAntes = false)
        // El saludo quedó pendiente con el calendario de un texto: el primer reintento, a los 30 s.
        val pendiente = menor.engine.apretonPendienteDe(mayor.peerId)
        assertTrue("el saludo que no entró queda para reintentar: $pendiente", pendiente != null && pendiente.first == 1 && pendiente.second <= 30.5)
        // Lo que la app hace sola: su tick. Sin relleno al azar, sin que nadie escriba.
        val limite = System.currentTimeMillis() + 45_000
        while (System.currentTimeMillis() < limite && !mayor.engine.haySesionCon(menor.peerId)) {
            for (n in listOf(admin, menor, mayor)) n.engine.processRetryTick()
            Thread.sleep(1000)
        }
        assertTrue("el par se cierra solo, con el reintento del saludo", mayor.engine.haySesionCon(menor.peerId))
        espera("y el saludo entregado deja de reintentarse") { menor.engine.apretonPendienteDe(mayor.peerId) == null }
    }

    /** El control: con el código de antes no queda nada que reintentar, y solo un relleno más cierra el par. */
    @Test
    fun controlConElCodigoDeAntesElSaludoEsDeUnSoloTiro() {
        val (admin, menor, mayor) = elSaludoNoLlegaALaPrimera(comoAntes = true)
        assertEquals("nada pendiente", null, menor.engine.apretonPendienteDe(mayor.peerId))
        ticks(admin, menor, mayor)
        assertFalse("el par sigue a medias", mayor.engine.haySesionCon(menor.peerId))
        assertTrue("el relleno de control sale", menor.engine.sendDummy(mayor.peerId))
        espera("con un relleno más, el mayor ya tiene sesión") { mayor.engine.haySesionCon(menor.peerId) }
    }

    private fun elSaludoNoLlegaALaPrimera(comoAntes: Boolean): Triple<Nodo, Nodo, Nodo> {
        val (admin, menor, mayor, gid) = trio(comoAntes)
        menor.engine.acceptGroupInvitation(gid)
        espera("el menor, activo") { activos(admin, gid) == 2 && menor.engine.state.value.grupo(gid)?.enLista == true }
        mayor.engine.direccionesLocalesPermitidas = false
        mayor.engine.acceptGroupInvitation(gid)
        espera("los tres con la lista de los tres") { activos(admin, gid) == 3 && activos(mayor, gid) == 3 && activos(menor, gid) == 3 }
        assertFalse(menor.engine.haySesionCon(mayor.peerId) || mayor.engine.haySesionCon(menor.peerId))

        // El mayor presenta, y justo entonces su dirección deja de contestar un momento (por Tor: «el peer no
        // respondió en 45 s» contra un onion recién nacido). Puede mandar, pero no le llega nada.
        mayor.desconectar()
        mayor.engine.direccionesLocalesPermitidas = true
        mayor.engine.processRetryTick()
        // El menor recibe la invitación por el admin, monta su mitad de la sesión y manda su saludo… que no llega.
        espera("el menor monta su mitad") { menor.engine.haySesionCon(mayor.peerId) }
        Thread.sleep(1000)
        assertFalse(mayor.engine.haySesionCon(menor.peerId))
        assertTrue("el saludo iba en un relleno, y un relleno no se queda en cola: no hay nada que reintentar", menor.storage.salientesEnCola(mayor.peerId).isEmpty())
        mayor.reconectar()
        return Triple(admin, menor, mayor)
    }
}
