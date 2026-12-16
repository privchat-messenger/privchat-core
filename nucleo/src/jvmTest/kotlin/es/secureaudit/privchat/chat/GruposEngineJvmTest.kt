package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * `GruposEngineTest` (androidTest) en la JVM: tres motores reales, SQLCipher
 * de verdad (por JDBC), ratchets de verdad y sobres de verdad por el bus
 * loopback — los mismos bytes que irian por Tor. Mismo recorrido que el
 * instrumentado: crear -> invitar -> aceptar -> lista firmada ->
 * presentaciones -> abanico con acks -> expulsion -> salida -> no-miembro.
 */
class GruposEngineJvmTest {

    private class Motor(val engine: ChatEngine) {
        val peerId: String get() = engine.peerId
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<Motor>()

    private fun crearMotor(etiqueta: String): Motor {
        val identity = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val engine = ChatEngine(
            identity = identity,
            prekeys = prekeys,
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        )
        engine.direccionesLocalesPermitidas = true
        engine.start()
        return Motor(engine).also { motores.add(it) }
    }

    private lateinit var ana: Motor
    private lateinit var bea: Motor
    private lateinit var carlos: Motor

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-grupos").toFile()
        ana = crearMotor("ana")
        bea = crearMotor("bea")
        carlos = crearMotor("carlos")
        ana.engine.addContactFromInvitation(bea.engine.createInvitation("Ana"), "Bea")
        ana.engine.addContactFromInvitation(carlos.engine.createInvitation("Ana"), "Carlos")
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.engine.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, timeoutMs: Long = 30_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    @Test
    fun cicloCompletoDeUnGrupo() {
        val groupId = ana.engine.createGroup("La peña", listOf(bea.peerId, carlos.peerId))
        espera("Bea ve la invitacion del grupo") { bea.engine.state.value.grupo(groupId)?.pendienteAceptar == true }
        espera("Carlos ve la invitacion del grupo") { carlos.engine.state.value.grupo(groupId)?.pendienteAceptar == true }
        assertEquals("Ana", bea.engine.state.value.grupo(groupId)?.adminNombre)

        bea.engine.acceptGroupInvitation(groupId)
        espera("la lista con Bea llega a Bea") { bea.engine.state.value.grupo(groupId)?.enLista == true }
        carlos.engine.acceptGroupInvitation(groupId)
        espera("la lista con los tres llega a Bea") { bea.engine.state.value.grupo(groupId)?.miembrosActivos == 3 }
        espera("la lista con los tres llega a Carlos") { carlos.engine.state.value.grupo(groupId)?.miembrosActivos == 3 }

        espera("Bea y Carlos tienen sesion entre si") {
            val beaVeACarlos = bea.engine.state.value.grupo(groupId)
                ?.miembros?.firstOrNull { it.peerId == carlos.peerId }?.tieneSesion == true
            val carlosVeABea = carlos.engine.state.value.grupo(groupId)
                ?.miembros?.firstOrNull { it.peerId == bea.peerId }?.tieneSesion == true
            beaVeACarlos && carlosVeABea
        }

        ana.engine.sendGroupText(groupId, "hola grupo")
        espera("el mensaje de Ana llega a Bea") { bea.engine.state.value.messages(groupId).any { it.body == "hola grupo" } }
        espera("el mensaje de Ana llega a Carlos") { carlos.engine.state.value.messages(groupId).any { it.body == "hola grupo" } }
        assertEquals("Ana", bea.engine.state.value.messages(groupId).first { it.body == "hola grupo" }.remitenteNombre)
        espera("las dos copias de Ana quedan confirmadas") {
            ana.engine.state.value.messages(groupId).firstOrNull { it.body == "hola grupo" }?.entrega == (2 to 2)
        }

        val holaId = bea.engine.state.value.messages(groupId).first { it.body == "hola grupo" }.id
        bea.engine.sendGroupText(groupId, "hola a todos", replyTo = holaId)
        espera("el mensaje de Bea llega a Ana") { ana.engine.state.value.messages(groupId).any { it.body == "hola a todos" } }
        espera("el mensaje de Bea llega a Carlos, por la sesion presentada") {
            carlos.engine.state.value.messages(groupId).any { it.body == "hola a todos" }
        }
        assertEquals("hola grupo", carlos.engine.state.value.messages(groupId).first { it.body == "hola a todos" }.cita?.texto)

        ana.engine.expelMember(groupId, carlos.peerId)
        espera("Carlos descubre que esta fuera") { carlos.engine.state.value.grupo(groupId)?.estado == "salido" }
        espera("Bea aplica la lista sin Carlos") { bea.engine.state.value.grupo(groupId)?.miembrosActivos == 2 }
        carlos.engine.sendGroupText(groupId, "sigo aqui?")
        Thread.sleep(1_500)
        assertTrue(
            bea.engine.state.value.messages(groupId).none { it.body == "sigo aqui?" } &&
                ana.engine.state.value.messages(groupId).none { it.body == "sigo aqui?" },
        )
        ana.engine.sendGroupText(groupId, "seguimos")
        espera("el grupo sigue vivo para los que quedan") { bea.engine.state.value.messages(groupId).any { it.body == "seguimos" } }
        espera("la unica copia pendiente era la de Bea") {
            ana.engine.state.value.messages(groupId).firstOrNull { it.body == "seguimos" }?.entrega == (1 to 1)
        }
        assertTrue(carlos.engine.state.value.messages(groupId).none { it.body == "seguimos" })
    }

    @Test
    fun salirDelGrupoAvisaAlAdminYCongelaAlQueSale() {
        val groupId = ana.engine.createGroup("Efimero", listOf(bea.peerId))
        espera("Bea ve la invitacion") { bea.engine.state.value.grupo(groupId)?.pendienteAceptar == true }
        bea.engine.acceptGroupInvitation(groupId)
        espera("Bea queda en lista") { bea.engine.state.value.grupo(groupId)?.enLista == true }
        bea.engine.leaveGroup(groupId)
        assertEquals("salido", bea.engine.state.value.grupo(groupId)?.estado)
        espera("el admin registra la salida de Bea") { ana.engine.state.value.grupo(groupId)?.miembrosActivos == 1 }
        bea.engine.sendGroupText(groupId, "ya me fui")
        Thread.sleep(1_000)
        assertTrue(ana.engine.state.value.messages(groupId).none { it.body == "ya me fui" })
    }

    @Test
    fun unMensajeDeGrupoNuncaVisibleParaUnClienteSinLista() {
        val groupId = ana.engine.createGroup("Privado", listOf(bea.peerId))
        espera("Bea ve la invitacion") { bea.engine.state.value.grupo(groupId)?.pendienteAceptar == true }
        bea.engine.acceptGroupInvitation(groupId)
        espera("Bea queda en lista") { bea.engine.state.value.grupo(groupId)?.enLista == true }
        ana.engine.sendGroupText(groupId, "solo para bea")
        espera("Bea lo recibe") { bea.engine.state.value.messages(groupId).any { it.body == "solo para bea" } }
        assertTrue(carlos.engine.state.value.grupo(groupId) == null)
        assertTrue(carlos.engine.state.value.messages(groupId).isEmpty())
    }
}
