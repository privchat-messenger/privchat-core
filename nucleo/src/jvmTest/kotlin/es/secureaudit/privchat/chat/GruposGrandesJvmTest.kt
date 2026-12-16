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
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Los grupos de 200 (2.15, docs/diseno-grupos-200.md), con motores reales
 * sobre SQLite y el bus loopback:
 *
 * 1. Un grupo que nace o crece por encima de 16 exige que TODOS lean el
 *    regimen grande; al cruzar, la lista sale en v3 y los miembros cambian
 *    de formato con ella; los mensajes van como MENSAJE2 con la cadena.
 * 2. Un mensaje que llega sin su anterior deja un hueco, el receptor manda
 *    un relleno de cortesia, el emisor reenvia lo que faltaba y el hueco se
 *    cierra solo.
 * 3. Las copias confirmadas desaparecen y el padre lleva el recuento.
 * 4. El nombre visible viaja como la foto, solo a quien lee el bit, y se
 *    pinta con «~» a quien no renombro.
 */
class GruposGrandesJvmTest {

    private lateinit var raiz: File

    private inner class Nodo(val etiqueta: String, val nombre: String = "") {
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
            it.start()
        }

        val peerId: String get() = identity.peerId
        val direccion: String get() = "loopback://$peerId"

        /** «Se apaga»: su onion deja de contestar. */
        fun apagar() = LoopbackNetwork.unregister(direccion)

        /** «Vuelve»: la misma base (cerrar el motor cierra el almacen), motor nuevo, otra vez en el bus. */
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

    private fun nodo(etiqueta: String, nombre: String = ""): Nodo = Nodo(etiqueta, nombre).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-grandes").toFile()
        // El registro del motor a la consola: cuando un paso no llega, es lo que dice por que.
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

    private fun mensajes(n: Nodo, chat: String) = n.engine.state.value.messages(chat)
    private fun contacto(n: Nodo, peer: String) = n.engine.state.value.contacts.first { it.peerId == peer }

    /** Deja a los dos con sesion en los dos sentidos y con los bits aprendidos. */
    private fun presentar(a: Nodo, b: Nodo) {
        // La etiqueta de la invitacion es el nombre que A le pone a B al usarla.
        b.engine.addContactFromInvitation(a.engine.createInvitation(b.etiqueta), a.etiqueta)
        b.engine.sendText(a.peerId, "hola ${a.etiqueta}")
        espera("saludo a ${a.etiqueta}") { mensajes(a, b.peerId).any { it.body == "hola ${a.etiqueta}" } }
        a.engine.sendText(b.peerId, "hola de vuelta")
        espera("respuesta de ${a.etiqueta}") { mensajes(b, a.peerId).any { it.body == "hola de vuelta" } }
    }

    private fun grupoDeTres(): Triple<Nodo, Nodo, Nodo> {
        val admin = nodo("admin", "Admin")
        val ana = nodo("ana", "Ana")
        val bruno = nodo("bruno", "Bruno")
        presentar(admin, ana)
        presentar(admin, bruno)
        espera("el admin conoce a los dos") { admin.engine.state.value.contacts.size == 2 }
        val gid = admin.engine.createGroup("Grupo", listOf(ana.peerId, bruno.peerId))
        espera("los dos tienen el grupo") {
            ana.engine.state.value.grupo(gid) != null && bruno.engine.state.value.grupo(gid) != null
        }
        ana.engine.acceptGroupInvitation(gid)
        bruno.engine.acceptGroupInvitation(gid)
        espera("los tres activos") { admin.engine.state.value.grupo(gid)?.miembrosActivos == 3 }
        espera("y los dos en lista") {
            ana.engine.state.value.grupo(gid)?.enLista == true && bruno.engine.state.value.grupo(gid)?.enLista == true
        }
        espera("Ana y Bruno con sesion entre si") {
            ana.engine.state.value.grupo(gid)?.miembros?.first { it.peerId == bruno.peerId }?.tieneSesion == true &&
                bruno.engine.state.value.grupo(gid)?.miembros?.first { it.peerId == ana.peerId }?.tieneSesion == true
        }
        return Triple(admin, ana, bruno)
    }

    @Test
    fun cruzarDe16ExigeQueTodosLeanElRegimenGrandeYDespuesTodoVaEnV3() {
        val admin = nodo("admin", "Admin")
        val viejo = nodo("viejo", "Viejo")
        viejo.engine.anunciaGrande = false
        val otros = (1..16).map { nodo("m$it", "M$it") }
        presentar(admin, viejo)
        for (o in otros) presentar(admin, o)
        espera("el admin conoce a los 17") { admin.engine.state.value.contacts.size == 17 }
        assertFalse("el viejo no ha enseñado el bit", contacto(admin, viejo.peerId).soportaGrande)
        assertTrue("los demas si", otros.all { contacto(admin, it.peerId).soportaGrande })

        // 17 contactos + el admin = 18 > 16: hace falta que todos lean v3, y el viejo no.
        var lanzo: SinCapacidadGrande? = null
        try {
            admin.engine.createGroup("Grande", listOf(viejo.peerId) + otros.map { it.peerId })
        } catch (e: SinCapacidadGrande) {
            lanzo = e
        }
        assertEquals("solo el viejo tiene que actualizar", listOf(viejo.peerId), lanzo?.peerIds)
        assertTrue("y no se creo nada", admin.engine.state.value.grupos.isEmpty())

        // Con 16 (admin + 15) se crea en el regimen pequeño de siempre.
        val gid = admin.engine.createGroup("Grande", otros.take(15).map { it.peerId })
        assertFalse(admin.storage.group(gid)!!.grande)
        for (o in otros.take(15)) {
            espera("${o.etiqueta} ve la invitacion") { o.engine.state.value.grupo(gid)?.pendienteAceptar == true }
            o.engine.acceptGroupInvitation(gid)
        }
        espera("16 activos", 90) { admin.engine.state.value.grupo(gid)?.miembrosActivos == 16 }

        // Añadir al viejo cruzaria de 16: no lee v3, se rechaza y nada cambia.
        lanzo = null
        try {
            admin.engine.addMembersToGroup(gid, listOf(viejo.peerId))
        } catch (e: SinCapacidadGrande) {
            lanzo = e
        }
        assertEquals(listOf(viejo.peerId), lanzo?.peerIds)
        assertFalse(admin.storage.group(gid)!!.grande)

        // El viejo actualiza (enseña el bit) y entra; el grupo cruza y republica en v3.
        viejo.engine.anunciaGrande = true
        viejo.engine.sendText(admin.peerId, "ya estoy en la 2.15")
        espera("el admin lo aprende") { contacto(admin, viejo.peerId).soportaGrande }
        admin.engine.addMembersToGroup(gid, listOf(viejo.peerId))
        assertTrue("el grupo pasa al regimen grande", admin.storage.group(gid)!!.grande)
        espera("el viejo ve la invitacion v3") { viejo.engine.state.value.grupo(gid)?.pendienteAceptar == true }
        assertTrue("y su grupo ya nace en v3", viejo.storage.group(gid)!!.grande)
        viejo.engine.acceptGroupInvitation(gid)
        espera("17 activos", 90) { admin.engine.state.value.grupo(gid)?.miembrosActivos == 17 }
        espera("todos los miembros en v3 con la lista nueva", 90) {
            otros.take(15).all { it.storage.group(gid)?.grande == true && it.engine.state.value.grupo(gid)?.miembrosActivos == 17 }
        }
        assertTrue(admin.engine.state.value.grupo(gid)!!.grande)

        // Los mensajes salen como MENSAJE2 con la cadena, y llegan.
        val id1 = admin.storage.messagesFor(gid).size
        admin.engine.sendGroupText(gid, "primero")
        admin.engine.sendGroupText(gid, "segundo")
        espera("a todos les llegan los dos", 90) {
            (otros.take(15) + viejo).all { n -> mensajes(n, gid).count { it.body == "primero" || it.body == "segundo" } == 2 }
        }
        val propios = admin.storage.messagesFor(gid).drop(id1)
        assertEquals(Grupo.CADENA_INICIO, propios[0].anteriorAutor)
        assertEquals(propios[0].id, propios[1].anteriorAutor)
        val enViejo = viejo.storage.messagesFor(gid)
        assertEquals("el receptor guarda la cadena", propios[0].id, enViejo.first { it.body == "segundo" }.anteriorAutor)
        assertFalse("y sin huecos", enViejo.any { it.hueco })
        assertEquals("la pantalla sabe que es grande", true, viejo.engine.state.value.grupo(gid)?.grande)
    }

    @Test
    fun unHuecoSeDetectaYSeCierraSolo() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.engine.state.value.grupos.first().groupId
        // Al regimen grande por decreto del admin (en la realidad, al cruzar
        // de 16); un alta republica la lista en v3 y todos cambian.
        admin.storage.setGroupFormato(gid, 3)
        val carlos = nodo("carlos", "Carlos")
        presentar(admin, carlos)
        admin.engine.addMembersToGroup(gid, listOf(carlos.peerId))
        espera("Carlos ve la invitacion") { carlos.engine.state.value.grupo(gid)?.pendienteAceptar == true }
        carlos.engine.acceptGroupInvitation(gid)
        espera("los cuatro, y Ana y Bruno en v3") {
            admin.engine.state.value.grupo(gid)?.miembrosActivos == 4 &&
                ana.storage.group(gid)?.grande == true && bruno.storage.group(gid)?.grande == true
        }

        // Bruno se apaga; Ana le escribe y su copia hacia Bruno no sale.
        bruno.apagar()
        ana.engine.sendGroupText(gid, "uno")
        espera("el admin recibe «uno»") { mensajes(admin, gid).any { it.body == "uno" } }
        val uno = mensajes(ana, gid).first { it.body == "uno" }.id
        val copiaABruno = ana.storage.groupCopyFor(uno, bruno.peerId)!!
        // Se simula que esa copia agoto su horizonte: queda 'failed', y el tick
        // general ya no la toca hasta que Bruno de señales de vida. Y Ana deja
        // de esquivar a Bruno (en la app son cinco minutos tras el fallo).
        ana.storage.markState(copiaABruno, "failed")
        ana.engine.evitaCopiaTrasFalloMs = 0

        bruno.reiniciar()
        ana.engine.sendGroupText(gid, "dos")
        espera("a Bruno le llega «dos» sin «uno»") { mensajes(bruno, gid).any { it.body == "dos" } }
        val dos = bruno.storage.messagesFor(gid).first { it.body == "dos" }
        assertEquals(uno, dos.anteriorAutor)
        // El hueco se marca... y el relleno de cortesia hace que Ana reenvie «uno».
        espera("«uno» acaba llegando por el relleno de cortesia") { mensajes(bruno, gid).any { it.body == "uno" } }
        espera("y el hueco se cierra") { !bruno.storage.messagesFor(gid).first { it.body == "dos" }.hueco }
        assertEquals(0, bruno.engine.state.value.grupo(gid)!!.huecos)
        assertEquals(dos.id, bruno.storage.memberUltimoVisto(gid, ana.peerId))
    }

    @Test
    fun lasCopiasConfirmadasDesaparecenYElPadreCuenta() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.engine.state.value.grupos.first().groupId
        admin.engine.sendGroupText(gid, "hola grupo")
        espera("llega a los dos") {
            mensajes(ana, gid).any { it.body == "hola grupo" } && mensajes(bruno, gid).any { it.body == "hola grupo" }
        }
        val id = mensajes(admin, gid).first { it.body == "hola grupo" }.id
        espera("entregado a 2 de 2") { mensajes(admin, gid).first { it.id == id }.entrega == (2 to 2) }
        assertNull("la copia confirmada ya no es una fila", admin.storage.groupCopyFor(id, ana.peerId))
        assertNull(admin.storage.groupCopyFor(id, bruno.peerId))
        assertEquals(2, admin.storage.storedMessage(id)!!.entregadas)
        assertEquals("y el padre queda confirmado", "acked", admin.storage.storedMessage(id)!!.state)
    }

    @Test
    fun elNombreVisibleViajaComoLaFotoYSePintaConTilde() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.engine.state.value.grupos.first().groupId
        // Ana y Bruno se conocen por la presentacion: «Miembro xxxx» en los dos,
        // y con el grupo detras (05-10-2026), para saber de donde es.
        val nombreGrupo = admin.engine.state.value.grupos.first().nombre
        assertEquals("Miembro ${ana.peerId.take(8)}", contacto(bruno, ana.peerId).nombreCorto)
        assertEquals("Miembro ${ana.peerId.take(8)} · $nombreGrupo", contacto(bruno, ana.peerId).name)
        assertEquals(listOf(nombreGrupo), contacto(bruno, ana.peerId).grupos)
        assertEquals("el guardado, sin el grupo", "Miembro ${ana.peerId.take(8)}", contacto(bruno, ana.peerId).nombreLocal)
        assertTrue(contacto(bruno, ana.peerId).nombreAutomatico)
        // Bruno escribe al grupo: Ana aprende que Bruno lee el bit.
        bruno.engine.sendGroupText(gid, "hola")
        espera("Ana aprende el bit de Bruno") { contacto(ana, bruno.peerId).soportaGrande }

        ana.engine.ponerMiNombre("Ana Pérez")
        assertEquals("Ana Pérez", ana.engine.miNombre())
        espera("a Bruno le llega el nombre") { contacto(bruno, ana.peerId).nombreVisible == "Ana Pérez" }
        assertEquals("con la tilde delante, porque lo dice ella", "~Ana Pérez", contacto(bruno, ana.peerId).nombreCorto)
        assertEquals("~Ana Pérez · $nombreGrupo", contacto(bruno, ana.peerId).name)
        espera("al admin tambien") { contacto(admin, ana.peerId).nombreVisible == "Ana Pérez" }
        assertEquals("pero el admin la llamo Ana el mismo: gana su nombre", "ana", contacto(admin, ana.peerId).name)
        // En el grupo, el remitente sale con el nombre visible.
        ana.engine.sendGroupText(gid, "soy yo")
        espera("Bruno lo ve firmado ~Ana Pérez") {
            mensajes(bruno, gid).firstOrNull { it.body == "soy yo" }?.remitenteNombre == "~Ana Pérez"
        }
        // Quitarlo: vuelve el automatico.
        ana.engine.ponerMiNombre("")
        espera("Bruno vuelve a «Miembro»") { contacto(bruno, ana.peerId).nombreVisible == null }
        assertEquals("Miembro ${ana.peerId.take(8)} · $nombreGrupo", contacto(bruno, ana.peerId).name)
        // Si Bruno la renombra, el nombre va solo: el ya sabe quien es.
        bruno.engine.renameContact(ana.peerId, "Anita")
        assertEquals("Anita", contacto(bruno, ana.peerId).name)
        assertFalse(contacto(bruno, ana.peerId).nombreAutomatico)
        // Y a quien no ha enseñado el bit no se le manda nada con nombre.
        val viejo = nodo("viejo", "Viejo")
        viejo.engine.anunciaGrande = false
        presentar(ana, viejo)
        assertFalse(contacto(ana, viejo.peerId).soportaGrande)
        ana.engine.ponerMiNombre("Ana otra vez")
        Thread.sleep(1500)
        assertNull("el viejo no recibe nombre (ni se le manda)", contacto(viejo, ana.peerId).nombreVisible)
    }
}
