package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.borrarRecursivo
import es.secureaudit.p2pmsg.comun.directorioTemporal
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Capacidades
import es.secureaudit.p2pmsg.protocol.Grupo
import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import es.secureaudit.p2pmsg.protocol.TextPayload
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.storage.abrirAlmacenDePrueba
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * La nota de voz de grupo y las capacidades (fase 1 de las llamadas en grupo,
 * docs/diseno-llamadas-grupo-y-directos.md §8 y §13), **en común**: la misma
 * prueba corre en la JVM y en el simulador de iPhone, contra el almacén, los
 * ficheros y los hilos de cada plataforma. Es lo que demuestra que un iPhone
 * guarda las columnas nuevas en su SQLCipher, escribe y lee el fichero cifrado
 * de la nota y habla el mismo cable. El detalle (topes, sesiones rehechas,
 * huérfanas…) está en `NotaVozGrupoJvmTest`, que solo corre en la JVM.
 */
class NotaVozGrupoComunTest {

    private lateinit var raiz: Fichero

    private inner class Nodo(val etiqueta: String, antiguo: Boolean = false) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val storage = SecureStorage(abrirAlmacenDePrueba(Fichero(raiz, "$etiqueta.db").getAbsolutePath(), "clave-de-prueba".toCharArray()))
        val adjuntos = Fichero(raiz, "att_$etiqueta")
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = etiqueta,
            attachmentsDir = adjuntos,
            contentKey = ByteArray(32) { 1 },
        ).also {
            it.direccionesLocalesPermitidas = true
            // «antiguo» = se porta como la 2.31: ni bit, ni mapa, ni VOZ.
            it.anunciaCapacidades = !antiguo
            it.start()
        }
        val peerId: String get() = identity.peerId
    }

    private val nodos = mutableListOf<Nodo>()

    private fun nodo(etiqueta: String, antiguo: Boolean = false) = Nodo(etiqueta, antiguo).also { nodos.add(it) }

    @BeforeTest
    fun preparar() {
        raiz = directorioTemporal("privchat-notavoz-comun")
    }

    @AfterTest
    fun limpiar() {
        for (n in nodos) {
            runCatching { n.engine.close() }
            runCatching { n.storage.close() }
        }
        LoopbackNetwork.unregisterAll()
        raiz.borrarRecursivo()
    }

    private fun espera(descripcion: String, segundos: Long = 90, condicion: () -> Boolean) {
        val limite = ahoraMs() + segundos * 1000
        while (ahoraMs() < limite) {
            if (condicion()) return
            Pestillo(1).esperar(100)
        }
        assertTrue(condicion(), "tiempo agotado esperando: $descripcion")
    }

    private fun mensajes(n: Nodo, chat: String) = n.engine.state.value.messages(chat)

    private fun presentar(a: Nodo, b: Nodo) {
        b.engine.addContactFromInvitation(a.engine.createInvitation(b.etiqueta), a.etiqueta)
        b.engine.sendText(a.peerId, "hola ${a.etiqueta}")
        espera("saludo a ${a.etiqueta}") { mensajes(a, b.peerId).any { it.body == "hola ${a.etiqueta}" } }
        a.engine.sendText(b.peerId, "hola de vuelta")
        espera("respuesta de ${a.etiqueta}") { mensajes(b, a.peerId).any { it.body == "hola de vuelta" } }
    }

    private fun audio(bytes: Int): ByteArray =
        "OggS".encodeToByteArray() + ByteArray(bytes - 4) { ((it * 31 + 7) and 0xFF).toByte() }

    @Test
    fun elCableEsElMismoEnTodasLasPlataformas() {
        val gid = "ab".repeat(16)
        val id = "cd".repeat(16)
        val sonido = audio(3_000)
        val marco = Grupo.encode(Grupo.Subtipo.VOZ, gid, Grupo.encodeVoz(id, 7_500, sonido))
        assertEquals(0x08, marco[1].toInt())
        val v = assertNotNull(Grupo.decodeVoz(Grupo.decode(marco).cuerpo))
        assertEquals(id, v.grupoMsgId)
        assertEquals(7_500, v.duracionMs)
        assertContentEquals(sonido, v.audio)
        assertNull(Grupo.decodeVoz(ByteArray(Grupo.VOZ_CABECERA_BYTES)))
        assertEquals(16_319, Grupo.vozAudioMaximo("TEXT_LARGE"))
        assertEquals(262_079, Grupo.vozAudioMaximo("ATTACHMENT_SMALL"))
        assertEquals(120_000, Grupo.vozTopeMs(16))
        assertEquals(8_000, Grupo.vozTopeMs(17))

        val mapa = LlamadaPayload.encodeCapacidades(ByteArray(16) { it.toByte() }, Capacidades.PROPIAS)
        assertEquals(26, mapa.size)
        assertEquals(Capacidades.PROPIAS, LlamadaPayload.decodeCapacidades(mapa))
        assertNull(LlamadaPayload.decode(mapa), "el decode de siempre, el de la 2.31, lo tira")

        assertTrue(TextPayload.decode(TextPayload.encode("hola")).anunciaCapacidades)
        assertFalse(TextPayload.decode(TextPayload.encode("hola", anunciaCapacidades = false)).anunciaCapacidades)
    }

    @Test
    fun laNotaLlegaComoAudioAQuienLaOyeYComoAvisoAQuienNo() {
        val admin = nodo("admin")
        val ana = nodo("ana")
        val bruno = nodo("bruno", antiguo = true)
        presentar(admin, ana)
        presentar(admin, bruno)
        espera("el admin conoce a los dos") { admin.engine.state.value.contacts.size == 2 }
        // Las columnas nuevas del almacén de esta plataforma: el mapa de Ana se guarda y se lee.
        espera("los mapas del admin y de Ana se cruzan") {
            admin.engine.oyeNotaVozGrupo(ana.peerId) && ana.engine.oyeNotaVozGrupo(admin.peerId)
        }
        assertEquals(Capacidades.PROPIAS, admin.storage.capacidadesDe(ana.peerId))
        assertEquals(Capacidades.PROPIAS, admin.storage.capacidadesEnviadas(ana.peerId))
        assertNull(admin.storage.capacidadesDe(bruno.peerId), "el antiguo no anuncia nada")
        assertNull(admin.storage.capacidadesEnviadas(bruno.peerId), "ni se le manda nada a ciegas")

        val gid = admin.engine.createGroup("Grupo", listOf(ana.peerId, bruno.peerId))
        for (m in listOf(ana, bruno)) {
            espera("${m.etiqueta} ve la invitacion") { m.engine.state.value.grupo(gid)?.pendienteAceptar == true }
            m.engine.acceptGroupInvitation(gid)
        }
        espera("los tres activos", 120) { admin.engine.state.value.grupo(gid)?.miembrosActivos == 3 }
        espera("y los dos en lista", 120) {
            listOf(ana, bruno).all { it.engine.state.value.grupo(gid)?.enLista == true }
        }

        val sonido = audio(11_800)
        assertEquals(16_561L + 1_201L, admin.engine.costeNotaVozGrupo(gid, sonido.size).bytes)
        val id = admin.engine.enviarNotaVozGrupo(gid, "nota-voz-20261125-101500.opus", sonido, 7_800)

        // Ana: el audio, byte a byte, leído del fichero cifrado de esta plataforma.
        espera("Ana recibe la nota") { mensajes(ana, gid).any { it.id == id && it.attachment != null } }
        assertContentEquals(sonido, ana.engine.readAttachment(id))
        assertEquals(7_800, ana.storage.duracionVoz(id))
        assertEquals(admin.peerId, mensajes(ana, gid).first { it.id == id }.remitente)
        assertTrue(Fichero(ana.adjuntos, id).exists())

        // Bruno, que hace de 2.31: un texto con el mismo id, y sigue vivo.
        espera("Bruno recibe el aviso") { mensajes(bruno, gid).any { it.id == id } }
        val enBruno = mensajes(bruno, gid).first { it.id == id }
        assertNull(enBruno.attachment)
        assertEquals(TextosMotor.reserva(TextosMotor.Clave.AVISO_NOTA_VOZ_GRUPO, emptyList()), enBruno.body)
        bruno.engine.sendGroupText(gid, "no la oigo, pero aqui sigo")
        espera("lo de Bruno llega") { mensajes(admin, gid).any { it.body == "no la oigo, pero aqui sigo" } }

        espera("entregada a los dos") { mensajes(admin, gid).first { it.id == id }.entrega == (2 to 2) }
        assertContentEquals(sonido, admin.engine.readAttachment(id))

        // Borrar la nota en el aparato de Ana se lleva su fichero.
        ana.engine.deleteMessage(id)
        assertFalse(Fichero(ana.adjuntos, id).exists())
    }
}
