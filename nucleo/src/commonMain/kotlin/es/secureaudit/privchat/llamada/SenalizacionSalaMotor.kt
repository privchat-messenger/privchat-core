package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.protocol.SalaPayload
import es.secureaudit.privchat.chat.ChatEngine

/**
 * La señalización de las salas sobre el motor de mensajes de verdad
 * (docs/diseno-llamadas-grupo-y-directos.md §5.2): los `SALA_*` por el ratchet
 * de cada par, el anuncio por el abanico del grupo, y lo que el gestor
 * necesita saber del grupo (quién es miembro, quién modera, si las tengo
 * activadas). Lo usan Android, el escritorio y el iPhone, cada uno con sus
 * medios.
 */
class SenalizacionSalaMotor(private val engine: ChatEngine) : SenalizacionSala {
    override val miPeerId: String get() = engine.peerId

    override fun enviar(peerId: String, mensaje: SalaPayload.Mensaje): Boolean = engine.enviarSala(peerId, mensaje)
    override fun haySesion(peerId: String): Boolean = engine.haySesionCon(peerId)
    override fun miembros(groupId: String): List<String> = engine.miembrosActivosDe(groupId)
    override fun puedeHablar(groupId: String, peerId: String): Boolean = engine.puedeHablarEnGrupo(groupId, peerId)
    override fun sigoEnElGrupo(groupId: String): Boolean = engine.sigoEnGrupo(groupId)
    override fun puedeEmpezar(groupId: String): Boolean = engine.puedeEmpezarLlamadaGrupo(groupId)
    override fun puedeModerar(groupId: String, peerId: String): Boolean = engine.puedeModerarGrupo(groupId, peerId)
    override fun activadasEn(groupId: String): Boolean = engine.llamadasGrupoActivas(groupId)
    override fun grupoDe(huella: ByteArray): String? = engine.grupoDeHuellaSala(huella)

    override fun anunciar(groupId: String, idSala: ByteArray, accion: Int, marcas: Int) {
        engine.anunciarSala(groupId, idSala, accion, marcas)
    }

    override fun adelantarPresentacion(groupId: String, peerId: String, estafeta: String?) {
        engine.adelantarPresentacionSala(groupId, peerId, estafeta)
    }

    override fun distorsion(groupId: String, presentes: Collection<String>): Boolean =
        engine.distorsionEnSala(groupId, presentes)

    override fun esMiembro(groupId: String, peerId: String): Boolean = engine.esMiembroActivo(groupId, peerId)
    override fun llamadasCon(peerId: String): Boolean = engine.llamadasCon(peerId)

    override fun avisarDirecto(peerId: String, idSala: ByteArray, accion: Int, marcas: Int): Boolean =
        engine.avisarDirecto(peerId, idSala, accion, marcas)

    override fun distorsionContactos(presentes: Collection<String>): Boolean = engine.distorsionEnDirecto(presentes)

    override fun cerrarTarjeta(groupId: String, idSala: ByteArray) = engine.cerrarSalaVacia(groupId, idSala)
    override fun tarjetaCerrada(groupId: String, idSala: ByteArray): Boolean = engine.salaYaCerrada(idSala)
}
