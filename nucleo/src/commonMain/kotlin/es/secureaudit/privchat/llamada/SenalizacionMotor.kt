package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import es.secureaudit.privchat.chat.ChatEngine

/**
 * La señalización de las llamadas sobre el motor de mensajes de verdad
 * (docs/diseno-videollamadas.md §15.2): sobres `LLAMADA` del ratchet en el
 * bucket TEXT, y el historial como filas locales. Lo usan el escritorio, el
 * iPhone y Android, cada uno con sus medios.
 */
class SenalizacionMotor(private val engine: ChatEngine) : SenalizacionLlamadas {
    override fun aceptaLlamadas(peerId: String): Boolean = engine.soportaLlamadas(peerId)

    override fun enviar(peerId: String, mensaje: LlamadaPayload.Mensaje) {
        engine.enviarLlamada(peerId, mensaje)
    }

    override fun anotar(peerId: String, saliente: Boolean, resultado: String, segundos: Long, conVideo: Boolean) {
        engine.anotarLlamada(peerId, saliente, resultado, segundos, conVideo)
    }
}
