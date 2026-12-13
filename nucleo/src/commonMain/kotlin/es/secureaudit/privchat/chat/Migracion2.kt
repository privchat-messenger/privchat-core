package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.protocol.Envelope
import es.secureaudit.p2pmsg.protocol.PROTOCOL_VERSION_1X
import es.secureaudit.p2pmsg.protocol.Packet
import es.secureaudit.p2pmsg.protocol.TextPayload
import es.secureaudit.p2pmsg.protocol.conversationAad
import es.secureaudit.p2pmsg.protocol.encryptPacket
import es.secureaudit.p2pmsg.storage.RatchetStateCodec
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.aHex

private const val TAG = "Migracion2"

/**
 * La migracion de una instalacion de 1.x a la identidad de 2.0
 * (docs/diseno-firmas-postcuanticas.md §6). Corre UNA vez, con el almacen
 * abierto y **antes** de que exista la identidad nueva, porque lo primero
 * que hace necesita las sesiones viejas vivas: la despedida.
 *
 * Orden, y por que ese orden:
 *
 * 1. **Despedida**: por cada contacto con sesion viva, un ultimo texto en el
 *    formato de 1.x (paquete 1, sobre 2, `TextPayload` v1), cifrado con su
 *    ratchet de siempre y encolado como un mensaje saliente normal. La cola
 *    lo retransmite 24 h hacia su onion. Sin esto, el otro lado solo ve
 *    silencio y cree que la app se ha roto.
 * 2. **Archivar**: contactos, grupos y suscripciones de 1.x pasan a solo
 *    lectura; sesiones, handshakes e invitaciones se limpian.
 * 3. **Canales propios**: se recrean con claves nuevas conservando lo
 *    publicado (lo hace [Canales.recrearCanalesDe1x], que conoce el
 *    material).
 *
 * Lo que NO hace: borrar `identity.bin`, `prekeys.bin` ni la semilla del
 * onion. Eso lo hace quien monta los servicios, despues, porque sabe donde
 * viven en cada plataforma y porque el arranque normal crea los nuevos.
 */
object Migracion2 {

    data class Resultado(val despedidas: Int, val canalesRecreados: List<Pair<String, String>>)

    /**
     * @param peerIdViejo el peer_id de la identidad de 1.x: el que va sellado
     *   en la cabecera de cada despedida, para que el otro extremo la abra
     *   con la sesion que tiene guardada bajo ese nombre.
     * @param textoDespedida en el idioma de la app; el motor no tiene Context.
     */
    fun migrar(
        storage: SecureStorage,
        canales: Canales,
        peerIdViejo: String,
        textoDespedida: String,
    ): Resultado {
        val despedidas = despedirse(storage, peerIdViejo, textoDespedida)
        storage.archivarTodoDe1x()
        val recreados = canales.recrearCanalesDe1x()
        storage.setSetting(AJUSTE_FECHA, (ahoraMs() / 1000).toString())
        storage.setSetting(AJUSTE_DESPEDIDAS, despedidas.toString())
        storage.setSetting(AJUSTE_CANALES, recreados.size.toString())
        Log.i(TAG, "Migrado a 2.0: $despedidas despedidas, ${recreados.size} canales recreados")
        return Resultado(despedidas, recreados)
    }

    /**
     * Cifra y encola la despedida con cada sesion viva. Es el `enqueueOutgoing`
     * de siempre, en el formato viejo: los unicos restos de 1.x que quedan en
     * la 2.0 son los tres parametros que esto usa, y se borran en la 2.1.
     */
    private fun despedirse(storage: SecureStorage, peerIdViejo: String, texto: String): Int {
        var n = 0
        for (c in storage.contactosParaDespedida()) {
            val json = storage.loadRatchetStateJson(c.peerId) ?: continue
            if (c.address.isNullOrEmpty()) continue
            if (c.identityX25519.size != 32) continue
            try {
                val ratchet = RatchetStateCodec.decode(json)
                if (ratchet.chainKeySend == null) continue
                val packet = Packet.newMessage(TextPayload.encodeDespedida1x(texto))
                val sessionBytes = encryptPacket(ratchet, packet, conversationAad(peerIdViejo, c.peerId), PROTOCOL_VERSION_1X)
                val sobre = Envelope.seal(c.identityX25519, peerIdViejo, null, sessionBytes, Envelope.VERSION_1X)
                // El ratchet avanzado se guarda por la regla de siempre, aunque
                // esta sesion no vaya a usarse mas: archivar la borra despues.
                storage.saveRatchetState(c.peerId, RatchetStateCodec.encode(ratchet))
                storage.enqueueMessage(
                    msgId = packet.msgId.aHex(),
                    peerId = c.peerId,
                    direction = "outgoing",
                    ciphertextBlob = sobre,
                    bucketSize = packet.bucket,
                    body = texto,
                    msgType = SecureStorage.TIPO_DESPEDIDA,
                )
                n++
            } catch (e: Exception) {
                Log.w(TAG, "Sin despedida para ${c.peerId.take(8)}", e)
            }
        }
        return n
    }

    /** true si esta base ya paso por la migracion. */
    fun hecha(storage: SecureStorage): Boolean = storage.getSetting(AJUSTE_FECHA) != null

    fun fecha(storage: SecureStorage): Long? = storage.getSetting(AJUSTE_FECHA)?.toLongOrNull()
    fun despedidas(storage: SecureStorage): Int = storage.getSetting(AJUSTE_DESPEDIDAS)?.toIntOrNull() ?: 0
    fun canalesRecreados(storage: SecureStorage): Int = storage.getSetting(AJUSTE_CANALES)?.toIntOrNull() ?: 0

    private const val AJUSTE_FECHA = "migracion2.fecha"
    private const val AJUSTE_DESPEDIDAS = "migracion2.despedidas"
    private const val AJUSTE_CANALES = "migracion2.canales"

    /** Sin usar todavia; queda por si la app quiere sortear un id. */
    @Suppress("unused")
    private fun idAleatorio(): String = CryptoPrimitives.randomBytes(16).aHex()
}
