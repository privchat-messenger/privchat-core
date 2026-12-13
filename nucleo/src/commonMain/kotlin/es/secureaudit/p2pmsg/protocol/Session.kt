package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.RatchetState

/**
 * Integración Ratchet + Framing — port de session.py.
 *
 * Formato final que viaja por la red (dentro del sobre sellado, y ese dentro
 * de un flujo del servicio onion):
 *
 *   cabecera_cifrada(69) | nonce(12) | ciphertext+tag
 *
 * **La cabecera del ratchet va cifrada.** Antes no: viajaban en claro el bucket,
 * `dh_pub`, `n` y `prev_chain_len`, con el argumento —el de la especificacion
 * original de Signal— de que hacen falta para derivar la clave y por tanto no
 * pueden ir dentro del AEAD del mensaje.
 *
 * El argumento es correcto y la conclusion no lo era: no pueden ir dentro de
 * *ese* AEAD, pero si dentro de otro con su propia clave. Y hacia falta, porque
 * `dh_pub` es el mismo durante toda una cadena de envio: 32 bytes constantes en
 * un desplazamiento fijo, que permitian afirmar que dos sobres cualesquiera
 * eran del mismo emisor. Ver DoubleRatchet.kt para como se sincronizan las
 * claves de cabecera sin anunciar nada en claro.
 *
 * El `bucket_id` se fue dentro de la cabecera cifrada por el mismo motivo: era
 * otro byte constante. El tamano del sobre sigue revelando el bucket —eso es
 * inevitable— pero ya no hay ningun byte que se repita.
 *
 * ## El remolque (2.1.0)
 *
 * Dentro del paquete, entre la carga y el relleno, viaja el material del
 * ratchet post-cuantico (docs/diseno-ratchet-postcuantico.md): trozos de
 * claves ML-KEM y de encapsulados, en el hueco que el bucket ya pagaba.
 * Aqui es donde se mete al cifrar y se saca al descifrar; el ratchet decide
 * que emitir y que hacer con lo que llega. Un paquete de un 2.0.x trae
 * relleno aleatorio en ese hueco, y el ratchet lo distingue solo.
 */

/**
 * [version] solo lo cambia la despedida de la migracion a 2.0 (Framing.PROTOCOL_VERSION_1X).
 *
 * [cola]: la de «En persona» (docs/diseno-sin-internet.md §6.5), que va en
 * los ultimos bytes del hueco. Si no cabe entera junto a la carga, esta vez
 * no va: sale en el siguiente paquete, y el relleno y los ACK tienen sitio.
 */
fun encryptPacket(
    state: RatchetState,
    packet: Packet,
    aad: ByteArray,
    version: Byte = PROTOCOL_VERSION,
    cola: ByteArray? = null,
): ByteArray {
    // La nota de voz por la malla (bucket EXACTO) va al tamaño justo, sin
    // relleno y sin remolque post-cuántico: ese material se reparte por los
    // demás mensajes, como ya pasa con un paquete que no deja hueco. Un sobre
    // EXACTO solo sale por la malla (lo garantiza el enrutador); por Tor sería
    // una fuga de P2 (docs/diseno-codec2-voip.md §2.2).
    if (packet.bucket == Buckets.EXACTO) {
        return state.encrypt(packet.toPlaintext(version, ByteArray(0), ByteArray(0)), aad, Buckets.EXACTO_ID)
    }
    val hueco = Buckets.SIZES.getValue(packet.bucket) - HEADER_SIZE - packet.payload.size
    val colaQueCabe = if (cola != null && version == PROTOCOL_VERSION && hueco >= cola.size) cola else ByteArray(0)
    // Sin cadena de envio, `encrypt` va a lanzar: no se mueve el cursor del
    // remolque por un paquete que no va a salir. Y a un 1.x (la despedida)
    // no se le manda material que nunca va a contestar.
    val remolque = if (state.chainKeySend == null || version != PROTOCOL_VERSION) {
        ByteArray(0)
    } else {
        // El bit del remolque dice «tengo la clave de sobre de tu proxima
        // epoca»: la que este ratchet derivo en su ultimo medio paso de
        // recepcion. Recien cargado de un estado de 2.1 no la tiene, y no
        // la anuncia (fallo 65).
        state.pq.emitir(hueco - colaQueCabe.size, abroSobres = state.nsobreRecv != null)
    }
    return state.encrypt(packet.toPlaintext(version, remolque, colaQueCabe), aad, Buckets.ORDER.indexOf(packet.bucket))
}

/**
 * [alCola]: lo que trae la cola de «En persona», si la trae (§6.5 del diseño).
 * [alColaBuzon]: la dirección del Buzón del otro, que va justo antes
 * (docs/diseno-buzon.md §6); solo se mira si hay cola de «En persona».
 */
fun decryptPacket(
    state: RatchetState,
    wireBytes: ByteArray,
    aad: ByteArray,
    alColaBuzon: ((ColaBuzon.Leida) -> Unit)? = null,
    alCola: ((ColaCerca.Cola) -> Unit)? = null,
): Packet {
    val descifrado = state.decrypt(wireBytes, aad)
    val bucket = Buckets.deId(descifrado.bucketId)
        ?: throw PacketError("Bucket desconocido en la cabecera: ${descifrado.bucketId}")
    val packet = Packet.fromPlaintext(descifrado.plaintext, bucket)
    // Despues de que el paquete haya abierto y parseado: el remolque nunca
    // puede hacer que un mensaje bueno se descarte.
    val hueco = Packet.restoTrasLaCarga(descifrado.plaintext)
    state.pq.recibir(hueco)
    // Y la cola, igual: si algo falla al guardarla, el mensaje sigue siendo bueno.
    val cola = ColaCerca.leer(hueco)
    if (alCola != null && cola != null) runCatching { alCola(cola) }
    if (alColaBuzon != null && cola != null) ColaBuzon.leer(hueco)?.let { b -> runCatching { alColaBuzon(b) } }
    return packet
}
