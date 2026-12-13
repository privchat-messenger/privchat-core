package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CarrilMio
import es.secureaudit.p2pmsg.crypto.CarrilSuyo
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.Cursor
import es.secureaudit.p2pmsg.crypto.EstadoPq
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.crypto.Reensamblado
import es.secureaudit.p2pmsg.crypto.SkippedKey
import es.secureaudit.p2pmsg.comun.ArrayJson
import es.secureaudit.p2pmsg.comun.Base64Estandar
import es.secureaudit.p2pmsg.comun.ObjetoJson
import es.secureaudit.p2pmsg.comun.aHex

/**
 * Serializacion del estado del Double Ratchet a JSON, para la columna
 * `ratchet_state` de la tabla contacts.
 *
 * Por que hace falta: el ratchet avanza con cada mensaje, y si el avance no
 * se persiste, al reabrir la app el estado retrocede. Eso no es solo "se
 * pierde el historial": reutilizar una `message_key` ya usada rompe la
 * garantia central del cifrado. Guardar el estado no es una comodidad, es
 * parte de la correccion del protocolo.
 *
 * El JSON contiene claves privadas y de cadena en claro. Solo puede vivir
 * dentro de la base SQLCipher; no debe escribirse en logs ni salir del
 * dispositivo.
 *
 * ## Version 4 (2.2.0): todo en Base64, y las claves de sobre
 *
 * Medido en ART, el `hex()` de siempre cuesta 3,5 ms por KB (un
 * `String.format` por byte), y desde la 2.1 el estado son varios KB que se
 * escriben en cada mensaje. La v4 lo pasa **todo** a Base64 y añade las
 * cuatro claves de sobre, la de cada clave saltada y el bit «abre sobres de
 * sesion» (docs/diseno-cierre-criptografia.md §6, §8.8). Un v3 (2.1) y un
 * v2 (2.0) **se aceptan**: se leen en hexadecimal y salen con lo nuevo a
 * cero, y la sesion sigue sin rehacerse.
 */
object RatchetStateCodec {

    fun encode(state: RatchetState): String {
        val json = ObjetoJson()
        json.put("v", 4)
        json.put("root_key", state.rootKey.b64())
        json.put("dh_self_public", state.dhSelfPublic.b64())
        json.put("dh_self_private", CryptoPrimitives.x25519PrivateToPkcs8(state.dhSelfPrivate).b64())
        json.put("dh_remote_public", state.dhRemotePublic?.b64() ?: null)
        json.put("chain_key_send", state.chainKeySend?.b64() ?: null)
        json.put("chain_key_recv", state.chainKeyRecv?.b64() ?: null)
        // Claves de cabecera: v2. Sin ellas la sesion no puede ni leer ni
        // escribir cabeceras despues de un reinicio.
        json.put("hk_send", state.hkSend?.b64() ?: null)
        json.put("hk_recv", state.hkRecv?.b64() ?: null)
        json.put("nhk_send", state.nhkSend?.b64() ?: null)
        json.put("nhk_recv", state.nhkRecv?.b64() ?: null)
        // Claves de sobre: v4. Mismo motivo, un nivel mas afuera.
        json.put("sobre_send", state.sobreSend?.b64() ?: null)
        json.put("nsobre_send", state.nsobreSend?.b64() ?: null)
        json.put("sobre_recv", state.sobreRecv?.b64() ?: null)
        json.put("nsobre_recv", state.nsobreRecv?.b64() ?: null)
        json.put("n_send", state.nSend)
        json.put("n_recv", state.nRecv)
        json.put("prev_chain_len", state.prevChainLen)
        json.put("epoca_recv", state.epocaRecv)

        val skipped = ArrayJson()
        for (key in state.skippedKeys) {
            skipped.put(
                ObjetoJson()
                    .put("header_key", key.headerKey.b64())
                    .put("n", key.n)
                    .put("message_key", key.messageKey.b64())
                    .put("sobre_key", key.sobreKey?.b64() ?: null)
                    .put("epoca", key.epoca),
            )
        }
        json.put("skipped_keys", skipped)
        json.put("pq", encodePq(state.pq))
        return json.toString()
    }

    fun decode(text: String): RatchetState {
        val json = ObjetoJson(text)
        // Una sesion v1 no se puede migrar: no existen las claves de cabecera
        // y no hay de donde sacarlas —salian de PQXDH, que ya paso—. Se
        // rechaza para que el motor la rehaga desde el handshake en vez de
        // arrastrar un estado a medias.
        val v = json.getInt("v")
        require(v in 2..4) { "Version de ratchet_state no soportada: $v" }
        // v2 y v3 escribian en hexadecimal; v4 en Base64.
        val leer: (String) -> ByteArray = if (v >= 4) { s -> Base64Estandar.descodificar(s) } else { s -> s.unhex() }
        fun ObjetoJson.bytesOpt(key: String): ByteArray? = if (!has(key) || isNull(key)) null else leer(getString(key))

        val skipped = mutableListOf<SkippedKey>()
        val array = json.getArray("skipped_keys")
        for (i in 0 until array.length()) {
            val item = array.getObjeto(i)
            skipped.add(
                SkippedKey(
                    headerKey = leer(item.getString("header_key")),
                    n = item.getInt("n"),
                    messageKey = leer(item.getString("message_key")),
                    sobreKey = item.bytesOpt("sobre_key"),
                    // Ausente en lo guardado por una 2.2: nace en la epoca 0 y
                    // se poda en la primera poda, que es lo prudente.
                    epoca = item.optInt("epoca", 0),
                ),
            )
        }

        return RatchetState(
            rootKey = leer(json.getString("root_key")),
            dhSelfPublic = leer(json.getString("dh_self_public")),
            dhSelfPrivate = CryptoPrimitives.x25519PrivateFromPkcs8(leer(json.getString("dh_self_private"))),
            dhRemotePublic = json.bytesOpt("dh_remote_public"),
            chainKeySend = json.bytesOpt("chain_key_send"),
            chainKeyRecv = json.bytesOpt("chain_key_recv"),
            hkSend = json.bytesOpt("hk_send"),
            hkRecv = json.bytesOpt("hk_recv"),
            nhkSend = json.bytesOpt("nhk_send"),
            nhkRecv = json.bytesOpt("nhk_recv"),
            nSend = json.getInt("n_send"),
            nRecv = json.getInt("n_recv"),
            prevChainLen = json.getInt("prev_chain_len"),
            skippedKeys = skipped,
            pq = if (v >= 3 && json.has("pq")) decodePq(json.getObjeto("pq")) else EstadoPq(),
            sobreSend = json.bytesOpt("sobre_send"),
            nsobreSend = json.bytesOpt("nsobre_send"),
            sobreRecv = json.bytesOpt("sobre_recv"),
            nsobreRecv = json.bytesOpt("nsobre_recv"),
            epocaRecv = json.optInt("epoca_recv", 0),
        )
    }

    // ---------------- Los carriles (v3) y el bit de sobres (v4) ----------------

    private fun encodePq(pq: EstadoPq): ObjetoJson {
        val mi = pq.mi
        val su = pq.su
        val jMi = ObjetoJson()
            .put("epoca", mi.epoca)
            .put("semilla", mi.semilla?.b64() ?: null)
            .put("pk", mi.pk?.b64() ?: null)
            .put("enviado_hasta", mi.cursor.enviadoHasta)
            .put("confirmado", mi.cursor.confirmado)
            .put("sin_avance", mi.cursor.sinAvance)
            .put("ct_buf", mi.ct?.buffer?.b64() ?: null)
            .put("ct_rangos", mi.ct?.let { rangos(it) } ?: null)
            .put("conf_recibida", mi.confRecibida?.b64() ?: null)
            .put("ss_pendiente", mi.ssPendiente?.b64() ?: null)
            .put("epoca_pendiente", mi.epocaPendiente)
            .put("plegadas", mi.plegadas)
            .put("parado", mi.parado)
        val jSu = ObjetoJson()
            .put("pk_esperada", su.pkEsperada)
            .put("pk_buf", su.pk?.buffer?.b64() ?: null)
            .put("pk_rangos", su.pk?.let { rangos(it) } ?: null)
            .put("ct_epoca", su.ctEpoca)
            .put("ct", su.ct?.b64() ?: null)
            .put("conf", su.conf?.b64() ?: null)
            .put("enviado_hasta", su.cursor.enviadoHasta)
            .put("confirmado", su.cursor.confirmado)
            .put("sin_avance", su.cursor.sinAvance)
            .put("ss_pendiente", su.ssPendiente?.b64() ?: null)
            .put("reflejadas", su.reflejadas)
            .put("parado", su.parado)
        return ObjetoJson()
            .put("activa_desde", pq.activaDesde)
            .put("abre_sobres", pq.suAbreSobres)
            .put("mi", jMi)
            .put("su", jSu)
    }

    private fun decodePq(json: ObjetoJson): EstadoPq {
        val jMi = json.getObjeto("mi")
        val jSu = json.getObjeto("su")
        val mi = CarrilMio(
            epoca = jMi.getInt("epoca"),
            semilla = jMi.optB64OrNull("semilla"),
            pk = jMi.optB64OrNull("pk"),
            cursor = Cursor(jMi.getInt("enviado_hasta"), jMi.getInt("confirmado"), jMi.getInt("sin_avance")),
            ct = reensamblado(jMi, "ct_buf", "ct_rangos"),
            confRecibida = jMi.optB64OrNull("conf_recibida"),
            ssPendiente = jMi.optB64OrNull("ss_pendiente"),
            epocaPendiente = jMi.getInt("epoca_pendiente"),
            plegadas = jMi.getInt("plegadas"),
            parado = jMi.getBoolean("parado"),
        )
        val su = CarrilSuyo(
            pkEsperada = jSu.getInt("pk_esperada"),
            pk = reensamblado(jSu, "pk_buf", "pk_rangos"),
            ctEpoca = jSu.getInt("ct_epoca"),
            ct = jSu.optB64OrNull("ct"),
            conf = jSu.optB64OrNull("conf"),
            cursor = Cursor(jSu.getInt("enviado_hasta"), jSu.getInt("confirmado"), jSu.getInt("sin_avance")),
            ssPendiente = jSu.optB64OrNull("ss_pendiente"),
            reflejadas = jSu.getInt("reflejadas"),
            parado = jSu.getBoolean("parado"),
        )
        return EstadoPq(mi, su, json.optLong("activa_desde", 0L), json.optBoolean("abre_sobres", false))
    }

    private fun rangos(r: Reensamblado): ArrayJson {
        val out = ArrayJson()
        for (par in r.rangos) out.put(ArrayJson().put(par[0]).put(par[1]))
        return out
    }

    private fun reensamblado(json: ObjetoJson, campoBuf: String, campoRangos: String): Reensamblado? {
        val buffer = json.optB64OrNull(campoBuf) ?: return null
        val rangos = mutableListOf<IntArray>()
        val array = json.getArray(campoRangos)
        for (i in 0 until array.length()) {
            val par = array.getArray(i)
            rangos.add(intArrayOf(par.getInt(0), par.getInt(1)))
        }
        return Reensamblado(buffer.size, buffer, rangos)
    }

    /** Los campos de `pq` van en Base64 desde la v3, en todas las versiones. */
    private fun ObjetoJson.optB64OrNull(key: String): ByteArray? =
        if (!has(key) || isNull(key)) null else Base64Estandar.descodificar(getString(key))

    private fun ByteArray.b64(): String = Base64Estandar.codificar(this)
}

internal fun ByteArray.hex(): String = aHex()

internal fun String.unhex(): ByteArray =
    ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
