package es.secureaudit.p2pmsg.crypto
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes


/**
 * Double Ratchet **con cabecera cifrada** — la variante "Double Ratchet with
 * header encryption" de la especificacion de Signal.
 *
 * La base es el port de double_ratchet.py: ratchet DH para seguridad
 * post-compromiso, ratchet simetrico por cadena para forward secrecy. Ver ese
 * archivo para la explicacion completa.
 *
 * ## Por que la cabecera va cifrada
 *
 * Antes viajaba en claro: `dhPub(32) | n(4) | prevChainLen(4)`. Y `dhPub` **no
 * cambia** durante toda una cadena de envio: solo avanza cuando llega respuesta
 * del otro extremo. Eso lo convertia en un identificador estable, en claro y en
 * un desplazamiento fijo dentro del sobre.
 *
 * Medido sobre sobres reales antes del cambio: dos sobres consecutivos de la
 * misma rafaga compartian **51 bytes en la misma posicion de 1173**, donde el
 * azar predice 4. Los 32 de `dhPub` eran el grueso. El sealed sender ocultaba
 * *quien* enviaba, pero cualquiera que viese dos sobres podia afirmar que eran
 * del mismo emisor sin saber quien era.
 *
 * Con esto, en el sobre ya no queda ningun byte constante entre mensajes: la
 * cabecera se cifra con una clave propia (`hkSend`) y un nonce nuevo cada vez.
 *
 * ## Como se sincronizan las claves de cabecera
 *
 * El problema es de huevo y gallina: para leer la cabecera hay que saber que
 * clave usar, y esa clave depende del paso DH que la cabecera anuncia. Se
 * resuelve como en la especificacion, con **dos** claves vivas a la vez:
 *
 * - `hkRecv` — la de la epoca actual.
 * - `nhkRecv` — la de la epoca siguiente, ya derivada.
 *
 * El receptor prueba primero con `hkRecv`. Si falla, prueba con `nhkRecv`: que
 * esa funcione **es** la senal de que el emisor ha dado un paso DH. Nada lo
 * anuncia en claro; se deduce de cual de las dos claves abre.
 *
 * Las dos primeras claves no pueden salir del ratchet, porque hacen falta antes
 * del primer paso: las trae PQXDH en [SessionSecrets].
 *
 * ## Lo que sigue sin ocultarse
 *
 * El **tamano** del sobre, que revela el bucket. Es deliberado: el relleno usa
 * los mismos buckets, asi que un sobre de 1173 bytes puede ser un mensaje o ser
 * ruido. Ocultar el bucket exigiria un unico tamano para todo, y eso significa
 * pagar el bucket mayor en cada mensaje de texto.
 */

/** dhPub(32) + n(4) + prevChainLen(4) + bucket(1). */
const val HEADER_PLAINTEXT_SIZE = 32 + 4 + 4 + 1

/** Cabecera cifrada: nonce(12) + ChaCha20-Poly1305(41 bytes) + tag(16). */
const val ENCRYPTED_HEADER_SIZE = 12 + HEADER_PLAINTEXT_SIZE + 16

private fun hkdfChainStep(chainKey: ByteArray): Pair<ByteArray, ByteArray> {
    val out = CryptoPrimitives.hkdf(chainKey, salt = ByteArray(32), info = "dr-chain-step".encodeToByteArray(), length = 64)
    return out.copyOfRange(0, 32) to out.copyOfRange(32, 64)
}

/**
 * Paso de raiz. Devuelve (raiz nueva, clave de cadena, clave de cabecera de la
 * epoca **siguiente**).
 *
 * Los 32 bytes extra respecto a la version sin cabecera cifrada son
 * exactamente `NHK`: cada paso DH deja ya derivada la clave con la que se
 * leera la epoca que viene, que es lo que permite reconocer un paso DH sin que
 * nadie lo anuncie en claro.
 */
/**
 * Lo que sale de un medio paso de raiz: la raiz nueva, la clave de cadena, la
 * clave de cabecera de la epoca siguiente y, desde la 2.2, la **clave de
 * sobre** de la epoca siguiente (docs/diseno-cierre-criptografia.md §3.2).
 */
private class PasoRaiz(val raiz: ByteArray, val cadena: ByteArray, val nhk: ByteArray, val nsobre: ByteArray)

private fun hkdfRootStep(rootKey: ByteArray, dhOutput: ByteArray, ss: ByteArray? = null): PasoRaiz {
    // Con un secreto ML-KEM plegado (docs/diseno-ratchet-postcuantico.md
    // §4.4) la entrada es `dh ‖ ss` y la etiqueta cambia: para derivar la
    // raiz siguiente hacen falta **las dos** cosas. Un adversario con
    // ordenador cuantico y una copia del estado tiene el DH; le falta el
    // secreto. Sin plegado, es byte a byte el paso de siempre.
    //
    // 128 bytes y no 96: el cuarto bloque es la clave de sobre de la epoca
    // siguiente. HKDF-Expand da los mismos 96 primeros bytes pidiendo 128,
    // asi que una sesion heredada de la 2.1 no cambia de raiz, de cadena ni
    // de claves de cabecera: solo gana un bloque que antes no pedia.
    val out = if (ss == null) {
        CryptoPrimitives.hkdf(dhOutput, salt = rootKey, info = "dr-root-step-he".encodeToByteArray(), length = 128)
    } else {
        CryptoPrimitives.hkdf(dhOutput + ss, salt = rootKey, info = "dr-root-step-pq".encodeToByteArray(), length = 128)
    }
    return PasoRaiz(out.copyOfRange(0, 32), out.copyOfRange(32, 64), out.copyOfRange(64, 96), out.copyOfRange(96, 128))
}

/**
 * Clave de un mensaje que se salto.
 *
 * Se indexa por **clave de cabecera** y no por `dhPub`, y no es un detalle: con
 * la cabecera cifrada no se puede leer `dhPub` sin haberla descifrado antes, y
 * para descifrarla hace falta justamente saber de que epoca es. Guardando la
 * clave de cabecera junto a la del mensaje, el receptor puede probar a abrir la
 * cabecera de un paquete atrasado con cada una de las que tiene guardadas.
 */
data class SkippedKey(
    val headerKey: ByteArray,
    val n: Int,
    val messageKey: ByteArray,
    /**
     * La clave de sobre de la epoca de este mensaje (2.2): un sobre atrasado
     * llega sellado con la de su epoca, que ya no es la vigente. Nula en una
     * clave guardada por una 2.1, que entonces solo abre a la identidad.
     */
    val sobreKey: ByteArray? = null,
    /**
     * La epoca de recepcion (cuenta de pasos DH) en la que se salto. Sirve
     * para podarla cuando han pasado [RatchetState.EPOCAS_VIVAS] epocas: una
     * clave de mensaje viva en disco es lo que el secreto hacia delante
     * existe para destruir (auditoria 2026-09, A-1). 0 en las guardadas por
     * una version anterior, que se podan en la primera poda.
     */
    val epoca: Int = 0,
)

data class RatchetHeader(val dhPub: ByteArray, val n: Int, val prevChainLen: Int, val bucketId: Int) {

    fun toBytes(): ByteArray {
        val buf = EscritorBytes(HEADER_PLAINTEXT_SIZE)
        buf.put(dhPub)
        buf.putInt(n)
        buf.putInt(prevChainLen)
        buf.put(bucketId.toByte())
        return buf.array()
    }

    companion object {
        fun fromBytes(bytes: ByteArray): RatchetHeader {
            require(bytes.size == HEADER_PLAINTEXT_SIZE) {
                "Cabecera de ratchet con tamaño inesperado: ${bytes.size}"
            }
            val buf = LectorBytes(bytes)
            val dhPub = ByteArray(32).also { buf.get(it) }
            return RatchetHeader(dhPub, buf.int, buf.int, buf.get().toInt() and 0xFF)
        }
    }
}

/**
 * Un paquete que la sesion reconoce como SUYO pero VIEJO (2.22.2,
 * docs/analisis-atribucion-sobres.md): su cabecera abre con una clave que
 * tenemos y su clave de mensaje ya se gasto o se tiro. Es una repeticion o el
 * reintento de algo cuyo ACK se perdio; nunca cuenta como sesion rota.
 */
class SobreAtrasado(mensaje: String) : IllegalStateException(mensaje)

/** Lo que sale de descifrar: el contenido y el bucket con el que se relleno. */
data class DecryptedPacket(val plaintext: ByteArray, val bucketId: Int)

class RatchetState(
    var rootKey: ByteArray,
    var dhSelfPublic: ByteArray,
    var dhSelfPrivate: ClavePrivadaX25519,
    var dhRemotePublic: ByteArray? = null,
    var chainKeySend: ByteArray? = null,
    var chainKeyRecv: ByteArray? = null,
    /** Clave con la que se cifra la cabecera de lo que enviamos ahora (`HKs`). */
    var hkSend: ByteArray? = null,
    /** Clave con la que se lee la cabecera de la epoca actual (`HKr`). */
    var hkRecv: ByteArray? = null,
    /** La de la epoca siguiente para enviar (`NHKs`). */
    var nhkSend: ByteArray? = null,
    /** La de la epoca siguiente para recibir (`NHKr`). Probarla y que funcione
     * es lo que delata un paso DH del otro extremo. */
    var nhkRecv: ByteArray? = null,
    var nSend: Int = 0,
    var nRecv: Int = 0,
    var prevChainLen: Int = 0,
    val skippedKeys: MutableList<SkippedKey> = mutableListOf(),
    /**
     * Los dos carriles ML-KEM del ratchet post-cuantico (2.1.0,
     * docs/diseno-ratchet-postcuantico.md). Es `var` solo para que la
     * instantanea pueda devolverlo entero: la prueba de plegado lo toca.
     */
    var pq: EstadoPq = EstadoPq(),
    /**
     * Las claves de **sobre** (2.2.0, docs/diseno-cierre-criptografia.md
     * §3): espejo exacto de las de cabecera. Con `sobreSend` sello el sobre
     * exterior de lo que envio en la epoca actual; `nsobreSend` es la de mi
     * epoca siguiente, ya derivada; `sobreRecv` y `nsobreRecv` son las dos
     * con las que el otro extremo puede haber sellado lo que me llega.
     * Salen del paso de raiz, asi que heredan lo que la X25519 de identidad
     * no tiene: secreto hacia delante, curacion y resistencia cuantica.
     * Nulas en una sesion heredada hasta su primer paso DH.
     */
    var sobreSend: ByteArray? = null,
    var nsobreSend: ByteArray? = null,
    var sobreRecv: ByteArray? = null,
    var nsobreRecv: ByteArray? = null,
    /** Pasos DH de recepcion dados: la epoca en la que nacen las claves omitidas. */
    var epocaRecv: Int = 0,
) {
    /**
     * Cero sobre todo el material de clave de la sesion que vive en arrays
     * (lote de endurecimiento, punto 5; idea de Molly §3.6): raiz, cadenas,
     * claves de cabecera y de sobre, las omitidas y los secretos ML-KEM.
     * `dhSelfPrivate` es un objeto de clave de la plataforma y no se puede
     * borrar (ver [IdentityKeyPair.borrar]). Tras esto la sesion no cifra ni
     * descifra nada: solo al cerrar el motor, cuando el estado ya esta en
     * disco. Mientras el proceso vive, las sesiones siguen en memoria a
     * proposito, para seguir recibiendo con el telefono bloqueado
     * (docs/diseno-buzon-bloqueado.md).
     */
    fun borrar() {
        rootKey.fill(0)
        chainKeySend?.fill(0)
        chainKeyRecv?.fill(0)
        hkSend?.fill(0)
        hkRecv?.fill(0)
        nhkSend?.fill(0)
        nhkRecv?.fill(0)
        sobreSend?.fill(0)
        nsobreSend?.fill(0)
        sobreRecv?.fill(0)
        nsobreRecv?.fill(0)
        for (k in skippedKeys) {
            k.headerKey.fill(0)
            k.messageKey.fill(0)
            k.sobreKey?.fill(0)
        }
        pq.borrar()
    }

    companion object {
        /**
         * Cuantas claves se guardan de un hueco en una sola llamada. Por
         * encima la cadena **avanza sin guardar** las que sobran (se guardan
         * las 1000 ultimas del hueco) en vez de lanzar: lanzar restauraba el
         * estado y dejaba la cadena de recepcion clavada para siempre, y el
         * relleno propio bastaba para abrir ese hueco con el otro apagado
         * unas horas (auditoria 2026-09, C-1). Los mensajes de ese hueco ya
         * estaban perdidos; guardar menos claves sube el secreto hacia
         * delante.
         */
        private const val MAX_SKIP = 1000

        /** Techo duro de CPU por paquete: 2^20 pasos de cadena (~1 s). Por encima, si se lanza. */
        private const val MAX_SKIP_DURO = 1 shl 20

        /** Claves omitidas que se conservan en total (FIFO): las mas viejas se tiran. */
        const val TOPE_CLAVES_OMITIDAS = 2000

        /** Una clave omitida muere cuando han pasado tantas epocas DH desde que se salto. */
        const val EPOCAS_VIVAS = 5

        /** A (quien inició PQXDH) arranca ya con su primera cadena de envío lista. */
        fun initSender(secrets: SessionSecrets, remoteDhPublic: ByteArray): RatchetState {
            val dh = CryptoPrimitives.generateX25519()
            val dhOut = CryptoPrimitives.x25519Agree(dh.jcaPrivate, remoteDhPublic)
            val paso = hkdfRootStep(secrets.rootKey, dhOut)
            return RatchetState(
                rootKey = paso.raiz,
                dhSelfPublic = dh.publicKey,
                dhSelfPrivate = dh.jcaPrivate,
                dhRemotePublic = remoteDhPublic,
                chainKeySend = paso.cadena,
                // La primera cabecera que envia A la tiene que poder leer B sin
                // haber recibido nada todavia: por eso sale de PQXDH y no del
                // ratchet.
                hkSend = secrets.headerKeyIniciador,
                nhkSend = paso.nhk,
                hkRecv = null,
                nhkRecv = secrets.headerKeyReceptor,
                // Y lo mismo, exactamente, con las de sobre.
                sobreSend = secrets.sobreIniciador,
                nsobreSend = paso.nsobre,
                sobreRecv = null,
                nsobreRecv = secrets.sobreReceptor,
            )
        }

        /** B (quien respondió PQXDH) arranca sin cadena de envío todavía —
         * la crea en el primer DH-ratchet al recibir el primer mensaje de A. */
        fun initReceiver(
            secrets: SessionSecrets,
            ownDhPublic: ByteArray,
            ownDhPrivate: ClavePrivadaX25519,
        ): RatchetState = RatchetState(
            rootKey = secrets.rootKey,
            dhSelfPublic = ownDhPublic,
            dhSelfPrivate = ownDhPrivate,
            hkSend = null,
            nhkSend = secrets.headerKeyReceptor,
            hkRecv = null,
            // Lo primero que llegara es una cabecera de A cifrada con su clave
            // de iniciador. B no tiene `hkRecv` todavia, asi que abrira con
            // esta, y eso mismo le dice que es el primer paso DH.
            nhkRecv = secrets.headerKeyIniciador,
            sobreSend = null,
            nsobreSend = secrets.sobreReceptor,
            sobreRecv = null,
            nsobreRecv = secrets.sobreIniciador,
        )
    }

    /** Con la que sello ahora el sobre exterior, o null si esta epoca no la tiene (sesion heredada). */
    fun claveDeSobreParaSellar(): ByteArray? = sobreSend

    /**
     * Las claves con las que el otro extremo puede haber sellado un sobre que
     * me llegue ahora: la de su epoca actual, la de la siguiente y las de las
     * epocas de las que aun guardo claves saltadas. Sin repetidas.
     */
    fun clavesDeSobreParaAbrir(): List<ByteArray> {
        val out = ArrayList<ByteArray>(4)
        fun add(k: ByteArray?) {
            if (k != null && out.none { it.contentEquals(k) }) out.add(k)
        }
        add(sobreRecv)
        add(nsobreRecv)
        for (s in skippedKeys) add(s.sobreKey)
        return out
    }

    /**
     * Cifra un mensaje avanzando el ratchet simétrico. Devuelve los bytes
     * completos que van dentro del sobre: `cabecera cifrada | cuerpo`.
     *
     * El cuerpo se autentica con `aad || cabeceraCifrada`, no solo con `aad`:
     * ata cada cuerpo a la cabecera concreta que lo acompana, de modo que no se
     * puede recortar una cabecera de un paquete y pegarla delante de otro
     * cuerpo. Es la misma idea que el `bindingAad` del sobre, un nivel mas
     * abajo.
     */
    fun encrypt(plaintext: ByteArray, aad: ByteArray, bucketId: Int): ByteArray {
        val currentChainKey = chainKeySend ?: throw IllegalStateException(
            "No hay cadena de envío activa: falta el primer DH-ratchet"
        )
        val headerKey = hkSend ?: throw IllegalStateException(
            "No hay clave de cabecera de envío: la sesión no se inicializó bien"
        )
        val (newChainKey, messageKey) = hkdfChainStep(currentChainKey)
        chainKeySend = newChainKey

        val header = RatchetHeader(dhSelfPublic, nSend, prevChainLen, bucketId)
        nSend += 1

        val encryptedHeader = CryptoPrimitives.aeadEncrypt(headerKey, aad, header.toBytes())
        val body = CryptoPrimitives.aeadEncrypt(messageKey, aad + encryptedHeader, plaintext)
        return encryptedHeader + body
    }

    /**
     * Se ejecuta cuando llega un mensaje de una época DH nueva:
     * esto es lo que da Post-Compromise Security.
     *
     * [reflejar]: si el otro extremo plego en su medio paso de envio el
     * secreto ML-KEM que yo le encapsule. No viene anunciado en ninguna
     * parte: quien descifra lo prueba (ver [decrypt]), primero sin y luego
     * con, igual que reconoce el propio paso DH probando dos claves de
     * cabecera. Mi medio paso de envio, en cambio, pliega sin preguntar lo
     * que **yo** haya desencapsulado: soy el unico que sabe que ya lo tengo.
     */
    private fun dhRatchetStep(newRemoteDhPublic: ByteArray, reflejar: Boolean) {
        prevChainLen = nSend
        nSend = 0
        nRecv = 0
        // Las claves de cabecera que estaban "en espera" pasan a ser las
        // vigentes. Este es el unico sitio donde ocurre, y tiene que ocurrir
        // antes de derivar las nuevas.
        hkSend = nhkSend
        hkRecv = nhkRecv
        // Las de sobre, en el mismo sitio y por el mismo motivo.
        sobreSend = nsobreSend
        sobreRecv = nsobreRecv
        dhRemotePublic = newRemoteDhPublic

        val dhOutRecv = CryptoPrimitives.x25519Agree(dhSelfPrivate, newRemoteDhPublic)
        val ssReflejo = if (reflejar) pq.candidatoReflejo() else null
        val pasoRecv = hkdfRootStep(rootKey, dhOutRecv, ssReflejo)
        rootKey = pasoRecv.raiz
        chainKeyRecv = pasoRecv.cadena
        nhkRecv = pasoRecv.nhk
        nsobreRecv = pasoRecv.nsobre
        if (ssReflejo != null) pq.reflejar()

        val newDh = CryptoPrimitives.generateX25519()
        dhSelfPublic = newDh.publicKey
        dhSelfPrivate = newDh.jcaPrivate
        val dhOutSend = CryptoPrimitives.x25519Agree(dhSelfPrivate, newRemoteDhPublic)
        val pasoSend = hkdfRootStep(rootKey, dhOutSend, pq.tomarParaPlegar())
        rootKey = pasoSend.raiz
        chainKeySend = pasoSend.cadena
        nhkSend = pasoSend.nhk
        nsobreSend = pasoSend.nsobre
        // Cada paso DH abre una epoca de recepcion nueva: es el reloj con el
        // que caducan las claves omitidas.
        epocaRecv += 1
        podar()
    }

    private fun skipRemaining(upToN: Int) {
        val currentChainRecv = chainKeyRecv ?: return
        val headerKey = hkRecv ?: return
        val faltan = upToN - nRecv
        if (faltan > MAX_SKIP_DURO) {
            throw IllegalStateException("Demasiados mensajes salteados: posible ataque de DoS de CPU")
        }
        // Solo se guardan las MAX_SKIP ultimas del hueco: las anteriores ya
        // no van a llegar (24 h de reintentos, o relleno que no se reintenta)
        // y guardarlas seria conservar material que el secreto hacia delante
        // manda destruir.
        val guardarDesde = upToN - MAX_SKIP
        var chainKey = currentChainRecv
        while (nRecv < upToN) {
            val (newChainKey, messageKey) = hkdfChainStep(chainKey)
            chainKey = newChainKey
            // Con la clave de sobre de ESTA epoca: el sobre atrasado que traiga
            // este mensaje vendra sellado con ella, no con la que toque entonces.
            if (nRecv >= guardarDesde) skippedKeys.add(SkippedKey(headerKey, nRecv, messageKey, sobreRecv, epocaRecv))
            nRecv += 1
        }
        chainKeyRecv = chainKey
        podar()
    }

    /**
     * Tira las claves omitidas que ya no valen: las de hace mas de
     * [EPOCAS_VIVAS] epocas y, si aun sobran, las mas viejas hasta quedarse
     * en [TOPE_CLAVES_OMITIDAS] (auditoria 2026-09, A-1). Un mensaje tan
     * atrasado ya no descifra y su sobre cae a la identidad: estaba perdido
     * igual, y el estado deja de crecer sin limite.
     */
    private fun podar() {
        skippedKeys.removeAll { epocaRecv - it.epoca > EPOCAS_VIVAS }
        while (skippedKeys.size > TOPE_CLAVES_OMITIDAS) skippedKeys.removeAt(0)
    }

    /**
     * Descifra un paquete, manejando mensajes fuera de orden (skipped keys)
     * y cambio de época DH.
     */
    fun decrypt(wireBytes: ByteArray, aad: ByteArray): DecryptedPacket {
        // Si el descifrado falla, el estado tiene que quedar **exactamente**
        // como estaba. No es teoria: el paso de cadena, el salto DH y las
        // claves omitidas se calculan antes de saber si el paquete es bueno,
        // asi que sin esto un solo paquete malo adelanta la cadena de
        // recepcion y todos los mensajes legitimos posteriores dejan de
        // descifrarse. La conversacion se rompe para siempre.
        //
        // Y un paquete malo no es un caso raro: cuando se pierde un ACK, el
        // emisor retransmite **los mismos bytes**, cuya clave el receptor ya
        // gasto. Es decir, el propio mecanismo de reintentos lo provocaba.
        val antes = instantanea()
        try {
            return descifrar(wireBytes, aad, reflejar = false)
        } catch (e: Exception) {
            restaurar(antes)
            // La prueba de plegado (docs/diseno-ratchet-postcuantico.md
            // §4.4): si era un paso DH y tengo un secreto suyo sin reflejar,
            // puede que el otro lo plegara en esta cadena. Se prueba una
            // sola vez mas, y solo entonces: un paquete malo de verdad cuesta
            // un AEAD extra, nada mas.
            if (!ultimoFuePasoDh || pq.candidatoReflejo() == null) throw e
        }
        return try {
            descifrar(wireBytes, aad, reflejar = true)
        } catch (e: Exception) {
            restaurar(antes)
            throw e
        }
    }

    /** Si el ultimo intento de [descifrar] llego a abrir una cabecera de epoca nueva. */
    private var ultimoFuePasoDh = false

    private class Instantanea(
        val rootKey: ByteArray,
        val dhSelfPublic: ByteArray,
        val dhSelfPrivate: ClavePrivadaX25519,
        val dhRemotePublic: ByteArray?,
        val chainKeySend: ByteArray?,
        val chainKeyRecv: ByteArray?,
        val hkSend: ByteArray?,
        val hkRecv: ByteArray?,
        val nhkSend: ByteArray?,
        val nhkRecv: ByteArray?,
        val nSend: Int,
        val nRecv: Int,
        val prevChainLen: Int,
        val skippedKeys: List<SkippedKey>,
        val pq: EstadoPq,
        val sobreSend: ByteArray?,
        val nsobreSend: ByteArray?,
        val sobreRecv: ByteArray?,
        val nsobreRecv: ByteArray?,
        val epocaRecv: Int,
    )

    private fun instantanea() = Instantanea(
        rootKey, dhSelfPublic, dhSelfPrivate, dhRemotePublic, chainKeySend, chainKeyRecv,
        hkSend, hkRecv, nhkSend, nhkRecv, nSend, nRecv, prevChainLen, skippedKeys.toList(),
        pq.copia(), sobreSend, nsobreSend, sobreRecv, nsobreRecv, epocaRecv,
    )

    private fun restaurar(i: Instantanea) {
        rootKey = i.rootKey
        dhSelfPublic = i.dhSelfPublic
        dhSelfPrivate = i.dhSelfPrivate
        dhRemotePublic = i.dhRemotePublic
        chainKeySend = i.chainKeySend
        chainKeyRecv = i.chainKeyRecv
        hkSend = i.hkSend
        hkRecv = i.hkRecv
        nhkSend = i.nhkSend
        nhkRecv = i.nhkRecv
        nSend = i.nSend
        nRecv = i.nRecv
        prevChainLen = i.prevChainLen
        skippedKeys.clear()
        skippedKeys.addAll(i.skippedKeys)
        // Copia de la copia: la instantanea tiene que poder restaurarse dos
        // veces (los dos candidatos de la prueba de plegado).
        pq = i.pq.copia()
        sobreSend = i.sobreSend
        nsobreSend = i.nsobreSend
        sobreRecv = i.sobreRecv
        nsobreRecv = i.nsobreRecv
        epocaRecv = i.epocaRecv
    }

    /** Intenta abrir la cabecera con una clave. null si no es la suya. */
    private fun abrirCabecera(key: ByteArray?, encryptedHeader: ByteArray, aad: ByteArray): RatchetHeader? {
        if (key == null) return null
        return try {
            RatchetHeader.fromBytes(CryptoPrimitives.aeadDecrypt(key, aad, encryptedHeader))
        } catch (e: Exception) {
            null
        }
    }

    private fun descifrar(wireBytes: ByteArray, aad: ByteArray, reflejar: Boolean): DecryptedPacket {
        ultimoFuePasoDh = false
        if (wireBytes.size <= ENCRYPTED_HEADER_SIZE) {
            throw IllegalArgumentException("Paquete demasiado corto para llevar cabecera")
        }
        val encryptedHeader = wireBytes.copyOfRange(0, ENCRYPTED_HEADER_SIZE)
        val body = wireBytes.copyOfRange(ENCRYPTED_HEADER_SIZE, wireBytes.size)
        val bodyAad = aad + encryptedHeader

        // 1. ¿Era un mensaje atrasado cuya clave ya teniamos guardada? Hay que
        //    probar cabecera por cabecera: no se sabe de que epoca es hasta que
        //    una de las claves guardadas la abre.
        // Si alguna clave de cabecera guardada la abre pero ninguna clave de
        // mensaje es la suya, el paquete es de una epoca que ya conocemos y su
        // clave ya se gasto o se tiro: es VIEJO (una repeticion o un reintento
        // cuyo ACK se perdio), no una sesion rota (2.22.2, [SobreAtrasado]).
        var deEpocaConocida = false
        for (idx in skippedKeys.indices) {
            val guardada = skippedKeys[idx]
            val header = abrirCabecera(guardada.headerKey, encryptedHeader, aad) ?: continue
            deEpocaConocida = true
            if (header.n != guardada.n) continue
            val messageKey = skippedKeys.removeAt(idx).messageKey
            return DecryptedPacket(
                CryptoPrimitives.aeadDecrypt(messageKey, bodyAad, body),
                header.bucketId,
            )
        }

        // 2. La epoca actual, y si no, la siguiente. Que abra la siguiente
        //    **es** el anuncio del paso DH: no viaja ninguna bandera.
        var header = abrirCabecera(hkRecv, encryptedHeader, aad)
        val pasoDh = header == null
        if (header == null) {
            header = abrirCabecera(nhkRecv, encryptedHeader, aad)
                ?: if (deEpocaConocida) throw SobreAtrasado("La cabecera es de una epoca conocida y su clave ya no esta")
                else throw IllegalStateException("La cabecera no la abre ninguna clave conocida")
        } else if (header.n < nRecv) {
            // La epoca vigente, un numero que ya paso y que no estaba entre las
            // omitidas: su clave se gasto. Viejo, no roto.
            throw SobreAtrasado("Paquete ${header.n} de la epoca vigente, que ya va por $nRecv")
        }

        if (pasoDh) {
            ultimoFuePasoDh = true
            // Los que falten de la cadena anterior se guardan **antes** de que
            // dhRatchetStep mueva hkRecv, para que queden indexados con la
            // clave de cabecera con la que llegarian.
            if (chainKeyRecv != null) skipRemaining(header.prevChainLen)
            dhRatchetStep(header.dhPub, reflejar)
        }

        skipRemaining(header.n)

        val currentChainRecv = chainKeyRecv ?: throw IllegalStateException("Sin cadena de recepción tras el ratchet DH")
        val (newChainKey, messageKey) = hkdfChainStep(currentChainRecv)
        chainKeyRecv = newChainKey
        nRecv += 1

        return DecryptedPacket(CryptoPrimitives.aeadDecrypt(messageKey, bodyAad, body), header.bucketId)
    }
}
