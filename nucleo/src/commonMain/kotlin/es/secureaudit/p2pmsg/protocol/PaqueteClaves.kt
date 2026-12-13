package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.deHex
import es.secureaudit.p2pmsg.comun.igualesTiempoConstante
import es.secureaudit.p2pmsg.crypto.ClavePrivadaX25519
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.FirmaHibrida
import es.secureaudit.p2pmsg.crypto.MlKem
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.PublicIdentity

/**
 * Los dos formatos de cable de la recuperación invisible (2.24.0,
 * docs/diseno-recuperacion-invisible.md, Apéndice C). Ningún otro byte del
 * cable cambia: ni el sobre, ni el ratchet, ni el toque, ni los cuantos.
 */

/**
 * **C-3**: la petición `PCIF` v3, con la que un contacto ya emparejado pide
 * mi paquete de prekeys vigente (§3.1). Mide lo mismo que una v1/v2
 * ([Invitation.PETICION_BYTES]) y desde fuera no se distingue:
 *
 *   "PCIF"(4) | 03 | peer_id_emisor(16) | nonce(8) | hora(4) | tag(31)
 *   tag = HMAC-SHA256(K3, "privchat-pcif-v3" ‖ 0x01 ‖ emisor ‖ receptor ‖ nonce ‖ hora)[0..31)
 *   K3  = HKDF(X25519(IK_mía, IK_suya), sal = peer_id menor ‖ peer_id mayor, "privchat-pcif-v3")
 *
 * La misma construcción que el toque C-1 ([ToqueSesion]) con su propia
 * etiqueta de dominio. La hora son horas Unix y se acepta ±[ToqueSesion.VENTANA_HORAS]
 * (§2.7); el nonce se guarda 72 h en la base. Es autenticación CLÁSICA y con
 * KCI, como C-1: quien robe mi X25519 privada de identidad obtiene mi
 * paquete vigente, que ya tenía (abre toda cabecera a mi identidad).
 */
object PeticionPaqueteV3 {

    private val INFO = "privchat-pcif-v3".encodeToByteArray()
    private val MAGIA = "PCIF".encodeToByteArray()
    private const val VERSION: Byte = 1
    const val NONCE = 8
    const val TAG = 31

    /** Lo que trae una petición v3 leída: quién pide, su nonce, su hora y su MAC. */
    class Pedida(val emisorPeerId: String, val nonce: ByteArray, val hora: Long, val tag: ByteArray)

    /** La clave K3 entre los dos, la misma desde cualquiera de los lados. */
    fun clave(miPrivada: ClavePrivadaX25519, suPublica: ByteArray, miPeerId: String, suPeerId: String): ByteArray {
        val dh = CryptoPrimitives.x25519Agree(miPrivada, suPublica)
        val (a, b) = if (miPeerId < suPeerId) miPeerId to suPeerId else suPeerId to miPeerId
        return CryptoPrimitives.hkdf(dh, a.encodeToByteArray() + b.encodeToByteArray(), INFO, 32)
    }

    /** Una petición de [emisor] a [receptor], de [Invitation.PETICION_BYTES] bytes. */
    fun encode(clave: ByteArray, emisor: String, receptor: String, ahoraSegundos: Long): ByteArray {
        val nonce = CryptoPrimitives.randomBytes(NONCE)
        val hora = ahoraSegundos / 3600
        val buf = EscritorBytes(Invitation.PETICION_BYTES)
        buf.put(MAGIA)
        buf.put(Invitation.VERSION_PETICION_3)
        buf.put(emisor.deHex())
        buf.put(nonce)
        buf.putInt(hora.toInt())
        buf.put(mac(clave, emisor, receptor, nonce, hora))
        return buf.array()
    }

    /** Lo que dice una petición v3, o null si no lo es. **No verifica nada**: eso es [verificar]. */
    fun decode(bytes: ByteArray): Pedida? {
        if (!Invitation.esPeticionV3(bytes)) return null
        val buf = LectorBytes(bytes)
        buf.get(ByteArray(5))
        val emisor = ByteArray(16).also { buf.get(it) }.aHex()
        val nonce = ByteArray(NONCE).also { buf.get(it) }
        val hora = buf.int.toLong() and 0xFFFFFFFFL
        val tag = ByteArray(TAG).also { buf.get(it) }
        return Pedida(emisor, nonce, hora, tag)
    }

    /**
     * true si [pedida] la hizo [pedida.emisorPeerId] para [receptor] con la
     * clave [clave] dentro de ±[ToqueSesion.VENTANA_HORAS] de ahora. Se
     * recorren siempre todas las horas y la comparación es en tiempo
     * constante: el tiempo no dice si el emisor existe ni si acertó.
     */
    fun verificar(clave: ByteArray, receptor: String, pedida: Pedida, ahoraSegundos: Long): Boolean {
        val hora = ahoraSegundos / 3600
        var valido = false
        for (h in (hora - ToqueSesion.VENTANA_HORAS)..(hora + ToqueSesion.VENTANA_HORAS)) {
            val coincide = igualesTiempoConstante(mac(clave, pedida.emisorPeerId, receptor, pedida.nonce, h), pedida.tag)
            if (h == pedida.hora && coincide) valido = true
        }
        return valido
    }

    private fun mac(clave: ByteArray, emisor: String, receptor: String, nonce: ByteArray, hora: Long): ByteArray {
        val horaBytes = ByteArray(4) { i -> (hora ushr (24 - 8 * i)).toByte() }
        return CryptoPrimitives.hmacSha256(
            clave,
            INFO + byteArrayOf(VERSION) + emisor.deHex() + receptor.deHex() + nonce + horaBytes,
        ).copyOfRange(0, TAG)
    }

    /** El `invite_id` de ceros que lleva la respuesta a un contacto que no usó ninguna invitación nuestra. */
    const val INVITE_ID_CEROS = "00000000000000000000000000000000"
}

/**
 * **C-4**: el paquete de prekeys vigente del remitente, dentro del ratchet
 * (§3.2), carga de un paquete [MsgType.CLAVES] en el cuanto TEXT_LARGE:
 *
 *   "PCKB"(4) | 01 | spk(32) | kem(1184) | capacidades(1) | caduca(4) | firma_v3(3373)
 *
 * Exactamente lo que firma una invitación v5 ([PrekeyBundle.mensajeFirmadoV3]):
 * el receptor lo verifica con la identidad que ya tiene guardada del
 * contacto, nunca con nada que venga en el paquete. Sin OTP ni dirección
 * (§9, preguntas 3 y 6).
 */
object PaqueteClaves {

    private val MAGIA = "PCKB".encodeToByteArray()
    private const val VERSION: Byte = 1

    /** 4 + 1 + 32 + 1184 + 1 + 4 + 3373. */
    const val BYTES = 4 + 1 + 32 + MlKem.PUBLIC_KEY_BYTES + 1 + 4 + FirmaHibrida.BYTES

    fun encode(bundle: PrekeyBundle): ByteArray {
        val firma = requireNotNull(bundle.firmaV3) { "un paquete de claves necesita la firma v3" }
        require(bundle.signedPrekeyPublic.size == 32 && bundle.kemPublic.size == MlKem.PUBLIC_KEY_BYTES && firma.size == FirmaHibrida.BYTES) {
            "Paquete de prekeys con tallas inválidas"
        }
        val buf = EscritorBytes(BYTES)
        buf.put(MAGIA)
        buf.put(VERSION)
        buf.put(bundle.signedPrekeyPublic)
        buf.put(bundle.kemPublic)
        buf.put(bundle.capacidades.toByte())
        buf.putInt(bundle.caduca)
        buf.put(firma)
        return buf.array()
    }

    /**
     * El paquete, verificado contra [identidad] (la del contacto, ya
     * guardada); null si no es un paquete o la firma no es suya. El
     * `PrekeyBundle` que sale no lleva la firma v2 (una v5 leída del cable
     * tampoco): [PrekeyBundle.verify] pasa por la v3.
     */
    fun decode(bytes: ByteArray, identidad: PublicIdentity): PrekeyBundle? {
        if (bytes.size != BYTES) return null
        val buf = LectorBytes(bytes)
        val magia = ByteArray(4).also { buf.get(it) }
        if (!magia.contentEquals(MAGIA) || buf.get() != VERSION) return null
        val spk = ByteArray(32).also { buf.get(it) }
        val kem = ByteArray(MlKem.PUBLIC_KEY_BYTES).also { buf.get(it) }
        val capacidades = buf.get().toInt() and 0xFF
        val caduca = buf.int
        val firma = ByteArray(FirmaHibrida.BYTES).also { buf.get(it) }
        val bundle = PrekeyBundle(identidad, spk, emptyList(), kem, ByteArray(0), capacidades, caduca, firma)
        return if (bundle.verifyV3()) bundle else null
    }
}
