package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.MlDsa
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.sha256

/**
 * Serializacion del material de identidad a un blob binario versionado
 * (ver [Fields] para el formato).
 *
 * Sin dependencias de Android a proposito: asi el formato se puede probar
 * en tests de JVM, que es donde de verdad importa que un roundtrip
 * codificar -> decodificar -> firmar siga funcionando.
 *
 * Version 2 (PrivChat 2.0, docs/diseno-firmas-postcuanticas.md §3.4): a los
 * cinco campos de la 1.x se suman la publica ML-DSA-65 y su semilla. Se
 * guardan las codificaciones estandar (PKCS#8 para privadas, X.509/SPKI
 * para publicas) en vez de los 32 bytes raw: son las unicas que KeyFactory
 * acepta de forma portable en cualquier proveedor JCA. Los bytes raw de las
 * publicas se guardan ademas tal cual porque de ellos depende el peer_id, y
 * ese valor no puede cambiar entre arranques bajo ningun concepto.
 *
 * Un blob de la **version 1 no es corrupcion**: es la identidad de una
 * instalacion de 1.x. Se reconoce y se devuelve como
 * [IdentidadDeVersionAnterior], con el unico dato que la migracion necesita
 * de ella: el peer_id que tenia.
 */
object IdentityCodec {

    private val MAGIC = "PCID".encodeToByteArray()
    private const val VERSION: Byte = 2
    private const val VERSION_1X: Byte = 1
    private const val FIELD_COUNT = 7

    fun encode(identity: IdentityKeyPair): ByteArray = Fields.encode(
        MAGIC,
        VERSION,
        listOf(
            identity.ed25519Public,
            CryptoPrimitives.ed25519PublicToX509(identity.ed25519PublicJca)
                ?: error("El proveedor JCA no expone la codificacion X.509 de la clave publica Ed25519"),
            CryptoPrimitives.ed25519PrivateToPkcs8(identity.ed25519PrivateJca)
                ?: error("El proveedor JCA no expone la codificacion PKCS#8 de la clave privada Ed25519"),
            identity.x25519.publicKey,
            CryptoPrimitives.x25519PrivateToPkcs8(identity.x25519.jcaPrivate)
                ?: error("El proveedor JCA no expone la codificacion PKCS#8 de la clave privada X25519"),
            identity.mlDsaPublic,
            identity.mlDsaSemilla,
        ),
    )

    fun decode(blob: ByteArray): IdentityKeyPair {
        versionDe(blob)?.let { v ->
            if (v == VERSION_1X) throw IdentidadDeVersionAnterior(peerIdDe1x(blob))
        }
        val fields = Fields.decode(MAGIC, VERSION, blob)
        if (fields.size != FIELD_COUNT) {
            throw CorruptIdentityException("El blob tiene ${fields.size} campos, se esperaban $FIELD_COUNT")
        }
        return try {
            IdentityKeyPair.restore(
                ed25519PublicRaw = fields[0],
                ed25519PublicX509 = fields[1],
                ed25519PrivatePkcs8 = fields[2],
                x25519PublicRaw = fields[3],
                x25519PrivatePkcs8 = fields[4],
                mlDsaPublic = fields[5],
                mlDsaSemilla = fields[6],
            )
        } catch (e: Exception) {
            throw CorruptIdentityException("No se pudo reconstruir la identidad desde el blob", e)
        }
    }

    /** La version del blob, o null si ni siquiera lleva la magia. */
    fun versionDe(blob: ByteArray): Byte? {
        if (blob.size < MAGIC.size + 1) return null
        if (!blob.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) return null
        return blob[MAGIC.size]
    }

    /**
     * El peer_id de una identidad de 1.x: `sha256(ed25519Public)` en hex,
     * los 32 primeros caracteres. Es lo unico de la 1.x que la migracion
     * necesita (la despedida va sellada con ese peer_id en la cabecera);
     * las privadas viejas no se tocan ni se reconstruyen.
     */
    private fun peerIdDe1x(blob: ByteArray): String {
        val fields = Fields.decode(MAGIC, VERSION_1X, blob)
        if (fields.size != 5 || fields[0].size != 32) {
            throw CorruptIdentityException("El blob de 1.x tiene ${fields.size} campos, se esperaban 5")
        }
        return sha256(fields[0]).aHex().take(32)
    }

    /** Talla de la publica que se admite en el campo 5; para pruebas de formato. */
    const val ML_DSA_PUBLIC_BYTES = MlDsa.PUBLIC_KEY_BYTES
}

/**
 * Hay una identidad guardada, pero es de PrivChat 1.x. No es un fallo y no
 * se regenera sola: la app enseña al usuario que ha pasado y por que, y solo
 * entonces migra (docs/diseno-firmas-postcuanticas.md §6 y §7).
 *
 * @param peerIdViejo el peer_id que esa identidad tenia; la migracion lo
 *   usa para sellar la despedida a cada contacto.
 */
class IdentidadDeVersionAnterior(val peerIdViejo: String) :
    Exception("La identidad guardada es de PrivChat 1.x y hay que migrarla")
