package es.secureaudit.p2pmsg.crypto

import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import java.security.SecureRandom

/** ML-KEM-768 con la API de bajo nivel de Bouncy Castle (ver [MlKem] para el porque). */
internal actual object MlKemNativo {

    private val PARAMS = MLKEMParameters.ml_kem_768

    actual fun generarConSemilla(): MlKem.ParConSemilla {
        val generator = MLKEMKeyPairGenerator()
        generator.init(MLKEMKeyGenerationParameters(SecureRandom(), PARAMS))
        val pair = generator.generateKeyPair()
        val publica = pair.public as MLKEMPublicKeyParameters
        val privada = pair.private as MLKEMPrivateKeyParameters
        val semilla = privada.seed
            ?: throw IllegalStateException("BouncyCastle no conservo la semilla ML-KEM")
        return MlKem.ParConSemilla(semilla, publica.encoded)
    }

    actual fun publicaDeSemilla(semilla: ByteArray): ByteArray =
        MLKEMPrivateKeyParameters(PARAMS, semilla).publicKeyParameters.encoded

    actual fun decapsulateConSemilla(semilla: ByteArray, ciphertext: ByteArray): ByteArray =
        MLKEMExtractor(MLKEMPrivateKeyParameters(PARAMS, semilla)).extractSecret(ciphertext)

    actual fun generateKeyPair(): MlKem.KeyPair {
        val generator = MLKEMKeyPairGenerator()
        generator.init(MLKEMKeyGenerationParameters(SecureRandom(), PARAMS))
        val pair = generator.generateKeyPair()
        val publica = pair.public as MLKEMPublicKeyParameters
        val privada = pair.private as MLKEMPrivateKeyParameters
        return MlKem.KeyPair(publica.encoded, privada.encoded)
    }

    actual fun encapsulate(peerPublicKey: ByteArray): MlKem.Encapsulation {
        val result = MLKEMGenerator(SecureRandom())
            .generateEncapsulated(MLKEMPublicKeyParameters(PARAMS, peerPublicKey))
        return MlKem.Encapsulation(result.secret, result.encapsulation)
    }

    actual fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray =
        MLKEMExtractor(MLKEMPrivateKeyParameters(PARAMS, privateKey)).extractSecret(ciphertext)
}
