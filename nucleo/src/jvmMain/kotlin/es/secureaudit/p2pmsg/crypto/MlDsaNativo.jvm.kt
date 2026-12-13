package es.secureaudit.p2pmsg.crypto

import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import java.security.SecureRandom

/** ML-DSA-65 con la API de bajo nivel de Bouncy Castle (ver [MlDsa] para el porque). */
internal actual object MlDsaNativo {

    private val PARAMS = MLDSAParameters.ml_dsa_65

    actual fun generar(): MlDsa.KeyPair {
        val generador = MLDSAKeyPairGenerator()
        generador.init(MLDSAKeyGenerationParameters(secureRandom, PARAMS))
        val par = generador.generateKeyPair()
        val privada = par.private as MLDSAPrivateKeyParameters
        val publica = par.public as MLDSAPublicKeyParameters
        return MlDsa.KeyPair(publica.encoded, privada.seed.copyOf())
    }

    actual fun publicaDe(semilla: ByteArray): ByteArray =
        MLDSAPrivateKeyParameters(PARAMS, semilla).publicKeyParameters.encoded

    actual fun firmar(semilla: ByteArray, mensaje: ByteArray): ByteArray {
        val firmante = MLDSASigner()
        firmante.init(true, ParametersWithRandom(MLDSAPrivateKeyParameters(PARAMS, semilla), secureRandom))
        firmante.update(mensaje, 0, mensaje.size)
        return firmante.generateSignature()
    }

    actual fun verificar(publica: ByteArray, mensaje: ByteArray, firma: ByteArray): Boolean {
        val verificador = MLDSASigner()
        verificador.init(false, MLDSAPublicKeyParameters(PARAMS, publica))
        verificador.update(mensaje, 0, mensaje.size)
        return verificador.verifySignature(firma)
    }

    private val secureRandom by lazy { SecureRandom() }
}
