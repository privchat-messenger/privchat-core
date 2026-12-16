package es.secureaudit.p2pmsg.comun

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.storage.IdentityCodec
import org.junit.Test

/**
 * Genera el vector de `SesionComunTest.una_identidad_de_android_se_abre_aqui`
 * cuando se pasa `-Dprivchat.vector=<fichero>` (se hizo una vez, en la JVM, y
 * el resultado quedo en `VectorIdentidad.kt`). Sin la propiedad no hace nada.
 */
class VolcarVectorIdentidad {
    @Test
    fun volcar() {
        val destino = System.getProperty("privchat.vector") ?: return
        val id = IdentityKeyPair.generate()
        java.io.File(destino).writeText(
            "IDENTIDAD=" + IdentityCodec.encode(id).aHex() + "\n" +
                "PEER=" + id.peerId + "\n" +
                "FIRMA=" + id.sign("PrivChat".encodeToByteArray()).aHex() + "\n",
        )
    }
}
