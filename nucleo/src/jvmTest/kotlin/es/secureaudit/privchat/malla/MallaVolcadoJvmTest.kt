package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.comun.aHex
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Vuelca a la salida los bytes que mandamos al nodo, para cotejarlos con el decodificador oficial. */
class MallaVolcadoJvmTest {
    @Test
    fun volcar() {
        assumeTrue(System.getenv("PRIVCHAT_VOLCADO") != null)
        val carga = ByteArray(Meshtastic.CARGA_MAXIMA) { (it % 7).toByte() }.also { it[0] = 100 }
        println("VOLCADO_QUIERO " + Meshtastic.aRadioQuieroConfig(0x4242).aHex())
        println("VOLCADO_PAQUETE " + Meshtastic.aRadioPaquete(Meshtastic.DIFUSION, 0, 0xDEADBEEFL, carga, saltos = 3, prioridad = 64).aHex())
        println("VOLCADO_PAQUETE_CORTO " + Meshtastic.aRadioPaquete(Meshtastic.DIFUSION, 0, 0x12345678L, ByteArray(5) { 1 }, saltos = 3, prioridad = 64).aHex())
    }
}
