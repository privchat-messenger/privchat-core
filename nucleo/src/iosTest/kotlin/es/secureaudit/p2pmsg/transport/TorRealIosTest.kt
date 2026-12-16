@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.borrarRecursivo
import es.secureaudit.p2pmsg.comun.directorioTemporal
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import kotlinx.cinterop.toKString
import platform.posix.getenv
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Tor **de verdad** desde el simulador de iPhone, por la frontera C de arti
 * (`arti-jni/src/capi.rs`): sale a la red y tarda minutos, asi que **no
 * corre sola**. Se pide con la variable `PRIVCHAT_TOR=1` o, si el corredor
 * del simulador no la deja pasar, con un fichero `/tmp/privchat-tor-real` en
 * el Mac:
 *
 * ```
 * touch /tmp/privchat-tor-real && ./gradlew :nucleo:iosSimulatorArm64Test --tests "*TorRealIosTest*"
 * ```
 *
 * Que afirma: que el servicio onion se publica y que un mensaje enviado a
 * la propia direccion **vuelve por el callback** — o sea, la ida (pa_send)
 * y la vuelta (on_message por puntero a funcion) de la frontera nueva.
 */
class TorRealIosTest {

    private fun pedido(): Boolean = getenv("PRIVCHAT_TOR")?.toKString() == "1" || Fichero("/tmp/privchat-tor-real").exists()

    @Test
    fun el_onion_se_publica_y_un_mensaje_a_si_mismo_vuelve() {
        if (!pedido()) {
            println("TorRealIosTest: saltada (PRIVCHAT_TOR=1 o /tmp/privchat-tor-real)")
            return
        }
        val dir = directorioTemporal("privchat-tor-ios")
        val estados = ArrayList<String>()
        val recibidos = ArrayList<ByteArray>()
        val llego = Pestillo(1)
        val callback = object : ArtiCallback {
            override fun onStatus(status: String) {
                println("  estado: $status")
                estados += status
            }
            override fun onMessage(data: ByteArray) {
                recibidos += data
                llego.abrir()
            }
            override fun onChannelRequest(onion: String, request: ByteArray): ByteArray? = null
            override fun onInvitationRequest(request: ByteArray): ByteArray? = null
        }
        val inicio = ahoraMs()
        val handle = ArtiNative.nativeStart(
            stateDir = Fichero(dir, "state").also { it.mkdirs() }.getAbsolutePath(),
            cacheDir = Fichero(dir, "cache").also { it.mkdirs() }.getAbsolutePath(),
            hsSeed = CryptoPrimitives.randomBytes(32),
            logFilter = getenv("PRIVCHAT_TOR_LOG")?.toKString().orEmpty(),
            bridges = "",
            ptBinary = "",
            callback = callback,
        )
        try {
            assertTrue(handle != 0L, "arti no arranco; estados: $estados")
            val onion = ArtiNative.nativeOnionAddress(handle)
            println("Servicio onion publicado en ${(ahoraMs() - inicio) / 1000} s: $onion")
            assertTrue(onion != null && onion.endsWith(".onion"), "direccion onion: $onion")
            assertTrue(estados.any { it.startsWith("online ") }, "estados: $estados")
            assertEquals(0, ArtiNative.nativeBridgesInUse(handle))

            val carga = "hola desde el iPhone".encodeToByteArray()
            assertTrue(ArtiNative.nativeSend(handle, onion, carga), "pa_send a la propia direccion")
            assertTrue(llego.esperar(120_000), "el mensaje no volvio por on_message en 2 min")
            assertTrue(recibidos.single().contentEquals(carga), "lo recibido es lo enviado")
            println("Ida y vuelta por Tor real desde el simulador: ${(ahoraMs() - inicio) / 1000} s")
        } finally {
            ArtiNative.nativeStop(handle)
            dir.borrarRecursivo()
        }
    }
}
