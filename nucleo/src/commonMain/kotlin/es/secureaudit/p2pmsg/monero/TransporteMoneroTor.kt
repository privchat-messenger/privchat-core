package es.secureaudit.p2pmsg.monero

import es.secureaudit.p2pmsg.transport.TorTransport

/**
 * El transporte del monedero en la app (docs/diseno-monedero-monero.md §4.1):
 * cada petición de wallet2 sale entera por un flujo de arti dentro del
 * proceso, sin puertos locales, y **solo a `.onion`** (D5). Lo que no sea
 * `.onion` no sale de aquí (y arti lo vuelve a rechazar por su lado).
 *
 * [tor] da el nodo de arti de la mensajería; las peticiones del monedero van
 * por circuitos apartados de los suyos (§4.3).
 */
class TransporteMoneroTor(private val tor: () -> TorTransport?) : TransporteMonero {

    override fun peticion(host: String, puerto: String, peticion: ByteArray, plazoMs: Int, paraEmitir: Boolean): ByteArray? {
        if (!host.endsWith(".onion")) return null
        val p = puerto.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        val t = tor() ?: return null
        return t.torPeticionCruda(host, p, peticion, TOPE_RESPUESTA, plazoMs, paraEmitir)
    }

    companion object {
        /** El de la pieza nativa: `getblocks.bin` trae varios MB por petición. */
        const val TOPE_RESPUESTA = 64 * 1024 * 1024
    }
}
