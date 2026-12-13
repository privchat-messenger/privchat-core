package es.secureaudit.p2pmsg.monero

/**
 * Lo poco que se le pregunta al nodo sin abrir un monedero, por el mismo
 * [TransporteMonero] (docs/diseno-monedero-monero.md §4).
 */
object NodoMonero {

    /**
     * Altura del nodo (`/get_height`), o null si no contesta. Al **crear** un
     * monedero se empieza aquí (con [MARGEN_INICIO] de margen) y no en la que
     * estima wallet2 por la fecha, que en stagenet falló en ~20 000 bloques
     * (§13.5): un monedero nuevo no puede tener nada antes de existir.
     */
    fun altura(transporte: TransporteMonero, nodo: String, plazoMs: Int = 60_000): Long? {
        val (host, puerto) = partir(nodo) ?: return null
        val peticion = "GET /get_height HTTP/1.1\r\nHost: $host:$puerto\r\nAccept: application/json\r\n" +
            "Content-Length: 0\r\nConnection: close\r\n\r\n"
        val r = transporte.peticion(host, puerto, peticion.encodeToByteArray(), plazoMs, paraEmitir = false) ?: return null
        val texto = r.decodeToString()
        if (!texto.startsWith("HTTP/1.") || texto.substringAfter(' ').take(3) != "200") return null
        val cuerpo = texto.substringAfter("\r\n\r\n", "")
        return Regex("\"height\"\\s*:\\s*(\\d+)").find(cuerpo)?.groupValues?.get(1)?.toLongOrNull()
    }

    /** "host:puerto" → (host, puerto); null si no tiene esa forma. */
    fun partir(nodo: String): Pair<String, String>? {
        val dp = nodo.lastIndexOf(':')
        if (dp <= 0 || dp == nodo.length - 1) return null
        val host = nodo.substring(0, dp)
        val puerto = nodo.substring(dp + 1)
        if (puerto.toIntOrNull()?.takeIf { it in 1..65535 } == null) return null
        if (host.any { !(it.isLetterOrDigit() || it == '.' || it == '-') }) return null
        return host to puerto
    }

    /** Bloques de margen bajo la altura del nodo al crear (una reorganización corta). */
    const val MARGEN_INICIO = 10L
}
