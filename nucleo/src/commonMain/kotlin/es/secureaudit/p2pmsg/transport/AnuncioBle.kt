package es.secureaudit.p2pmsg.transport

/**
 * Lo que va en un anuncio Bluetooth de «En persona» (docs/diseno-sin-internet.md
 * §6.3), en las dos formas que hay, y cómo se lee cada una.
 *
 * - **Android** lo pone en datos de fabricante 0xFFFF: `psm(2) ‖ sello(16)`.
 * - **iPhone**: iOS no deja a una app poner datos de fabricante en su
 *   anuncio, solo UUID de servicio. Anuncia dos: uno de 128 bits que **es**
 *   el sello y uno de 16 bits que es el `psm` de su canal L2CAP. Sin nombre
 *   y sin ningún identificador fijo.
 *
 * Los dos lados leen las dos formas, así que Android e iPhone se ven entre
 * sí en cualquier combinación.
 */
object AnuncioBle {
    /** 0xFFFF: el identificador de fabricante que el SIG reserva para uso interno y pruebas. */
    const val EMPRESA = 0xFFFF

    private const val BASE_PREFIJO = "0000"
    private const val BASE_SUFIJO = "-0000-1000-8000-00805F9B34FB"

    /** `psm(2) ‖ sello(16)`, lo que Android pone en los datos de fabricante. */
    fun datosFabricante(psm: Int, sello: ByteArray): ByteArray {
        require(sello.size == Cerca.SELLO_BYTES)
        return byteArrayOf((psm shr 8).toByte(), psm.toByte()) + sello
    }

    /** (psm, sello) de unos datos de fabricante 0xFFFF, o null si no son de «En persona». */
    fun deDatosFabricante(datos: ByteArray): Pair<Int, ByteArray>? {
        if (datos.size != 2 + Cerca.SELLO_BYTES) return null
        val psm = ((datos[0].toInt() and 0xff) shl 8) or (datos[1].toInt() and 0xff)
        return psm to datos.copyOfRange(2, datos.size)
    }

    /** El UUID de 128 bits que el iPhone anuncia con el [sello] dentro, en la forma canónica. */
    fun uuidDelSello(sello: ByteArray): String {
        require(sello.size == Cerca.SELLO_BYTES)
        val h = hex(sello)
        return "${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20, 32)}"
    }

    /** El UUID de 16 bits con el `psm` ("0081"), como lo acepta CoreBluetooth. */
    fun uuid16DelPsm(psm: Int): String = hex(byteArrayOf((psm shr 8).toByte(), psm.toByte()))

    /**
     * (psm, sello) de la lista de UUID de servicio de un anuncio, cada uno en
     * su forma de 128 bits (como los dan Android y CoreBluetooth) o de 16
     * (CoreBluetooth). Null si no hay exactamente la pareja que pone un iPhone.
     */
    fun deUuids(uuids: List<String>): Pair<Int, ByteArray>? {
        var psm: Int? = null
        var sello: ByteArray? = null
        for (u in uuids) {
            val t = u.uppercase()
            when {
                t.length == 4 -> psm = t.toIntOrNull(16)
                t.length == 36 && t.startsWith(BASE_PREFIJO) && t.endsWith(BASE_SUFIJO) -> psm = t.substring(4, 8).toIntOrNull(16)
                t.length == 36 -> sello = deHex(t.replace("-", "")) ?: continue
            }
        }
        val p = psm ?: return null
        val s = sello ?: return null
        return p to s
    }

    private const val DIGITOS = "0123456789ABCDEF"

    private fun hex(b: ByteArray): String {
        val sb = StringBuilder(b.size * 2)
        for (x in b) {
            sb.append(DIGITOS[(x.toInt() shr 4) and 0xF])
            sb.append(DIGITOS[x.toInt() and 0xF])
        }
        return sb.toString()
    }

    private fun deHex(t: String): ByteArray? {
        if (t.length != 32) return null
        val out = ByteArray(16)
        for (i in 0 until 16) {
            val a = DIGITOS.indexOf(t[2 * i])
            val b = DIGITOS.indexOf(t[2 * i + 1])
            if (a < 0 || b < 0) return null
            out[i] = ((a shl 4) or b).toByte()
        }
        return out
    }
}
