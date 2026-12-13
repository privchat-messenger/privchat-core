package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes

/**
 * Enviar Monero a un contacto desde el chat (docs/diseno-monedero-monero.md
 * §6.1), tal como viaja dentro del ratchet en un paquete [MsgType.PAGO]:
 *
 *   version(1)=1 | subtipo(1) | id(16) | resto según el subtipo
 *     PEDIR          (Ana → Bruno)  sin más: «dame una dirección para pagarte»
 *     DIRECCION      (Bruno → Ana)  dir_len(1) | dirección ASCII (una subdirección nueva)
 *     ENVIADO        (Ana → Bruno)  importe(8) | txid(32) | n(1) | n claves de 32
 *     NO_DISPONIBLE  (Bruno → Ana)  sin más: su monedero está apagado
 *
 * [id] lo pone quien pide y lo repiten la respuesta y el aviso de enviado: así
 * Ana sabe a qué petición contesta Bruno, y una dirección que llega para otra
 * petición (o dos veces) no se usa. La **clave de la transacción** (con las
 * adicionales, que las hay al pagar a una subdirección) deja a Bruno comprobar
 * el pago con `check_tx_key` antes de que su monedero sincronice.
 *
 * Todo cabe en el bucket TEXT (1 201 B): la mayor carga es la de ENVIADO, con
 * 1 + 1 + 16 + 8 + 32 + 1 + 16·32 = 571 B. En el cable no aparece ninguna
 * forma nueva.
 *
 * [decode] **nunca lanza**: ante una carga que no cuadra devuelve null, y el
 * receptor la confirma y la ignora.
 */
object PagoPayload {

    const val VERSION: Byte = 1
    const val PEDIR: Byte = 1
    const val DIRECCION: Byte = 2
    const val ENVIADO: Byte = 3
    const val NO_DISPONIBLE: Byte = 4

    const val ID_BYTES = 16
    /** Una dirección de Monero son 95 caracteres; las integradas, 106. */
    const val MAX_DIRECCION = 120
    /** La principal y una adicional por salida: una transacción normal lleva 2. */
    const val MAX_CLAVES = 16

    sealed class Pago {
        abstract val id: ByteArray
    }
    class Pedir(override val id: ByteArray) : Pago()
    class Direccion(override val id: ByteArray, val direccion: String) : Pago()
    class Enviado(override val id: ByteArray, val importe: Long, val txid: ByteArray, val claves: List<ByteArray>) : Pago() {
        /** Las claves en hex seguidas, como las da y las toma wallet2. */
        fun claveTxHex(): String = claves.joinToString("") { hex(it) }
        fun txidHex(): String = hex(txid)
    }
    class NoDisponible(override val id: ByteArray) : Pago()

    fun encode(p: Pago): ByteArray {
        require(p.id.size == ID_BYTES) { "id de pago inválido" }
        return when (p) {
            is Pedir -> cabecera(PEDIR, p.id, 0).array()
            is NoDisponible -> cabecera(NO_DISPONIBLE, p.id, 0).array()
            is Direccion -> {
                val d = p.direccion.encodeToByteArray()
                require(d.size in 1..MAX_DIRECCION && p.direccion.all { it.isLetterOrDigit() && it.code < 128 }) { "dirección inválida" }
                cabecera(DIRECCION, p.id, 1 + d.size).put(d.size.toByte()).put(d).array()
            }
            is Enviado -> {
                require(p.importe > 0) { "importe inválido" }
                require(p.txid.size == 32) { "txid inválido" }
                require(p.claves.size in 1..MAX_CLAVES && p.claves.all { it.size == 32 }) { "claves inválidas" }
                val b = cabecera(ENVIADO, p.id, 8 + 32 + 1 + 32 * p.claves.size)
                b.putLong(p.importe).put(p.txid).put(p.claves.size.toByte())
                for (k in p.claves) b.put(k)
                b.array()
            }
        }
    }

    private fun cabecera(subtipo: Byte, id: ByteArray, resto: Int): EscritorBytes =
        EscritorBytes(2 + ID_BYTES + resto).put(VERSION).put(subtipo).put(id)

    fun decode(bytes: ByteArray): Pago? = runCatching {
        if (bytes.size < 2 + ID_BYTES || bytes[0] != VERSION) return null
        val l = LectorBytes(bytes, 0, bytes.size)
        l.get()
        val subtipo = l.get()
        val id = l.bytes(ID_BYTES)
        val p: Pago = when (subtipo) {
            PEDIR -> Pedir(id)
            NO_DISPONIBLE -> NoDisponible(id)
            DIRECCION -> {
                val n = l.get().toInt() and 0xff
                if (n !in 1..MAX_DIRECCION) return null
                val d = l.bytes(n).decodeToString()
                if (!d.all { it.isLetterOrDigit() && it.code < 128 }) return null
                Direccion(id, d)
            }
            ENVIADO -> {
                val importe = l.long
                if (importe <= 0) return null
                val txid = l.bytes(32)
                val n = l.get().toInt() and 0xff
                if (n !in 1..MAX_CLAVES) return null
                Enviado(id, importe, txid, List(n) { l.bytes(32) })
            }
            else -> return null
        }
        if (l.hasRemaining()) return null
        p
    }.getOrNull()

    /** De hex (minúsculas o mayúsculas) a bytes; null si no lo es. */
    fun deHex(s: String): ByteArray? {
        if (s.length % 2 != 0) return null
        return runCatching { ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() } }.getOrNull()
    }

    fun hex(b: ByteArray): String = b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
}
