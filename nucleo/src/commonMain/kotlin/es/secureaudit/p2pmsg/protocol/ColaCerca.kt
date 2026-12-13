package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.HashSha256
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.igualesTiempoConstante
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

/**
 * La cola de «En persona»: la semilla de la clave del par renovada
 * (docs/diseno-sin-internet.md §6.5), en **los últimos 57 bytes** del hueco
 * de relleno de cada paquete.
 *
 * Es el mismo truco que el remolque post-cuántico (que ocupa el principio de
 * ese hueco): el bucket no crece, el sobre no cambia de tamaño y un cliente
 * que no la conoce la ve como el relleno aleatorio que siempre fue. La
 * magia y el hash la distinguen del azar; la integridad ya la da el AEAD
 * del ratchet, que la envuelve entera.
 *
 * ```
 * magia "PCC"(3) | version(1) | banderas(1) | uso(4) | eco(4) | id(4) | semilla(32) | hash(8)
 * ```
 */
object ColaCerca {
    const val BYTES = 3 + 1 + 1 + 4 + 4 + 4 + 32 + 8
    const val SEMILLA_BYTES = 32

    private val MAGIA = byteArrayOf('P'.code.toByte(), 'C'.code.toByte(), 'C'.code.toByte())
    private const val VERSION: Byte = 1
    private const val BANDERA_PROPUESTA = 0x01
    private const val HASH_BYTES = 8
    private val DOMINIO = "privchat-cola-cerca-v1".encodeToByteArray()

    /**
     * [uso]: el id de la clave con la que anuncio ahora (0 = la v1, la de
     * identidad). [eco]: el id de la última semilla que he recibido del otro
     * (0 = ninguna). [propuestaId]/[semilla]: la semilla que propongo, si la
     * hay.
     */
    class Cola(val uso: Int, val eco: Int, val propuestaId: Int = 0, val semilla: ByteArray? = null) {
        val tienePropuesta: Boolean get() = semilla != null && propuestaId != 0
    }

    fun codificar(c: Cola): ByteArray {
        val buf = EscritorBytes(BYTES)
        buf.put(MAGIA)
        buf.put(VERSION)
        buf.put((if (c.tienePropuesta) BANDERA_PROPUESTA else 0).toByte())
        buf.putInt(c.uso)
        buf.putInt(c.eco)
        if (c.tienePropuesta) {
            buf.putInt(c.propuestaId)
            buf.put(c.semilla!!)
        } else {
            // Sin propuesta, azar: que los bytes no digan si la hay.
            buf.put(CryptoPrimitives.randomBytes(4 + SEMILLA_BYTES))
        }
        val hasta = buf.position()
        buf.put(hash(buf.array(), hasta))
        return buf.array()
    }

    /**
     * La cola al final de [hueco] (lo que va tras la carga), o null si no la
     * hay: relleno aleatorio de un cliente que no la manda, o un paquete sin
     * sitio. No lanza nunca.
     */
    fun leer(hueco: ByteArray): Cola? {
        if (hueco.size < BYTES) return null
        val c = hueco.copyOfRange(hueco.size - BYTES, hueco.size)
        if (c[0] != MAGIA[0] || c[1] != MAGIA[1] || c[2] != MAGIA[2] || c[3] != VERSION) return null
        if (!igualesTiempoConstante(hash(c, BYTES - HASH_BYTES), c.copyOfRange(BYTES - HASH_BYTES, BYTES))) return null
        val buf = LectorBytes(c)
        buf.position(4)
        val banderas = buf.get().toInt() and 0xFF
        val uso = buf.int
        val eco = buf.int
        val id = buf.int
        val semilla = ByteArray(SEMILLA_BYTES).also { buf.get(it) }
        val propuesta = banderas and BANDERA_PROPUESTA != 0 && id != 0
        return Cola(uso, eco, if (propuesta) id else 0, if (propuesta) semilla else null)
    }

    private fun hash(bytes: ByteArray, hasta: Int): ByteArray {
        val md = HashSha256()
        md.update(DOMINIO)
        md.update(bytes, 0, hasta)
        return md.digest().copyOfRange(0, HASH_BYTES)
    }
}
