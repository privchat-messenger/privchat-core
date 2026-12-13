package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.HashSha256
import es.secureaudit.p2pmsg.comun.igualesTiempoConstante
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

/**
 * La dirección del Buzón de quien escribe (docs/diseno-buzon.md §6), en el
 * relleno, justo **antes** de la cola de «En persona» ([ColaCerca]). Así, si
 * el contacto no está, se le puede dejar el mensaje en su Buzón por Tor.
 *
 * Como la otra cola: el bucket no crece, el sobre no cambia de tamaño y una
 * versión que no la conoce la ve como relleno. Con la bandera a cero dice
 * «no tengo Buzón con internet» y quien la reciba olvida el que tuviera.
 *
 * ```
 * magia "PCB"(3) | versión(1) | banderas(1) | largo(1) | dirección(64) | hash(8)
 * ```
 */
object ColaBuzon {
    const val BYTES = 3 + 1 + 1 + 1 + 64 + 8
    private const val MAX_DIRECCION = 64
    private val MAGIA = byteArrayOf('P'.code.toByte(), 'C'.code.toByte(), 'B'.code.toByte())
    private const val VERSION: Byte = 1
    private const val BANDERA_HAY = 0x01
    private const val HASH_BYTES = 8
    private val DOMINIO = "privchat-cola-buzon-v1".encodeToByteArray()

    /** [direccion] del Buzón con internet, o null = «no tengo» (y que lo olvide). */
    fun codificar(direccion: String?): ByteArray {
        val d = direccion?.encodeToByteArray()?.takeIf { it.isNotEmpty() && it.size <= MAX_DIRECCION }
        val buf = EscritorBytes(BYTES)
        buf.put(MAGIA)
        buf.put(VERSION)
        buf.put((if (d != null) BANDERA_HAY else 0).toByte())
        buf.put((d?.size ?: 0).toByte())
        val relleno = CryptoPrimitives.randomBytes(MAX_DIRECCION)
        d?.copyInto(relleno)
        buf.put(relleno)
        val hasta = buf.position()
        buf.put(hash(buf.array(), hasta))
        return buf.array()
    }

    /** Lo que se leyó: si hay cola, la dirección (o null = no tiene). */
    class Leida(val direccion: String?)

    /** Busca la cola justo antes de los últimos [ColaCerca.BYTES] del [hueco]. */
    fun leer(hueco: ByteArray): Leida? {
        val fin = hueco.size - ColaCerca.BYTES
        val ini = fin - BYTES
        if (ini < 0) return null
        val c = hueco.copyOfRange(ini, fin)
        if (c[0] != MAGIA[0] || c[1] != MAGIA[1] || c[2] != MAGIA[2] || c[3] != VERSION) return null
        if (!igualesTiempoConstante(hash(c, BYTES - HASH_BYTES), c.copyOfRange(BYTES - HASH_BYTES, BYTES))) return null
        val hay = c[4].toInt() and BANDERA_HAY != 0
        val largo = c[5].toInt() and 0xff
        if (!hay) return Leida(null)
        if (largo == 0 || largo > MAX_DIRECCION) return null
        return Leida(c.copyOfRange(6, 6 + largo).decodeToString())
    }

    private fun hash(bytes: ByteArray, hasta: Int): ByteArray {
        val md = HashSha256()
        md.update(DOMINIO)
        md.update(bytes, 0, hasta)
        return md.digest().copyOfRange(0, HASH_BYTES)
    }
}
