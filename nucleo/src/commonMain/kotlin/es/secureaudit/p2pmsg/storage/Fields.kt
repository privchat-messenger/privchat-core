package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes
import es.secureaudit.p2pmsg.comun.LectorBytes

/**
 * Codificacion comun de los blobs que se sellan con el Keystore:
 *
 *   magic(4) | version(1) | N campos [len u16 BE | bytes]
 *
 * Sin dependencias de Android, para que los formatos se puedan probar en
 * tests de JVM.
 */
internal object Fields {

    fun encode(magic: ByteArray, version: Byte, fields: List<ByteArray>): ByteArray {
        val size = magic.size + 1 + fields.sumOf { 2 + it.size }
        val buf = EscritorBytes(size)
        buf.put(magic)
        buf.put(version)
        for (field in fields) {
            require(field.size <= 0xFFFF) { "Campo demasiado grande para el formato: ${field.size} bytes" }
            buf.putShort(field.size.toShort())
            buf.put(field)
        }
        return buf.array()
    }

    /** Lee todos los campos del blob. Lanza [CorruptIdentityException] ante cualquier anomalia. */
    fun decode(magic: ByteArray, version: Byte, blob: ByteArray): List<ByteArray> {
        val buf = LectorBytes(blob)
        try {
            val actualMagic = ByteArray(magic.size).also { buf.get(it) }
            if (!actualMagic.contentEquals(magic)) {
                throw CorruptIdentityException("Cabecera desconocida en el blob")
            }
            val actualVersion = buf.get()
            if (actualVersion != version) {
                throw CorruptIdentityException("Version de blob no soportada: $actualVersion")
            }
            val fields = mutableListOf<ByteArray>()
            while (buf.hasRemaining()) {
                val length = buf.short.toInt() and 0xFFFF
                if (buf.remaining() < length) throw CorruptIdentityException("Blob truncado")
                fields.add(ByteArray(length).also { buf.get(it) })
            }
            return fields
        } catch (e: CorruptIdentityException) {
            throw e
        } catch (e: FaltanBytes) {
            throw CorruptIdentityException("Blob truncado", e)
        }
    }
}

class CorruptIdentityException(message: String, cause: Throwable? = null) : Exception(message, cause)
