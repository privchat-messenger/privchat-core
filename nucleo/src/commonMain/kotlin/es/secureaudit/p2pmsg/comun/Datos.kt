package es.secureaudit.p2pmsg.comun

/**
 * `DataOutputStream`/`DataInputStream` escritos a mano: el manifiesto de la
 * mudanza (docs/diseno-mudanza-identidad.md) lleva `writeUTF`, `writeLong`,
 * `writeInt` y `writeBoolean`, y un fichero de mudanza hecho por una 2.8
 * tiene que leerse igual en cualquier plataforma. `writeUTF` es **UTF-8
 * modificado** de Java —longitud u16 big-endian, el caracter U+0000 en dos
 * bytes y los pares sustitutos cada uno en tres— y aqui se reproduce tal
 * cual, con `DatosTest` comparando byte a byte contra la JVM.
 */
class EscritorDatos {
    private val out = SumideroEnMemoria()

    fun writeInt(v: Int): EscritorDatos {
        out.write(v ushr 24); out.write(v ushr 16); out.write(v ushr 8); out.write(v)
        return this
    }

    fun writeLong(v: Long): EscritorDatos {
        writeInt((v ushr 32).toInt())
        writeInt(v.toInt())
        return this
    }

    fun writeBoolean(v: Boolean): EscritorDatos {
        out.write(if (v) 1 else 0)
        return this
    }

    fun writeUTF(s: String): EscritorDatos {
        var largo = 0
        for (c in s) {
            val v = c.code
            largo += when {
                v in 1..0x7f -> 1
                v <= 0x7ff -> 2
                else -> 3
            }
        }
        if (largo > 65535) throw ErrorES("cadena de $largo bytes: writeUTF no admite mas de 65535")
        out.write(largo ushr 8); out.write(largo)
        for (c in s) {
            val v = c.code
            when {
                v in 1..0x7f -> out.write(v)
                v <= 0x7ff -> { out.write(0xc0 or (v shr 6)); out.write(0x80 or (v and 0x3f)) }
                else -> { out.write(0xe0 or (v shr 12)); out.write(0x80 or ((v shr 6) and 0x3f)); out.write(0x80 or (v and 0x3f)) }
            }
        }
        return this
    }

    fun toByteArray(): ByteArray = out.toByteArray()
}

class LectorDatos(datos: ByteArray) {
    private val lector = LectorBytes(datos)

    private fun byte(): Int {
        if (!lector.hasRemaining()) throw FinDeDatos("se acabaron los datos")
        return lector.get().toInt() and 0xff
    }

    fun readInt(): Int = (byte() shl 24) or (byte() shl 16) or (byte() shl 8) or byte()

    fun readLong(): Long = (readInt().toLong() shl 32) or (readInt().toLong() and 0xffffffffL)

    fun readBoolean(): Boolean = byte() != 0

    fun readUTF(): String {
        val largo = (byte() shl 8) or byte()
        val sb = StringBuilder(largo)
        var i = 0
        while (i < largo) {
            val a = byte(); i++
            when {
                a < 0x80 -> sb.append(a.toChar())
                a and 0xe0 == 0xc0 -> {
                    if (i >= largo) throw ErrorES("UTF malformado")
                    val b = byte(); i++
                    if (b and 0xc0 != 0x80) throw ErrorES("UTF malformado")
                    sb.append((((a and 0x1f) shl 6) or (b and 0x3f)).toChar())
                }
                a and 0xf0 == 0xe0 -> {
                    if (i + 1 >= largo) throw ErrorES("UTF malformado")
                    val b = byte(); val c = byte(); i += 2
                    if (b and 0xc0 != 0x80 || c and 0xc0 != 0x80) throw ErrorES("UTF malformado")
                    sb.append((((a and 0x0f) shl 12) or ((b and 0x3f) shl 6) or (c and 0x3f)).toChar())
                }
                else -> throw ErrorES("UTF malformado")
            }
        }
        return sb.toString()
    }
}
