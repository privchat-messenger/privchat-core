package es.secureaudit.privchat.malla

/**
 * Lo mínimo del formato «protocol buffers» para hablar con un nodo
 * Meshtastic (docs/diseno-meshtastic.md §13): escrito a mano a partir de la
 * descripción pública del formato, sin generar código de sus ficheros ni
 * copiarlos. Solo lo que usamos: varint, 32 bits fijos, y campos con largo.
 *
 * Un campo desconocido se salta por su tipo de cable, así que una versión
 * del firmware con campos nuevos no rompe nada.
 */
internal class EscritorProto {
    private var buf = ByteArray(64)
    private var n = 0

    val tamano: Int get() = n

    private fun hueco(k: Int) {
        if (n + k > buf.size) buf = buf.copyOf(maxOf(buf.size * 2, n + k))
    }

    private fun byte(b: Int) {
        hueco(1); buf[n++] = b.toByte()
    }

    fun varint(v: Long) {
        var x = v
        while (x and 0x7FL.inv() != 0L) {
            byte(((x and 0x7F) or 0x80).toInt())
            x = x ushr 7
        }
        byte(x.toInt())
    }

    private fun etiqueta(campo: Int, tipo: Int) = varint(((campo shl 3) or tipo).toLong())

    fun uint32(campo: Int, v: Long) {
        if (v == 0L) return
        etiqueta(campo, 0); varint(v and 0xFFFFFFFFL)
    }

    /** Como [uint32], pero escribe también el 0: para un enum cuyo primer valor es el que se quiere pedir (fallo 100). */
    fun uint32Siempre(campo: Int, v: Long) {
        etiqueta(campo, 0); varint(v and 0xFFFFFFFFL)
    }

    fun int32(campo: Int, v: Int) {
        if (v == 0) return
        etiqueta(campo, 0); varint(v.toLong())  // negativos: 10 bytes, como manda el formato
    }

    fun bool(campo: Int, v: Boolean) {
        if (!v) return
        etiqueta(campo, 0); varint(1)
    }

    fun fixed32(campo: Int, v: Long) {
        if (v == 0L) return
        etiqueta(campo, 5)
        hueco(4)
        for (i in 0 until 4) buf[n++] = (v ushr (8 * i)).toByte()
    }

    fun float(campo: Int, v: Float) {
        if (v == 0f) return
        fixed32(campo, v.toRawBits().toLong() and 0xFFFFFFFFL)
    }

    fun bytes(campo: Int, v: ByteArray) {
        if (v.isEmpty()) return
        etiqueta(campo, 2); varint(v.size.toLong())
        hueco(v.size); v.copyInto(buf, n); n += v.size
    }

    fun texto(campo: Int, v: String) = bytes(campo, v.encodeToByteArray())

    fun mensaje(campo: Int, v: ByteArray) {
        etiqueta(campo, 2); varint(v.size.toLong())
        hueco(v.size); v.copyInto(buf, n); n += v.size
    }

    /** Bytes ya codificados de otro mensaje, tal cual (etiqueta incluida). */
    fun crudo(de: ByteArray, desde: Int, hasta: Int) {
        val k = hasta - desde
        hueco(k); de.copyInto(buf, n, desde, hasta); n += k
    }

    fun resultado(): ByteArray = buf.copyOf(n)
}

/** Recorre los campos de un mensaje; quien lo usa decide qué hacer con cada número de campo. */
internal class LectorProto(private val datos: ByteArray, private var pos: Int = 0, private val fin: Int = datos.size) {
    var campo = 0
        private set
    var tipo = 0
        private set

    /** Dónde va la lectura: para copiar un campo tal cual, de etiqueta a valor. */
    val posicion: Int get() = pos

    fun siguiente(): Boolean {
        if (pos >= fin) return false
        val et = varint()
        campo = (et ushr 3).toInt()
        tipo = (et and 7).toInt()
        return true
    }

    fun varint(): Long {
        var r = 0L
        var desplazamiento = 0
        while (true) {
            if (pos >= fin) throw IllegalArgumentException("protobuf truncado")
            val b = datos[pos++].toInt() and 0xFF
            r = r or ((b and 0x7F).toLong() shl desplazamiento)
            if (b and 0x80 == 0) return r
            desplazamiento += 7
            if (desplazamiento > 63) throw IllegalArgumentException("varint demasiado largo")
        }
    }

    fun fixed32(): Long {
        if (pos + 4 > fin) throw IllegalArgumentException("protobuf truncado")
        var r = 0L
        for (i in 0 until 4) r = r or ((datos[pos + i].toLong() and 0xFF) shl (8 * i))
        pos += 4
        return r
    }

    fun float(): Float = Float.fromBits(fixed32().toInt())

    fun bytes(): ByteArray {
        val largo = varint().toInt()
        if (largo < 0 || pos + largo > fin) throw IllegalArgumentException("protobuf truncado")
        val r = datos.copyOfRange(pos, pos + largo)
        pos += largo
        return r
    }

    fun texto(): String = bytes().decodeToString()

    /** El valor del campo actual según su tipo de cable, para saltarlo. */
    fun saltar() {
        when (tipo) {
            0 -> varint()
            1 -> { if (pos + 8 > fin) throw IllegalArgumentException("protobuf truncado"); pos += 8 }
            2 -> bytes()
            5 -> fixed32()
            else -> throw IllegalArgumentException("tipo de cable $tipo no admitido")
        }
    }
}

/**
 * El mismo mensaje con el campo [campo] (de tipo varint) puesto a [valor] y
 * **todo lo demás intacto, byte a byte**, también los campos que no
 * conocemos. Es lo que hace falta para devolverle al nodo su configuración
 * con un solo cambio: `set_config` sustituye la sección entera, y un campo
 * que no copiáramos volvería a su valor de fábrica. Con [valor] 0 el campo
 * se quita, que es como el formato dice 0.
 */
internal fun reescribirVarint(mensaje: ByteArray, campo: Int, valor: Long): ByteArray {
    val salida = EscritorProto()
    val l = LectorProto(mensaje)
    var puesto = false
    while (true) {
        val inicio = l.posicion
        if (!l.siguiente()) break
        if (l.campo == campo && l.tipo == 0) {
            l.varint()
            if (!puesto) { salida.uint32(campo, valor); puesto = true }
            continue
        }
        l.saltar()
        salida.crudo(mensaje, inicio, l.posicion)
    }
    if (!puesto) salida.uint32(campo, valor)
    return salida.resultado()
}
