package es.secureaudit.p2pmsg.comun

/**
 * Lo que se lanza cuando un lector se queda sin bytes: el equivalente de
 * `BufferUnderflowException`, que no existe fuera de la JVM. Los parsers del
 * cable la capturan y la convierten en «paquete malformado».
 */
class FaltanBytes(mensaje: String = "faltan bytes") : RuntimeException(mensaje)

/**
 * Lector de bytes **big-endian** sobre un array, con la misma conducta que el
 * `ByteBuffer.wrap(...)` que usaba el protocolo hasta la 2.8 (fase B0 de
 * docs/diseno-apple.md): `get`, `short`, `int`, `long`, `remaining()` y
 * `hasRemaining()`, y [FaltanBytes] si se pide mas de lo que queda.
 *
 * Es codigo comun a proposito: el formato del cable es big-endian por
 * definicion y no puede depender del orden de bytes de ninguna plataforma.
 *
 * @param desde primer byte legible; @param longitud cuantos, como en
 *   `ByteBuffer.wrap(array, offset, length)`.
 */
class LectorBytes(
    private val datos: ByteArray,
    desde: Int = 0,
    longitud: Int = datos.size - desde,
) {
    /** El limite absoluto: el primer indice que ya NO se puede leer. */
    val limite: Int = desde + longitud

    var posicion: Int = desde
        private set

    init {
        require(desde >= 0 && longitud >= 0 && limite <= datos.size) {
            "ventana [$desde, $limite) fuera de un array de ${datos.size}"
        }
    }

    fun remaining(): Int = limite - posicion

    fun hasRemaining(): Boolean = posicion < limite

    private fun exigir(n: Int) {
        if (remaining() < n) throw FaltanBytes("se piden $n bytes y quedan ${remaining()}")
    }

    fun get(): Byte {
        exigir(1)
        return datos[posicion++]
    }

    /** Rellena [destino] entero, como `ByteBuffer.get(ByteArray)`. Devuelve el propio destino. */
    fun get(destino: ByteArray): ByteArray {
        exigir(destino.size)
        datos.copyInto(destino, 0, posicion, posicion + destino.size)
        posicion += destino.size
        return destino
    }

    /** Los siguientes [n] bytes, en un array nuevo. */
    fun bytes(n: Int): ByteArray {
        require(n >= 0) { "no se pueden leer $n bytes" }
        return get(ByteArray(n))
    }

    val short: Short
        get() {
            exigir(2)
            val v = ((datos[posicion].toInt() and 0xff) shl 8) or (datos[posicion + 1].toInt() and 0xff)
            posicion += 2
            return v.toShort()
        }

    val int: Int
        get() {
            exigir(4)
            var v = 0
            for (i in 0 until 4) v = (v shl 8) or (datos[posicion + i].toInt() and 0xff)
            posicion += 4
            return v
        }

    val long: Long
        get() {
            exigir(8)
            var v = 0L
            for (i in 0 until 8) v = (v shl 8) or (datos[posicion + i].toLong() and 0xff)
            posicion += 8
            return v
        }

    /** Avanza [n] bytes sin leerlos. */
    fun saltar(n: Int) {
        require(n >= 0)
        exigir(n)
        posicion += n
    }

    /** Recoloca la posicion absoluta, como `ByteBuffer.position(int)`. */
    fun posicion(nueva: Int) {
        require(nueva in 0..limite) { "posicion $nueva fuera de [0, $limite]" }
        posicion = nueva
    }

    /** Los mismos dos nombres que `ByteBuffer`, para que los parsers portados se lean igual. */
    fun position(): Int = posicion

    fun position(nueva: Int) = posicion(nueva)
}

/**
 * Escritor big-endian de capacidad fija, el espejo de [LectorBytes] y de lo
 * que hacia `ByteBuffer.allocate(n)`: `put`, `putShort`, `putInt`, `putLong`
 * encadenables y `array()` con el respaldo entero (relleno de ceros lo que no
 * se haya escrito, exactamente como `ByteBuffer.array()`).
 */
class EscritorBytes(capacidad: Int) {
    private val datos = ByteArray(capacidad)
    private var posicion = 0

    private fun exigir(n: Int) {
        check(datos.size - posicion >= n) { "desborde: se escriben $n bytes y caben ${datos.size - posicion}" }
    }

    fun put(b: Byte): EscritorBytes {
        exigir(1)
        datos[posicion++] = b
        return this
    }

    fun put(bytes: ByteArray): EscritorBytes = put(bytes, 0, bytes.size)

    /** Un tramo de [bytes], como `ByteBuffer.put(array, offset, length)`. */
    fun put(bytes: ByteArray, desde: Int, longitud: Int): EscritorBytes {
        exigir(longitud)
        bytes.copyInto(datos, posicion, desde, desde + longitud)
        posicion += longitud
        return this
    }

    fun putShort(v: Short): EscritorBytes {
        exigir(2)
        val i = v.toInt()
        datos[posicion] = (i ushr 8).toByte()
        datos[posicion + 1] = i.toByte()
        posicion += 2
        return this
    }

    fun putInt(v: Int): EscritorBytes {
        exigir(4)
        for (i in 0 until 4) datos[posicion + i] = (v ushr (24 - 8 * i)).toByte()
        posicion += 4
        return this
    }

    fun putLong(v: Long): EscritorBytes {
        exigir(8)
        for (i in 0 until 8) datos[posicion + i] = (v ushr (56 - 8 * i)).toByte()
        posicion += 8
        return this
    }

    /** Cuantos bytes se han escrito hasta ahora. */
    fun posicion(): Int = posicion

    /** El mismo nombre que `ByteBuffer.position()`, para los codificadores portados. */
    fun position(): Int = posicion

    /** Cuanto queda por escribir hasta la capacidad: lo que los codificadores rellenan. */
    fun remaining(): Int = datos.size - posicion

    /** El respaldo entero, de la capacidad pedida, escrito o no. */
    fun array(): ByteArray = datos
}
