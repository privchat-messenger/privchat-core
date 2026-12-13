package es.secureaudit.p2pmsg.comun

/**
 * Codificaciones que el protocolo necesita y que en la JVM venian de
 * `java.util`, `java.math` o `String.format`. Aqui estan escritas a mano,
 * en codigo comun y sin dependencias, con pruebas que las comparan byte a
 * byte con las de la JVM (`ComunTest`): lo que sale de aqui tiene que ser
 * exactamente lo que salia antes, porque parte de ello es cable o esta
 * guardado en disco.
 */

private const val HEX = "0123456789abcdef"

/** Hex en minusculas, dos caracteres por byte: lo que daba `"%02x".format`. */
fun ByteArray.aHex(): String {
    val sb = StringBuilder(size * 2)
    for (b in this) {
        val v = b.toInt() and 0xff
        sb.append(HEX[v ushr 4]).append(HEX[v and 0x0f])
    }
    return sb.toString()
}

/** El inverso de [aHex]. Admite mayusculas. Lanza si la longitud es impar o hay un caracter que no es hex. */
fun String.deHex(): ByteArray {
    require(length % 2 == 0) { "hex de longitud impar" }
    val out = ByteArray(length / 2)
    for (i in out.indices) {
        val alto = valorHex(this[2 * i])
        val bajo = valorHex(this[2 * i + 1])
        out[i] = ((alto shl 4) or bajo).toByte()
    }
    return out
}

private fun valorHex(c: Char): Int = when (c) {
    in '0'..'9' -> c - '0'
    in 'a'..'f' -> c - 'a' + 10
    in 'A'..'F' -> c - 'A' + 10
    else -> throw IllegalArgumentException("no es hex: '$c'")
}

/**
 * Los bytes de una cadena en ISO-8859-1, como `toByteArray(Charsets.ISO_8859_1)`:
 * un byte por caracter, y `?` para lo que no cabe en 8 bits (un par
 * sustituto cuenta como un solo caracter, igual que en la JVM). Lo usan las
 * invitaciones para volver a bytes lo que un lector de QR entrego como
 * texto: cada byte del QR llego como un caracter de 0 a 255.
 */
fun latin1(texto: String): ByteArray {
    val out = ArrayList<Byte>(texto.length)
    var i = 0
    while (i < texto.length) {
        val c = texto[i]
        if (c.isHighSurrogate() && i + 1 < texto.length && texto[i + 1].isLowSurrogate()) {
            out.add('?'.code.toByte())
            i += 2
            continue
        }
        out.add(if (c.code < 256) c.code.toByte() else '?'.code.toByte())
        i++
    }
    return out.toByteArray()
}

/** Los bytes como caracteres de 0 a 255, uno por byte: `String(bytes, ISO_8859_1)`. */
fun deLatin1(bytes: ByteArray): String = CharArray(bytes.size) { (bytes[it].toInt() and 0xff).toChar() }.concatToString()

/**
 * Comparacion en tiempo constante, como `MessageDigest.isEqual`: recorre
 * siempre los dos arrays enteros y no cortocircuita en la primera
 * diferencia, para que el tiempo no diga en que byte fallo. Tallas
 * distintas son «distinto» sin mas.
 */
fun igualesTiempoConstante(a: ByteArray, b: ByteArray): Boolean {
    if (a.size != b.size) return false
    var acc = 0
    for (i in a.indices) acc = acc or (a[i].toInt() xor b[i].toInt())
    return acc == 0
}

/**
 * Base64 con alfabeto URL (`-` y `_`), **sin relleno** al codificar y con el
 * relleno `=` opcional al descodificar: la misma conducta que
 * `Base64.getUrlEncoder().withoutPadding()` y `Base64.getUrlDecoder()`.
 * Descodificar lanza [IllegalArgumentException] ante cualquier caracter
 * fuera del alfabeto o un ultimo grupo de un solo caracter, igual que la
 * JVM.
 */
object Base64Url : CodecBase64("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", relleno = false)

/**
 * Base64 clasico (`+` y `/`) **con** relleno `=`, como `Base64.getEncoder()` y
 * `Base64.getDecoder()`. Es el del estado del ratchet guardado en la base.
 */
object Base64Estandar : CodecBase64("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", relleno = true)

open class CodecBase64(private val alfabeto: String, private val relleno: Boolean) {
    private val ALFABETO = alfabeto
    private val VALOR = IntArray(128) { -1 }.also { t -> ALFABETO.forEachIndexed { i, c -> t[c.code] = i } }

    fun codificar(datos: ByteArray): String {
        val sb = StringBuilder((datos.size + 2) / 3 * 4)
        var i = 0
        while (i + 3 <= datos.size) {
            val n = ((datos[i].toInt() and 0xff) shl 16) or ((datos[i + 1].toInt() and 0xff) shl 8) or (datos[i + 2].toInt() and 0xff)
            sb.append(ALFABETO[n ushr 18 and 63]).append(ALFABETO[n ushr 12 and 63])
                .append(ALFABETO[n ushr 6 and 63]).append(ALFABETO[n and 63])
            i += 3
        }
        when (datos.size - i) {
            1 -> {
                val n = (datos[i].toInt() and 0xff) shl 16
                sb.append(ALFABETO[n ushr 18 and 63]).append(ALFABETO[n ushr 12 and 63])
                if (relleno) sb.append("==")
            }
            2 -> {
                val n = ((datos[i].toInt() and 0xff) shl 16) or ((datos[i + 1].toInt() and 0xff) shl 8)
                sb.append(ALFABETO[n ushr 18 and 63]).append(ALFABETO[n ushr 12 and 63]).append(ALFABETO[n ushr 6 and 63])
                if (relleno) sb.append('=')
            }
        }
        return sb.toString()
    }

    fun descodificar(texto: String): ByteArray {
        // El relleno final se acepta y se ignora; en medio es un error.
        var fin = texto.length
        while (fin > 0 && texto[fin - 1] == '=') fin--
        val resto = fin % 4
        require(resto != 1) { "base64: ultimo grupo incompleto" }
        val out = ByteArray(fin / 4 * 3 + when (resto) { 2 -> 1; 3 -> 2; else -> 0 })
        var i = 0
        var o = 0
        var acc = 0
        var bits = 0
        while (i < fin) {
            val c = texto[i++]
            val v = if (c.code < 128) VALOR[c.code] else -1
            require(v >= 0) { "base64: caracter invalido '$c'" }
            acc = (acc shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out[o++] = (acc ushr bits).toByte()
                acc = acc and ((1 shl bits) - 1)
            }
        }
        return out
    }
}

/**
 * El numero que representa un hex, en decimal y sin ceros a la izquierda:
 * `BigInteger(hex, 16).toString()`. Solo lo usa la huella de verificacion,
 * que toma sus 30 primeros digitos; hacerlo a mano son veinte lineas y
 * evita traer una biblioteca de enteros grandes al codigo comun.
 */
fun decimalDeHex(hex: String): String {
    require(hex.isNotEmpty() && hex.length % 2 == 0) { "hex vacio o de longitud impar" }
    // Division larga en base 256 por 10, repetida hasta que el numero es cero.
    var num = hex.deHex().dropWhile { it == 0.toByte() }.toByteArray()
    if (num.isEmpty()) return "0"
    val digitos = StringBuilder()
    while (num.isNotEmpty()) {
        var resto = 0
        val cociente = ByteArray(num.size)
        for (i in num.indices) {
            val actual = (resto shl 8) or (num[i].toInt() and 0xff)
            cociente[i] = (actual / 10).toByte()
            resto = actual % 10
        }
        digitos.append(('0' + resto))
        num = cociente.dropWhile { it == 0.toByte() }.toByteArray()
    }
    return digitos.reverse().toString()
}
