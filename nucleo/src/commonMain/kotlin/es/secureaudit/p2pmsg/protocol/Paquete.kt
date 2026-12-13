package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.Primitivas

/**
 * El paquete: los sobres pendientes para un contacto, en un fichero que
 * solo ese contacto abre (docs/diseno-sin-internet.md §11).
 *
 * ```
 * cabecera = nonce_c(12) ‖ AEAD(k_cabecera, nonce_c, "", version(1) ‖ k_cuerpo(32) ‖ n(2) ‖ epoca(4))
 * cuerpo   = nonce_b(12) ‖ AEAD(k_cuerpo,   nonce_b, "", (len(4) ‖ sobre)*n)
 * ```
 *
 * - **Indistinguible de aleatorio**: sin magia, sin versión en claro. Un
 *   correo, una nube o una aduana ven bytes sin forma. Quien lo importa lo
 *   reconoce probando la cabecera de 67 bytes con la clave de cada contacto:
 *   cien contactos son cien AEAD de 67 bytes; el cuerpo, que pesa lo que
 *   pesen los adjuntos, se abre una sola vez.
 * - **Los sobres van tal cual**: son los bytes de la cola, los mismos que
 *   irían por Tor, y al importar entran por `onWire` uno a uno.
 * - `k_cabecera` sale del secreto del par (`Cerca.claveDePaquete`); hereda
 *   su residuo, que el diseño dice entero (§6.1, §11.2) y que solo tapa
 *   «esto es PrivChat» y los tamaños de sobre.
 * - El nonce es de 12 bytes (ChaCha20-Poly1305 IETF, el mismo AEAD de todo
 *   el sobre) y aleatorio: con una clave que se usa unas decenas de veces
 *   por par, la probabilidad de repetirlo es despreciable. El diseño decía
 *   24; se ajusta al AEAD que ya hay, y se anota en el registro.
 */
object Paquete {
    const val VERSION: Byte = 1
    const val NONCE_BYTES = 12
    private const val TAG_BYTES = 16
    private const val CLARO_CABECERA = 1 + 32 + 2 + 4
    const val CABECERA_BYTES = NONCE_BYTES + CLARO_CABECERA + TAG_BYTES // 67
    const val MAX_SOBRES = 65_535

    /** Tope práctico de v1: el cuerpo se cifra de una vez en memoria. Por encima, la interfaz lo dice y no crea el paquete. */
    const val MAX_CUERPO_BYTES = 256 * 1024 * 1024

    private val SIN_AAD = ByteArray(0)

    class Cabecera(val version: Byte, val claveCuerpo: ByteArray, val n: Int, val epoca: Int)

    class Abierto(val cabecera: Cabecera, val sobres: List<ByteArray>)

    /** Crea el fichero. [epoca] es la época del ratchet al crearlo, para que quien lo lea sepa cuánto ha llovido. */
    fun crear(claveCabecera: ByteArray, sobres: List<ByteArray>, epoca: Int): ByteArray {
        require(sobres.size in 1..MAX_SOBRES) { "un paquete lleva entre 1 y $MAX_SOBRES sobres" }
        val total = sobres.sumOf { 4L + it.size }
        require(total <= MAX_CUERPO_BYTES) { "el paquete pesa más de lo que v1 cifra de una vez" }
        val claveCuerpo = CryptoPrimitives.randomBytes(32)

        val claroCabecera = EscritorBytes(CLARO_CABECERA)
            .put(VERSION).put(claveCuerpo).putShort(sobres.size.toShort()).putInt(epoca).array()
        val nonceC = CryptoPrimitives.randomBytes(NONCE_BYTES)
        val cabecera = Primitivas.chacha20Poly1305Cifrar(claveCabecera, nonceC, SIN_AAD, claroCabecera)

        val claroCuerpo = EscritorBytes(total.toInt())
        for (s in sobres) claroCuerpo.putInt(s.size).put(s)
        val nonceB = CryptoPrimitives.randomBytes(NONCE_BYTES)
        val cuerpo = Primitivas.chacha20Poly1305Cifrar(claveCuerpo, nonceB, SIN_AAD, claroCuerpo.array())

        return EscritorBytes(NONCE_BYTES + cabecera.size + NONCE_BYTES + cuerpo.size)
            .put(nonceC).put(cabecera).put(nonceB).put(cuerpo).array()
    }

    /**
     * Prueba la cabecera con una clave. Null si no es de ese contacto (o no
     * es un paquete): es la comprobación barata que se repite por contacto.
     */
    fun leerCabecera(claveCabecera: ByteArray, fichero: ByteArray): Cabecera? {
        if (fichero.size < CABECERA_BYTES + NONCE_BYTES + TAG_BYTES) return null
        val nonceC = fichero.copyOfRange(0, NONCE_BYTES)
        val cifrada = fichero.copyOfRange(NONCE_BYTES, CABECERA_BYTES)
        val claro = try {
            Primitivas.chacha20Poly1305Descifrar(claveCabecera, nonceC, SIN_AAD, cifrada)
        } catch (e: Exception) {
            return null
        }
        val lector = LectorBytes(claro)
        val version = lector.get()
        if (version != VERSION) return null
        val claveCuerpo = lector.bytes(32)
        val n = ((lector.get().toInt() and 0xff) shl 8) or (lector.get().toInt() and 0xff)
        val epoca = int32(lector.bytes(4))
        return Cabecera(version, claveCuerpo, n, epoca)
    }

    /** Abre el cuerpo con la cabecera ya leída. Lanza si el cuerpo no cuadra con ella. */
    fun abrir(cabecera: Cabecera, fichero: ByteArray): Abierto {
        val nonceB = fichero.copyOfRange(CABECERA_BYTES, CABECERA_BYTES + NONCE_BYTES)
        val cifrado = fichero.copyOfRange(CABECERA_BYTES + NONCE_BYTES, fichero.size)
        val claro = Primitivas.chacha20Poly1305Descifrar(cabecera.claveCuerpo, nonceB, SIN_AAD, cifrado)
        val lector = LectorBytes(claro)
        val sobres = ArrayList<ByteArray>(cabecera.n)
        repeat(cabecera.n) {
            val len = int32(lector.bytes(4))
            if (len < 0 || len > lector.remaining()) throw FaltanBytes("sobre de $len bytes fuera del cuerpo")
            sobres.add(lector.bytes(len))
        }
        if (lector.hasRemaining()) throw FaltanBytes("sobran ${lector.remaining()} bytes tras el último sobre")
        return Abierto(cabecera, sobres)
    }

    private fun int32(b: ByteArray): Int =
        ((b[0].toInt() and 0xff) shl 24) or ((b[1].toInt() and 0xff) shl 16) or
            ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
}
