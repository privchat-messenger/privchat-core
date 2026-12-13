package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.Primitivas

/**
 * Un canal de bytes bloqueante entre dos aparatos: un socket TCP de la red
 * local, un canal L2CAP de Bluetooth LE, o dos tuberías en memoria en las
 * pruebas. El enlace no sabe cuál es.
 */
interface CanalCerca {
    /** Lee exactamente [n] bytes; lanza si el otro cierra o el canal falla. */
    fun leerExacto(n: Int): ByteArray

    /** Escribe todo; lanza si falla. */
    fun escribir(datos: ByteArray)

    fun cerrar()

    /** Para el registro: «tcp 192.168.4.7:51012», «l2cap …». */
    val descripcion: String
}

/**
 * El enlace autenticado y cifrado de «En persona» (docs/diseno-sin-internet.md §5.2).
 *
 * Antes de que pase un solo sobre, los dos extremos demuestran que tienen
 * el secreto del par y derivan claves de sesión:
 *
 * ```
 * A → B : version(1) ‖ sello(16) ‖ nonce_a(16)
 * B → A : nonce_b(16)
 * A → B : HMAC(k_mac, "a" ‖ nonce_a ‖ nonce_b)   (32)
 * B → A : HMAC(k_mac, "b" ‖ nonce_a ‖ nonce_b)   (32)
 * ```
 *
 * y después tramas `len(4) ‖ ChaCha20-Poly1305(k_sentido, nonce = sentido ‖
 * contador, tipo(1) ‖ carga)`. El sello va en el saludo para que quien
 * responde sepa **con qué contacto** está hablando antes de contestar nada;
 * si no lo reconoce, cierra sin decir palabra.
 *
 * Existe por tres razones, y ninguna es «el sobre no basta»: nadie sin el
 * secreto puede abrir un enlace, y por tanto nadie puede provocar que la
 * app prefiera el camino cercano; un escáner ve tramas cifradas de tamaño
 * de bucket y no la versión del sobre ni un ACK distinguible por su primer
 * byte; y el enlace tiene su propio secreto por sesión (nonces nuevos) sin
 * tocar el ratchet. Lo que va dentro son **los mismos bytes** que irían
 * por Tor.
 */
class EnlaceCerca(
    private val canal: CanalCerca,
    private val claveDelPar: ByteArray,
    val iniciador: Boolean,
) {
    /** Lo que el que responde lee antes de saber si conoce al que llama. */
    class Saludo(val version: Byte, val sello: ByteArray, val nonceA: ByteArray)

    /** Una trama leída: su tipo y su carga. */
    class Trama(val tipo: Byte, val carga: ByteArray)

    private lateinit var claveEnvio: ByteArray
    private lateinit var claveRecepcion: ByteArray
    private var contadorEnvio = 0L
    private var contadorRecepcion = 0L
    private val cerrojoEnvio = Cerrojo()

    @kotlin.concurrent.Volatile
    var abierto: Boolean = false
        private set

    /**
     * Cuándo se movió el último trozo de bytes, en cualquier sentido (fallo 85).
     * Una trama grande —un fragmento de foto es un sobre de 1 MB— tarda por
     * Bluetooth más que el silencio tras el que el transporte da el enlace por
     * muerto; si solo contara la trama entera, el enlace se cortaba a mitad,
     * el fragmento volvía a empezar y la foto no llegaba nunca. Por eso las
     * tramas se leen y se escriben en trozos, y cada trozo cuenta.
     */
    @kotlin.concurrent.Volatile
    var ultimaActividad: Long = ahoraMs()
        private set

    /**
     * Cuándo salió el último trozo hacia el otro. El latido depende de esto y
     * no de lo recibido: quien solo recibe una foto larga también tiene que
     * seguir dando señales, o el que la envía le da por muerto.
     */
    @kotlin.concurrent.Volatile
    var ultimoEnvio: Long = ahoraMs()
        private set

    /** true mientras se escribe una trama: el latido no debe esperar detrás de un fragmento de 1 MB. */
    @kotlin.concurrent.Volatile
    var escribiendo: Boolean = false
        private set

    val descripcion: String get() = canal.descripcion

    /** Lado que llama: manda el saludo con [sello] y cierra el apretón. */
    fun apretar(sello: ByteArray): Boolean {
        require(sello.size == Cerca.SELLO_BYTES)
        val nonceA = CryptoPrimitives.randomBytes(NONCE_BYTES)
        return try {
            canal.escribir(EscritorBytes(1 + Cerca.SELLO_BYTES + NONCE_BYTES).put(Cerca.VERSION).put(sello).put(nonceA).array())
            val nonceB = canal.leerExacto(NONCE_BYTES)
            val claves = Cerca.clavesDeEnlace(claveDelPar, nonceA, nonceB)
            canal.escribir(mac(claves.mac, 'a', nonceA, nonceB))
            val macB = canal.leerExacto(MAC_BYTES)
            if (!macB.contentEquals(mac(claves.mac, 'b', nonceA, nonceB))) {
                Log.w(TAG, "Apretón rechazado por ${canal.descripcion}: el MAC del otro no cuadra")
                canal.cerrar()
                return false
            }
            claveEnvio = claves.aHaciaB
            claveRecepcion = claves.bHaciaA
            abierto = true
            true
        } catch (e: Exception) {
            Log.w(TAG, "Apretón fallido con ${canal.descripcion}", e)
            runCatching { canal.cerrar() }
            false
        }
    }

    /** Lado que atiende, una vez que [leerSaludo] dijo de quién es el sello. */
    fun responder(saludo: Saludo): Boolean {
        val nonceB = CryptoPrimitives.randomBytes(NONCE_BYTES)
        return try {
            canal.escribir(nonceB)
            val claves = Cerca.clavesDeEnlace(claveDelPar, saludo.nonceA, nonceB)
            val macA = canal.leerExacto(MAC_BYTES)
            if (!macA.contentEquals(mac(claves.mac, 'a', saludo.nonceA, nonceB))) {
                Log.w(TAG, "Apretón rechazado a ${canal.descripcion}: el MAC del que llama no cuadra")
                canal.cerrar()
                return false
            }
            canal.escribir(mac(claves.mac, 'b', saludo.nonceA, nonceB))
            claveEnvio = claves.bHaciaA
            claveRecepcion = claves.aHaciaB
            abierto = true
            true
        } catch (e: Exception) {
            Log.w(TAG, "Apretón fallido con ${canal.descripcion}", e)
            runCatching { canal.cerrar() }
            false
        }
    }

    fun enviarSobre(sobre: ByteArray): Boolean = enviar(TIPO_SOBRE, sobre)
    fun enviarPeticion(peticion: ByteArray): Boolean = enviar(TIPO_PETICION, peticion)
    fun enviarRespuesta(respuesta: ByteArray): Boolean = enviar(TIPO_RESPUESTA, respuesta)
    fun latido(): Boolean = enviar(TIPO_LATIDO, ByteArray(0))

    /** Una trama de cualquier tipo: las del Buzón (docs/diseno-buzon.md). */
    fun enviarTrama(tipo: Byte, carga: ByteArray): Boolean = enviar(tipo, carga)

    /** Bloquea hasta la siguiente trama; null si el enlace se cerró o algo no cuadra (y entonces queda cerrado). */
    fun recibir(): Trama? {
        if (!abierto) return null
        return try {
            val len = LectorBytes(canal.leerExacto(4)).int()
            if (len <= TAG_BYTES || len > MAX_TRAMA) {
                Log.w(TAG, "Trama de $len bytes fuera de rango por ${canal.descripcion}: se cierra")
                cerrar()
                return null
            }
            val cifrado = leerPorTrozos(len)
            val claro = Primitivas.chacha20Poly1305Descifrar(claveRecepcion, nonce(!iniciador, contadorRecepcion), SIN_AAD, cifrado)
            contadorRecepcion++
            Trama(claro[0], claro.copyOfRange(1, claro.size))
        } catch (e: Exception) {
            if (abierto) Log.i(TAG, "Enlace con ${canal.descripcion} cerrado: ${e.message ?: e::class.simpleName}")
            cerrar()
            null
        }
    }

    fun cerrar() {
        abierto = false
        runCatching { canal.cerrar() }
    }

    private fun leerPorTrozos(n: Int): ByteArray {
        val salida = ByteArray(n)
        var hecho = 0
        while (hecho < n) {
            val trozo = minOf(TROZO, n - hecho)
            canal.leerExacto(trozo).copyInto(salida, hecho)
            hecho += trozo
            ultimaActividad = ahoraMs()
        }
        return salida
    }

    private fun escribirPorTrozos(datos: ByteArray) {
        escribiendo = true
        try {
            var hecho = 0
            while (hecho < datos.size) {
                val hasta = minOf(datos.size, hecho + TROZO)
                canal.escribir(if (hecho == 0 && hasta == datos.size) datos else datos.copyOfRange(hecho, hasta))
                hecho = hasta
                ultimaActividad = ahoraMs()
                ultimoEnvio = ultimaActividad
            }
        } finally {
            escribiendo = false
        }
    }

    private fun enviar(tipo: Byte, carga: ByteArray): Boolean = bloqueado(cerrojoEnvio) {
        if (!abierto) return@bloqueado false
        try {
            val claro = EscritorBytes(1 + carga.size).put(tipo).put(carga).array()
            val cifrado = Primitivas.chacha20Poly1305Cifrar(claveEnvio, nonce(iniciador, contadorEnvio), SIN_AAD, claro)
            contadorEnvio++
            escribirPorTrozos(EscritorBytes(4 + cifrado.size).putInt(cifrado.size).put(cifrado).array())
            true
        } catch (e: Exception) {
            Log.w(TAG, "No se pudo escribir en ${canal.descripcion}: se cierra", e)
            cerrar()
            false
        }
    }

    companion object {
        private const val TAG = "EnlaceCerca"
        const val NONCE_BYTES = 16
        const val MAC_BYTES = 32
        private const val TAG_BYTES = 16

        /** Trozo de lectura y escritura: 16 KB, la mitad del bucket de texto largo. */
        private const val TROZO = 16 * 1024
        const val TIPO_SOBRE: Byte = 1
        const val TIPO_PETICION: Byte = 2
        const val TIPO_RESPUESTA: Byte = 3
        const val TIPO_LATIDO: Byte = 4

        /**
         * Las del Buzón (docs/diseno-buzon.md §5). Una versión que no las
         * conoce las ignora (el bucle del transporte registra y sigue), así
         * que un Buzón no rompe a nadie: quien no sabe que lo es, deja sus
         * sobres igual, como si hablara con el dueño.
         */
        const val TIPO_SOY_BUZON: Byte = 5

        /** Un sobre del dueño que su Buzón entrega al contacto. */
        const val TIPO_SOBRE_BUZON: Byte = 6

        /** Lo que se dicen el teléfono y su propio Buzón al sincronizar. */
        const val TIPO_BUZON_SYNC: Byte = 7

        /** Un fragmento de 1 MB con su sobre son ~1,05 MB; el doble deja margen y frena a quien mienta. */
        const val MAX_TRAMA = 2 * 1024 * 1024
        private val SIN_AAD = ByteArray(0)

        /** Lee el saludo del que llama; quien atiende decide después si conoce el sello. */
        fun leerSaludo(canal: CanalCerca): Saludo? = try {
            val bytes = canal.leerExacto(1 + Cerca.SELLO_BYTES + NONCE_BYTES)
            val version = bytes[0]
            if (version != Cerca.VERSION) {
                Log.w(TAG, "Saludo con versión $version por ${canal.descripcion}: se cierra")
                runCatching { canal.cerrar() }
                null
            } else {
                Saludo(version, bytes.copyOfRange(1, 1 + Cerca.SELLO_BYTES), bytes.copyOfRange(1 + Cerca.SELLO_BYTES, bytes.size))
            }
        } catch (e: Exception) {
            runCatching { canal.cerrar() }
            null
        }

        private fun mac(clave: ByteArray, lado: Char, nonceA: ByteArray, nonceB: ByteArray): ByteArray =
            Primitivas.hmacSha256(clave, byteArrayOf(lado.code.toByte()) + nonceA + nonceB)

        /** 12 bytes: el sentido en el primero, el contador en los ocho últimos. Nunca se repite dentro de un enlace. */
        private fun nonce(deA: Boolean, contador: Long): ByteArray =
            EscritorBytes(12).put(if (deA) 1 else 2).put(ByteArray(3)).putLong(contador).array()

        private fun LectorBytes.int(): Int {
            val b = bytes(4)
            return ((b[0].toInt() and 0xff) shl 24) or ((b[1].toInt() and 0xff) shl 16) or
                ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
        }
    }
}
