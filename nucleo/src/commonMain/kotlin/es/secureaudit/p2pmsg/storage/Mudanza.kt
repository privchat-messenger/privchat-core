package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.SumideroBytes
import es.secureaudit.p2pmsg.comun.write
import es.secureaudit.p2pmsg.comun.leerHasta
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.EscritorDatos
import es.secureaudit.p2pmsg.comun.LectorDatos
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.path
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.parentFile

/**
 * El contenedor de una mudanza de teléfono
 * (docs/diseno-mudanza-identidad.md).
 *
 * Lo que va dentro son los ficheros que hacen que seas tú: la identidad, la
 * semilla del servicio onion —o sea, **tu dirección**—, las prekeys, el
 * material de la clave de base, la base entera y los ficheros de tus
 * canales. Aquí solo se empaqueta y se cifra: qué ficheros son y cómo
 * quitarles la capa del Keystore es cosa de la app, porque el Keystore es de
 * Android y este módulo no lo conoce.
 *
 * **Dos secretos, no uno.** Este contenedor lo abre la frase de paso, pero
 * lo que hay dentro sigue envuelto con la clave de contenido del origen, que
 * sale del PIN. Robar el fichero y la frase no basta. Esa es la razón por la
 * que exportar deja de ser una rebaja: ver §2 del diseño.
 *
 * Formato:
 * ```
 * cabecera en claro (30 bytes):
 *   "PCMV"(4) | version(1) | mem_kib(4) | iteraciones(4) | paralelismo(1) | salt(16)
 * luego, hasta el final:
 *   len(4) | AEAD(clave, aad, registro)
 * ```
 * con `aad = "privchat-mudanza-v1" | indice(4)`: cada registro queda atado a
 * su sitio, así que no se pueden reordenar ni traer de otro fichero. El
 * registro 0 es el manifiesto; los demás son trozos de [TROZO] de cada
 * fichero, en el orden del manifiesto. Desde la copia periodica el esquema
 * de registros vive en [Registros] y lo comparten las dos; **el formato de
 * la mudanza no cambio**: un fichero de la 1.23 se sigue importando.
 */
object Mudanza {

    /**
     * 2 desde PrivChat 2.0 (docs/diseno-firmas-postcuanticas.md §4.8): lo de
     * dentro es una identidad de tres claves. Un fichero v1 lleva una
     * identidad de 1.x, que ya no vale, y se rechaza **en la cabecera**, antes
     * de gastar 128 MiB de Argon2id, con un error que la pantalla distingue.
     */
    const val VERSION: Byte = 2
    private const val VERSION_1X: Byte = 1

    private val MAGIA = "PCMV".encodeToByteArray()
    private val INFO = "privchat-mudanza-v1".encodeToByteArray()

    /** El tamaño de cada trozo (el de [Registros], que es quien trocea desde la copia periodica). */
    const val TROZO = Registros.TROZO

    /**
     * Parámetros Argon2id, más duros que los del desbloqueo diario (64 MiB,
     * 3 iteraciones): esto se paga una vez, y el fichero vive **fuera** del
     * teléfono, donde un atacante puede probar sin límite de intentos.
     * Viajan en la cabecera para poder subirlos sin romper lo ya escrito.
     */
    const val MEMORIA_KIB = 128 * 1024
    const val ITERACIONES = 4
    const val PARALELISMO = 2

    private const val SALT_BYTES = 16
    private const val CABECERA_BYTES = 4 + 1 + 4 + 4 + 1 + SALT_BYTES

    /** Lo mínimo que se le exige a la frase. No es una contraseña de las de
     * teclear a diario: se escribe una vez y protege todo. */
    const val MIN_FRASE = 10

    class MudanzaInvalida(mensaje: String, causa: Throwable? = null) : Exception(mensaje, causa)

    /** El fichero es de PrivChat 1.x: esa identidad ya no existe en la 2.0. */
    class MudanzaDeVersionAnterior : Exception("Este fichero de mudanza es de PrivChat 1.x y esa identidad ya no vale")

    /** La frase no abre el manifiesto. Se distingue a propósito: es el único
     * error que el usuario puede arreglar tecleando otra vez. */
    class FraseIncorrecta : Exception("La frase de paso no abre este fichero")

    data class Entrada(val nombre: String, val tamano: Long)

    data class Manifiesto(
        val versionApp: String,
        val fechaSegundos: Long,
        /** Abreviado, solo para que el usuario reconozca lo que va a importar. */
        val peerId: String,
        val conMensajes: Boolean,
        val ficheros: List<Entrada>,
    ) {
        val bytesTotales: Long get() = ficheros.sumOf { it.tamano }
    }

    // ---------------- Clave ----------------

    fun derivarClave(
        frase: CharArray,
        salt: ByteArray,
        memoriaKib: Int = MEMORIA_KIB,
        iteraciones: Int = ITERACIONES,
        paralelismo: Int = PARALELISMO,
    ): ByteArray {
        return CryptoPrimitives.argon2id(frase, salt, memoriaKib, iteraciones, paralelismo, 32)
    }

    // ---------------- Manifiesto ----------------

    private fun encodeManifiesto(m: Manifiesto): ByteArray {
        val d = EscritorDatos()
        run {
            d.writeUTF(m.versionApp)
            d.writeLong(m.fechaSegundos)
            d.writeUTF(m.peerId)
            d.writeBoolean(m.conMensajes)
            d.writeInt(m.ficheros.size)
            for (f in m.ficheros) {
                d.writeUTF(f.nombre)
                d.writeLong(f.tamano)
            }
        }
        return d.toByteArray()
    }

    private fun decodeManifiesto(bytes: ByteArray): Manifiesto {
        try {
            LectorDatos(bytes).let { d ->
                val version = d.readUTF()
                val fecha = d.readLong()
                val peerId = d.readUTF()
                val conMensajes = d.readBoolean()
                val n = d.readInt()
                if (n < 0 || n > 4096) throw MudanzaInvalida("Manifiesto con $n ficheros")
                val ficheros = ArrayList<Entrada>(n)
                repeat(n) {
                    val nombre = d.readUTF()
                    val tamano = d.readLong()
                    if (tamano < 0) throw MudanzaInvalida("Tamaño negativo en el manifiesto")
                    ficheros.add(Entrada(nombre, tamano))
                }
                return Manifiesto(version, fecha, peerId, conMensajes, ficheros)
            }
        } catch (e: MudanzaInvalida) {
            throw e
        } catch (e: Exception) {
            throw MudanzaInvalida("El manifiesto está mal formado", e)
        }
    }

    // ---------------- Escritura ----------------

    /**
     * Escribe el contenedor entero en [salida]. [abrir] entrega el contenido
     * de cada fichero del manifiesto, por nombre; se cierra cada uno al
     * terminarlo.
     *
     * Si un fichero da menos bytes de los que dice el manifiesto, se lanza:
     * más vale no llegar a escribir el fichero que escribir uno que no se
     * pueda importar.
     */
    fun escribir(
        salida: SumideroBytes,
        frase: CharArray,
        manifiesto: Manifiesto,
        memoriaKib: Int = MEMORIA_KIB,
        iteraciones: Int = ITERACIONES,
        paralelismo: Int = PARALELISMO,
        abrir: (String) -> FuenteBytes,
    ) {
        require(frase.size >= MIN_FRASE) { "La frase de paso necesita al menos $MIN_FRASE caracteres" }
        val salt = CryptoPrimitives.randomBytes(SALT_BYTES)
        val clave = derivarClave(frase, salt, memoriaKib, iteraciones, paralelismo)

        val cab = EscritorBytes(CABECERA_BYTES)
        cab.put(MAGIA)
        cab.put(VERSION)
        cab.putInt(memoriaKib)
        cab.putInt(iteraciones)
        cab.put(paralelismo.toByte())
        cab.put(salt)
        salida.write(cab.array())

        // Los registros son los de [Registros], compartidos con la copia
        // periodica: el formato de la mudanza no cambia (mismo info, mismo
        // troceo, mismo indice en el AAD).
        val registros = Registros.Escritor(salida, clave, INFO)
        registros.registro(encodeManifiesto(manifiesto))
        for (f in manifiesto.ficheros) {
            abrir(f.nombre).use { entrada ->
                try {
                    registros.fichero(f.nombre, f.tamano, entrada)
                } catch (e: Registros.RegistroInvalido) {
                    throw MudanzaInvalida(e.message ?: "fichero incompleto", e)
                }
            }
        }
        salida.flush()
    }

    // ---------------- Lectura ----------------

    /**
     * Abre el contenedor: lee la cabecera, deriva la clave y descifra el
     * manifiesto. Después, [extraer] va entregando los ficheros.
     *
     * Se hace en dos pasos a propósito: entre uno y otro, la pantalla puede
     * enseñar **qué hay dentro** y pedir confirmación antes de escribir nada.
     */
    class Lector(private val entrada: FuenteBytes, frase: CharArray) {

        private val clave: ByteArray
        private val registros: Registros.Lector
        val manifiesto: Manifiesto

        init {
            val cab = ByteArray(CABECERA_BYTES)
            if (entrada.leerHasta(cab, 0, CABECERA_BYTES) != CABECERA_BYTES) {
                throw MudanzaInvalida("El fichero es demasiado corto para ser una mudanza")
            }
            val buf = LectorBytes(cab)
            val magia = ByteArray(4).also { buf.get(it) }
            if (!magia.contentEquals(MAGIA)) throw MudanzaInvalida("Esto no es un fichero de mudanza")
            val version = buf.get()
            if (version == VERSION_1X) throw MudanzaDeVersionAnterior()
            if (version != VERSION) throw MudanzaInvalida("Versión de mudanza no soportada: $version")
            val memoriaKib = buf.int
            val iteraciones = buf.int
            val paralelismo = buf.get().toInt()
            // Un fichero manipulado no va a hacer que el telefono intente
            // reservar 4 GB de Argon2: los limites son generosos y firmes.
            if (memoriaKib !in 1024..(1024 * 1024) || iteraciones !in 1..64 || paralelismo !in 1..16) {
                throw MudanzaInvalida("Parámetros de derivación fuera de rango")
            }
            val salt = ByteArray(SALT_BYTES).also { buf.get(it) }
            clave = derivarClave(frase, salt, memoriaKib, iteraciones, paralelismo)
            registros = Registros.Lector(entrada, clave, INFO)

            // El registro 0 es lo primero que se descifra. Si el AEAD falla
            // ahi, la frase es la explicacion con diferencia mas probable, y
            // es ademas la unica que el usuario puede arreglar tecleando otra
            // vez: se distingue del fichero roto a proposito.
            val cuerpo = try {
                registros.registro(esManifiesto = true)
            } catch (e: Registros.ManifiestoNoAbre) {
                throw FraseIncorrecta()
            } catch (e: Registros.RegistroInvalido) {
                throw MudanzaInvalida(e.message ?: "fichero de mudanza dañado", e)
            } ?: throw MudanzaInvalida("El fichero no tiene manifiesto")
            manifiesto = decodeManifiesto(cuerpo)
        }

        /**
         * Escribe cada fichero donde diga [destino], que se llama una vez por
         * nombre y cuyo flujo se cierra al terminar ese fichero.
         *
         * Al final se comprueba que **todos** los ficheros del manifiesto han
         * llegado enteros. Si falta uno o alguno no cuadra en tamaño, lanza:
         * quien llama tiene que poder deshacer antes de tocar nada de verdad.
         */
        fun extraer(destino: (String) -> SumideroBytes) {
            try {
                registros.extraer(manifiesto.ficheros.associate { it.nombre to it.tamano }, destino)
            } catch (e: Registros.RegistroInvalido) {
                throw MudanzaInvalida(e.message ?: "fichero de mudanza dañado", e)
            }
        }
    }

    /** Lo que hace falta saber para pintar el aviso de «no uses las dos». */
    fun esFicheroDeMudanza(primeros: ByteArray): Boolean =
        primeros.size >= 5 && primeros.copyOfRange(0, 4).contentEquals(MAGIA) &&
            (primeros[4] == VERSION || primeros[4] == VERSION_1X)
}
