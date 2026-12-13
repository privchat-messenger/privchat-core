package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.EscritorDatos
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.LectorDatos
import es.secureaudit.p2pmsg.comun.SumideroBytes
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.deHex
import es.secureaudit.p2pmsg.comun.leerHasta
import es.secureaudit.p2pmsg.comun.sha256
import es.secureaudit.p2pmsg.comun.write
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.MlKem

/**
 * El contenedor de la copia de seguridad periodica
 * (docs/diseno-copia-periodica.md §3). Es el pariente directo de [Mudanza]
 * —mismos registros ([Registros]), mismo troceo, mismo «dos secretos»— con
 * tres diferencias que son todo el diseño:
 *
 * 1. **El aparato que la escribe no puede abrirla.** La copia la hace la app
 *    sola, sin que el usuario este, asi que el secreto que la abre no puede
 *    estar en el aparato. De la **frase de copia** (13 palabras de [Frase],
 *    91 bits) sale por Argon2id una semilla de 64 bytes, y de ella, por HKDF
 *    con `info` distinto, un par X25519 y un par ML-KEM-768. El aparato
 *    guarda **solo las dos mitades publicas** ([ClavePublica]); cada copia
 *    encapsula su clave de fichero a esas mitades (hibrido). La mitad privada
 *    ([ClavePrivada]) existe en memoria al generar la frase y al restaurar, y
 *    en ningun otro momento. La copia diaria **no paga Argon2id**.
 * 2. **Cabecera enmascarada, sin magia ni extension**: un pendrive no dice
 *    «PrivChat» a nadie que mire. La mascara sale del salt que va delante,
 *    asi que **no** es indistinguibilidad frente a quien conozca el formato
 *    y lo pruebe; es exactamente lo que el paquete promete y nada mas.
 * 3. **Manifiesto con tamaño y SHA-256 por fichero**: un fichero truncado se
 *    detecta por tamaños y uno dañado por hash, antes de colocar nada.
 *
 * Formato:
 * ```
 * cabecera en claro:        salt_mascara(16)
 * cabecera enmascarada:     version(1) | mem_kib(4) | iteraciones(4) | paralelismo(1) | salt_kdf(16) |
 *                           x25519_efimera_pub(32) | mlkem_ct(1088)
 *                           XOR HKDF(salt_mascara, "privchat-copia-mascara-v1")
 * luego, hasta el final:    len(4) | AEAD(K, aad = "privchat-copia-v1" | indice(4), cuerpo)   [Registros]
 * K = HKDF(ss_x25519 ‖ ss_mlkem, salt = salt_mascara, info = "privchat-copia-clave-v1")
 * ```
 *
 * Y dentro, como en la mudanza, **todo sigue envuelto con la clave de
 * contenido**: abrir una copia necesita la frase de copia **y** el PIN de
 * origen, si lo habia.
 */
object Copia {

    const val VERSION: Byte = 1

    /** Los de la mudanza: 128 MiB, 4, 2. Se escriben en la cabecera. */
    const val MEMORIA_KIB = Mudanza.MEMORIA_KIB
    const val ITERACIONES = Mudanza.ITERACIONES
    const val PARALELISMO = Mudanza.PARALELISMO

    /** El suelo de un movil justo (§3.2): nunca por debajo de los del desbloqueo diario (64 MiB, 3). */
    const val MEMORIA_KIB_JUSTA = 64 * 1024

    /** Si 128 MiB tarda mas que esto al generar la frase, se baja a [MEMORIA_KIB_JUSTA]. */
    const val TOPE_MEDICION_MS = 3_000L

    private const val SALT_BYTES = 16
    private const val SEMILLA_BYTES = 64
    const val X25519_BYTES = 32
    const val CABECERA_ENMASCARADA = 1 + 4 + 4 + 1 + SALT_BYTES + X25519_BYTES + MlKem.CIPHERTEXT_BYTES
    const val CABECERA_BYTES = SALT_BYTES + CABECERA_ENMASCARADA

    /** La version del manifiesto, aparte de la del fichero: ampliarlo no obliga a subir la otra. */
    private const val MANIFIESTO_VERSION: Byte = 1

    private val INFO_REGISTROS = "privchat-copia-v1".encodeToByteArray()
    private val INFO_MASCARA = "privchat-copia-mascara-v1".encodeToByteArray()
    private val INFO_CLAVE = "privchat-copia-clave-v1".encodeToByteArray()
    private val INFO_X25519 = "privchat-copia-x25519-v1".encodeToByteArray()
    private val INFO_MLKEM = "privchat-copia-mlkem-v1".encodeToByteArray()

    class CopiaInvalida(mensaje: String, causa: Throwable? = null) : Exception(mensaje, causa)

    /** La frase no abre el manifiesto. Es el unico error que el usuario puede arreglar tecleando otra vez. */
    class FraseIncorrecta : Exception("La frase de copia no abre esta copia")

    /** La frase tecleada no son 13 palabras de la lista: no vale la pena gastar 128 MiB en probarla. */
    class FraseMalFormada : Exception("La frase de copia son ${Frase.PALABRAS_PROPUESTAS} palabras de la lista")

    // ---------------- Parametros y claves ----------------

    data class ParametrosKdf(val memoriaKib: Int, val iteraciones: Int, val paralelismo: Int) {
        /** Los mismos topes que [Mudanza.Lector]: subirlos mañana no rompe las copias de hoy. */
        fun dentroDeTopes(): Boolean =
            memoriaKib in 1024..(1024 * 1024) && iteraciones in 1..64 && paralelismo in 1..16

        companion object {
            val POR_DEFECTO = ParametrosKdf(MEMORIA_KIB, ITERACIONES, PARALELISMO)
            val JUSTOS = ParametrosKdf(MEMORIA_KIB_JUSTA, ITERACIONES, PARALELISMO)
        }
    }

    /**
     * Lo que el aparato guarda: las dos mitades publicas, el salt y los
     * parametros con los que se derivo la privada. Sabe cifrar copias y no
     * sabe abrir ninguna.
     */
    class ClavePublica(
        val kdf: ParametrosKdf,
        val saltKdf: ByteArray,
        val x25519: ByteArray,
        val mlKem: ByteArray,
    ) {
        init {
            require(saltKdf.size == SALT_BYTES) { "salt de ${saltKdf.size} bytes" }
            require(x25519.size == X25519_BYTES) { "X25519 publica de ${x25519.size} bytes" }
            require(mlKem.size == MlKem.PUBLIC_KEY_BYTES) { "ML-KEM publica de ${mlKem.size} bytes" }
        }

        /** Ocho hex de la huella de las dos mitades: para que la pantalla diga de que frase son las copias. */
        fun huella(): String = sha256(x25519 + mlKem).aHex().take(8)

        fun toBytes(): ByteArray {
            val b = EscritorBytes(1 + 4 + 4 + 1 + SALT_BYTES + X25519_BYTES + MlKem.PUBLIC_KEY_BYTES)
            b.put(VERSION)
            b.putInt(kdf.memoriaKib)
            b.putInt(kdf.iteraciones)
            b.put(kdf.paralelismo.toByte())
            b.put(saltKdf)
            b.put(x25519)
            b.put(mlKem)
            return b.array()
        }

        fun toHex(): String = toBytes().aHex()

        fun mismaQue(otra: ClavePublica): Boolean = x25519.contentEquals(otra.x25519) && mlKem.contentEquals(otra.mlKem)

        companion object {
            fun fromBytes(bytes: ByteArray): ClavePublica {
                val b = LectorBytes(bytes)
                val version = b.get()
                if (version != VERSION) throw CopiaInvalida("Mitad publica de version $version")
                val kdf = ParametrosKdf(b.int, b.int, b.get().toInt())
                if (!kdf.dentroDeTopes()) throw CopiaInvalida("Parametros de derivacion fuera de rango")
                val salt = ByteArray(SALT_BYTES).also { b.get(it) }
                val x = ByteArray(X25519_BYTES).also { b.get(it) }
                val kem = ByteArray(MlKem.PUBLIC_KEY_BYTES).also { b.get(it) }
                return ClavePublica(kdf, salt, x, kem)
            }

            fun fromHex(hex: String): ClavePublica = fromBytes(hex.deHex())
        }
    }

    /**
     * La mitad privada. **Solo en memoria**, al generar la frase y al
     * restaurar: el aparato no la guarda nunca. [borrar] en cuanto se acabe.
     */
    class ClavePrivada(
        val x25519Raw: ByteArray,
        val mlKemSemilla: ByteArray,
        val publica: ClavePublica,
    ) {
        fun borrar() {
            x25519Raw.fill(0)
            mlKemSemilla.fill(0)
        }
    }

    /**
     * De la frase, el par. Argon2id con [kdf] y [saltKdf] da la semilla; de
     * ella, por HKDF con `info` distinto, la privada X25519 (32 bytes) y la
     * semilla ML-KEM (64 bytes, `d ‖ z` de FIPS 203); las publicas se
     * calculan. Bloquea (Argon2id de 128 MiB): nunca en el hilo que pinta.
     *
     * @throws FraseMalFormada si no son 13 palabras de la lista.
     */
    fun derivar(frase: String, saltKdf: ByteArray, kdf: ParametrosKdf): ClavePrivada {
        if (!Frase.esDeLaLista(frase)) throw FraseMalFormada()
        require(kdf.dentroDeTopes()) { "Parametros de derivacion fuera de rango" }
        val canonica = Frase.canonica(frase).toCharArray()
        val semilla = try {
            CryptoPrimitives.argon2id(canonica, saltKdf, kdf.memoriaKib, kdf.iteraciones, kdf.paralelismo, SEMILLA_BYTES)
        } finally {
            canonica.fill(' ')
        }
        try {
            val xRaw = CryptoPrimitives.hkdf(semilla, ByteArray(0), INFO_X25519, X25519_BYTES)
            val kemSemilla = CryptoPrimitives.hkdf(semilla, ByteArray(0), INFO_MLKEM, MlKem.SEMILLA_BYTES)
            val publica = ClavePublica(kdf, saltKdf, CryptoPrimitives.x25519PublicaDe(xRaw), MlKem.publicaDeSemilla(kemSemilla))
            return ClavePrivada(xRaw, kemSemilla, publica)
        } finally {
            semilla.fill(0)
        }
    }

    /** Una frase nueva de [Frase.proponer] y su par, con un salt nuevo. */
    fun generar(kdf: ParametrosKdf = ParametrosKdf.POR_DEFECTO): Pair<String, ClavePrivada> {
        val frase = Frase.proponer()
        return frase to derivar(frase, CryptoPrimitives.randomBytes(SALT_BYTES), kdf)
    }

    /**
     * Mide en este aparato lo que cuesta derivar con los parametros por
     * defecto; si tarda mas de [TOPE_MEDICION_MS] (un movil justo), devuelve
     * los [ParametrosKdf.JUSTOS]. Lo que se use se escribe en la cabecera de
     * cada copia, asi que la decision no hay que recordarla.
     */
    fun medirParametros(): ParametrosKdf {
        val antes = ahoraMs()
        derivar(Frase.proponer(), CryptoPrimitives.randomBytes(SALT_BYTES), ParametrosKdf.POR_DEFECTO).borrar()
        val ms = ahoraMs() - antes
        return if (ms > TOPE_MEDICION_MS) ParametrosKdf.JUSTOS else ParametrosKdf.POR_DEFECTO
    }

    // ---------------- Manifiesto ----------------

    /** Un fichero de la copia: nombre, tamaño y SHA-256 del contenido. */
    data class Entrada(val nombre: String, val tamano: Long, val sha256: ByteArray) {
        override fun equals(other: Any?): Boolean =
            other is Entrada && other.nombre == nombre && other.tamano == tamano && other.sha256.contentEquals(sha256)
        override fun hashCode(): Int = nombre.hashCode() * 31 + tamano.hashCode()
    }

    /** Adjuntos que no cupieron, por conversacion (peer, grupo o canal). */
    data class Excluido(val conversacion: String, val cuantos: Int, val bytes: Long)

    /** Lo que hay dentro, para la pantalla de «que hay dentro» (§5.1.3). */
    data class Recuento(
        val contactos: Int = 0,
        val grupos: Int = 0,
        val canalesPropios: Int = 0,
        val canalesSuscritos: Int = 0,
        val mensajes: Int = 0,
        val adjuntos: Int = 0,
    )

    data class Manifiesto(
        val versionApp: String,
        val fechaSegundos: Long,
        /** El `peer_id` entero: el modo «completar» lo compara con el del aparato. */
        val peerId: String,
        /** «android», «escritorio», «iphone», «bot». */
        val plataforma: String,
        /** Sube en cada copia: la tarjeta de «Mi identidad» dice de cual viene una restauracion. */
        val generacion: Long,
        /** El material de clave venia en modo PIN: hace falta el PIN de origen para abrir lo de dentro. */
        val conPin: Boolean,
        val recuento: Recuento,
        val excluidos: List<Excluido>,
        /** Los ajustes del aparato (Preferences) como JSON; vacio en quien no los tenga. */
        val ajustesJson: String,
        val ficheros: List<Entrada>,
    ) {
        val bytesTotales: Long get() = ficheros.sumOf { it.tamano }
        val adjuntosExcluidos: Int get() = excluidos.sumOf { it.cuantos }
        val bytesExcluidos: Long get() = excluidos.sumOf { it.bytes }
    }

    private fun encodeManifiesto(m: Manifiesto): ByteArray {
        val d = EscritorDatos()
        d.writeInt(MANIFIESTO_VERSION.toInt())
        d.writeUTF(m.versionApp)
        d.writeLong(m.fechaSegundos)
        d.writeUTF(m.peerId)
        d.writeUTF(m.plataforma)
        d.writeLong(m.generacion)
        d.writeBoolean(m.conPin)
        d.writeInt(m.recuento.contactos)
        d.writeInt(m.recuento.grupos)
        d.writeInt(m.recuento.canalesPropios)
        d.writeInt(m.recuento.canalesSuscritos)
        d.writeInt(m.recuento.mensajes)
        d.writeInt(m.recuento.adjuntos)
        d.writeInt(m.excluidos.size)
        for (e in m.excluidos) {
            d.writeUTF(e.conversacion)
            d.writeInt(e.cuantos)
            d.writeLong(e.bytes)
        }
        d.writeUTF(m.ajustesJson)
        d.writeInt(m.ficheros.size)
        for (f in m.ficheros) {
            d.writeUTF(f.nombre)
            d.writeLong(f.tamano)
            d.writeUTF(f.sha256.aHex())
        }
        return d.toByteArray()
    }

    private fun decodeManifiesto(bytes: ByteArray): Manifiesto {
        try {
            val d = LectorDatos(bytes)
            val version = d.readInt()
            if (version != MANIFIESTO_VERSION.toInt()) throw CopiaInvalida("Manifiesto de version $version")
            val versionApp = d.readUTF()
            val fecha = d.readLong()
            val peerId = d.readUTF()
            val plataforma = d.readUTF()
            val generacion = d.readLong()
            val conPin = d.readBoolean()
            val recuento = Recuento(d.readInt(), d.readInt(), d.readInt(), d.readInt(), d.readInt(), d.readInt())
            val nExcl = d.readInt()
            if (nExcl < 0 || nExcl > 100_000) throw CopiaInvalida("Manifiesto con $nExcl exclusiones")
            val excluidos = ArrayList<Excluido>(nExcl)
            repeat(nExcl) { excluidos.add(Excluido(d.readUTF(), d.readInt(), d.readLong())) }
            val ajustes = d.readUTF()
            val n = d.readInt()
            if (n < 0 || n > 1_000_000) throw CopiaInvalida("Manifiesto con $n ficheros")
            val ficheros = ArrayList<Entrada>(n)
            repeat(n) {
                val nombre = d.readUTF()
                val tamano = d.readLong()
                if (tamano < 0) throw CopiaInvalida("Tamaño negativo en el manifiesto")
                val sha = d.readUTF().deHex()
                if (sha.size != 32) throw CopiaInvalida("Hash de ${sha.size} bytes en el manifiesto")
                ficheros.add(Entrada(nombre, tamano, sha))
            }
            return Manifiesto(versionApp, fecha, peerId, plataforma, generacion, conPin, recuento, excluidos, ajustes, ficheros)
        } catch (e: CopiaInvalida) {
            throw e
        } catch (e: Exception) {
            throw CopiaInvalida("El manifiesto está mal formado", e)
        }
    }

    // ---------------- Mascara y clave de fichero ----------------

    private fun mascara(saltMascara: ByteArray): ByteArray =
        CryptoPrimitives.hkdf(saltMascara, ByteArray(0), INFO_MASCARA, CABECERA_ENMASCARADA)

    private fun enmascarar(cabecera: ByteArray, saltMascara: ByteArray): ByteArray {
        val m = mascara(saltMascara)
        return ByteArray(cabecera.size) { (cabecera[it].toInt() xor m[it].toInt()).toByte() }
    }

    private fun claveDeFichero(ssX25519: ByteArray, ssMlKem: ByteArray, saltMascara: ByteArray): ByteArray {
        val ikm = ssX25519 + ssMlKem
        try {
            return CryptoPrimitives.hkdf(ikm, saltMascara, INFO_CLAVE, 32)
        } finally {
            ikm.fill(0)
        }
    }

    // ---------------- Escritura ----------------

    /**
     * Escribe la copia entera en [salida], cifrada a [publica]. [abrir]
     * entrega el contenido de cada fichero del manifiesto, por nombre.
     *
     * Cada fichero se comprueba **mientras se lee** contra el tamaño y el
     * SHA-256 del manifiesto: si algo cambio por debajo (un adjunto que se
     * borra mientras se escribe), se lanza [CopiaInvalida] y quien llama
     * borra el fichero y lo reintenta en el siguiente tick. Un manifiesto que
     * no cuadra con los bytes no se escribe nunca.
     */
    fun escribir(
        salida: SumideroBytes,
        publica: ClavePublica,
        manifiesto: Manifiesto,
        abrir: (String) -> FuenteBytes,
    ) {
        val saltMascara = CryptoPrimitives.randomBytes(SALT_BYTES)
        val efimera = CryptoPrimitives.generateX25519()
        val ssX = CryptoPrimitives.x25519Agree(efimera.jcaPrivate, publica.x25519)
        val kem = MlKem.encapsulate(publica.mlKem)
        val clave = claveDeFichero(ssX, kem.sharedSecret, saltMascara)
        ssX.fill(0)
        kem.sharedSecret.fill(0)

        val cab = EscritorBytes(CABECERA_ENMASCARADA)
        cab.put(VERSION)
        cab.putInt(publica.kdf.memoriaKib)
        cab.putInt(publica.kdf.iteraciones)
        cab.put(publica.kdf.paralelismo.toByte())
        cab.put(publica.saltKdf)
        cab.put(efimera.publicKey)
        cab.put(kem.ciphertext)
        salida.write(saltMascara)
        salida.write(enmascarar(cab.array(), saltMascara))

        try {
            val registros = Registros.Escritor(salida, clave, INFO_REGISTROS)
            registros.registro(encodeManifiesto(manifiesto))
            for (f in manifiesto.ficheros) {
                val hash = abrir(f.nombre).use { entrada ->
                    try {
                        registros.fichero(f.nombre, f.tamano, entrada)
                    } catch (e: Registros.RegistroInvalido) {
                        throw CopiaInvalida(e.message ?: "fichero incompleto", e)
                    }
                }
                if (!hash.contentEquals(f.sha256)) {
                    throw CopiaInvalida("«${f.nombre}» cambió mientras se copiaba: el hash no cuadra con el manifiesto")
                }
            }
            salida.flush()
        } finally {
            clave.fill(0)
        }
    }

    // ---------------- Lectura ----------------

    /**
     * Abre una copia: lee la cabecera, pide la mitad privada a [claveDe]
     * (que paga el Argon2id, o devuelve una ya derivada), decapsula y
     * descifra el manifiesto. Entre esto y [extraer] la pantalla enseña **que
     * hay dentro** y pide confirmacion antes de escribir nada.
     *
     * Un fichero que no es una copia se queda, casi siempre, en «parametros
     * fuera de rango» (la cabecera desenmascarada es ruido); el raro que pase
     * por rango acaba en [FraseIncorrecta] al no abrir el manifiesto, que es
     * lo que se le dice al usuario en los dos casos.
     */
    class Lector(private val entrada: FuenteBytes, claveDe: (saltKdf: ByteArray, kdf: ParametrosKdf) -> ClavePrivada) {

        constructor(entrada: FuenteBytes, frase: String) : this(entrada, { salt, kdf -> derivar(frase, salt, kdf) })

        private val clave: ByteArray
        private val registros: Registros.Lector
        val manifiesto: Manifiesto

        /** La mitad publica a la que se cifro esta copia (con su salt y sus parametros). */
        val publica: ClavePublica

        init {
            val cab = ByteArray(CABECERA_BYTES)
            if (entrada.leerHasta(cab, 0, CABECERA_BYTES) != CABECERA_BYTES) {
                throw CopiaInvalida("El fichero es demasiado corto para ser una copia")
            }
            val saltMascara = cab.copyOfRange(0, SALT_BYTES)
            val buf = LectorBytes(enmascarar(cab.copyOfRange(SALT_BYTES, CABECERA_BYTES), saltMascara))
            val version = buf.get()
            if (version != VERSION) throw CopiaInvalida("Esto no es una copia de PrivChat, o es de una versión que esta app no conoce")
            val kdf = ParametrosKdf(buf.int, buf.int, buf.get().toInt())
            if (!kdf.dentroDeTopes()) throw CopiaInvalida("Esto no es una copia de PrivChat, o está dañada")
            val saltKdf = ByteArray(SALT_BYTES).also { buf.get(it) }
            val efimeraPub = ByteArray(X25519_BYTES).also { buf.get(it) }
            val kemCt = ByteArray(MlKem.CIPHERTEXT_BYTES).also { buf.get(it) }

            val privada = claveDe(saltKdf, kdf)
            publica = privada.publica
            val ssX = CryptoPrimitives.x25519Agree(CryptoPrimitives.x25519PrivateFromRaw(privada.x25519Raw), efimeraPub)
            val ssKem = MlKem.decapsulateConSemilla(privada.mlKemSemilla, kemCt)
            clave = claveDeFichero(ssX, ssKem, saltMascara)
            ssX.fill(0)
            ssKem.fill(0)
            registros = Registros.Lector(entrada, clave, INFO_REGISTROS)

            val cuerpo = try {
                registros.registro(esManifiesto = true)
            } catch (e: Registros.ManifiestoNoAbre) {
                throw FraseIncorrecta()
            } catch (e: Registros.RegistroInvalido) {
                throw CopiaInvalida(e.message ?: "copia dañada", e)
            } ?: throw CopiaInvalida("El fichero no tiene manifiesto")
            manifiesto = decodeManifiesto(cuerpo)
        }

        /**
         * Entrega cada fichero a [destino] y comprueba, al cerrarlo, que su
         * SHA-256 es el del manifiesto; al final, que todos han llegado con
         * su tamaño. Si algo no cuadra lanza [CopiaInvalida] y quien llama
         * deshace antes de tocar nada de verdad.
         */
        fun extraer(destino: (String) -> SumideroBytes) {
            val hashes = manifiesto.ficheros.associate { it.nombre to it.sha256 }
            try {
                registros.extraer(manifiesto.ficheros.associate { it.nombre to it.tamano }, destino) { nombre, sha ->
                    if (!sha.contentEquals(hashes.getValue(nombre))) {
                        throw CopiaInvalida("«$nombre» está dañado: su hash no es el del manifiesto")
                    }
                }
            } catch (e: Registros.RegistroInvalido) {
                throw CopiaInvalida(e.message ?: "copia dañada", e)
            }
        }

        /** Recorre la copia entera sin guardar nada: «Probar la copia» (§8). */
        fun comprobar() = extraer { SumideroNulo() }

        fun olvidarClave() = clave.fill(0)
    }

    /** Un sumidero que tira lo que recibe: para comprobar hashes sin escribir. */
    private class SumideroNulo : SumideroBytes() {
        override fun write(b: Int) {}
        override fun write(b: ByteArray, off: Int, len: Int) {}
        override fun flush() {}
        override fun close() {}
    }

    /** 16 caracteres hexadecimales al azar, sin extension (§3.2). */
    fun nombreAlAzar(): String = CryptoPrimitives.randomBytes(8).aHex()

    /** Si un nombre de fichero tiene la forma de los que escribe [nombreAlAzar]. */
    fun pareceNombreDeCopia(nombre: String): Boolean =
        nombre.length == 16 && nombre.all { it in '0'..'9' || it in 'a'..'f' }
}
