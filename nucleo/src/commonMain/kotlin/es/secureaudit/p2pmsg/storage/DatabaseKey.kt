package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.escribirAtomico
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.igualesTiempoConstante
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.path
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.parentFile

/** El almacén está protegido con PIN y hace falta introducirlo para abrirlo. */
class PinRequiredException : Exception("Hace falta el PIN para abrir el almacén local")

/** El PIN introducido no deriva la clave con la que se cifró la base. */
class WrongPinException : Exception("PIN incorrecto")

/**
 * Passphrase de la base SQLCipher.
 *
 * Dos modos, y la diferencia entre ellos es el modelo de amenaza:
 *
 * - **Sin PIN**: la clave es aleatoria y vive sellada con la clave maestra del
 *   Android Keystore. Protege contra quien copie el fichero de la base, pero
 *   no contra quien tenga el dispositivo desbloqueado en la mano.
 * - **Con PIN**: la clave sale de combinar `Argon2id(PIN, salt)` con un
 *   secreto que sigue sellado en el Keystore. Hacen falta las dos mitades: sin
 *   el dispositivo no se puede atacar el PIN por fuerza bruta offline (el
 *   secreto del Keystore no es exportable), y sin el PIN no basta con tener el
 *   dispositivo.
 *
 * Argon2id y no PBKDF2 porque es el que resiste el hardware dedicado: el coste
 * en memoria es lo que hace cara una GPU o un ASIC, que es exactamente el
 * ataque contra un PIN corto (§9.1 del documento de diseño).
 *
 * Formato del blob (sellado con [KeystoreVault]):
 *   "PCDK"(4) | version(1) | modo(1) | secreto_dispositivo(32) | salt(16) |
 *   memoria_KiB(4) | iteraciones(4) | paralelismo(4)
 *   [ v2: | tiene_panico(1) | panic_salt(16) | panic_verifier(32) ]
 *
 * El bloque de pánico es la versión 2 y solo aparece si se ha configurado un
 * PIN de pánico. Va **dentro del blob sellado por el Keystore**, no en unas
 * SharedPreferences en claro: un análisis forense del disco no puede ni
 * siquiera saber que existe un segundo PIN sin la clave del Keystore, que no
 * es exportable. Y su verificador lleva su propio salt, independiente del PIN
 * real, para que cambiar el PIN normal no lo invalide.
 *
 * ## La versión 3, y qué significa exactamente
 *
 * Hasta la 2.3, **sin PIN la passphrase de la base ERA el secreto de
 * dispositivo** en hexadecimal, sin pasar por HKDF. Y de ese mismo secreto
 * salen, también por HKDF, la clave de contenido y la de la dirección onion:
 * quien consiguiera la passphrase —un volcado de memoria, un depurador, un
 * volcado de proceso— tenía las tres. Era el hallazgo **B-6** de la auditoría
 * externa de 2026-09, y pesa más de lo que su gravedad decía porque el modo
 * sin PIN es el de por defecto en la app y el **único** del demonio.
 *
 * Desde la 2.4 (`docs/diseno-clave-base-derivada.md`):
 *
 * ```
 * sin PIN:  passphrase = hex( HKDF(secreto, salt = vacio, info = "privchat-db-key-nopin-v1") )
 * con PIN:  passphrase = hex( HKDF(Argon2id(PIN,salt) || secreto, salt, "privchat-db-key-v1") )   sin cambios
 * ```
 *
 * El **salt vacío** no es un descuido, y es la misma razón que en
 * [claveDireccion]: [Material.salt] se regenera cada vez que se pone o se
 * cambia el PIN, así que usarlo aquí haría que quitar el PIN dejase la base
 * ilegible. El secreto ya son 32 bytes de `SecureRandom`.
 *
 * El byte de versión **3 significa una sola cosa: las bases de este
 * dispositivo ya están cifradas con la passphrase derivada**. Por eso no se
 * escribe al actualizar, sino cuando el recifrado ha terminado
 * ([commitDerivada]), y por eso [passphraseCruda] existe: es lo que la base
 * todavía puede tener mientras la migración no se ha hecho.
 *
 * Una versión anterior **no** lee un material v3: el `require` de [read] lo
 * rechaza con un mensaje claro. Es deliberado — colar la derivación en un bit
 * del modo haría que una 2.3 abriese el material, calculase la passphrase
 * cruda contra una base ya recifrada y fallase después, en otro sitio y sin
 * decir por qué.
 */
class DatabaseKey(
    /** Donde viven `db_key.bin` y su temporal: `filesDir` en la app, el directorio de datos en el demonio. */
    private val dir: Fichero,
    /** Quien sella el material: el Keystore en la app, la passphrase en el demonio (docs/diseno-bots.md §5.2). */
    private val sellado: Sellado,
) {

    private val FILE_NAME = "db_key.bin"
    private val KEY_ALIAS = "privchat_db_master_v1"
    private val SECRET_SIZE = 32
    private val SALT_SIZE = 16

    private val MAGIC = "PCDK".encodeToByteArray()

    /** La que se escribe hoy: «la passphrase sin PIN de este material está derivada». */
    private val VERSION: Byte = 3

    /** La anterior, con el bloque de pánico ya dentro. Se lee, no se escribe. */
    private val VERSION_PANICO: Byte = 2
    private val MODE_KEYSTORE_ONLY: Byte = 0
    private val MODE_PIN: Byte = 1

    /**
     * Parámetros de Argon2id. 64 MiB es bastante por encima del mínimo que
     * recomienda OWASP (19 MiB) y sigue tardando bien por debajo de un segundo
     * en un móvil normal: el usuario lo paga una vez al desbloquear, y un
     * atacante lo paga en cada intento de su diccionario.
     */
    private val MEMORY_KIB = 64 * 1024
    private val ITERATIONS = 3
    private val PARALLELISM = 2

    private val HKDF_INFO = "privchat-db-key-v1"

    /** La del modo sin PIN desde la 2.4 (B-6). Dominio propio: una clave, un uso. */
    private val HKDF_INFO_NOPIN = "privchat-db-key-nopin-v1"
    private val CONTENT_INFO = "privchat-content-key-v1"
    private val ONION_INFO = "privchat-onion-key-v1"
    private val AVISOS_INFO = "privchat-aviso-hora-v1"

    private data class Material(
        /**
         * La del blob leído. 1 y 2 significan «la passphrase sin PIN es el
         * secreto crudo»; 3, «ya está derivada» (ver el KDoc de la clase).
         */
        val version: Byte,
        val mode: Byte,
        val deviceSecret: ByteArray,
        val salt: ByteArray,
        val memoryKib: Int,
        val iterations: Int,
        val parallelism: Int,
        /** Salt del verificador del PIN de pánico; null si no hay. */
        val panicSalt: ByteArray? = null,
        /** `argon2id(panicPin, panicSalt)`; null si no hay PIN de pánico. */
        val panicVerifier: ByteArray? = null,
    )

    fun pinEnabled(): Boolean {
        val file = file
        if (!file.exists()) return false
        return read(file).mode == MODE_PIN
    }

    /**
     * La passphrase con la que la base **todavía puede estar cifrada**: el
     * secreto de dispositivo en crudo, como hasta la 2.3. `null` cuando no hay
     * nada que migrar — porque hay PIN (la fórmula no cambió), porque el
     * material ya es v3, o porque no hay material todavía.
     *
     * Existe solo para la migración de B-6
     * (`docs/diseno-clave-base-derivada.md` §2.2) y para nada más: quien abre
     * una base usa siempre la de [derive], que es la derivada.
     */
    fun passphraseCruda(): CharArray? {
        val file = file
        if (!file.exists()) return null
        val material = read(file)
        if (material.mode == MODE_PIN || material.version >= VERSION) return null
        return aHex(material.deviceSecret).also { borrar(material.deviceSecret) }
    }

    /**
     * Da por terminada la migración: escribe el material como v3, que es lo
     * que significa «ninguna base de este dispositivo sigue con la cruda».
     *
     * Se llama **después** de recifrar todas las bases, nunca antes: si el
     * proceso muere entre medias, el material sigue diciendo v2 y la apertura
     * siguiente vuelve a intentarlo. Es idempotente.
     */
    fun commitDerivada() {
        val file = file
        if (!file.exists()) return
        val actual = read(file)
        if (actual.version >= VERSION) return
        write(file, actual.copy(version = VERSION))
    }

    /** Las dos claves que salen del mismo material: la de la base y la del contenido. */
    data class Keys(
        val databasePassphrase: CharArray,
        /**
         * **Nunca es null**, con o sin PIN. Lo fue, y el comentario que decia
         * que lo seguia siendo sobrevivio al cambio: contradecia a su propio
         * tipo y basto para que una revision posterior concluyera que los
         * adjuntos quedaban en claro sin PIN. No es cierto. Ver [contentKey].
         */
        val contentKey: ByteArray,
    ) {
        /**
         * Cero sobre las dos claves cuando dejan de usarse: al cerrar la
         * sesion, al cambiar de PIN (las viejas), al comparar un PIN (la
         * copia derivada). Lote de endurecimiento, punto 5 (idea de Molly
         * §3.6). No es una garantia —la JVM puede haber copiado el array al
         * compactar el monton— pero quita la copia que si esta a la vista de
         * un volcado, y no cuesta nada. Quien la llame no puede volver a
         * usar estas claves: la passphrase queda en espacios y la clave en
         * ceros, que no abren nada.
         */
        fun borrar() {
            databasePassphrase.fill(' ')
            contentKey.fill(0)
        }

        /** true si [borrar] ya paso por aqui (todo ceros): para las pruebas y para no usar una clave muerta. */
        fun borrada(): Boolean = contentKey.all { it == 0.toByte() } && databasePassphrase.all { it == ' ' }
    }

    /**
     * Claves locales. Crea el material la primera vez.
     *
     * @throws PinRequiredException si hay PIN configurado y no se ha pasado.
     */
    fun derive(pin: String? = null): Keys {
        val file = file
        val material = if (file.exists()) {
            read(file)
        } else {
            newMaterial(MODE_KEYSTORE_ONLY).also { write(file, it) }
        }

        if (material.mode == MODE_PIN && pin.isNullOrEmpty()) throw PinRequiredException()
        return keys(material, pin)
    }

    private fun keys(material: Material, pin: String?): Keys {
        val salida = Keys(
            databasePassphrase = passphrase(material, pin),
            contentKey = contentKey(material, pin),
        )
        // El secreto de dispositivo ya ha hecho su trabajo: de el han salido
        // las dos claves. Dejarlo en el monton mas tiempo del necesario es
        // justo lo que costo caro en B-6.
        borrar(material.deviceSecret)
        return salida
    }

    /**
     * Clave con la que se cifran los adjuntos y el material de identidad.
     *
     * **Nunca es null.** Antes lo era sin PIN, con el argumento de que el
     * Keystore ya protegia esos ficheros: cierto para la identidad y las
     * prekeys, que van selladas con `KeystoreVault`, pero **falso para los
     * adjuntos**, que solo pasan por esta capa. El resultado era que, por
     * defecto y sin que nada lo dijera, los adjuntos quedaban en claro en
     * disco mientras la base y la identidad si estaban cifradas.
     *
     * Sin PIN la clave sale del secreto de dispositivo, que a su vez vive
     * sellado en el Keystore: la misma proteccion que ya tiene la passphrase
     * de la base en ese modo. Con PIN se le antepone el Argon2id, y entonces
     * hacen falta las dos mitades.
     */
    private fun contentKey(material: Material, pin: String?): ByteArray {
        val conPin = material.mode == MODE_PIN
        val ikm = if (conPin) {
            argon2id(
                pin ?: throw PinRequiredException(),
                material.salt,
                material.memoryKib,
                material.iterations,
                material.parallelism,
            ) + material.deviceSecret
        } else {
            material.deviceSecret
        }
        return CryptoPrimitives.hkdf(
            ikm = ikm,
            salt = material.salt,
            info = CONTENT_INFO.encodeToByteArray(),
            length = 32,
            // Solo si es una copia nuestra: con PIN el ikm es un array nuevo;
            // sin PIN ES el secreto del material, y lo borra [keys] al final.
        ).also { if (conPin) borrar(ikm) }
    }

    /**
     * Deriva la passphrase que corresponde a activar el PIN. No toca nada
     * todavía: quien llama tiene que recifrar las bases con ella y solo
     * después confirmar con [commitPin].
     */
    fun prepareWithPin(pin: String): Pair<Keys, ByteArray> {
        require(pin.isNotEmpty()) { "El PIN no puede estar vacío" }
        val current = read(file)
        val salt = CryptoPrimitives.randomBytes(SALT_SIZE)
        val material = current.copy(
            mode = MODE_PIN,
            salt = salt,
            memoryKib = MEMORY_KIB,
            iterations = ITERATIONS,
            parallelism = PARALLELISM,
        )
        return keys(material, pin) to salt
    }

    /** Confirma el cambio a modo PIN, una vez recifradas las bases. */
    fun commitPin(salt: ByteArray) {
        val file = file
        val current = read(file)
        write(
            file,
            current.copy(
                // v3 porque quien llama acaba de recifrar las bases con la
                // passphrase del PIN: ninguna sigue con la cruda, y si mañana
                // se quita el PIN, la de sin PIN será ya la derivada.
                version = VERSION,
                mode = MODE_PIN,
                salt = salt,
                memoryKib = MEMORY_KIB,
                iterations = ITERATIONS,
                parallelism = PARALLELISM,
            ),
        )
    }

    /** Claves sin PIN, para el camino inverso. Ver [commitNoPin]. */
    /**
     * La passphrase que saldria de [pin] con el material guardado ahora mismo.
     *
     * Sirve para comprobar si un PIN es el correcto sin tocar nada: quien
     * llama la compara con la que ya esta usando. Pasa por el Argon2id
     * completo —medio segundo— que es justo lo que impide probar a ciegas.
     */
    fun derivePassphrase(pin: String): CharArray? {
        val material = read(file)
        if (material.mode != MODE_PIN) return null
        return passphrase(material, pin)
    }

    // ---------------- PIN de pánico ----------------

    /** true si hay un PIN de pánico configurado. */
    fun hasPanicPin(): Boolean {
        val m = read(file)
        return m.panicSalt != null && m.panicVerifier != null
    }

    /**
     * Fija (o cambia) el PIN de pánico: el que, tecleado en el desbloqueo,
     * dispara el borrado total. Se guarda solo su verificador Argon2id con un
     * salt propio, dentro del material sellado por el Keystore. Bloquea medio
     * segundo (Argon2id): llamar desde IO.
     */
    fun setPanicPin(panicPin: String) {
        require(panicPin.isNotEmpty()) { "El PIN de pánico no puede estar vacío" }
        val file = file
        val current = read(file)
        val panicSalt = CryptoPrimitives.randomBytes(SALT_SIZE)
        val verifier = argon2id(panicPin, panicSalt, MEMORY_KIB, ITERATIONS, PARALLELISM)
        write(file, current.copy(panicSalt = panicSalt, panicVerifier = verifier))
    }

    /** Quita el PIN de pánico. */
    fun clearPanicPin() {
        val file = file
        write(file, read(file).copy(panicSalt = null, panicVerifier = null))
    }

    /**
     * true si [pin] es el PIN de pánico. Comparación en tiempo constante.
     * Bloquea medio segundo (Argon2id): llamar desde IO. Devuelve false si no
     * hay PIN de pánico configurado.
     */
    fun isPanicPin(pin: String): Boolean {
        if (pin.isEmpty()) return false
        val m = read(file)
        val salt = m.panicSalt ?: return false
        val verifier = m.panicVerifier ?: return false
        val candidato = argon2id(pin, salt, m.memoryKib, m.iterations, m.parallelism)
        return igualesTiempoConstante(candidato, verifier)
    }

    fun prepareWithoutPin(): Keys {
        val current = read(file)
        return keys(current.copy(mode = MODE_KEYSTORE_ONLY), null)
    }

    fun commitNoPin() {
        val file = file
        // Igual que [commitPin]: quien llama ha recifrado ya con la passphrase
        // sin PIN, que desde la 2.4 es la derivada. De ahí el v3.
        write(file, read(file).copy(version = VERSION, mode = MODE_KEYSTORE_ONLY))
    }

    /**
     * La passphrase que **toca usar**: con PIN, la de siempre; sin PIN, la
     * derivada de la 2.4 (B-6), tenga el material la versión que tenga. Lo que
     * la base pueda tener todavía es harina de otro costal: [passphraseCruda].
     */
    private fun passphrase(material: Material, pin: String?): CharArray {
        val key = if (material.mode == MODE_PIN) {
            val stretched = argon2id(
                pin ?: throw PinRequiredException(),
                material.salt,
                material.memoryKib,
                material.iterations,
                material.parallelism,
            )
            val ikm = stretched + material.deviceSecret
            CryptoPrimitives.hkdf(
                ikm = ikm,
                salt = material.salt,
                info = HKDF_INFO.encodeToByteArray(),
                length = 32,
            ).also { borrar(stretched); borrar(ikm) }
        } else {
            // Sin PIN la clave se DERIVA del secreto (auditoria 2026-09, B-6).
            // Antes era el secreto tal cual, y como de el salen tambien la
            // clave de contenido y la de la direccion onion, la passphrase
            // —que viaja hasta SQLCipher y hasta el driver— era la raiz de las
            // otras dos. Salt vacio a proposito: [Material.salt] se regenera
            // al poner o cambiar el PIN, y con el aqui, quitar el PIN dejaria
            // la base ilegible (el mismo fallo que ya se evito en
            // [claveDireccion]).
            CryptoPrimitives.hkdf(
                ikm = material.deviceSecret,
                salt = ByteArray(0),
                info = HKDF_INFO_NOPIN.encodeToByteArray(),
                length = 32,
            )
        }

        // SQLCipher espera una passphrase de texto: se usa la representación
        // hex de los 32 bytes (64 caracteres hex = 256 bits de entropía real).
        return aHex(key).also { borrar(key) }
    }

    /** Los 32 bytes como 64 caracteres hex, sin pasar por un `String` (que no se puede borrar). */
    private fun aHex(bytes: ByteArray): CharArray {
        val digitos = "0123456789abcdef"
        val salida = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            salida[i * 2] = digitos[v ushr 4]
            salida[i * 2 + 1] = digitos[v and 0x0F]
        }
        return salida
    }

    /**
     * Cero sobre lo que ya no hace falta. No es una garantía —la JVM puede
     * haber copiado el array al compactar el montón— pero quita la copia que
     * sí está a la vista de un volcado, y no cuesta nada.
     */
    private fun borrar(bytes: ByteArray) = bytes.fill(0)

    private fun argon2id(
        pin: String,
        salt: ByteArray,
        memoryKib: Int,
        iterations: Int,
        parallelism: Int,
    ): ByteArray {
        return CryptoPrimitives.argon2id(pin.toCharArray(), salt, memoryKib, iterations, parallelism, 32)
    }

    // ---------------- Persistencia del material ----------------

    private val file: Fichero get() = Fichero(dir, FILE_NAME)

    /**
     * La clave con la que se cifra **la direccion** del servicio onion, y
     * nada mas (docs/diseno-buzon-bloqueado.md §2.1).
     *
     * Sale del secreto de dispositivo **sin pasar por el PIN**, a proposito:
     * la direccion es publica por definicion —viaja en cada invitacion— y
     * tenerla detras del PIN no compraba confidencialidad, solo hacia que el
     * telefono dejase de ser alcanzable cada vez que Android mataba el
     * proceso. El secreto vive sellado en el Keystore, que no es exportable:
     * sin el dispositivo esto no se deriva.
     *
     * **El limite, y esta escrito tambien en la auditoria**: con esta clave
     * solo se cifra `tor_hsid.bin` —la SEMILLA de la identidad del servicio
     * onion, de la que sale la direccion— y el espejo de los puentes, que hace
     * falta para conectarse. Quien la tenga puede levantar el mismo .onion y
     * recibir en el desde otro sitio (diseno-buzon-bloqueado.md §3), no leer.
     * Mover a esta clave la identidad, las prekeys, la base o la clave de
     * contenido tira abajo el razonamiento entero de §3 del diseño.
     */
    fun claveDireccion(): ByteArray {
        val material = read(file)
        // Salt VACIO, y esto no es un descuido: [Material.salt] se regenera
        // cada vez que el usuario pone o cambia el PIN, asi que usarlo aqui
        // haria que la clave de la direccion cambiase con el PIN — y entonces
        // poner un PIN dejaria la semilla del onion ilegible, o sea al usuario
        // sin direccion y a sus contactos sin poder escribirle. Encontrado al
        // probarlo el 08-09-2026, antes de que saliera de aqui. El secreto de
        // dispositivo ya son 32 bytes aleatorios: no necesita salt.
        return CryptoPrimitives.hkdf(
            ikm = material.deviceSecret,
            salt = ByteArray(0),
            info = ONION_INFO.encodeToByteArray(),
            length = 32,
        )
    }

    /**
     * La clave del fichero de **horas** de la agenda
     * (docs/diseno-calendario-notas.md §3.3): los proximos instantes en que
     * hay que avisar, para que un aviso siga sonando con el almacen cerrado
     * por PIN. Tampoco depende del PIN, por el mismo motivo que la de la
     * direccion, y por eso **es otra clave**: aquella sostiene su
     * razonamiento en que solo cifra la direccion y los puentes.
     *
     * **El limite**: con esta clave se cifran instantes redondeados al minuto
     * y nada mas. Ni el texto de una cita, ni su identificador, ni cuantas
     * hay. Quien la tenga aprende a que horas se ha puesto un aviso el dueño
     * del telefono, no de que.
     */
    fun claveAvisos(): ByteArray {
        val material = read(file)
        return CryptoPrimitives.hkdf(
            ikm = material.deviceSecret,
            salt = ByteArray(0),
            info = AVISOS_INFO.encodeToByteArray(),
            length = 32,
        )
    }

    /**
     * El material tal cual, sin la capa del sellado, para una mudanza de
     * telefono (docs/diseno-mudanza-identidad.md §1).
     *
     * Lleva el secreto de dispositivo, y por eso el fichero de mudanza va
     * cifrado con la frase de paso. Lo que NO lleva es nada legible: la
     * clave de contenido sale de este secreto **combinado con el PIN**, asi
     * que quien tenga esto y la frase sigue sin poder abrir la identidad ni
     * la base. Esa es toda la tesis de §2 del diseño.
     */
    fun exportarMaterial(): ByteArray {
        val f = file
        require(f.exists()) { "No hay material de clave que exportar" }
        return sellado.abrir(KEY_ALIAS, f.leerBytes())
    }

    /** Lo contrario: sella el material con el sellado de ESTE dispositivo.
     * Se niega a pisar uno existente — importar encima de una identidad viva
     * la dejaria ilegible para siempre. */
    fun importarMaterial(material: ByteArray) {
        val f = file
        require(!f.exists()) { "Ya hay material de clave en este dispositivo" }
        f.escribirBytes(sellado.sellar(KEY_ALIAS, material))
    }

    // Un dispositivo nuevo nace en v3: su base se crea ya con la derivada y
    // no hay nada que migrar.
    private fun newMaterial(mode: Byte) = Material(
        version = VERSION,
        mode = mode,
        deviceSecret = CryptoPrimitives.randomBytes(SECRET_SIZE),
        salt = CryptoPrimitives.randomBytes(SALT_SIZE),
        memoryKib = MEMORY_KIB,
        iterations = ITERATIONS,
        parallelism = PARALLELISM,
    )

    private fun read(file: Fichero): Material {
        val raw = sellado.abrir(KEY_ALIAS, file.leerBytes())

        // Formato anterior: 32 bytes pelados. Se adopta como el secreto de
        // dispositivo para que la clave derivada no cambie y la base existente
        // siga abriéndose. Nace como v2 (cruda) a proposito: la base que hay
        // ahi fuera se cifro con el secreto tal cual, y es la migracion de
        // B-6 la que la recifra.
        if (raw.size == SECRET_SIZE) {
            val migrated = Material(
                version = VERSION_PANICO,
                mode = MODE_KEYSTORE_ONLY,
                deviceSecret = raw,
                salt = CryptoPrimitives.randomBytes(SALT_SIZE),
                memoryKib = MEMORY_KIB,
                iterations = ITERATIONS,
                parallelism = PARALLELISM,
            )
            write(file, migrated)
            return migrated
        }

        val buf = LectorBytes(raw)
        val magic = ByteArray(MAGIC.size).also { buf.get(it) }
        require(magic.contentEquals(MAGIC)) { "Cabecera desconocida en $FILE_NAME" }
        val version = buf.get()
        // v1, v2 y v3 se leen: la 2 añadió el bloque de pánico al final y la 3
        // solo dice que la passphrase sin PIN ya está derivada. Rechazar la 1
        // dejaría sin abrir la identidad de todo dispositivo ya instalado.
        //
        // Al revés NO: una versión anterior de la app rechaza un v3 aquí
        // mismo, y eso es lo que se quiere (KDoc de la clase). Es el caso de
        // un fichero de mudanza hecho con la 2.4 y llevado a un teléfono con
        // la 2.3, y por eso la pantalla de importar lo dice con sus palabras.
        require(version == 1.toByte() || version == VERSION_PANICO || version == VERSION) {
            "Versión de material de clave no soportada: $version"
        }
        val mode = buf.get()
        val deviceSecret = ByteArray(SECRET_SIZE).also { buf.get(it) }
        val salt = ByteArray(SALT_SIZE).also { buf.get(it) }
        val memoryKib = buf.int
        val iterations = buf.int
        val parallelism = buf.int

        var panicSalt: ByteArray? = null
        var panicVerifier: ByteArray? = null
        // El bloque de pánico existe desde la v2 y solo si el flag lo dice.
        if (version >= VERSION_PANICO && buf.hasRemaining() && buf.get() == 1.toByte()) {
            panicSalt = ByteArray(SALT_SIZE).also { buf.get(it) }
            panicVerifier = ByteArray(SECRET_SIZE).also { buf.get(it) }
        }
        return Material(version, mode, deviceSecret, salt, memoryKib, iterations, parallelism, panicSalt, panicVerifier)
    }

    private fun write(file: Fichero, material: Material) {
        val tienePanico = material.panicSalt != null && material.panicVerifier != null
        val extra = if (tienePanico) 1 + SALT_SIZE + SECRET_SIZE else 1
        val buf = EscritorBytes(MAGIC.size + 1 + 1 + SECRET_SIZE + SALT_SIZE + 4 * 3 + extra)
        buf.put(MAGIC)
        // La versión la manda el material, NO la constante: mientras la
        // migración de B-6 no ha terminado, el material sigue diciendo v2
        // aunque se escriba por otra cosa (poner un PIN de pánico, por
        // ejemplo). Solo [commitDerivada] lo sube a 3.
        buf.put(material.version)
        buf.put(material.mode)
        buf.put(material.deviceSecret)
        buf.put(material.salt)
        buf.putInt(material.memoryKib)
        buf.putInt(material.iterations)
        buf.putInt(material.parallelism)
        if (tienePanico) {
            buf.put(1)
            buf.put(material.panicSalt)
            buf.put(material.panicVerifier)
        } else {
            buf.put(0)
        }

        val sealed = sellado.sellar(KEY_ALIAS, buf.array())
        // tmp + fsync + rename, y SIN camino de respaldo (fallo 124, revision
        // §2.1): si el renombrado fallaba se escribia encima sin fsync, y un
        // corte ahi dejaba el material truncado: la identidad entera.
        file.escribirAtomico(sealed)
    }

    // ---------------- El diario de un cambio de PIN (fallo 124) ----------------
    //
    // Poner o quitar el PIN cambia la sal (al poner) y el modo del material, y
    // de ellos salen la passphrase de la base y la clave de contenido. Hasta la
    // 2.23.1 la sal candidata vivia solo en memoria hasta `commitPin`: todo
    // corte entre el `rekey` y el commit dejaba la base con una clave que
    // nadie podia volver a derivar. El diario guarda LOS DOS juegos (el
    // vigente y el candidato) sellados con la misma clave maestra, para que
    // la recuperacion del arranque pueda derivar los dos lados y dejar cada
    // fichero en el del material confirmado (docs/diagnostico-fluidez-calculadora.md §7).

    private val DIARIO = "pin_cambio.bin"
    private val MAGIC_DIARIO = "PCCJ".encodeToByteArray()
    private val VERSION_DIARIO: Byte = 1

    /** Un cambio de PIN apuntado en el diario: los dos juegos de material. */
    class CambioPendiente internal constructor(
        /** true = poner el PIN; false = quitarlo. */
        val aPin: Boolean,
        internal val modoViejo: Byte,
        internal val saltViejo: ByteArray,
        internal val modoNuevo: Byte,
        internal val saltNuevo: ByteArray,
        val instanteMs: Long,
    )

    /** El cambio de PIN apuntado (empezado y no terminado), o null. */
    fun cambioEnCurso(): CambioPendiente? {
        val f = Fichero(dir, DIARIO)
        if (!f.exists()) return null
        val raw = sellado.abrir(KEY_ALIAS, f.leerBytes())
        val buf = LectorBytes(raw)
        val magic = ByteArray(MAGIC_DIARIO.size).also { buf.get(it) }
        require(magic.contentEquals(MAGIC_DIARIO)) { "Cabecera desconocida en $DIARIO" }
        require(buf.get() == VERSION_DIARIO) { "Version de diario no soportada" }
        val aPin = buf.get() == 1.toByte()
        val modoViejo = buf.get()
        val saltViejo = ByteArray(SALT_SIZE).also { buf.get(it) }
        val modoNuevo = buf.get()
        val saltNuevo = ByteArray(SALT_SIZE).also { buf.get(it) }
        val instante = buf.long
        return CambioPendiente(aPin, modoViejo, saltViejo, modoNuevo, saltNuevo, instante)
    }

    /**
     * Apunta un cambio de PIN y devuelve las claves del lado NUEVO. No toca
     * el material vigente: eso lo hace [conmutarCambio], que es el unico
     * punto de no retorno.
     *
     * @throws IllegalStateException si ya hay uno apuntado: la recuperacion
     *   del arranque tiene que haberlo cerrado antes.
     */
    fun empezarCambio(aPin: Boolean, pin: String?, ahoraMs: Long): Pair<CambioPendiente, Keys> {
        check(cambioEnCurso() == null) { "Ya hay un cambio de PIN apuntado en el diario" }
        val actual = read(file)
        if (aPin) require(!pin.isNullOrEmpty()) { "El PIN no puede estar vacio" }
        val saltNuevo = if (aPin) CryptoPrimitives.randomBytes(SALT_SIZE) else actual.salt.copyOf()
        val cambio = CambioPendiente(
            aPin = aPin,
            modoViejo = actual.mode,
            saltViejo = actual.salt.copyOf(),
            modoNuevo = if (aPin) MODE_PIN else MODE_KEYSTORE_ONLY,
            saltNuevo = saltNuevo,
            instanteMs = ahoraMs,
        )
        val buf = EscritorBytes(MAGIC_DIARIO.size + 1 + 1 + 1 + SALT_SIZE + 1 + SALT_SIZE + 8)
        buf.put(MAGIC_DIARIO).put(VERSION_DIARIO).put(if (aPin) 1 else 0)
        buf.put(cambio.modoViejo).put(cambio.saltViejo).put(cambio.modoNuevo).put(cambio.saltNuevo).putLong(ahoraMs)
        Fichero(dir, DIARIO).escribirAtomico(sellado.sellar(KEY_ALIAS, buf.array()))
        borrar(actual.deviceSecret)
        return cambio to clavesNuevas(cambio, pin)!!
    }

    /** Las claves del lado VIEJO de [cambio]; null si ese lado tiene PIN y no se ha pasado. */
    fun clavesViejas(cambio: CambioPendiente, pin: String?): Keys? = clavesDeLado(cambio.modoViejo, cambio.saltViejo, pin)

    /** Las claves del lado NUEVO de [cambio]; null si ese lado tiene PIN y no se ha pasado. */
    fun clavesNuevas(cambio: CambioPendiente, pin: String?): Keys? = clavesDeLado(cambio.modoNuevo, cambio.saltNuevo, pin)

    /** true si el lado viejo de [cambio] necesita el PIN para derivarse. */
    fun ladoViejoConPin(cambio: CambioPendiente): Boolean = cambio.modoViejo == MODE_PIN

    private fun clavesDeLado(modo: Byte, salt: ByteArray, pin: String?): Keys? {
        if (modo == MODE_PIN && pin.isNullOrEmpty()) return null
        val actual = read(file)
        return keys(
            actual.copy(mode = modo, salt = salt.copyOf(), memoryKib = MEMORY_KIB, iterations = ITERATIONS, parallelism = PARALLELISM),
            pin,
        )
    }

    /** true si el material vigente ya es el lado nuevo de [cambio] (se conmuto). */
    fun conmutado(cambio: CambioPendiente): Boolean {
        val actual = read(file)
        val r = actual.mode == cambio.modoNuevo && actual.salt.contentEquals(cambio.saltNuevo)
        borrar(actual.deviceSecret)
        return r
    }

    /**
     * **El conmutador**: escribe el material con el modo y la sal del lado
     * nuevo (un solo renombrado atomico). Antes de esto, el disco se lee con
     * las claves viejas; despues, con las nuevas. Al quitar el PIN se retira
     * tambien el bloque de panico, que sin PIN normal no tendria donde
     * teclearse.
     */
    fun conmutarCambio(cambio: CambioPendiente) {
        val actual = read(file)
        val conmutado = actual.copy(
            version = VERSION,
            mode = cambio.modoNuevo,
            salt = cambio.saltNuevo.copyOf(),
            memoryKib = MEMORY_KIB,
            iterations = ITERATIONS,
            parallelism = PARALLELISM,
            panicSalt = if (cambio.aPin) actual.panicSalt else null,
            panicVerifier = if (cambio.aPin) actual.panicVerifier else null,
        )
        write(file, conmutado)
    }

    /** Borra el diario: el cambio esta terminado (o deshecho) del todo. */
    fun terminarCambio() {
        val f = Fichero(dir, DIARIO)
        if (f.exists()) f.delete()
    }
}
