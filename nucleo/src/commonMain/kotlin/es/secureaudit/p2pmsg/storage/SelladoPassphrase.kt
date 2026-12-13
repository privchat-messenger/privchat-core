package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.path
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.parentFile

/**
 * El [Sellado] de una maquina sin TEE: una frase larga pasada por Argon2id.
 *
 * En Android el sellado lo hace el Keystore, una clave que no sale del TEE:
 * quien copia el disco no puede abrir nada. **Ni un servidor ni un PC tienen
 * eso**, y fingirlo seria peor que decirlo (docs/diseno-bots.md §5.2). Aqui
 * toda la defensa contra quien copie el disco es la entropia de la frase, y
 * por eso quien crea el sello la genera larga o exige que la del usuario lo
 * sea: con Argon2id de 128 MiB/t=4 (402 ms medidos), un PIN de cuatro cifras
 * cae en medio minuto y uno de seis en menos de una hora, mientras que una
 * frase de veinte caracteres no se alcanza.
 *
 * Lo usan **el bot y el escritorio**, que tienen exactamente el mismo
 * problema; vive en `:nucleo` por eso. Los parametros de Argon2id son
 * argumento y no constante: el bot deja el valor por defecto (256 MiB) y el
 * escritorio pide 128 MiB / t=4 / p=2, que es lo que documenta
 * docs/diseno-multiplataforma.md §4.4.
 *
 * `sello.bin` guarda el salt, los parametros de Argon2id y un verificador
 * (un AEAD sobre 32 bytes fijos) que distingue «passphrase incorrecta» de
 * «fichero corrupto» sin tocar nada mas. La clave derivada sella cada blob
 * con el alias en el AAD: `identity.bin` no se puede trasplantar a
 * `prekeys.bin`. Con eso `DatabaseKey`, `IdentityStore` y `PrekeyStore`
 * funcionan sin cambios: el formato de todo lo demas es el de la app.
 *
 *   sello.bin := "PCSP"(4) | version(1) | salt(16) | memoria_KiB(4) |
 *                iteraciones(4) | paralelismo(4) | verificador(60)
 */
class SelladoPassphrase private constructor(
    private val clave: ByteArray,
    val memoriaKib: Int,
) : Sellado {

    class PassphraseIncorrecta : Exception("La frase no es la que sello estos datos")
    class SelloAusente : Exception("No hay sello.bin: esto no esta inicializado")

    override fun sellar(alias: String, claro: ByteArray): ByteArray =
        CryptoPrimitives.aeadEncrypt(clave, aad(alias), claro)

    override fun abrir(alias: String, sellado: ByteArray): ByteArray = try {
        CryptoPrimitives.aeadDecrypt(clave, aad(alias), sellado)
    } catch (e: Exception) {
        throw VaultUnavailableException("El blob '$alias' no se abre con esta passphrase", e)
    }

    /** Hay una sola clave maestra: existe para cualquier alias en cuanto hay sello. */
    override fun existe(alias: String): Boolean = true

    /**
     * No hay clave por alias que destruir: la unica es la derivada de la
     * passphrase, y se destruye con [destruirTodo] (el `destruir` del CLI),
     * que tritura `sello.bin`. A partir de ese instante todo lo sellado es
     * ruido, igual que en Android al borrar la clave del Keystore.
     */
    override fun destruir(alias: String) = Unit

    companion object {
        const val FICHERO = "sello.bin"
        private val MAGIA = "PCSP".encodeToByteArray()
        private const val VERSION: Byte = 1
        private const val SALT = 16
        private val VERIFICADOR_CLARO = "privchat-bot-sello-ok-v1........".encodeToByteArray()

        /**
         * Parametros de Argon2id. La app usa 64 MiB / t=3 / p=2 (~0,5 s en un
         * movil). En un servidor con RAM sobra y la passphrase es toda la
         * defensa, asi que el valor por defecto sube a 256 MiB (~0,7 s en un
         * escritorio); una placa pequena puede pedir menos en `init`.
         */
        const val MEMORIA_KIB_SERVIDOR = 256 * 1024
        const val MEMORIA_KIB_MINIMA = 32 * 1024
        const val ITERACIONES = 3
        const val PARALELISMO = 2

        /**
         * Lo que pide el escritorio (docs/diseno-multiplataforma.md, decision 3):
         * un PC tiene memoria de sobra y su perfil se copia con mas facilidad
         * que el `/data` de un telefono. Medido: 402 ms frente a 188.
         */
        const val MEMORIA_KIB_ESCRITORIO = 128 * 1024
        const val ITERACIONES_ESCRITORIO = 4

        /**
         * Longitud minima de una frase que ponga una persona.
         *
         * **La comprueba [crear]**, no quien llama. Estaba solo en el CLI del
         * bot, y al pasar la clase a `:nucleo` eso habria dejado al escritorio
         * libre de sellarse con «1234» sin que nada se lo impidiera: el
         * control tiene que viajar con lo que protege.
         */
        const val MINIMO_CARACTERES = 20

        fun existe(dir: Fichero): Boolean = Fichero(dir, FICHERO).exists()

        /** Crea el sello. Falla si ya existe: un bot no se re-inicializa por accidente. */
        fun crear(
            dir: Fichero,
            passphrase: CharArray,
            memoriaKib: Int = MEMORIA_KIB_SERVIDOR,
            iteraciones: Int = ITERACIONES,
            paralelismo: Int = PARALELISMO,
            minimoCaracteres: Int = MINIMO_CARACTERES,
        ): SelladoPassphrase {
            val fichero = Fichero(dir, FICHERO)
            require(!fichero.exists()) { "Ya hay un sello en $dir" }
            require(passphrase.size >= minimoCaracteres) {
                "La frase tiene que tener al menos $minimoCaracteres caracteres"
            }
            require(memoriaKib >= MEMORIA_KIB_MINIMA) { "Argon2id necesita al menos ${MEMORIA_KIB_MINIMA / 1024} MiB" }
            dir.mkdirs()
            val salt = CryptoPrimitives.randomBytes(SALT)
            val clave = argon2id(passphrase, salt, memoriaKib, iteraciones, paralelismo)
            val verificador = CryptoPrimitives.aeadEncrypt(clave, aad("verificador"), VERIFICADOR_CLARO)
            val buf = EscritorBytes(MAGIA.size + 1 + SALT + 4 * 3 + verificador.size)
            buf.put(MAGIA).put(VERSION).put(salt).putInt(memoriaKib).putInt(iteraciones).putInt(paralelismo).put(verificador)
            // Escritura en dos pasos, como todo material de clave de la casa.
            val tmp = Fichero(dir, "$FICHERO.tmp")
            tmp.escribirBytes(buf.array())
            if (!tmp.renameTo(fichero)) {
                fichero.escribirBytes(buf.array())
                tmp.delete()
            }
            return SelladoPassphrase(clave, memoriaKib)
        }

        /** Abre el sello con la passphrase. Bloquea lo que tarde Argon2id. */
        fun abrir(dir: Fichero, passphrase: CharArray): SelladoPassphrase {
            val fichero = Fichero(dir, FICHERO)
            if (!fichero.exists()) throw SelloAusente()
            val buf = LectorBytes(fichero.leerBytes())
            val magia = ByteArray(MAGIA.size).also { buf.get(it) }
            require(magia.contentEquals(MAGIA)) { "sello.bin no es un sello de PrivChat" }
            require(buf.get() == VERSION) { "Version de sello no soportada" }
            val salt = ByteArray(SALT).also { buf.get(it) }
            val memoriaKib = buf.int
            val iteraciones = buf.int
            val paralelismo = buf.int
            val verificador = ByteArray(buf.remaining()).also { buf.get(it) }
            val clave = argon2id(passphrase, salt, memoriaKib, iteraciones, paralelismo)
            val ok = try {
                CryptoPrimitives.aeadDecrypt(clave, aad("verificador"), verificador).contentEquals(VERIFICADOR_CLARO)
            } catch (e: Exception) {
                false
            }
            if (!ok) throw PassphraseIncorrecta()
            return SelladoPassphrase(clave, memoriaKib)
        }

        /** Tritura el sello: lo primero del borrado total, como la clave del Keystore (§4.13). */
        fun destruirTodo(dir: Fichero) {
            SecureDelete.wipe(Fichero(dir, FICHERO))
            SecureDelete.wipe(Fichero(dir, "$FICHERO.tmp"))
        }

        /**
         * **No se renombra aunque ya no sea solo del bot**: esta cadena entra
         * en el AEAD, y cambiarla dejaria ilegible el `sello.bin` de todos los
         * bots ya desplegados, con el sintoma «frase incorrecta». Lo mismo
         * vale para [VERIFICADOR_CLARO] y para la magia del fichero.
         */
        private fun aad(alias: String): ByteArray =
            "privchat-bot-sello-v1|$alias".encodeToByteArray()

        /** La misma receta que `DatabaseKey.argon2id` en el nucleo: version 1.3, salida de 32 bytes. */
        private fun argon2id(
            passphrase: CharArray,
            salt: ByteArray,
            memoriaKib: Int,
            iteraciones: Int = ITERACIONES,
            paralelismo: Int = PARALELISMO,
        ): ByteArray {
            return CryptoPrimitives.argon2id(passphrase, salt, memoriaKib, iteraciones, paralelismo, 32)
        }
    }
}
