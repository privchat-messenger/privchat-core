package es.secureaudit.p2pmsg.storage

/**
 * Quien custodia la clave maestra con la que se sellan el material de clave
 * de la base (`db_key.bin`), la identidad y las prekeys.
 *
 * En Android es el Keystore (`KeystoreVault`, en la app): una clave AES que
 * nunca sale del TEE. En el demonio de bots es una passphrase pasada por
 * Argon2id (`SelladoPassphrase`), porque un servidor no tiene TEE y decirlo
 * es mejor que fingirlo (docs/diseno-bots.md §5.2).
 *
 * Lo que NO cambia entre los dos: el orden de las capas. En disco queda
 * siempre `ContentVault(Sellado(datos))` — la capa del PIN por fuera, esta
 * por dentro — por la razon de implementacion.md §4.6: cambiar el PIN
 * reescribe la capa exterior sin saber con que alias se sello la interior.
 */
interface Sellado {
    /** Cifra [claro] con la clave maestra [alias], creandola si no existe. */
    fun sellar(alias: String, claro: ByteArray): ByteArray

    /**
     * Descifra un blob producido por [sellar].
     *
     * @throws VaultUnavailableException si la clave maestra ya no existe o el
     *   blob no se autentica con ella (backup en otro dispositivo, fichero
     *   corrupto, passphrase que no es la que lo sello).
     */
    fun abrir(alias: String, sellado: ByteArray): ByteArray

    fun existe(alias: String): Boolean

    /** Destruye la clave maestra: todo lo sellado con ella queda ilegible. */
    fun destruir(alias: String)
}

class VaultUnavailableException(message: String, cause: Throwable? = null) : Exception(message, cause)
