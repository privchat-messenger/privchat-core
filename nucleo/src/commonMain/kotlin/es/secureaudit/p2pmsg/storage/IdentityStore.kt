package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.path
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.parentFile

/**
 * Persistencia de la identidad local.
 *
 * Regla de oro del diseno: la identidad se genera UNA sola vez, en el
 * primer arranque, y a partir de ahi se lee del disco. El peer_id es lo que
 * los contactos guardan para reconocernos, asi que regenerarlo equivale a
 * dejar de ser la misma persona para todo el mundo que ya nos tenia
 * agregado.
 *
 * El blob va cifrado con la clave maestra del Android Keystore
 * ([KeystoreVault]), de modo que ni siquiera con acceso al sistema de
 * ficheros (root, backup) se obtienen las claves privadas.
 *
 * Si el material existe pero no se puede abrir, esto NO genera una
 * identidad nueva por su cuenta: lanza [IdentityUnavailableException] y deja
 * que la capa de arriba decida, porque una regeneracion silenciosa es
 * exactamente el fallo que este componente existe para evitar.
 */
class IdentityStore(
    dir: Fichero,
    /** Quien sella el blob: el Keystore en la app, la passphrase en el demonio. */
    private val sellado: Sellado,
    private val fileName: String = "identity.bin",
    private val keyAlias: String = "privchat_identity_master_v1",
    /**
     * Clave de contenido cuando hay PIN. Sin ella la identidad se abriria sola
     * con el dispositivo, y quien lo tuviese podria suplantarte aunque no
     * pudiera leer ninguna conversacion.
     */
    private val contentKey: ByteArray? = null,
) {

    private val file = Fichero(dir, fileName)
    private val lock = Cerrojo()

    @kotlin.concurrent.Volatile
    private var cached: IdentityKeyPair? = null

    fun exists(): Boolean = file.exists()

    /**
     * true si lo que hay guardado es una identidad de 1.x. Se mira sin
     * cachear nada: es la pregunta que hace la app antes de decidir si enseña
     * la pantalla de migracion o arranca como siempre.
     */
    fun esDeVersionAnterior(): Boolean {
        if (!file.exists()) return false
        return try {
            readFromDisk()
            false
        } catch (e: IdentidadDeVersionAnterior) {
            true
        }
    }

    /** Borra el fichero de identidad. Solo lo llama la migracion a 2.0, tras la despedida. */
    fun borrar() {
        bloqueado(lock) {
            cached = null
            SecureDelete.wipe(file)
        }
    }

    /** Devuelve la identidad persistida, creandola solo si aun no hay ninguna. */
    fun loadOrCreate(): IdentityKeyPair {
        cached?.let { return it }
        bloqueado(lock) {
            cached?.let { return it }
            val identity = readFromDisk() ?: IdentityKeyPair.generate().also { write(it) }
            cached = identity
            return identity
        }
    }

    /** Devuelve la identidad persistida, o null si el dispositivo aun no tiene ninguna. */
    fun loadOrNull(): IdentityKeyPair? {
        cached?.let { return it }
        bloqueado(lock) {
            cached?.let { return it }
            return readFromDisk()?.also { cached = it }
        }
    }

    /**
     * Descarta la identidad actual y crea una nueva. Operacion destructiva:
     * todos los contactos existentes dejan de reconocer a este dispositivo y
     * las sesiones (ratchets) que dependian de la identidad anterior quedan
     * invalidas. Solo debe llamarse tras una confirmacion explicita del
     * usuario.
     */
    fun regenerate(): IdentityKeyPair {
        bloqueado(lock) {
            val fresh = IdentityKeyPair.generate()
            write(fresh)
            cached = fresh
            return fresh
        }
    }

    private fun readFromDisk(): IdentityKeyPair? {
        if (!file.exists()) return null
        val sealed = try {
            file.leerBytes()
        } catch (e: Exception) {
            throw IdentityUnavailableException("No se pudo leer ${file.name}", e)
        }
        return try {
            IdentityCodec.decode(sellado.abrir(keyAlias, ContentVault.unwrap(contentKey, sealed)))
        } catch (e: IdentidadDeVersionAnterior) {
            // No es corrupcion ni se regenera sola: el usuario tiene que ver
            // antes lo que va a pasar (docs/diseno-firmas-postcuanticas.md §7).
            throw e
        } catch (e: VaultUnavailableException) {
            throw IdentityUnavailableException(
                "Hay una identidad guardada pero la clave del Keystore ya no puede abrirla", e,
            )
        } catch (e: CorruptIdentityException) {
            throw IdentityUnavailableException("La identidad guardada esta corrupta", e)
        }
    }

    private fun write(identity: IdentityKeyPair) {
        val sealed = ContentVault.wrap(contentKey, sellado.sellar(keyAlias, IdentityCodec.encode(identity)))
        // Escritura en dos pasos: si el proceso muere a mitad, el fichero
        // definitivo sigue siendo el anterior (o no existe), nunca uno a medias.
        val tmp = Fichero(file.parentFile, "$fileName.tmp")
        tmp.escribirBytes(sealed)
        if (!tmp.renameTo(file)) {
            file.escribirBytes(sealed)
            tmp.delete()
        }
    }
}

class IdentityUnavailableException(message: String, cause: Throwable? = null) : Exception(message, cause)
