package es.secureaudit.p2pmsg.monero

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.borrarRecursivo
import es.secureaudit.p2pmsg.comun.escribirAtomico
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.storage.ContentVault

/**
 * Dónde vive el monedero y con qué contraseña se abre
 * (docs/diseno-monedero-monero.md §3.1). En la carpeta [dir] (`files/monero/`
 * en Android, `monero/` del perfil en el escritorio):
 *
 * - `monedero.keys` y `monedero`: los ficheros de wallet2, cifrados por
 *   wallet2 con una contraseña aleatoria de 32 bytes.
 * - `monedero.clave`: esa contraseña, con la capa de la clave de contenido
 *   ([ContentVault]), como cualquier otro fichero sensible.
 *
 * Así el cambio de PIN no toca wallet2: `monedero.clave` va en los ficheros
 * críticos de `CambioDePin` y se recifra con el resto, todo o nada. La carpeta
 * **no** puede ir en sus directorios cifrados: los ficheros de wallet2 no
 * llevan la capa y `CambioDePin` se la pondría, y wallet2 ya no los abriría.
 *
 * La contraseña sale en hex (64 caracteres ASCII): si algún día hiciera falta
 * abrir el fichero con el monedero oficial de Monero, se puede teclear.
 *
 * [claveContenido] es la de `DatabaseKey.contentKey` (nunca null en la app).
 */
class AlmacenMonedero(val dir: Fichero, private val claveContenido: () -> ByteArray?) {

    val ficheroClave: Fichero get() = Fichero(dir, CLAVE)
    val rutaMonedero: String get() = Fichero(dir, MONEDERO).absolutePath

    /** Hay un monedero creado entero (con su clave y su fichero de claves). */
    fun existe(): Boolean = ficheroClave.exists() && Fichero(dir, "$MONEDERO.keys").exists()

    /** Los ficheros que lleva la copia y la mudanza (§3.4): el monedero entero. */
    fun ficheros(): List<Fichero> = FICHEROS.map { Fichero(dir, it) }.filter { it.exists() }

    private fun contrasena(): ByteArray = ContentVault.unwrap(claveContenido(), ficheroClave.leerBytes())

    /**
     * La contraseña nueva se escribe **antes** que el monedero: si se muere a
     * mitad, queda una clave sin `monedero.keys`, [existe] dice que no, y
     * crear otra vez la sustituye. Al revés quedaría un monedero sin su clave.
     */
    private fun contrasenaNueva(): ByteArray {
        dir.mkdirs()
        val crudo = CryptoPrimitives.randomBytes(32)
        val hex = crudo.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }.encodeToByteArray()
        crudo.fill(0)
        ficheroClave.escribirAtomico(ContentVault.wrap(claveContenido(), hex))
        return hex
    }

    private fun limpiarRestos() {
        // De un intento anterior que se murió a mitad: wallet2 no sobrescribe.
        for (n in listOf("$MONEDERO.keys", MONEDERO, "$MONEDERO.address.txt")) Fichero(dir, n).delete()
    }

    fun crear(motor: MotorMonero, red: Int, alturaInicio: Long, idioma: String, transporte: TransporteMonero): Monedero {
        check(!existe()) { "ya hay un monedero" }
        limpiarRestos()
        val c = contrasenaNueva()
        try {
            return motor.crear(rutaMonedero, c, red, alturaInicio, idioma, transporte)
        } finally {
            c.fill(0)
        }
    }

    fun restaurar(motor: MotorMonero, red: Int, semilla: ByteArray, alturaInicio: Long, transporte: TransporteMonero): Monedero {
        check(!existe()) { "ya hay un monedero" }
        limpiarRestos()
        val c = contrasenaNueva()
        try {
            return motor.restaurar(rutaMonedero, c, red, semilla, alturaInicio, transporte)
        } finally {
            c.fill(0)
        }
    }

    fun abrir(motor: MotorMonero, red: Int, transporte: TransporteMonero): Monedero {
        val c = contrasena()
        try {
            return motor.abrir(rutaMonedero, c, red, transporte)
        } finally {
            c.fill(0)
        }
    }

    /** Borra la carpeta entera. El pánico y el borrado de fábrica la trituran por su lado. */
    fun borrar(): Boolean = !dir.exists() || dir.borrarRecursivo()

    companion object {
        const val CARPETA = "monero"
        const val CLAVE = "monedero.clave"
        const val MONEDERO = "monedero"

        /** Lo que viaja en la copia y la mudanza (§3.4): los ficheros de wallet2 y su clave, nada más. */
        val FICHEROS = setOf(CLAVE, "$MONEDERO.keys", MONEDERO)
    }
}
