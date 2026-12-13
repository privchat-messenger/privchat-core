package es.secureaudit.privchat.copia

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.abrirEscritura
import es.secureaudit.p2pmsg.comun.borrarRecursivo
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.parentFile
import es.secureaudit.p2pmsg.storage.Copia
import es.secureaudit.p2pmsg.storage.Mudanza
import es.secureaudit.p2pmsg.storage.SecureDelete
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.privchat.chat.Restauracion

/**
 * La parte comun de **restaurar** una copia en un aparato limpio
 * (docs/diseno-copia-periodica.md §5.1): abrirla, extraerla a un temporal
 * comprobando tamaños y hashes, y dejar en la base la marca que hace que el
 * motor arranque en modo restaurado. Colocar los ficheros y volver a ponerles
 * la capa del aparato (Keystore, Llavero, frase) es de cada plataforma, como
 * en `MudanzaApp`.
 */
object Restaurador {

    const val IDENTIDAD = "identity.bin"
    const val PREKEYS = "prekeys.bin"
    const val MATERIAL = "db_key.material"
    const val HSID = "tor_hsid.bin"
    const val BASE = "privchat.db"
    const val CANALES = "canales/"
    const val ADJUNTOS = "attachments/"

    /**
     * El monedero de Monero entero (docs/diseno-monedero-monero.md §3.4):
     * `monedero.clave` (con la capa de contenido, que el material de la copia
     * reproduce en el destino), `monedero.keys` y la caché de wallet2. Quien
     * restaura no nota ningún cambio: mismo saldo, historial y subdirecciones.
     */
    const val MONEDERO = "monero/"

    /** Lo que sabe la pantalla de «que hay dentro» antes de escribir nada. */
    class Vista(val manifiesto: Copia.Manifiesto, val publica: Copia.ClavePublica)

    /** Abre la copia con la frase y devuelve el manifiesto, **sin escribir nada**. Paga un Argon2id. */
    fun mirar(entrada: FuenteBytes, frase: String): Vista {
        val lector = Copia.Lector(entrada, frase)
        lector.olvidarClave()
        return Vista(lector.manifiesto, lector.publica)
    }

    /**
     * Los primeros bytes dicen si es una mudanza (`PCMV`); si no, se prueba
     * como copia. La pantalla de bienvenida acepta las dos (§3.3).
     */
    fun esMudanza(primeros: ByteArray): Boolean = Mudanza.esFicheroDeMudanza(primeros)

    /**
     * Extrae todo a [temporal] (que se vacia antes), con los `/` de los nombres
     * convertidos en subdirectorios, comprobando cada hash y cada tamaño.
     * Devuelve el manifiesto. Si algo no cuadra lanza y el temporal queda
     * para que quien llama lo triture.
     */
    fun extraer(entrada: FuenteBytes, frase: String, temporal: Fichero): Copia.Manifiesto =
        extraer(Copia.Lector(entrada, frase), temporal)

    fun extraer(lector: Copia.Lector, temporal: Fichero): Copia.Manifiesto {
        temporal.borrarRecursivo()
        temporal.mkdirs()
        try {
            lector.extraer { nombre ->
                val destino = pieza(temporal, nombre)
                destino.parentFile?.mkdirs()
                destino.abrirEscritura()
            }
        } finally {
            lector.olvidarClave()
        }
        return lector.manifiesto
    }

    /** El fichero del temporal que corresponde a una entrada del manifiesto. */
    fun pieza(temporal: Fichero, nombre: String): Fichero {
        // Nada de «..» ni rutas absolutas: el manifiesto viene de un fichero
        // que alguien pudo tocar.
        val limpio = nombre.split('/').filter { it.isNotEmpty() && it != "." && it != ".." }.joinToString("/")
        require(limpio.isNotEmpty()) { "nombre vacio en el manifiesto" }
        return Fichero(temporal, limpio)
    }

    /**
     * Deja en la base recien colocada la marca de «vengo de una copia» con lo
     * que la tarjeta tendra que decir (§5.1.7). La lee el motor al arrancar
     * ([Restauracion]): pone las sesiones en cuarentena, revoca invitaciones,
     * rota prekeys, y en cuanto hay red rehace y toca.
     */
    fun marcarRestauracionPendiente(storage: SecureStorage, m: Copia.Manifiesto) {
        storage.setSetting(Restauracion.PENDIENTE, Restauracion.FASE_COLOCADA)
        storage.setSetting(Restauracion.FECHA, m.fechaSegundos.toString())
        storage.setSetting(Restauracion.GENERACION, m.generacion.toString())
        storage.setSetting(Restauracion.EXCLUIDOS, m.adjuntosExcluidos.toString())
        storage.setSetting(Restauracion.EXCLUIDOS_BYTES, m.bytesExcluidos.toString())
        storage.setSetting(Restauracion.PLATAFORMA_ORIGEN, m.plataforma)
        storage.borrarAjustes(Restauracion.VISTA)
        // Lo del aparato de origen no vale aqui (su carpeta, su indice).
        val ajustes = AjustesCopia(storage)
        ajustes.olvidarAparato()
        // La base de dentro de una copia guarda la generacion ANTERIOR a ella
        // (se anota despues de escribirla): se hereda la del manifiesto, o la
        // siguiente copia repetiria numero (visto en el emulador el 24-10).
        if (m.generacion > ajustes.generacion) ajustes.generacion = m.generacion
    }

    /** El temporal ha tenido dentro la identidad: no vale con borrarlo. */
    fun triturar(dir: Fichero) {
        dir.hijos()?.forEach { if (it.isFile()) SecureDelete.wipe(it) else triturar(it) }
        dir.delete()
    }
}
