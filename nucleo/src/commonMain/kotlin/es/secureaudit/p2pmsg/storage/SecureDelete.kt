package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.AccesoAleatorio
import es.secureaudit.p2pmsg.comun.sincronizar
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.path
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.parentFile

/**
 * Borrado de ficheros que sobrescribe antes de desenlazar.
 *
 * `Fichero.delete()` solo quita la entrada del directorio: el contenido sigue en
 * los bloques hasta que algo los reutilice. Para casi todo lo que esta app deja
 * en disco da igual, porque es ciphertext; importa donde hay texto claro, que
 * hoy es un sitio: la copia de un adjunto que se le pasa a otra app para que la
 * abra (ver `Attachments`).
 *
 * **Esto no garantiza borrado físico.** Entre el sistema de ficheros y el chip
 * hay una capa de traducción que reparte las escrituras por celdas distintas
 * para repartir el desgaste, así que la copia vieja puede sobrevivir fuera del
 * alcance del sistema operativo. Lo que sí cierra es la recuperación por el
 * camino fácil: la que ve el propio sistema de ficheros.
 */
object SecureDelete {

    /** En trozos para no cargar en memoria un fichero de varios MB solo para borrarlo. */
    private const val CHUNK = 64 * 1024

    /**
     * Sustituye el contenido de [file] por bytes aleatorios, del mismo tamaño,
     * y lo fuerza a disco. No borra el fichero: [wipe] hace las dos cosas.
     *
     * Aleatorio y no ceros porque un fichero de ceros del tamaño exacto de un
     * adjunto sigue contando algo —que hubo un adjunto de ese tamaño— y no
     * cuesta más.
     */
    fun overwrite(file: Fichero) {
        if (!file.isFile()) return
        AccesoAleatorio(file, "rws").use { raf ->
            val buffer = ByteArray(CHUNK)
            var remaining = raf.length()
            raf.seek(0)
            while (remaining > 0) {
                val chunk = minOf(remaining, CHUNK.toLong()).toInt()
                CryptoPrimitives.randomBytes(chunk).copyInto(buffer)
                raf.write(buffer, 0, chunk)
                remaining -= chunk
            }
            // Sin esto la sobrescritura puede quedarse en el cache de página y
            // no llegar nunca al disco antes de que el fichero se desenlace.
            raf.sincronizar()
        }
    }

    /**
     * Sobrescribe y borra. Si la sobrescritura falla —fichero en uso, disco
     * lleno—, se borra igualmente: quedarse con el fichero entero sería peor.
     */
    fun wipe(file: Fichero) {
        try {
            overwrite(file)
        } catch (e: Exception) {
            // Mejor desenlazado sin sobrescribir que no borrado.
        }
        file.delete()
    }

    /** Aplica [wipe] a todos los ficheros de [directory] y borra el directorio. */
    fun wipeDirectory(directory: Fichero) {
        directory.hijos()?.forEach { child ->
            if (child.isDirectory()) wipeDirectory(child) else wipe(child)
        }
        directory.delete()
    }
}
