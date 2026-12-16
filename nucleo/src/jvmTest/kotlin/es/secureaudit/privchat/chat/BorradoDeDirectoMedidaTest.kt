package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.storage.SecureDelete
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.SecureRandom

/**
 * Una MEDIDA, a petición (O290, P1; 29-11-2026): cuánto tarda en sobrescribirse lo guardado de un directo, con ficheros
 * del tamaño real en el disco de esta máquina. No es una prueba: sin `PRIVCHAT_MEDIR_BORRADO=<carpeta>` no corre.
 *
 * Un directo con vídeo guarda un fichero por segmento de diez segundos, de hasta 256 KiB; cuatro horas —el máximo—
 * son 1440 ficheros y hasta 377 MB. Con solo voz, un fichero de 16 KiB cada seis segundos: 2400 y 38 MB.
 * Deja `medida.txt` en la carpeta.
 */
class BorradoDeDirectoMedidaTest {

    private fun llenar(dir: File, ficheros: Int, bytes: Int) {
        dir.mkdirs()
        val azar = SecureRandom()
        val b = ByteArray(bytes)
        for (n in 0 until ficheros) {
            azar.nextBytes(b)
            File(dir, "$n.seg").writeBytes(b)
        }
    }

    private fun ms(bloque: () -> Unit): Long {
        val t = System.nanoTime()
        bloque()
        return (System.nanoTime() - t) / 1_000_000
    }

    @Test
    fun cuantoTardaEnSobrescribirseUnDirectoGuardado() {
        val carpeta = System.getenv("PRIVCHAT_MEDIR_BORRADO")
        assumeTrue("medida a petición: PRIVCHAT_MEDIR_BORRADO=<carpeta>", !carpeta.isNullOrBlank())
        val raiz = File(carpeta!!).also { it.mkdirs() }
        val salida = StringBuilder()
        fun di(linea: String) {
            println(linea)
            salida.append(linea).append('\n')
        }
        di("Sobrescribir lo guardado de un directo: ${System.getProperty("os.name")}, Java ${System.getProperty("java.version")}, en $raiz")
        val casos = listOf(
            Triple("vídeo, 4 h (el máximo)", 1440, 262_144),
            Triple("vídeo, 1 h", 360, 262_144),
            Triple("vídeo, 10 min", 60, 262_144),
            Triple("solo voz, 4 h (el máximo)", 2400, 16_384),
        )
        for ((nombre, ficheros, bytes) in casos) {
            val mb = ficheros.toLong() * bytes / 1_000_000.0
            for (vuelta in 1..2) {
                val a = File(raiz, "sin-sobrescribir")
                llenar(a, ficheros, bytes)
                val sin = ms { a.deleteRecursively() }
                val b = File(raiz, "sobrescrito")
                llenar(b, ficheros, bytes)
                val con = ms { SecureDelete.wipeDirectory(Fichero(b.absolutePath)) }
                check(!b.exists()) { "no se ha borrado" }
                di("%-28s %5d ficheros %7.1f MB  vuelta %d:  borrar sin sobrescribir %6d ms   sobrescribir y borrar %7d ms  (%.1f MB/s)".format(
                    nombre, ficheros, mb, vuelta, sin, con, mb / (con / 1000.0).coerceAtLeast(0.001)))
            }
        }
        File(raiz, "medida.txt").writeText(salida.toString())
    }
}
