package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.comun.ArrayJson
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.ObjetoJson
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.leerBytes

/**
 * Saneado de `guards.json` antes de cada arranque de arti (fallo 80).
 *
 * ## Por que existe
 *
 * arti (`tor-guardmgr`, `record_indeterminate_result`) marca un guardian como
 * **deshabilitado para siempre** cuando, con quince observaciones o mas, mas
 * del 70 % de sus circuitos murieron «por causas indeterminadas»: despues del
 * primer salto y sin poder culpar a nadie. Es una defensa contra un guardian
 * que mate circuitos a proposito. En un movil eso pasa solo: la Wi-Fi que
 * duerme con la pantalla apagada, Doze, un cambio de red; cada circuito que
 * muere a medias cuenta contra el guardian que lo llevaba.
 *
 * Y la marca es definitiva de verdad: `disabled` se escribe en `guards.json`,
 * `is_expired()` nunca caduca a un deshabilitado, y los deshabilitados siguen
 * ocupando sitio en la muestra (`max_sample_size = 60`), asi que llega un dia
 * en que la muestra esta llena de muertos, no se admite ninguno nuevo y arti
 * **no abre ni una conexion** mientras sigue diciendo que esta arrancado,
 * porque el consenso lo tenia en cache. Medido en un RMX3370 el 26-09-2026:
 * cero sockets hacia ningun repetidor durante horas, «en linea» en pantalla, y
 * cada envio con `Unable to download hidden service descriptor`. Reiniciar
 * arti no lo arregla; borrar `guards.json` si. Upstream: arti #2534 y #2224,
 * con el arreglo (!3971, enfriamiento en vez de baneo) sin fusionar.
 *
 * ## Que hace
 *
 * Quita la marca `disabled` de cada guardian y deja todo lo demas tal cual.
 * No borra el fichero ni cambia la muestra: los mismos guardianes de siempre,
 * que es lo que protege el anonimato (rotar guardianes multiplica las
 * ocasiones de topar con uno hostil). El historial de circuitos no se
 * persiste, asi que el guardian rehabilitado empieza de cero y necesita otras
 * quince observaciones malas para volver a caer: es el enfriamiento que arti
 * aun no tiene, hecho desde fuera.
 *
 * Solo se puede tocar el fichero cuando no hay ningun arti vivo, porque uno
 * en marcha lo reescribe con lo que tiene en memoria. Por eso vive en
 * [TorTransport.intentarArrancar], justo antes de `nativeStart`.
 */
internal object Guardianes {

    /** Las tres muestras que arti guarda: directa, con filtro y de puentes. */
    private val MUESTRAS = listOf("default", "restricted", "bridges")

    /** Lo que sale de [rehabilitar]: el JSON nuevo y cuantos guardianes cambiaron. */
    class Resultado(val texto: String, val rehabilitados: Int)

    /**
     * Devuelve el `guards.json` sin ninguna marca `disabled`, o `null` si no
     * habia nada que cambiar o el texto no se entiende (en ese caso se deja el
     * fichero como esta: arti sabra que hacer con el).
     *
     * Se reconstruye el arbol en vez de mutarlo en sitio a proposito: en iOS
     * `getObjeto` devuelve una copia, no una referencia, y un `put` sobre la
     * copia se perderia.
     */
    fun rehabilitar(texto: String): Resultado? {
        val raiz = try {
            ObjetoJson(texto)
        } catch (e: Exception) {
            return null
        }
        var rehabilitados = 0
        for (nombre in MUESTRAS) {
            if (!raiz.has(nombre) || raiz.isNull(nombre)) continue
            val muestra = try {
                raiz.getObjeto(nombre)
            } catch (e: Exception) {
                continue
            }
            if (!muestra.has("guards") || muestra.isNull("guards")) continue
            val guardianes = try {
                muestra.getArray("guards")
            } catch (e: Exception) {
                continue
            }
            val nuevos = ArrayJson()
            for (i in 0 until guardianes.length()) {
                val guardian = guardianes.getObjeto(i)
                if (guardian.has("disabled") && !guardian.isNull("disabled")) {
                    guardian.put("disabled", null)
                    rehabilitados++
                }
                nuevos.put(guardian)
            }
            muestra.put("guards", nuevos)
            raiz.put(nombre, muestra)
        }
        if (rehabilitados == 0) return null
        return Resultado(raiz.toString(), rehabilitados)
    }

    /**
     * Sanea el fichero en disco y devuelve cuantos guardianes se rehabilitaron
     * (0 si no habia ninguno deshabilitado, no existia o no se pudo leer).
     *
     * Se escribe a un fichero de al lado y se renombra encima: si el proceso
     * muere a mitad, arti se encuentra o el fichero viejo entero o el nuevo
     * entero, nunca uno a medias.
     */
    fun sanearFichero(fichero: Fichero): Int {
        if (!fichero.isFile()) return 0
        val texto = try {
            fichero.leerBytes().decodeToString()
        } catch (e: Exception) {
            return 0
        }
        val resultado = rehabilitar(texto) ?: return 0
        val temporal = Fichero(fichero.getAbsolutePath() + ".tmp")
        try {
            temporal.escribirBytes(resultado.texto.encodeToByteArray())
            if (!temporal.renameTo(fichero)) {
                // Algun sistema no renombra encima de un fichero que existe.
                fichero.delete()
                if (!temporal.renameTo(fichero)) {
                    temporal.delete()
                    return 0
                }
            }
        } catch (e: Exception) {
            temporal.delete()
            return 0
        }
        return resultado.rehabilitados
    }
}
