package es.secureaudit.p2pmsg

/**
 * El registro del nucleo, con la forma de `android.util.Log` a proposito.
 *
 * El motor y el transporte escribian en logcat directamente, y eso era lo
 * unico que los ataba a Android (docs/diseno-bots.md §3). En vez de tocar
 * cada llamada, este objeto expone `i`/`w`/`e` con las mismas firmas y cada
 * fichero lo importa como `Log` (`import es.secureaudit.p2pmsg.Registro as
 * Log`): el codigo que registra no cambia ni una linea, y a donde va lo
 * decide quien monta el proceso — logcat en la app, stderr (journald) en el
 * demonio.
 *
 * Las reglas de la casa sobre QUE se registra no viven aqui sino en cada
 * llamada, y se heredan tal cual: peer_id truncados a 8, ninguna direccion
 * onion, nada por peticion de canal atendida (fallos 25 y 45 de
 * implementacion.md).
 */
object Registro {

    enum class Nivel { DEPURACION, INFO, AVISO, ERROR }

    /** A donde van las lineas. Lo fija la app o el demonio al arrancar. */
    interface Sumidero {
        fun escribir(nivel: Nivel, tag: String, mensaje: String, error: Throwable?)
    }

    /**
     * Por defecto, a stderr y solo avisos y errores: es lo que debe pasar si
     * nadie configura nada (tests, una herramienta de linea de ordenes). La
     * app instala `SumideroLogcat`, que en release filtra igual (avisos y
     * errores) y en debug deja pasar todo.
     */
    @kotlin.concurrent.Volatile
    var sumidero: Sumidero = SumideroConsola(Nivel.AVISO)

    fun d(tag: String, mensaje: String) = sumidero.escribir(Nivel.DEPURACION, tag, mensaje, null)
    fun i(tag: String, mensaje: String) = sumidero.escribir(Nivel.INFO, tag, mensaje, null)
    fun w(tag: String, mensaje: String) = sumidero.escribir(Nivel.AVISO, tag, mensaje, null)
    fun w(tag: String, mensaje: String, error: Throwable?) = sumidero.escribir(Nivel.AVISO, tag, mensaje, error)
    fun e(tag: String, mensaje: String) = sumidero.escribir(Nivel.ERROR, tag, mensaje, null)
    fun e(tag: String, mensaje: String, error: Throwable?) = sumidero.escribir(Nivel.ERROR, tag, mensaje, error)
}

/** Registro a stderr con un nivel minimo. Es lo que usa el demonio. */
class SumideroConsola(private val minimo: Registro.Nivel) : Registro.Sumidero {
    override fun escribir(nivel: Registro.Nivel, tag: String, mensaje: String, error: Throwable?) {
        if (nivel.ordinal < minimo.ordinal) return
        val letra = when (nivel) {
            Registro.Nivel.DEPURACION -> "D"
            Registro.Nivel.INFO -> "I"
            Registro.Nivel.AVISO -> "W"
            Registro.Nivel.ERROR -> "E"
        }
        val linea = StringBuilder().append(letra).append(' ').append(tag).append(": ").append(mensaje)
        if (error != null) {
            // Clase y mensaje, no la pila entera: la pila de una excepcion de
            // red puede llevar direcciones dentro, y journald no es sitio.
            linea.append(" (").append(error::class.simpleName ?: "Throwable")
            error.message?.let { linea.append(": ").append(it) }
            linea.append(')')
        }
        es.secureaudit.p2pmsg.comun.escribirEnConsolaDeErrores(linea.toString())
    }
}
