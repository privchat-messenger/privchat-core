package es.secureaudit.p2pmsg.transport

import es.secureaudit.lyrebird.DireccionDe
import es.secureaudit.lyrebird.IniciarSocks
import es.secureaudit.lyrebird.PararSocks
import es.secureaudit.p2pmsg.Registro
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.cstr
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.toKString
import platform.posix.free

private const val TAG = "PuentesIos"

/**
 * Los transportes conectables en el iPhone.
 *
 * Es **el mismo lyrebird** del Tor Project que usan Android y los escritorios
 * (mismo repositorio, mismo commit), pero compilado como biblioteca: iOS no
 * deja lanzar procesos hijos, asi que en vez de ser un programa aparte corre
 * dentro de la app y abre su SOCKS en `127.0.0.1`. arti lo usa como transporte
 * **no gestionado**: se le pasa `socks:<direccion>` en vez de una ruta.
 *
 * Aqui no hay ni una linea de obfs4: lo que viaja por el cable lo genera la
 * implementacion de referencia. Ver `docs/diseno-puentes-apple.md`.
 */
@OptIn(ExperimentalForeignApi::class)
object PuentesIos {
    /** Lo que ya esta escuchando, para no arrancar dos veces. */
    private var direccion: String = ""

    /**
     * Arranca lyrebird si hace falta y devuelve lo que hay que pasarle a arti
     * (`socks:127.0.0.1:<puerto>`), o vacio si no levanto.
     *
     * @param estado carpeta escribible propia (lyrebird guarda ahi su estado).
     */
    fun arrancar(estado: String, transportes: String = "obfs4"): String {
        if (direccion.isNotEmpty()) return direccion
        val salida = memScoped {
            val p = IniciarSocks(transportes.cstr.ptr, estado.cstr.ptr)
            val s = p?.toKString().orEmpty()
            if (p != null) free(p)
            s
        }
        if (salida.isEmpty()) {
            Registro.w(TAG, "lyrebird no levanto: esta version se queda sin transportes")
            return ""
        }
        direccion = "socks:$salida"
        // El puerto no se registra: es local y cambia, pero decir cual estaria
        // de mas. Basta con saber que hay transporte.
        Registro.i(TAG, "transportes conectables en marcha")
        return direccion
    }

    /** La direccion de un transporte concreto, sin arrancar nada. */
    fun direccionDe(transporte: String): String = memScoped {
        val p = DireccionDe(transporte.cstr.ptr)
        val s = p?.toKString().orEmpty()
        if (p != null) free(p)
        s
    }

    /** Deja de aceptar conexiones nuevas (al parar Tor). */
    fun parar() {
        if (direccion.isEmpty()) return
        PararSocks()
        direccion = ""
    }
}
