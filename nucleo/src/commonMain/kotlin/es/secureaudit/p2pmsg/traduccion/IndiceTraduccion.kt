package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.storage.Almacen
import es.secureaudit.p2pmsg.storage.SecureStorage

/**
 * Las dos tablas de la traducción (docs/diseno-traduccion-chats.md §11.1):
 * `traduccion`, lo que este aparato ya tradujo, y `modelo`, qué paquetes de
 * idioma hay descargados. Están en el esquema de [SecureStorage] (SQLCipher);
 * los bytes de los modelos, en el ContentVault.
 *
 * Las traducciones se borran solas con su mensaje (disparadores del esquema).
 */
class IndiceTraduccion(private val storage: SecureStorage) {

    /** [avisos] es una máscara de [AVISO_CIFRAS] y [AVISO_NEGACION]. */
    data class Guardada(
        val mensaje: String,
        val tipo: String,
        val idioma: String,
        val origen: String,
        val texto: String,
        val avisos: Int,
        val motor: String,
    )

    data class Paquete(val paquete: String, val huella: String, val fichero: String, val listo: Boolean)

    private fun <T> base(f: (Almacen) -> T): T = storage.conAlmacen(f)

    fun guardar(t: Guardada) = base { db ->
        db.ejecutar(
            "INSERT INTO traduccion (mensaje, tipo, idioma, origen, texto, avisos, motor, creada) VALUES (?, ?, ?, ?, ?, ?, ?, ?) " +
                "ON CONFLICT(mensaje, tipo, idioma) DO UPDATE SET origen = excluded.origen, texto = excluded.texto, " +
                "avisos = excluded.avisos, motor = excluded.motor, creada = excluded.creada",
            arrayOf<Any>(t.mensaje, t.tipo, t.idioma, t.origen, t.texto, t.avisos, t.motor, ahoraMs() / 1000.0),
        )
    }

    fun leer(mensaje: String, tipo: String, idioma: String): Guardada? = base { db ->
        db.consultar(
            "SELECT mensaje, tipo, idioma, origen, texto, avisos, motor FROM traduccion WHERE mensaje = ? AND tipo = ? AND idioma = ?",
            arrayOf(mensaje, tipo, idioma),
        ).use { c -> if (c.siguiente()) Guardada(c.texto(0)!!, c.texto(1)!!, c.texto(2)!!, c.texto(3)!!, c.texto(4)!!, c.entero(5), c.texto(6)!!) else null }
    }

    /** Todas las de una conversación (o canal) en un idioma, para pintarla de una vez. */
    fun deConversacion(peerId: String, idioma: String): List<Guardada> = base { db ->
        db.consultar(
            "SELECT t.mensaje, t.tipo, t.idioma, t.origen, t.texto, t.avisos, t.motor FROM traduccion t " +
                "JOIN messages m ON m.id = t.mensaje WHERE m.peer_id = ? AND t.idioma = ?",
            arrayOf(peerId, idioma),
        ).use { c -> lista(c) }
    }

    /** Las de un canal ([prefijo] = `c:<canal>:`) o cualquier otra familia de claves. */
    fun conPrefijo(prefijo: String, idioma: String): List<Guardada> = base { db ->
        db.consultar(
            "SELECT mensaje, tipo, idioma, origen, texto, avisos, motor FROM traduccion " +
                "WHERE substr(mensaje, 1, ?) = ? AND idioma = ?",
            arrayOf<Any>(prefijo.length, prefijo, idioma),
        ).use { c -> lista(c) }
    }

    private fun lista(c: es.secureaudit.p2pmsg.storage.Filas): List<Guardada> {
        val sal = ArrayList<Guardada>()
        while (c.siguiente()) sal.add(Guardada(c.texto(0)!!, c.texto(1)!!, c.texto(2)!!, c.texto(3)!!, c.texto(4)!!, c.entero(5), c.texto(6)!!))
        return sal
    }

    fun borrar(mensaje: String) = base { db -> db.ejecutar("DELETE FROM traduccion WHERE mensaje = ?", arrayOf(mensaje)) }

    /** «Borrar todos los modelos» no borra lo ya traducido; esto sí, y lo usa cambiar «Leer en» si se pide. */
    fun borrarTodas() = base { db -> db.ejecutar("DELETE FROM traduccion") }

    fun cuantas(): Int = base { db -> db.consultar("SELECT COUNT(*) FROM traduccion").use { c -> if (c.siguiente()) c.entero(0) else 0 } }

    // ---- paquetes ----

    fun paquetes(): List<Paquete> = base { db ->
        db.consultar("SELECT paquete, huella, fichero, estado FROM modelo ORDER BY creado").use { c ->
            val sal = ArrayList<Paquete>()
            while (c.siguiente()) sal.add(Paquete(c.texto(0)!!, c.texto(1)!!, c.texto(2)!!, c.texto(3) == LISTO))
            sal
        }
    }

    fun paquete(id: String): Paquete? = paquetes().firstOrNull { it.paquete == id }

    fun ponerPaquete(id: String, huella: String, fichero: String, listo: Boolean) = base { db ->
        db.ejecutar(
            "INSERT INTO modelo (paquete, huella, fichero, estado, creado) VALUES (?, ?, ?, ?, ?) " +
                "ON CONFLICT(paquete) DO UPDATE SET huella = excluded.huella, fichero = excluded.fichero, estado = excluded.estado",
            arrayOf<Any>(id, huella, fichero, if (listo) LISTO else BAJANDO, ahoraMs() / 1000.0),
        )
    }

    fun quitarPaquete(id: String) = base { db -> db.ejecutar("DELETE FROM modelo WHERE paquete = ?", arrayOf(id)) }

    companion object {
        const val TIPO_TEXTO = "texto"
        const val TIPO_PIE = "pie"
        /**
         * La nota de voz de un mensaje. Con idioma [TRANSCRITO] la fila es la
         * **transcripción** (en el idioma que se habló, que va en `origen`);
         * con un idioma de verdad, la traducción de esa transcripción.
         */
        const val TIPO_VOZ = "voz"
        const val TRANSCRITO = "-"
        const val AVISO_CIFRAS = 1
        const val AVISO_NEGACION = 2
        private const val LISTO = "listo"
        private const val BAJANDO = "bajando"

        fun claveCanal(canalId: String, seq: Long) = "c:$canalId:$seq"
        fun prefijoCanal(canalId: String) = "c:$canalId:"
        fun claveEncuesta(id: String) = "e:$id"
    }
}
