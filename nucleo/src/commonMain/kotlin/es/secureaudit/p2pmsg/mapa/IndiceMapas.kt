package es.secureaudit.p2pmsg.mapa

import es.secureaudit.p2pmsg.storage.Almacen
import es.secureaudit.p2pmsg.storage.Filas
import es.secureaudit.p2pmsg.storage.SecureStorage

/**
 * El índice de los mapas en `privchat.db` (docs/diseno-lugar-en-mapa.md
 * §7.3): qué fuentes hay y qué teselas tiene cada una, con el nombre de su
 * fichero cifrado. Las dos tablas están en el esquema de [SecureStorage]
 * (SQLCipher, como todo); los bytes, en el ContentVault.
 */
class IndiceMapas(private val storage: SecureStorage) {

    enum class Tipo(val clave: String) { IMPORTADO("importado"), EN_LINEA("en_linea") }

    data class Fuente(
        val id: Long,
        val tipo: Tipo,
        val nombre: String,
        val plantilla: String?,
        val atribucion: String?,
        val recuadro: Recuadro?,
        val centro: Triple<Double, Double, Int>?,
        val minzoom: Int,
        val maxzoom: Int,
        val teselas: Long,
        val bytes: Long,
        val creada: Double,
        val lista: Boolean,
    )

    data class FilaTesela(val fichero: String?, val bytes: Long, val ausenteHasta: Double?)

    private fun <T> base(f: (Almacen) -> T): T = storage.conAlmacen(f)

    private fun Filas.fuente(): Fuente {
        val oeste = if (esNulo(5)) null else real(5)
        val recuadro = oeste?.let { Recuadro(it, real(6), real(7), real(8)) }
        val centro = if (esNulo(9) || esNulo(10)) null else Triple(real(9), real(10), entero(11))
        return Fuente(
            id = largo(0),
            tipo = if (texto(1) == Tipo.EN_LINEA.clave) Tipo.EN_LINEA else Tipo.IMPORTADO,
            nombre = texto(2) ?: "",
            plantilla = texto(3),
            atribucion = texto(4),
            recuadro = recuadro,
            centro = centro,
            minzoom = entero(12),
            maxzoom = entero(13),
            teselas = largo(14),
            bytes = largo(15),
            creada = real(16),
            lista = texto(17) == "lista",
        )
    }

    private val columnas = "id, tipo, nombre, plantilla, atribucion, oeste, sur, este, norte, centro_lat, centro_lon, centro_z, " +
        "minzoom, maxzoom, teselas, bytes, creada, estado"

    fun fuentes(): List<Fuente> = base { db ->
        db.consultar("SELECT $columnas FROM mapa_fuente ORDER BY creada DESC, id DESC").use { c ->
            val l = mutableListOf<Fuente>()
            while (c.siguiente()) l.add(c.fuente())
            l
        }
    }

    fun fuente(id: Long): Fuente? = base { db ->
        db.consultar("SELECT $columnas FROM mapa_fuente WHERE id = ?", arrayOf(id)).use { c -> if (c.siguiente()) c.fuente() else null }
    }

    fun crearFuente(
        tipo: Tipo,
        nombre: String,
        plantilla: String?,
        atribucion: String?,
        recuadro: Recuadro?,
        centro: Triple<Double, Double, Int>?,
        minzoom: Int,
        maxzoom: Int,
        ahora: Double,
        lista: Boolean,
    ): Long = base { db ->
        db.ejecutar(
            "INSERT INTO mapa_fuente (tipo, nombre, plantilla, atribucion, oeste, sur, este, norte, centro_lat, centro_lon, centro_z, " +
                "minzoom, maxzoom, creada, estado) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf(
                tipo.clave, nombre, plantilla, atribucion,
                recuadro?.oeste, recuadro?.sur, recuadro?.este, recuadro?.norte,
                centro?.first, centro?.second, centro?.third,
                minzoom, maxzoom, ahora, if (lista) "lista" else "importando",
            ),
        )
        db.consultar("SELECT last_insert_rowid()").use { c -> c.siguiente(); c.largo(0) }
    }

    fun terminarFuente(id: Long, teselas: Long, bytes: Long, recuadro: Recuadro?, minzoom: Int, maxzoom: Int) = base { db ->
        db.ejecutar(
            "UPDATE mapa_fuente SET teselas = ?, bytes = ?, oeste = COALESCE(oeste, ?), sur = COALESCE(sur, ?), este = COALESCE(este, ?), " +
                "norte = COALESCE(norte, ?), minzoom = ?, maxzoom = ?, estado = 'lista' WHERE id = ?",
            arrayOf(teselas, bytes, recuadro?.oeste, recuadro?.sur, recuadro?.este, recuadro?.norte, minzoom, maxzoom, id),
        )
    }

    /** Las filas de la fuente y la fuente. Los ficheros los borra quien llama. */
    fun borrarFuente(id: Long) = base { db ->
        db.ejecutar("DELETE FROM mapa_tesela WHERE fuente = ?", arrayOf(id))
        db.ejecutar("DELETE FROM mapa_fuente WHERE id = ?", arrayOf(id))
    }

    fun tesela(fuente: Long, t: Tesela): FilaTesela? = base { db ->
        db.consultar(
            "SELECT fichero, bytes, ausente_hasta FROM mapa_tesela WHERE fuente = ? AND z = ? AND x = ? AND y = ?",
            arrayOf(fuente, t.z, t.x, t.y),
        ).use { c -> if (c.siguiente()) FilaTesela(c.texto(0), c.largo(1), if (c.esNulo(2)) null else c.real(2)) else null }
    }

    fun guardarTesela(fuente: Long, t: Tesela, fichero: String, bytes: Long, ahora: Double) = base { db ->
        db.ejecutar(
            "INSERT INTO mapa_tesela (fuente, z, x, y, fichero, bytes, obtenida, usada, ausente_hasta) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL) " +
                "ON CONFLICT(fuente, z, x, y) DO UPDATE SET fichero = excluded.fichero, bytes = excluded.bytes, " +
                "obtenida = excluded.obtenida, usada = excluded.usada, ausente_hasta = NULL",
            arrayOf(fuente, t.z, t.x, t.y, fichero, bytes, ahora, ahora),
        )
    }

    /** «Este servidor no tiene esa tesela» (un 404) hasta [hasta], para no volver a pedirla (§7.2). */
    fun guardarAusente(fuente: Long, t: Tesela, hasta: Double, ahora: Double) = base { db ->
        db.ejecutar(
            "INSERT INTO mapa_tesela (fuente, z, x, y, fichero, bytes, obtenida, usada, ausente_hasta) VALUES (?, ?, ?, ?, NULL, 0, ?, ?, ?) " +
                "ON CONFLICT(fuente, z, x, y) DO UPDATE SET fichero = NULL, bytes = 0, usada = excluded.usada, ausente_hasta = excluded.ausente_hasta",
            arrayOf(fuente, t.z, t.x, t.y, ahora, ahora, hasta),
        )
    }

    fun tocar(fuente: Long, t: Tesela, ahora: Double) = base { db ->
        db.ejecutar("UPDATE mapa_tesela SET usada = ? WHERE fuente = ? AND z = ? AND x = ? AND y = ?", arrayOf(ahora, fuente, t.z, t.x, t.y))
    }

    fun borrarTesela(fuente: Long, t: Tesela) = base { db ->
        db.ejecutar("DELETE FROM mapa_tesela WHERE fuente = ? AND z = ? AND x = ? AND y = ?", arrayOf(fuente, t.z, t.x, t.y))
    }

    /** Teselas con fichero y sus bytes. */
    fun totales(fuente: Long): Pair<Long, Long> = base { db ->
        db.consultar("SELECT count(*), COALESCE(sum(bytes), 0) FROM mapa_tesela WHERE fuente = ? AND fichero IS NOT NULL", arrayOf(fuente))
            .use { c -> c.siguiente(); c.largo(0) to c.largo(1) }
    }

    /** Las [cuantas] menos usadas de la fuente, con su fichero: para podar. */
    fun menosUsadas(fuente: Long, cuantas: Int): List<Triple<Tesela, String, Long>> = base { db ->
        db.consultar(
            "SELECT z, x, y, fichero, bytes FROM mapa_tesela WHERE fuente = ? AND fichero IS NOT NULL ORDER BY usada ASC LIMIT CAST(? AS INTEGER)",
            arrayOf(fuente, cuantas),
        ).use { c ->
            val l = mutableListOf<Triple<Tesela, String, Long>>()
            while (c.siguiente()) {
                val t = runCatching { Tesela(c.entero(0), c.entero(1), c.entero(2)) }.getOrNull() ?: continue
                l.add(Triple(t, c.texto(3) ?: continue, c.largo(4)))
            }
            l
        }
    }

    /** Las filas «no hay tesela» que ya caducaron, y las de una fuente entera. */
    fun borrarAusentesCaducadas(ahora: Double) = base { db ->
        db.ejecutar("DELETE FROM mapa_tesela WHERE fichero IS NULL AND (ausente_hasta IS NULL OR ausente_hasta < CAST(? AS REAL))", arrayOf(ahora))
    }

    /** Cuántas filas quedan en las dos tablas (las pruebas del borrado, §12). */
    fun filas(): Pair<Long, Long> = base { db ->
        val f = db.consultar("SELECT count(*) FROM mapa_fuente").use { c -> c.siguiente(); c.largo(0) }
        val t = db.consultar("SELECT count(*) FROM mapa_tesela").use { c -> c.siguiente(); c.largo(0) }
        f to t
    }
}
