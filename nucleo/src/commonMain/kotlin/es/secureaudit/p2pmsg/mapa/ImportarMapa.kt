package es.secureaudit.p2pmsg.mapa

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.storage.Almacen

/**
 * Leer un paquete de teselas para importarlo (docs/diseno-lugar-en-mapa.md
 * §7.1): un **MBTiles** (un SQLite: la tabla `tiles` con la fila TMS
 * invertida y la tabla `metadata`) o una **carpeta `z/x/y.png`**. Aquí solo
 * se lee y se valida; copiar al almacén cifrado lo hace [GestorMapas.importar].
 *
 * Todo lo que trae el paquete es ajeno y se trata como hostil: nombres y
 * atribución recortados y sin controles, zooms y coordenadas en rango, solo
 * PNG y JPEG, y cada tesela mirada antes de decodificarla.
 */
object ImportarMapa {

    /** Más que esto no es «una ciudad»: v1 lo rechaza (§7.1, tope de 4 GB). */
    const val TOPE_TESELAS = 2_000_000L

    enum class Motivo { NO_ES_MAPA, VECTORIAL, FORMATO, SIN_TESELAS, DEMASIADO_GRANDE, SIN_ESPACIO }

    class Invalido(val motivo: Motivo) : Exception(motivo.name)

    /** Una tesela del paquete, sin leer todavía. */
    class Entrada(val tesela: Tesela, val leer: () -> ByteArray?)

    /** Un paquete abierto y medido, listo para importar. */
    interface Origen {
        val nombre: String
        val atribucion: String?
        val recuadro: Recuadro?
        val centro: Triple<Double, Double, Int>?
        val minzoom: Int
        val maxzoom: Int

        /** Teselas y bytes, para el aviso previo (§7.1) y el espacio. */
        val recuento: Pair<Long, Long>

        fun entradas(): Sequence<Entrada>
    }

    /** Un texto ajeno para enseñarlo: una línea, sin controles, con tope. */
    fun limpio(s: String?, tope: Int): String? {
        if (s == null) return null
        val t = s.filter { !it.isISOControl() }.replace(Regex("\\s+"), " ").trim()
        if (t.isEmpty()) return null
        return if (t.length <= tope) t else t.take(tope).trimEnd() + "…"
    }

    // ---------------- MBTiles ----------------

    /**
     * Un MBTiles ya abierto **en claro y de solo lectura** ([db]: JDBC en el
     * PC, el SQLite del sistema en Android, `pc_db_abrir_plano` en el iPhone).
     * Lanza [Invalido] si no es un mapa que se pueda pintar.
     */
    fun mbtiles(db: Almacen, nombreFichero: String): Origen {
        val tipos = runCatching {
            db.consultar("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view')").use { c ->
                val l = HashMap<String, String>()
                while (c.siguiente()) {
                    val n = c.texto(0)?.lowercase() ?: continue
                    l[n] = c.texto(1).orEmpty()
                }
                l
            }
        }.getOrElse { throw Invalido(Motivo.NO_ES_MAPA) }
        val tablas = tipos.keys
        if ("tiles" !in tablas) throw Invalido(Motivo.NO_ES_MAPA)
        // Una tabla se recorre por rowid (lineal aunque no tenga índice); una
        // vista (MBTiles con `map` + `images`), por columnas.
        val porRowid = tipos["tiles"] == "table" && runCatching {
            db.consultar("SELECT rowid FROM tiles LIMIT 1").use { it.siguiente() }
        }.isSuccess
        val meta = HashMap<String, String>()
        if ("metadata" in tablas) {
            runCatching {
                db.consultar("SELECT name, value FROM metadata LIMIT 200").use { c ->
                    while (c.siguiente()) {
                        val k = c.texto(0)?.lowercase()?.take(64) ?: continue
                        val v = c.texto(1)?.take(2048) ?: continue
                        meta[k] = v
                    }
                }
            }
        }
        val formato = meta["format"]?.trim()?.lowercase()
        when (formato) {
            null, "", "png", "jpg", "jpeg" -> {}
            "pbf", "mvt" -> throw Invalido(Motivo.VECTORIAL)
            else -> throw Invalido(Motivo.FORMATO)
        }
        val recuento = runCatching {
            db.consultar("SELECT count(*), COALESCE(sum(length(tile_data)), 0) FROM tiles").use { c ->
                if (c.siguiente()) c.largo(0) to c.largo(1) else 0L to 0L
            }
        }.getOrElse { throw Invalido(Motivo.NO_ES_MAPA) }
        val recuadro = meta["bounds"]?.let { recuadroDe(it) }
        val centro = meta["center"]?.let { centroDe(it) }
        val minz = meta["minzoom"]?.trim()?.toIntOrNull()?.coerceIn(0, Proyeccion.ZOOM_TESELA_MAX) ?: 0
        val maxz = meta["maxzoom"]?.trim()?.toIntOrNull()?.coerceIn(0, Proyeccion.ZOOM_TESELA_MAX) ?: Proyeccion.ZOOM_TESELA_MAX
        val nombre = limpio(meta["name"], 60) ?: limpio(nombreFichero.substringBeforeLast('.'), 60) ?: "MBTiles"
        val atribucion = limpio(quitarEtiquetas(meta["attribution"]), 200)
        return object : Origen {
            override val nombre = nombre
            override val atribucion = atribucion
            override val recuadro = recuadro
            override val centro = centro
            override val minzoom = minOf(minz, maxz)
            override val maxzoom = maxOf(minz, maxz)
            override val recuento = recuento
            override fun entradas(): Sequence<Entrada> = if (porRowid) entradasPorRowid(db) else entradasMbtiles(db)
        }
    }

    private fun entrada(z: Long, x: Long, fila: Long, datos: ByteArray?): Entrada? {
        if (z !in 0..Proyeccion.ZOOM_TESELA_MAX.toLong()) return null
        val n = 1L shl z.toInt()
        if (x < 0 || x >= n || fila < 0 || fila >= n) return null
        // TMS: la fila va al revés (§3.1).
        return Entrada(Tesela(z.toInt(), x.toInt(), (n - 1 - fila).toInt())) { datos?.takeIf { it.isNotEmpty() } }
    }

    /**
     * Una tabla `tiles`, de 256 en 256 filas por rowid: memoria acotada (en
     * el iPhone cada consulta se materializa entera) y lineal aunque el
     * paquete no tenga índice (un MBTiles hostil con un millón de filas, §12).
     */
    private fun entradasPorRowid(db: Almacen): Sequence<Entrada> = sequence {
        var ultimo = Long.MIN_VALUE
        while (true) {
            val lote = mutableListOf<Entrada>()
            var n = 0
            db.consultar(
                "SELECT rowid, zoom_level, tile_column, tile_row, tile_data FROM tiles WHERE rowid > CAST(? AS INTEGER) ORDER BY rowid LIMIT 256",
                arrayOf(ultimo),
            ).use { c ->
                while (c.siguiente()) {
                    n++
                    ultimo = c.largo(0)
                    if (c.esNulo(1) || c.esNulo(2) || c.esNulo(3)) {
                        lote.add(Entrada(Tesela(0, 0, 0)) { null })
                        continue
                    }
                    lote.add(entrada(c.largo(1), c.largo(2), c.largo(3), c.bytes(4)) ?: Entrada(Tesela(0, 0, 0)) { null })
                }
            }
            yieldAll(lote)
            if (n < 256) break
        }
    }

    /**
     * Se recorre columna a columna (`zoom_level`, `tile_column`) y no con una
     * sola consulta: en el iPhone una consulta se materializa entera en
     * memoria, y un paquete de 150 MB no cabe; por columna son unos pocos.
     */
    private fun entradasMbtiles(db: Almacen): Sequence<Entrada> = sequence {
        val columnas = mutableListOf<Pair<Int, Int>>()
        db.consultar("SELECT DISTINCT zoom_level, tile_column FROM tiles").use { c ->
            while (c.siguiente()) {
                if (c.esNulo(0) || c.esNulo(1)) continue
                val z = c.largo(0)
                val x = c.largo(1)
                if (z !in 0..Proyeccion.ZOOM_TESELA_MAX.toLong()) continue
                if (x < 0 || x >= (1L shl z.toInt())) continue
                columnas.add(z.toInt() to x.toInt())
            }
        }
        columnas.sortWith(compareBy({ it.first }, { it.second }))
        for ((z, x) in columnas) {
            val n = 1 shl z
            val filas = mutableListOf<Pair<Int, ByteArray?>>()
            db.consultar(
                "SELECT tile_row, tile_data FROM tiles WHERE zoom_level = ? AND tile_column = ?",
                arrayOf(z, x),
            ).use { c ->
                while (c.siguiente()) {
                    if (c.esNulo(0)) continue
                    val fila = c.largo(0)
                    if (fila < 0 || fila >= n) continue
                    // TMS: la fila va al revés (§3.1).
                    filas.add((n - 1 - fila.toInt()) to c.bytes(1))
                }
            }
            for ((y, datos) in filas) {
                yield(Entrada(Tesela(z, x, y)) { datos?.takeIf { it.isNotEmpty() } })
            }
        }
    }

    /** `w,s,e,n` en grados, en rango. */
    fun recuadroDe(s: String): Recuadro? {
        val p = s.split(',').map { it.trim().toDoubleOrNull() }
        if (p.size != 4 || p.any { it == null || !it.isFinite() }) return null
        val (o, su, e, n) = p.map { it!! }
        if (o !in -180.0..180.0 || e !in -180.0..180.0 || su !in -90.0..90.0 || n !in -90.0..90.0 || su > n) return null
        return Recuadro(o, su, e, n)
    }

    /** `lon,lat,z`. */
    fun centroDe(s: String): Triple<Double, Double, Int>? {
        val p = s.split(',').map { it.trim() }
        if (p.size !in 2..3) return null
        val lon = p[0].toDoubleOrNull()?.takeIf { it in -180.0..180.0 } ?: return null
        val lat = p[1].toDoubleOrNull()?.takeIf { it in -90.0..90.0 } ?: return null
        val z = p.getOrNull(2)?.toIntOrNull()?.coerceIn(0, Proyeccion.ZOOM_TESELA_MAX) ?: 12
        return Triple(lat, lon, z)
    }

    /** La atribución de MBTiles suele venir en HTML (`<a href=…>`): se enseña el texto. */
    private fun quitarEtiquetas(s: String?): String? = s?.replace(Regex("<[^>]{0,500}>"), "")?.replace("&copy;", "©")?.replace("&amp;", "&")

    // ---------------- Carpeta z/x/y ----------------

    /** Un nodo de un árbol de ficheros: [Fichero] en el PC, un documento del selector en Android. */
    interface Nodo {
        val nombre: String
        val esCarpeta: Boolean
        val tamano: Long
        fun hijos(): List<Nodo>
        fun leer(): ByteArray?
    }

    class NodoFichero(private val f: Fichero) : Nodo {
        override val nombre: String get() = f.name
        override val esCarpeta: Boolean get() = f.isDirectory()
        override val tamano: Long get() = f.length()
        override fun hijos(): List<Nodo> = f.hijos().orEmpty().map { NodoFichero(it) }
        override fun leer(): ByteArray? = if (f.isFile() && f.length() <= ImagenTesela.TOPE_BYTES) f.leerBytes() else null
    }

    private fun numeroDe(nombre: String): Int? =
        nombre.takeIf { it.isNotEmpty() && it.length <= 7 && it.all { c -> c in '0'..'9' } }?.toIntOrNull()

    /**
     * Una carpeta con `z/x/y.png` (o `.jpg`). Solo nombres numéricos; lo
     * demás se ignora. Zooms y recuadro se deducen de lo que hay.
     */
    fun carpeta(raiz: Nodo): Origen {
        val lista = mutableListOf<Pair<Tesela, Nodo>>()
        var bytes = 0L
        for (zd in raiz.hijos()) {
            if (!zd.esCarpeta) continue
            val z = numeroDe(zd.nombre)?.takeIf { it in 0..Proyeccion.ZOOM_TESELA_MAX } ?: continue
            val n = 1 shl z
            for (xd in zd.hijos()) {
                if (!xd.esCarpeta) continue
                val x = numeroDe(xd.nombre)?.takeIf { it in 0 until n } ?: continue
                for (yf in xd.hijos()) {
                    if (yf.esCarpeta) continue
                    val partes = yf.nombre.lowercase()
                    val ext = partes.substringAfterLast('.', "")
                    if (ext !in setOf("png", "jpg", "jpeg")) continue
                    val y = numeroDe(partes.substringBeforeLast('.'))?.takeIf { it in 0 until n } ?: continue
                    lista.add(Tesela(z, x, y) to yf)
                    bytes += yf.tamano
                    if (lista.size > TOPE_TESELAS) throw Invalido(Motivo.DEMASIADO_GRANDE)
                }
            }
        }
        if (lista.isEmpty()) throw Invalido(Motivo.SIN_TESELAS)
        val minz = lista.minOf { it.first.z }
        val maxz = lista.maxOf { it.first.z }
        val nombre = limpio(raiz.nombre, 60) ?: "z/x/y"
        return object : Origen {
            override val nombre = nombre
            override val atribucion: String? = null
            override val recuadro: Recuadro? = null
            override val centro: Triple<Double, Double, Int>? = null
            override val minzoom = minz
            override val maxzoom = maxz
            override val recuento = lista.size.toLong() to bytes
            override fun entradas(): Sequence<Entrada> = lista.asSequence().map { (t, nodo) -> Entrada(t) { nodo.leer() } }
        }
    }
}
