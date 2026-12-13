package es.secureaudit.p2pmsg.mapa

/**
 * Un lugar: lo que la persona eligió con el dedo o lo que llegó en un texto
 * (docs/diseno-lugar-en-mapa.md §5, §6). **No es la ubicación del teléfono**:
 * la app no tiene permiso de ubicación y no lo va a tener.
 *
 * [textoLat] y [textoLon] son las coordenadas **con los decimales que
 * vinieron**: la tarjeta las enseña así, sin inventar precisión.
 */
data class Lugar(
    val lat: Double,
    val lon: Double,
    /** El zoom que vino, ya recortado a [Proyeccion.ZOOM_LUGAR_MIN]..[Proyeccion.ZOOM_LUGAR_MAX]; null si no vino. */
    val zoom: Int?,
    /** La etiqueta (la primera línea, o el `(…)` de `q=`); null si no hay. Una línea, ya recortada a [Lugares.ETIQUETA_MAX]. */
    val etiqueta: String?,
    /** El `;u=` de la RFC en metros, si vino (se enseña «± N m»; la app no lo produce). */
    val incertidumbreM: Int? = null,
    val textoLat: String,
    val textoLon: String,
) {
    val zoomOPorDefecto: Int get() = zoom ?: Proyeccion.ZOOM_POR_DEFECTO
}

/** Dónde está un lugar dentro de un texto: para subrayarlo y para el menú del toque. */
data class Coincidencia(
    val lugar: Lugar,
    /** Índice del primer carácter y el siguiente al último, como `substring`. */
    val inicio: Int,
    val fin: Int,
) {
    fun textoEn(cuerpo: String): String = cuerpo.substring(inicio, fin)
}

/**
 * Detectar y construir el texto de un lugar (§5.1, §6.2). Vive en el núcleo
 * para que las tres interfaces reconozcan lo mismo, y está escrito **a mano**,
 * sin expresiones regulares con retroceso: es un analizador de texto ajeno
 * que se pasa por el fuzzing (§12) y no puede colgarse con una cadena hostil
 * ni dar un lugar fuera de rango.
 *
 * Se reconocen, y la app produce solo la primera:
 *  - `geo:lat,lon[,alt][;crs=…][;u=…][?z=N]` (RFC 5870 con el `?z=` de Android);
 *  - `geo:0,0?q=lat,lon(etiqueta)` (la hoja de compartir de Android);
 *  - `https://www.openstreetmap.org/?mlat=…&mlon=…#map=z/lat/lon` y el
 *    permalink sin marcador `…#map=z/lat/lon`.
 *
 * No se reconocen (§5.1, Apéndice B 8 y 14): direcciones (`q=calle…`), los
 * enlaces cortos `osm.org/go`, ni ningún enlace de Google o de Apple, que
 * siguen siendo enlaces con su aviso.
 */
object Lugares {
    /** La etiqueta que cabe en la tarjeta (Apéndice B 15); el texto viaja entero. */
    const val ETIQUETA_MAX = 80

    /** Más que esto no es un número de coordenada: corta la lectura de basura. */
    private const val CIFRAS_MAX = 20

    private const val GEO = "geo:"

    /** Todos los lugares del texto, en orden y sin solaparse. */
    fun detectar(texto: String): List<Coincidencia> {
        if (texto.isEmpty()) return emptyList()
        val salida = mutableListOf<Coincidencia>()
        var i = 0
        val n = texto.length
        while (i < n) {
            val c = texto[i]
            val encontrado = when {
                (c == 'g' || c == 'G') && empiezaEn(texto, i, GEO) && limiteAntes(texto, i) -> leerGeo(texto, i)
                (c == 'h' || c == 'H') && (empiezaEn(texto, i, "https://") || empiezaEn(texto, i, "http://")) && limiteAntes(texto, i) -> leerOsm(texto, i)
                else -> null
            }
            if (encontrado != null) {
                salida.add(encontrado)
                i = encontrado.fin
            } else {
                i++
            }
        }
        return salida
    }

    /** El primero, o null. */
    fun primero(texto: String): Coincidencia? = detectar(texto).firstOrNull()

    /**
     * Si el cuerpo es **solo** un lugar —una etiqueta opcional en la primera
     * línea y un `geo:` en la última, nada más— el lugar con su etiqueta; si
     * no, null (y la burbuja pinta el texto con el lugar subrayado, §5.2).
     */
    fun soloLugar(texto: String): Lugar? {
        val lineas = texto.trim().lines().map { it.trim() }.filter { it.isNotEmpty() }
        if (lineas.isEmpty() || lineas.size > 2) return null
        val ultima = lineas.last()
        if (!empiezaEn(ultima, 0, GEO)) return null
        val c = leerGeo(ultima, 0) ?: return null
        if (c.inicio != 0 || c.fin != ultima.length) return null
        if (lineas.size == 1) return c.lugar
        val etiqueta = limpiarEtiqueta(lineas[0]) ?: return c.lugar
        // Una primera línea que es ella misma un lugar o un enlace no es una etiqueta.
        if (detectar(lineas[0]).isNotEmpty()) return null
        return c.lugar.copy(etiqueta = etiqueta)
    }

    /**
     * El texto que viaja (§6.2): la etiqueta, si la hay, en la primera línea y
     * el `geo:` en la última, con los decimales que el zoom resuelve. Es un
     * texto normal; un cliente que no sepa de lugares ve dos líneas.
     */
    fun componer(lat: Double, lon: Double, zoom: Int, etiqueta: String?): String {
        val z = zoom.coerceIn(Proyeccion.ZOOM_LUGAR_MIN, Proyeccion.ZOOM_LUGAR_MAX)
        val d = Proyeccion.decimales(z)
        val la = Proyeccion.formatear(lat.coerceIn(-90.0, 90.0), d)
        val lo = Proyeccion.formatear(normalizarLon(lon), d)
        val geo = "geo:$la,$lo?z=$z"
        val e = etiqueta?.let { limpiarEtiqueta(it) }
        return if (e == null) geo else "$e\n$geo"
    }

    /** El `geo:` de un lugar recibido, tal cual se copia (§5.3). */
    fun geoUri(l: Lugar): String =
        "geo:${l.textoLat},${l.textoLon}" + (l.zoom?.let { "?z=$it" } ?: "")

    /** El enlace de OSM con marcador para «Abrir fuera» (§5.4). */
    fun enlaceOsm(l: Lugar): String {
        val z = l.zoomOPorDefecto
        return "https://www.openstreetmap.org/?mlat=${l.textoLat}&mlon=${l.textoLon}#map=$z/${l.textoLat}/${l.textoLon}"
    }

    /**
     * «Abrir en Google Maps» (decisión del usuario del 25-10-2026): una salida
     * explícita de PrivChat, siempre por el aviso de enlace externo, nunca sola
     * ni al recibir. Solo las coordenadas tal como vinieron; ni la etiqueta ni
     * el zoom (lo que Google no necesita, no se le da).
     */
    fun enlaceGoogle(l: Lugar): String = "https://www.google.com/maps/search/?api=1&query=${l.textoLat},${l.textoLon}"

    /** La etiqueta en una línea, sin controles y con el tope; null si queda vacía. */
    fun limpiarEtiqueta(texto: String): String? {
        val sb = StringBuilder()
        for (ch in texto) {
            when {
                ch == '\n' || ch == '\r' || ch == '\t' -> sb.append(' ')
                ch.isISOControl() -> {}
                else -> sb.append(ch)
            }
        }
        val limpia = sb.toString().trim().replace(Regex(" {2,}"), " ")
        if (limpia.isEmpty()) return null
        return if (limpia.length <= ETIQUETA_MAX) limpia else limpia.take(ETIQUETA_MAX).trimEnd()
    }

    // ---------------- Lectura ----------------

    private fun empiezaEn(t: String, i: Int, prefijo: String): Boolean =
        t.regionMatches(i, prefijo, 0, prefijo.length, ignoreCase = true)

    /**
     * Un lugar empieza en un límite: al principio, tras un espacio o tras una
     * puntuación de apertura. Un `geo:` dentro de una URL
     * (`https://x.com/?p=geo:1,2`) **no** es un lugar (§5.1).
     */
    private fun limiteAntes(t: String, i: Int): Boolean {
        if (i == 0) return true
        val p = t[i - 1]
        return p.isWhitespace() || p in "([{«\"'“‘¡¿,;"
    }

    /** Fin de un token: espacio, o una puntuación de cierre seguida de espacio o del final. */
    private fun finToken(t: String, desde: Int): Int {
        var j = desde
        while (j < t.length && !t[j].isWhitespace()) j++
        // La puntuación pegada al final casi nunca es parte del enlace (como REGEX_URL en la app).
        while (j > desde && t[j - 1] in ".,;:!?)»\"'”’]") j--
        return j
    }

    /** Un número decimal con signo: «-3.7038», «40», «+1.5». Devuelve (texto, fin) o null. */
    private fun numero(t: String, desde: Int): Pair<String, Int>? {
        var j = desde
        if (j < t.length && (t[j] == '-' || t[j] == '+')) j++
        val inicioCifras = j
        while (j < t.length && t[j].isAsciiDigit() && j - inicioCifras < CIFRAS_MAX) j++
        if (j == inicioCifras) return null
        if (j < t.length && t[j] == '.') {
            val punto = j
            j++
            val d0 = j
            while (j < t.length && t[j].isAsciiDigit() && j - d0 < CIFRAS_MAX) j++
            if (j == d0) j = punto // «40.» → solo «40»
        }
        if (j < t.length && t[j].isAsciiDigit()) return null // demasiadas cifras
        val s = t.substring(desde, j).removePrefix("+")
        return s to j
    }

    private fun Char.isAsciiDigit(): Boolean = this in '0'..'9'

    private fun aDoble(s: String): Double? = s.toDoubleOrNull()?.takeIf { it.isFinite() }

    private fun valida(lat: Double, lon: Double): Boolean = lat in -90.0..90.0 && lon in -180.0..180.0

    private fun normalizarLon(lon: Double): Double = if (lon == 180.0) 180.0 else lon.coerceIn(-180.0, 180.0)

    private fun zoomDe(s: String?): Int? {
        val v = s?.takeIf { it.length in 1..3 && it.all { c -> c.isAsciiDigit() } }?.toIntOrNull() ?: return null
        return v.coerceIn(Proyeccion.ZOOM_LUGAR_MIN, Proyeccion.ZOOM_LUGAR_MAX)
    }

    /** `geo:` en [inicio]. */
    private fun leerGeo(t: String, inicio: Int): Coincidencia? {
        val fin = finToken(t, inicio)
        var j = inicio + GEO.length
        val (sLat, j1) = numero(t, j) ?: return null
        if (j1 >= fin || t[j1] != ',') return null
        val (sLon, j2) = numero(t, j1 + 1) ?: return null
        j = j2
        // Altitud opcional: se ignora (§5.1).
        if (j < fin && t[j] == ',') {
            val (_, j3) = numero(t, j + 1) ?: return null
            j = j3
        }
        // Parámetros ;crs= ;u= …
        var incertidumbre: Int? = null
        while (j < fin && t[j] == ';') {
            val k = indiceDe(t, j + 1, fin, ";?")
            val par = t.substring(j + 1, k)
            val igual = par.indexOf('=')
            val nombre = (if (igual < 0) par else par.substring(0, igual)).lowercase()
            val valor = if (igual < 0) "" else par.substring(igual + 1)
            when (nombre) {
                // Un crs que no sea WGS84 no se resuelve (RFC 5870 §3.4.2): no es un lugar.
                "crs" -> if (!valor.equals("wgs84", ignoreCase = true)) return null
                "u" -> incertidumbre = valor.toDoubleOrNull()?.takeIf { it.isFinite() && it >= 0 && it < 1e7 }?.toInt()
            }
            j = k
        }
        var zoom: Int? = null
        var etiqueta: String? = null
        var latFinal = sLat
        var lonFinal = sLon
        var finReal = j
        if (j < fin && t[j] == '?') {
            // La consulta: z=N, y q=lat,lon(etiqueta) con su etiqueta, que puede
            // llevar espacios: si hay q=…( se lee hasta el ')' aunque pase del token.
            val q = leerConsultaGeo(t, j + 1, fin)
            zoom = zoomDe(q.z)
            if (q.lat != null && q.lon != null) {
                latFinal = q.lat
                lonFinal = q.lon
            } else if (q.hayQ) {
                // q= con una dirección: exige geocodificar (§2). Si las
                // coordenadas son 0,0 no hay lugar; si no, valen las de delante.
                if (aDoble(sLat) == 0.0 && aDoble(sLon) == 0.0) return null
            }
            etiqueta = q.etiqueta
            finReal = q.fin
        } else if (j != fin) {
            return null
        }
        val lat = aDoble(latFinal) ?: return null
        val lon = aDoble(lonFinal) ?: return null
        if (!valida(lat, lon)) return null
        return Coincidencia(
            Lugar(lat, lon, zoom, etiqueta, incertidumbre, latFinal, lonFinal),
            inicio,
            finReal,
        )
    }

    private class ConsultaGeo(val z: String?, val lat: String?, val lon: String?, val etiqueta: String?, val hayQ: Boolean, val fin: Int)

    private fun leerConsultaGeo(t: String, desde: Int, finTok: Int): ConsultaGeo {
        var z: String? = null
        var lat: String? = null
        var lon: String? = null
        var etiqueta: String? = null
        var hayQ = false
        var j = desde
        var fin = finTok
        while (j < fin) {
            val k = indiceDe(t, j, fin, "&")
            val par = t.substring(j, k)
            when {
                par.startsWith("z=", ignoreCase = true) -> z = par.substring(2)
                par.startsWith("q=", ignoreCase = true) -> {
                    hayQ = true
                    val v = j + 2
                    val n1 = numero(t, v)
                    if (n1 != null && n1.second < t.length && t[n1.second] == ',') {
                        val n2 = numero(t, n1.second + 1)
                        if (n2 != null) {
                            lat = n1.first
                            lon = n2.first
                            var m = n2.second
                            if (m < t.length && t[m] == '(') {
                                // La etiqueta llega hasta el primer ')' (una etiqueta
                                // con ')' dentro se corta ahí: trampa del §11), en la
                                // misma línea y con tope.
                                var cierre = m + 1
                                while (cierre < t.length && t[cierre] != ')' && t[cierre] != '\n' && cierre - m <= 400) cierre++
                                if (cierre < t.length && t[cierre] == ')') {
                                    etiqueta = limpiarEtiqueta(decodificarPorciento(t.substring(m + 1, cierre)))
                                    m = cierre + 1
                                    if (m > fin) fin = finToken(t, m).coerceAtLeast(m)
                                }
                            }
                            j = m
                            if (j < fin && t[j] == '&') j++
                            continue
                        }
                    }
                }
            }
            j = if (k < fin) k + 1 else k
        }
        return ConsultaGeo(z, lat, lon, etiqueta, hayQ, fin)
    }

    private fun indiceDe(t: String, desde: Int, hasta: Int, cualquiera: String): Int {
        var k = desde
        while (k < hasta && t[k] !in cualquiera) k++
        return k
    }

    /** `%20` y `+` → espacio, el resto de `%XX` a su carácter UTF-8; lo malformado se deja tal cual. */
    private fun decodificarPorciento(s: String): String {
        if ('%' !in s && '+' !in s) return s
        val bytes = ArrayList<Byte>(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '+') {
                bytes.add(' '.code.toByte()); i++
            } else if (c == '%') {
                val h = if (i + 2 < s.length) s.substring(i + 1, i + 3).toIntOrNull(16) else null
                if (h != null) {
                    bytes.add(h.toByte()); i += 3
                } else {
                    bytes.add('%'.code.toByte()); i++
                }
            } else {
                c.toString().encodeToByteArray().forEach { bytes.add(it) }
                i++
            }
        }
        return bytes.toByteArray().decodeToString()
    }

    /** Un enlace de openstreetmap.org con `mlat/mlon` o con `#map=z/lat/lon`. */
    private fun leerOsm(t: String, inicio: Int): Coincidencia? {
        val fin = finToken(t, inicio)
        val url = t.substring(inicio, fin)
        val sinEsquema = url.substringAfter("://")
        val host = sinEsquema.substringBefore('/').substringBefore('?').substringBefore('#').lowercase()
        if (host != "www.openstreetmap.org" && host != "openstreetmap.org") return null
        val consulta = sinEsquema.substringAfter('?', "").substringBefore('#')
        val fragmento = sinEsquema.substringAfter('#', "")
        var mlat: String? = null
        var mlon: String? = null
        for (par in consulta.split('&')) {
            when {
                par.startsWith("mlat=") -> mlat = par.substring(5)
                par.startsWith("mlon=") -> mlon = par.substring(5)
            }
        }
        var zoom: Int? = null
        var clat: String? = null
        var clon: String? = null
        for (par in fragmento.split('&')) {
            if (par.startsWith("map=")) {
                val partes = par.substring(4).split('/')
                if (partes.size == 3) {
                    zoom = zoomDe(partes[0])
                    clat = partes[1]
                    clon = partes[2]
                }
            }
        }
        val (sLat, sLon) = when {
            mlat != null && mlon != null -> mlat to mlon
            clat != null && clon != null -> clat to clon
            else -> return null
        }
        // Cada coordenada tiene que ser un número entero de principio a fin.
        if (numero(sLat, 0)?.second != sLat.length || numero(sLon, 0)?.second != sLon.length) return null
        val lat = aDoble(sLat) ?: return null
        val lon = aDoble(sLon) ?: return null
        if (!valida(lat, lon)) return null
        return Coincidencia(Lugar(lat, lon, zoom, null, null, sLat.removePrefix("+"), sLon.removePrefix("+")), inicio, fin)
    }
}
