package es.secureaudit.p2pmsg.traduccion

/**
 * Fragmentos intocables (docs/diseno-traduccion-chats.md §8.2).
 *
 * El modelo **corrompe** una dirección de Monero si se le deja pasar, y las
 * etiquetas `translate="no"` no la protegen (medido en la F0). Lo que sí
 * funciona es quitar el fragmento y dejar una marca de letras y cifras
 * (`ZZZ1`), que el modelo copia tal cual. Después se comprueba que cada marca
 * está **exactamente una vez** y se vuelve a poner el original.
 *
 * Las cifras **no** se sacan (con marca la frase empeora): pasan por el modelo
 * y se comprueban después ([Comprobaciones]).
 *
 * Nada de aquí lanza: ante cualquier duda se devuelve null y la interfaz dice
 * «No se pudo traducir sin tocar números o direcciones. Mira el original.»
 */
object Fragmentos {

    /** El texto con marcas y lo que cada marca sustituye (la marca n es `prefijo + (n+1)`). */
    class Protegido(
        val texto: String,
        val prefijo: String,
        val fragmentos: List<String>,
        /** Emojis y espacios del principio y del final: no pasan por el modelo, se vuelven a poner tal cual. */
        val cabeza: String = "",
        val cola: String = "",
    ) {
        fun marca(i: Int): String = prefijo + (i + 1)
    }

    /** Tope de fragmentos por mensaje: con más, la frase ya no es frase y el modelo pierde marcas. */
    const val MAX_FRAGMENTOS = 12

    private val PREFIJOS = listOf("ZZZ", "XQX", "QZQ")

    /**
     * ¿Es la unidad UTF-16 [i] de [texto] parte de un emoji? Los pictogramas
     * van en pares subrogados (planos 1F000–1FAFF: el alto es D83C–D83E), más
     * los símbolos sueltos y lo que los une o matiza (ZWJ, selector, tecla).
     * A mano y no con una expresión regular: las de la JVM y las de
     * Kotlin/Native no tratan igual los pares subrogados.
     */
    private fun esEmoji(texto: String, i: Int): Boolean {
        val c = texto[i].code
        return when {
            c in 0xD83C..0xD83E -> i + 1 < texto.length && texto[i + 1].code in 0xDC00..0xDFFF
            c in 0xDC00..0xDFFF -> i > 0 && texto[i - 1].code in 0xD83C..0xD83E
            c in 0x2600..0x27BF || c in 0x2B00..0x2BFF || c in 0x2190..0x21FF -> true
            c == 0xFE0F || c == 0x200D || c == 0x20E3 -> true
            else -> false
        }
    }

    // De más específico a menos. El orden importa: lo primero que casa se queda el trozo.
    private val MONERO_INTEGRADA = Regex("(?<![1-9A-HJ-NP-Za-km-z])[48][1-9A-HJ-NP-Za-km-z]{105}(?![1-9A-HJ-NP-Za-km-z])")
    private val MONERO = Regex("(?<![1-9A-HJ-NP-Za-km-z])[48][1-9A-HJ-NP-Za-km-z]{94}(?![1-9A-HJ-NP-Za-km-z])")
    private val PATRONES: List<Regex> = listOf(
        // código entre comillas invertidas
        Regex("`[^`\\n]{1,400}`"),
        // enlaces (incluye el de invitación https://privchat.wiki/i#… y los .onion con esquema)
        Regex("(?i)\\b(?:https?|privchat)://[^\\s<>\"']+"),
        // lugar
        Regex("(?i)\\bgeo:[-0-9.,;=?&a-z%]+"),
        // monero: URI y direcciones (95 normales y subdirecciones, 106 integradas)
        Regex("(?i)\\bmonero:[^\\s]+"),
        MONERO_INTEGRADA,
        MONERO,
        // servicio onion sin esquema
        Regex("(?i)\\b[a-z2-7]{16,56}\\.onion(?:[:/][^\\s<>\"']*)?"),
        // correo
        Regex("[\\p{L}0-9._%+-]+@[\\p{L}0-9.-]+\\.\\p{L}{2,}"),
        // huella de seguridad y claves: grupos de hex o de cifras separados por espacios
        // (cuatro grupos o más), y cualquier tira larga de hex o base64
        Regex("\\b(?:[0-9A-Fa-f]{4,8}[ \\u00A0]){3,}[0-9A-Fa-f]{4,8}\\b"),
        Regex("\\b(?:[0-9]{5}[ \\u00A0]){3,}[0-9]{5}\\b"),
        Regex("\\b[0-9A-Fa-f]{32,}\\b"),
        Regex("(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{40,}={0,2}"),
        // menciones
        Regex("(?<![\\p{L}0-9_])@[\\p{L}0-9_]{1,64}"),
    )

    /**
     * Saca los fragmentos. [nombres] son nombres propios que no se traducen
     * (el contacto, los miembros del grupo, el canal): «Rosa» no sale «Pink».
     * Devuelve null si el texto no se puede proteger con garantías.
     */
    fun proteger(entero: String, nombres: Collection<String> = emptyList()): Protegido? {
        val prefijo = PREFIJOS.firstOrNull { !entero.contains(it, ignoreCase = true) } ?: return null
        // Los emojis del principio y del final (lo más corriente) ni siquiera gastan marca.
        var ini = 0
        while (ini < entero.length && (entero[ini].isWhitespace() || esEmoji(entero, ini))) ini++
        if (ini == entero.length) return Protegido("", prefijo, emptyList(), cabeza = entero)
        var fin = entero.length
        while (fin > ini && (entero[fin - 1].isWhitespace() || esEmoji(entero, fin - 1))) fin--
        val cabeza = entero.substring(0, ini)
        val cola = entero.substring(fin)
        val texto = entero.substring(ini, fin)

        // Intervalos que no se tocan, sin solaparse.
        val tomados = ArrayList<IntRange>()
        fun libre(r: IntRange) = tomados.none { it.first <= r.last && r.first <= it.last }
        fun tomar(r: IntRange) { if (!r.isEmpty() && libre(r)) tomados.add(r) }

        for (p in PATRONES) for (m in p.findAll(texto)) tomar(recortar(texto, m.range))
        for (n in nombres.map { it.trim() }.filter { it.length >= 2 }.distinct().sortedByDescending { it.length }) {
            var desde = 0
            while (true) {
                val i = texto.indexOf(n, desde, ignoreCase = false)
                if (i < 0) break
                val f = i + n.length
                val antes = i == 0 || !texto[i - 1].isLetterOrDigit()
                val despues = f == texto.length || !texto[f].isLetterOrDigit()
                if (antes && despues) tomar(i until f)
                desde = f
            }
        }
        // Los emojis de en medio del texto: el modelo se los come (medido con el motor real).
        var e = 0
        while (e < texto.length) {
            if (!esEmoji(texto, e)) { e++; continue }
            var f = e
            while (f < texto.length && esEmoji(texto, f)) f++
            tomar(e until f)
            e = f
        }
        if (tomados.size > MAX_FRAGMENTOS) return null
        tomados.sortBy { it.first }

        val sal = StringBuilder(texto.length)
        val fragmentos = ArrayList<String>(tomados.size)
        var pos = 0
        for (r in tomados) {
            sal.append(texto, pos, r.first)
            // La marca va suelta: pegada a una letra, el modelo la funde con la palabra.
            if (sal.isNotEmpty() && !sal.last().isWhitespace()) sal.append(' ')
            fragmentos.add(texto.substring(r.first, r.last + 1))
            sal.append(prefijo).append(fragmentos.size)
            pos = r.last + 1
            if (pos < texto.length && texto[pos].isLetterOrDigit()) sal.append(' ')
        }
        sal.append(texto, pos, texto.length)
        return Protegido(sal.toString(), prefijo, fragmentos, cabeza, cola)
    }

    /**
     * Devuelve las marcas a su sitio. null si alguna marca falta, sobra, está
     * repetida o aparece una que no existía: entonces **no se enseña** la
     * traducción.
     */
    fun restaurar(traducido: String, p: Protegido): String? =
        restaurarMedio(traducido, p)?.let { p.cabeza + it.trim() + p.cola }

    private fun restaurarMedio(traducido: String, p: Protegido): String? {
        if (p.fragmentos.isEmpty()) {
            // Sin fragmentos no puede aparecer ninguna marca.
            return if (Regex(Regex.escape(p.prefijo) + "\\d", RegexOption.IGNORE_CASE).containsMatchIn(traducido)) null else traducido
        }
        val marcas = Regex("(?i)" + Regex.escape(p.prefijo) + "(\\d+)")
        val vistas = HashSet<Int>()
        for (m in marcas.findAll(traducido)) {
            // Exacta, con sus mayúsculas: «zzz1» ya es el modelo tocando la marca.
            if (!m.value.startsWith(p.prefijo)) return null
            val n = m.groupValues[1].toIntOrNull() ?: return null
            if (n < 1 || n > p.fragmentos.size) return null
            if (m.groupValues[1] != n.toString()) return null
            if (!vistas.add(n)) return null
        }
        if (vistas.size != p.fragmentos.size) return null
        return marcas.replace(traducido) { m -> p.fragmentos[m.groupValues[1].toInt() - 1] }
    }

    /** Las direcciones de Monero de un texto, para «Pagar»: siempre del **original**. */
    fun direccionesMonero(original: String): List<String> =
        (MONERO_INTEGRADA.findAll(original) + MONERO.findAll(original)).map { it.value }.toList()

    /** Un enlace no acaba en punto, coma ni paréntesis de cierre de la frase. */
    private fun recortar(texto: String, r: IntRange): IntRange {
        var fin = r.last
        while (fin > r.first && texto[fin] in ".,;:!?)]}»”'\"…。，！？") fin--
        return r.first..fin
    }
}
