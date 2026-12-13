package es.secureaudit.p2pmsg.traduccion

/**
 * Lo que se mira **después** de traducir (docs/diseno-traduccion-chats.md §8.3).
 * No arregla nada: solo decide si la burbuja lleva un aviso. Un aviso de más
 * cuesta una mirada al original; uno de menos, un malentendido.
 */
object Comprobaciones {

    enum class Aviso {
        /** «Revisa las cifras en el original.» */
        CIFRAS,
        /** «Puede que la traducción haya cambiado una negación. Mira el original.» */
        NEGACION,
    }

    fun avisos(original: String, traduccion: String, idiomaOrigen: String, idiomaDestino: String): Set<Aviso> {
        val a = LinkedHashSet<Aviso>()
        if (!cifrasCuadran(original, traduccion, idiomaOrigen, idiomaDestino)) a.add(Aviso.CIFRAS)
        val no = tieneNegacion(original, idiomaOrigen)
        val nd = tieneNegacion(traduccion, idiomaDestino)
        if (no != null && nd != null && no != nd) a.add(Aviso.NEGACION)
        return a
    }

    /**
     * Las tiras de cifras del texto, ordenadas (el orden de las palabras cambia
     * entre idiomas). «18:30» son 18 y 30; «1.000» y «1,000» son lo mismo. Las
     * cifras árabes orientales, persas y de ancho completo cuentan como las
     * nuestras.
     */
    fun cifras(texto: String): List<String> {
        val sal = ArrayList<String>()
        val act = StringBuilder()
        for (c in texto) {
            val d = digito(c)
            if (d >= 0) act.append(('0' + d)) else if (act.isNotEmpty()) { sal.add(act.toString()); act.clear() }
        }
        if (act.isNotEmpty()) sal.add(act.toString())
        // «05» y «5» son la misma cifra para quien lee.
        return sal.map { it.trimStart('0').ifEmpty { "0" } }.sorted()
    }

    /**
     * ¿Dicen las mismas cifras? Entre idiomas con nuestras cifras, las tiras
     * tienen que ser las mismas. Con el chino por medio, además, una cifra del
     * otro lado puede estar escrita en numerales chinos («五点» es «a las 5»):
     * vale si está entre ellos. Al revés no se exige: «一» es también «un», y
     * avisar por cada «一起» enseñaría a no mirar el aviso.
     */
    fun cifrasCuadran(original: String, traduccion: String, idiomaOrigen: String, idiomaDestino: String): Boolean {
        val o = cifras(original); val t = cifras(traduccion)
        if (o == t) return true
        val (chino, otro) = when {
            idiomaOrigen == "zh" && idiomaDestino != "zh" -> original to t
            idiomaDestino == "zh" && idiomaOrigen != "zh" -> traduccion to o
            else -> return false
        }
        val resto = otro.toMutableList()
        // Las cifras escritas con cifras en el chino tienen que estar todas al otro lado...
        for (c in cifras(chino)) if (!resto.remove(c)) return false
        // ...y lo que sobre al otro lado, estar en el chino con numerales.
        val han = numeralesChinos(chino).toMutableList()
        for (c in resto) if (!han.remove(c)) return false
        return true
    }

    private const val HAN_DIGITOS = "〇一二三四五六七八九"

    /** Los números escritos con numerales chinos (hasta 9999): «五» 5, «十五» 15, «三百» 300, «两千» 2000. */
    fun numeralesChinos(texto: String): List<String> {
        val sal = ArrayList<String>()
        var i = 0
        fun esNumeral(c: Char) = c in HAN_DIGITOS || c == '零' || c == '两' || c == '十' || c == '百' || c == '千'
        while (i < texto.length) {
            if (!esNumeral(texto[i])) { i++; continue }
            var j = i
            while (j < texto.length && esNumeral(texto[j])) j++
            val tira = texto.substring(i, j)
            i = j
            var total = 0; var unidad = 0; var posicional = true
            for (c in tira) {
                when (c) {
                    '十' -> { total += (if (unidad == 0) 1 else unidad) * 10; unidad = 0; posicional = false }
                    '百' -> { total += (if (unidad == 0) 1 else unidad) * 100; unidad = 0; posicional = false }
                    '千' -> { total += (if (unidad == 0) 1 else unidad) * 1000; unidad = 0; posicional = false }
                    '两' -> unidad = 2
                    '零' -> unidad = unidad * 10
                    else -> unidad = if (posicional) unidad * 10 + HAN_DIGITOS.indexOf(c) else HAN_DIGITOS.indexOf(c)
                }
                if (total > 99_999 || unidad > 99_999) break
            }
            sal.add((total + unidad).toString())
        }
        return sal
    }

    private fun digito(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in '٠'..'٩' -> c - '٠'   // árabe oriental
        in '۰'..'۹' -> c - '۰'   // persa
        in '０'..'９' -> c - '０'   // ancho completo
        else -> -1
    }

    private val NEGACIONES: Map<String, Set<String>> = mapOf(
        "es" to setOf("no", "nunca", "ni", "jamás", "tampoco", "nadie", "nada", "ningún", "ninguno", "ninguna", "sin"),
        "en" to setOf("not", "no", "never", "nor", "neither", "nobody", "nothing", "none", "without", "cannot"),
        "ru" to setOf("не", "нет", "ни", "никогда", "никто", "ничего", "нельзя", "без", "никому", "некогда", "нету"),
        "uk" to setOf("не", "ні", "ніколи", "ніхто", "нічого", "немає", "нема", "без", "нікому"),
        "fr" to setOf("ne", "pas", "non", "jamais", "rien", "personne", "aucun", "aucune", "ni", "sans", "plus"),
        "de" to setOf("nicht", "kein", "keine", "keinen", "keinem", "keiner", "nie", "niemals", "nein", "nichts", "niemand", "ohne"),
        "pt" to setOf("não", "nao", "nunca", "nem", "jamais", "ninguém", "nada", "nenhum", "nenhuma", "sem"),
        "it" to setOf("non", "no", "mai", "né", "nessuno", "nessuna", "niente", "nulla", "senza"),
        "ar" to setOf("لا", "لم", "لن", "ليس", "ليست", "لست", "مش", "بدون", "غير"),
    )
    private val NEGACIONES_ZH = "不没沒别別未非无無勿"

    /**
     * ¿Lleva negación? null si para ese idioma no hay lista fiable (turco y
     * persa niegan con afijos del verbo): entonces no se compara y no hay aviso.
     */
    fun tieneNegacion(texto: String, idioma: String): Boolean? {
        val id = idioma.substringBefore('-').lowercase()
        if (id == "zh") return texto.any { it in NEGACIONES_ZH }
        val lista = NEGACIONES[id] ?: return null
        val bajo = texto.lowercase()
        if (id == "en" && (bajo.contains("n't") || bajo.contains("n’t"))) return true
        if (id == "fr" && (bajo.contains("n'") || bajo.contains("n’"))) return true
        return palabras(bajo).any { it in lista }
    }

    internal fun palabras(texto: String): List<String> {
        val sal = ArrayList<String>()
        val act = StringBuilder()
        for (c in texto) {
            if (c.isLetter() || c == '́') act.append(c) else if (act.isNotEmpty()) { sal.add(act.toString()); act.clear() }
        }
        if (act.isNotEmpty()) sal.add(act.toString())
        return sal
    }
}
