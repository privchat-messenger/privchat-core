package es.secureaudit.p2pmsg.traduccion

/**
 * En qué idioma está un mensaje, entre los doce de la primera versión
 * (docs/diseno-traduccion-chats.md §4.4 y §6). Sin modelo y sin bajar nada:
 * la escritura decide entre familias, y dentro de cada una deciden las letras
 * propias y las palabras más corrientes.
 *
 * Decisión de T41: lingua-rs acierta 125 de 142 mensajes cortos pero añade
 * 61 MB a la app; esto no añade nada. Lo que no se sabe se dice: devuelve
 * null y la interfaz ofrece «Traducir» con el idioma que el remitente usó la
 * última vez ([pista]) o deja elegirlo.
 */
object DetectorIdioma {

    val IDIOMAS = listOf("es", "en", "ru", "zh", "fr", "de", "pt", "ar", "uk", "tr", "fa", "it")

    /**
     * @param pista el idioma en que escribió antes el mismo remitente: desempata
     * los mensajes de una palabra («Vale», «OK»), que nadie puede adivinar.
     */
    fun detectar(texto: String, pista: String? = null): String? {
        var latin = 0; var cir = 0; var han = 0; var kana = 0; var arab = 0; var otras = 0
        for (c in texto) {
            when {
                c in 'a'..'z' || c in 'A'..'Z' || c in 'À'..'ɏ' -> latin++
                c in 'Ѐ'..'ӿ' -> cir++
                c in '一'..'鿿' || c in '㐀'..'䶿' -> han++
                c in '぀'..'ヿ' -> kana++
                c in '؀'..'ۿ' || c in 'ݐ'..'ݿ' || c in 'ﭐ'..'﷿' || c in 'ﹰ'..'﻿' -> arab++
                c.isLetter() -> otras++
            }
        }
        val total = latin + cir + han + kana + arab + otras
        if (total == 0) return null
        val mayor = maxOf(latin, cir, han + kana, arab, otras)
        // Mezcla sin dueño claro (medio mensaje en cada escritura): no se adivina.
        if (mayor * 10 < total * 6) return null
        return when (mayor) {
            otras -> null                              // escritura que no es de los doce
            han + kana -> if (kana * 5 > han) null else "zh"   // con kana es japonés: no está
            cir -> cirilico(texto, pista)
            arab -> arabe(texto, pista)
            else -> latino(texto, pista)
        }
    }

    // ---- cirílico: ruso o ucraniano ----

    private fun cirilico(texto: String, pista: String?): String? {
        val t = texto.lowercase()
        var uk = t.count { it in "іїєґ" } * 3
        var ru = t.count { it in "ыэъё" } * 3
        for (p in Comprobaciones.palabras(t)) {
            if (p in UK) uk += 2
            if (p in RU) ru += 2
        }
        return when {
            uk > ru -> "uk"
            ru > uk -> "ru"
            pista == "ru" || pista == "uk" -> pista
            // Sin ninguna señal: el ruso es, con mucho, lo más probable entre los doce.
            else -> "ru"
        }
    }

    // ---- escritura árabe: árabe o persa ----

    private fun arabe(texto: String, pista: String?): String? {
        var fa = texto.count { it in "پچژگ" } * 3 + texto.count { it == 'ی' || it == 'ک' }
        var ar = texto.count { it in "ةىيكؤإأ" } + texto.count { it in "ضصثذظ" } / 2
        for (p in Comprobaciones.palabras(texto)) {
            if (p in FA) fa += 3
            if (p in AR) ar += 3
            if (p.startsWith("ال") && p.length > 3) ar += 2
            if (p.startsWith("می") || p.endsWith("ها")) fa += 2
        }
        return when {
            fa > ar -> "fa"
            ar > fa -> "ar"
            pista == "ar" || pista == "fa" -> pista
            else -> null
        }
    }

    // ---- alfabeto latino: es, en, fr, de, pt, it, tr ----

    private fun latino(texto: String, pista: String?): String? {
        val t = texto.lowercase()
        val puntos = HashMap<String, Int>()
        fun suma(id: String, n: Int) { puntos[id] = (puntos[id] ?: 0) + n }
        for (c in t) {
            when (c) {
                'ñ', '¿', '¡' -> suma("es", 4)
                'ã', 'õ' -> suma("pt", 4)
                'ß' -> suma("de", 5)
                'ä' -> suma("de", 2)
                'ö', 'ü' -> { suma("de", 2); suma("tr", 2) }
                'ğ', 'ı', 'ş' -> suma("tr", 5)
                'œ', 'ë', 'ï', 'û', 'ù' -> suma("fr", 3)
                'ê', 'â', 'ô' -> { suma("fr", 2); suma("pt", 2) }
                'ç' -> { suma("fr", 1); suma("pt", 1); suma("tr", 1) }
                'è' -> { suma("fr", 2); suma("it", 2) }
                'ì', 'ò' -> suma("it", 4)
                'à' -> { suma("fr", 1); suma("it", 1); suma("pt", 1) }
                'í', 'ó', 'ú', 'á' -> { suma("es", 1); suma("pt", 1) }
            }
        }
        val palabras = Comprobaciones.palabras(t)
        for (p in palabras) for ((id, lista) in LATINAS) if (p in lista) suma(id, 3)
        // Contracciones y finales que delatan.
        if (Regex("\\b(?:i'm|it's|don't|can't|you're|i'll|that's|what's|didn't|isn't)\\b").containsMatchIn(t.replace('’', '\''))) suma("en", 4)
        if (Regex("\\b(?:c'est|j'ai|n'est|qu'|d'un|l'[a-zé])").containsMatchIn(t.replace('’', '\''))) suma("fr", 4)
        for (p in palabras) {
            if (p.length >= 5) {
                if (p.endsWith("ción") || p.endsWith("ciones")) suma("es", 2)
                if (p.endsWith("ção") || p.endsWith("ções")) suma("pt", 3)
                if (p.endsWith("ung") || p.endsWith("lich") || p.endsWith("keit")) suma("de", 2)
                if (p.endsWith("zione") || p.endsWith("zioni")) suma("it", 3)
                if (p.endsWith("tion") || p.endsWith("ing")) suma("en", 1)
                if (p.endsWith("yor") || p.endsWith("lar") || p.endsWith("ler")) suma("tr", 1)
            }
        }
        val orden = puntos.entries.sortedByDescending { it.value }
        val primero = orden.getOrNull(0)
        val segundo = orden.getOrNull(1)
        return when {
            primero == null -> pista?.takeIf { it in LATINAS.keys }
            segundo != null && segundo.value == primero.value ->
                // Empate: la pista si es uno de los empatados; si no, no se sabe.
                pista?.takeIf { p -> orden.any { it.key == p && it.value == primero.value } }
            else -> primero.key
        }
    }

    private fun lista(s: String): Set<String> = s.split(' ').filter { it.isNotEmpty() }.toHashSet()

    private val LATINAS: Map<String, Set<String>> = mapOf(
        "es" to lista(
            "no ni el la los las un una unos y o pero que qué de del al en con por para como cómo es son está están estoy " +
                "soy eres hay muy más también ya sí vale hola gracias adiós cuando cuándo donde dónde porque quién " +
                "esto eso este esta ese yo tú él ella nosotros ellos mi tu su me te se lo le nos mañana hoy ayer " +
                "ahora luego nunca siempre puedo puedes quiero tengo tienes voy vas vamos bien mal buenos días " +
                "tardes noches favor nada todo aquí allí allá casa hora tiempo dinero mando mandas dime dónde"
        ),
        "en" to lista(
            "the a an and or but that this these those of to in on at with for from by as is are was were am be " +
                "been have has had do does did will would can could should not yes hello hi thanks thank you " +
                "please when where why who what how i he she we they it my your his her our their me him us them " +
                "tomorrow today yesterday now later never always there here very too also just okay ok good bad " +
                "morning night see call send money time home about if so no get got going"
        ),
        "fr" to lista(
            "on à le la les un une des et ou mais que qui quoi de du au aux en dans avec pour par sur comme est sont " +
                "suis es êtes était ai as avons avez ont très plus aussi déjà oui non bonjour salut merci " +
                "quand où pourquoi comment je tu il elle nous vous ils elles mon ton son ma ta sa mes ce cette ces " +
                "ça cela demain aujourd hier maintenant jamais toujours ici là bien mal peux veux vais " +
                "va allons faire fait pas ne rien tout accord svp plaît bonsoir"
        ),
        "de" to lista(
            "der die das den dem des ein eine einen einem einer und oder aber dass daß von zu zum zur in im an " +
                "am auf mit für aus bei nach wie ist sind bin bist war waren habe hast hat haben wird werden kann " +
                "kannst nicht kein keine ja nein hallo danke bitte wann wo warum wer was ich du er sie wir ihr mein " +
                "dein sein mich dich sich uns morgen heute gestern jetzt später nie immer hier dort sehr auch " +
                "schon noch gut schlecht tschüss geld zeit okay"
        ),
        "pt" to lista(
            "até o a os as um uma uns umas e ou mas que de do da dos das no na nos nas em com por para como é são " +
                "está estão estou sou és tem têm tenho muito mais também já sim não olá obrigado obrigada tchau " +
                "quando onde porque porquê quem isto isso este esta esse eu tu ele ela nós eles elas você vocês " +
                "meu minha teu seu sua me te se lhe amanhã hoje ontem agora depois nunca sempre posso quero vou " +
                "vai vamos bem mal bom boa dia tarde noite favor nada tudo aqui ali casa dinheiro"
        ),
        "it" to lista(
            "non il lo la i gli le un uno una e ed o ma che chi di del della dei delle a al alla da dal in nel nella " +
                "con per su come è sono sei siamo siete era ho hai ha abbiamo hanno molto più anche già sì no " +
                "ciao grazie prego quando dove perché cosa io tu lui lei noi voi loro mio tuo suo mia tua sua mi " +
                "ti si ci vi domani oggi ieri adesso ora dopo mai sempre qui lì posso voglio vado vai andiamo bene " +
                "male buongiorno buonasera notte favore niente tutto casa soldi tempo salve"
        ),
        "tr" to lista(
            "bir ve veya ama fakat ki bu şu o de da ile için gibi çok daha en evet hayır merhaba selam teşekkürler " +
                "teşekkür lütfen ne zaman nerede neden kim nasıl ben sen biz siz onlar benim senin bana sana beni " +
                "seni yarın bugün dün şimdi sonra asla her burada orada var yok değil mi mı mu mü iyi kötü " +
                "tamam günaydın akşamlar gece para ev saat ediyorum geliyorum olur oldu"
        ),
    )

    private val RU = lista(
        "и в не на что я с он она это как но они мы вы ты по за из у от же бы был была были есть нет да " +
            "привет спасибо пожалуйста когда где почему кто чего если только уже ещё еще очень тоже сейчас " +
            "завтра сегодня вчера никогда всегда здесь там хорошо плохо меня тебя его её их мой твой наш для " +
            "или тогда потом можно нельзя деньги время дом пока говори никому"
    )
    private val UK = lista(
        "і в не на що я з він вона це як але вони ми ви ти по за із у від же би був була були є ні так " +
            "привіт дякую будь ласка коли де чому хто чого якщо тільки лише вже ще дуже теж також зараз " +
            "завтра сьогодні вчора ніколи завжди тут там добре погано мене тебе його її їх мій твій наш для " +
            "або тоді потім можна гроші час дім поки та й до"
    )
    private val AR = lista(
        "في من على إلى الى عن مع هذا هذه ذلك التي الذي أن ان إن لا نعم ما هل كيف متى أين اين لماذا أنا انا أنت انت " +
            "هو هي نحن هم كان كانت يكون شكرا شكراً مرحبا غدا غداً اليوم أمس الآن الان جدا جداً أيضا ايضا لكن أو او " +
            "ثم كل بعد قبل عند لم لن ليس تمام"
    )
    private val FA = lista(
        "در از به با که را این آن است هست نیست بود شد من تو او ما شما آنها ایشان و یا اما برای تا هم نه بله " +
            "آره سلام ممنون مرسی لطفا لطفاً چه چی چرا کجا کی چطور فردا امروز دیروز الان حالا خیلی هر همه " +
            "یک دو باید می‌شود میشود کنم کنی کرد دارم داری دارد خوب بد"
    )
}
