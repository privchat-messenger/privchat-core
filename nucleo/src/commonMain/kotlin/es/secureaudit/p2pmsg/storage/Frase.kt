package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

/**
 * La frase de 13 palabras de la casa: la que abre el almacen del escritorio
 * y, desde la copia periodica (docs/diseno-copia-periodica.md §3.1), la
 * **frase de copia** de una identidad. Vivio en `:escritorio` hasta la
 * 2.21; se traslado aqui tal cual (un traslado, no un cambio) para que la
 * app, el escritorio, el iPhone y el bot hablen de la misma lista y de las
 * mismas 13 palabras. Y por que es una frase y no un PIN:
 *
 * En el movil el PIN puede ser corto porque la clave es
 * `HKDF(Argon2id(PIN) ‖ secreto)` con un secreto **no exportable** dentro del
 * Keystore: quien copia `/data` no tiene esa mitad y no puede probar PINes en
 * su maquina. En un PC esa mitad no existe --no hay TEE garantizado-- y toda
 * la defensa contra quien copie la carpeta es lo que el usuario recuerde.
 *
 * Con Argon2id de 128 MiB / t=4 / p=2 (402 ms medidos en esta maquina) y un
 * atacante que pruebe en paralelo:
 *
 * | secreto                | intentos | a 160/s  | a 1000/s |
 * |------------------------|---------:|---------:|---------:|
 * | PIN de 4 cifras        |   10 000 |     31 s |     10 s |
 * | PIN de 6 cifras        |     1e6  |   52 min |    17 min|
 * | PIN de 8 cifras        |     1e8  |  3,6 dias|   14 h   |
 * | frase de 13 palabras   |    2^91  |   nunca  |   nunca  |
 *
 * Por eso el escritorio **exige una frase** y propone una generada. Un PIN
 * corto puede existir encima para bloquear la ventana, pero no descifra nada:
 * lo que abre el almacen es la frase.
 *
 * La lista tiene 128 palabras y la frase 13, o sea **91 bits** exactos. Se
 * muestrea con 7 bits por palabra, y 128 divide a 256 sin resto: no hay sesgo
 * de modulo que corregir. Palabras castellanas cortas, sin tildes ni enes, sin
 * parejas que se confundan al dictarlas.
 */
object Frase {

    /** Palabras de la frase propuesta. 13 × 7 bits = 91 bits. */
    const val PALABRAS_PROPUESTAS = 13

    /** Bits de entropia de una frase generada por [proponer]. */
    const val BITS = PALABRAS_PROPUESTAS * 7

    /** Lo minimo que se acepta, que es lo mismo que exige el sello. */
    const val MINIMO_CARACTERES = SelladoPassphrase.MINIMO_CARACTERES

    val LISTA: List<String> = listOf(
        "abeja", "abril", "acero", "agua", "ala", "alba", "alto", "ambar",
        "ancla", "arbol", "arena", "arroz", "avena", "azul", "bahia", "balsa",
        "banco", "barro", "bosque", "brisa", "bruma", "buho", "cable", "cabra",
        "calle", "campo", "canto", "carbon", "cielo", "cima", "cobre", "cocina",
        "coral", "corcho", "cresta", "cuerda", "dedal", "delta", "duna", "eco",
        "estufa", "faro", "fibra", "fiebre", "flauta", "flecha", "flor", "fresa",
        "fuego", "fuente", "galeon", "ganso", "grano", "granja", "grieta", "gruta",
        "hacha", "harina", "helecho", "hielo", "hierro", "higo", "hilo", "hongo",
        "horno", "huerto", "humo", "isla", "jabon", "jarra", "junco", "labio",
        "lago", "lampara", "lanza", "lapiz", "lava", "leche", "lente", "libro",
        "lima", "limon", "linea", "lino", "loma", "luna", "madera", "maiz",
        "malla", "manto", "mapa", "marea", "menta", "mesa", "miel", "mimbre",
        "monte", "musgo", "nido", "niebla", "nieve", "nogal", "norte", "nube",
        "nuez", "olmo", "orilla", "oro", "pala", "palma", "papel", "pared",
        "pasto", "perla", "pino", "piedra", "pluma", "polvo", "puente", "puerto",
        "rama", "remo", "rio", "roble", "rocio", "rueda", "sal", "salvia",
    )

    init {
        require(LISTA.size == 128) { "La lista tiene que ser de 128 palabras, no ${LISTA.size}" }
        require(LISTA.toSet().size == LISTA.size) { "Hay palabras repetidas en la lista" }
    }

    /**
     * Una frase nueva, lista para que el usuario la copie y la guarde. Sale de
     * [CryptoPrimitives.randomBytes], el mismo generador de todo lo demas.
     */
    fun proponer(palabras: Int = PALABRAS_PROPUESTAS): String {
        val bytes = CryptoPrimitives.randomBytes(palabras)
        return (0 until palabras).joinToString(" ") { LISTA[bytes[it].toInt() and 0x7f] }
    }

    /** Bits de entropia de una frase **generada aqui**; no dice nada de una escrita a mano. */
    fun bitsDe(palabras: Int): Int = palabras * 7

    /**
     * Las palabras de una frase tecleada, limpias: minusculas, sin tildes ni
     * eñes (la lista no las tiene), y con cualquier separador —espacios,
     * comas, saltos de linea, numeros de orden como «3.»— reducido a uno.
     * Una frase dictada por telefono y apuntada en papel vuelve a ser la
     * misma frase (docs/diseno-copia-periodica.md §5.1).
     */
    fun palabrasDe(frase: String): List<String> =
        frase.lowercase()
            .map { c -> SIN_TILDE[c] ?: c }
            .joinToString("")
            .split(Regex("[^a-z]+"))
            .filter { it.isNotEmpty() }

    /** La forma canonica de una frase de la lista: las palabras separadas por un espacio. */
    fun canonica(frase: String): String = palabrasDe(frase).joinToString(" ")

    /** true si la frase son exactamente [palabras] palabras y todas estan en [LISTA]. */
    fun esDeLaLista(frase: String, palabras: Int = PALABRAS_PROPUESTAS): Boolean {
        val p = palabrasDe(frase)
        return p.size == palabras && p.all { it in CONJUNTO }
    }

    private val CONJUNTO: Set<String> by lazy { LISTA.toSet() }

    private val SIN_TILDE: Map<Char, Char> = mapOf(
        'á' to 'a', 'à' to 'a', 'ä' to 'a', 'â' to 'a',
        'é' to 'e', 'è' to 'e', 'ë' to 'e', 'ê' to 'e',
        'í' to 'i', 'ì' to 'i', 'ï' to 'i', 'î' to 'i',
        'ó' to 'o', 'ò' to 'o', 'ö' to 'o', 'ô' to 'o',
        'ú' to 'u', 'ù' to 'u', 'ü' to 'u', 'û' to 'u',
        'ñ' to 'n',
    )

    /**
     * Si una frase escrita a mano vale. Solo mira la longitud, que es lo unico
     * que se puede medir sin mentir: una frase larga puede ser mala (un verso
     * conocido lo es), y decir «segura» por tener 20 caracteres seria
     * exactamente el tipo de promesa que esta aplicacion no hace.
     */
    fun suficiente(frase: CharArray): Boolean = frase.size >= MINIMO_CARACTERES
}
