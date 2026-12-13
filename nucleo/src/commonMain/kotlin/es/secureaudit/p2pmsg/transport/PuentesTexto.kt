package es.secureaudit.p2pmsg.transport

/**
 * Leer, normalizar y clasificar **líneas de puente de Tor**.
 *
 * Vive en `:nucleo` y no en la app porque el escritorio necesita exactamente lo
 * mismo, y esto es un **parser de entrada del usuario que decide si se sale por
 * Tor disfrazado o por conexión directa**. Dos copias de un parser así se
 * separan —una gana un arreglo y la otra no— y la que se quede atrás no falla:
 * miente. Por eso una sola.
 *
 * Aquí está solo lo que no depende de la plataforma. Lo que sí depende —de
 * dónde salen los puentes que vienen con el programa, y dónde está el binario
 * de transportes— se queda en cada lado, porque en Android es
 * `nativeLibraryDir` y en un PC es la carpeta de la aplicación.
 *
 * ## Qué son y qué no esconden
 *
 * Donde se bloquea Tor, lo normal es bloquear la **lista pública de
 * repetidores**. Un puente no está en esa lista. Pero un puente **directo** no
 * esconde que estás usando Tor: el tráfico sigue siendo el protocolo de Tor, y
 * quien mire el contenido de los paquetes lo reconoce. Para eso están los
 * **transportes conectables**, que además disfrazan el tráfico.
 */
object PuentesTexto {

    /** Clave en la tabla `settings`. La misma en la app y en el escritorio. */
    const val CLAVE = "tor_bridges"

    private const val SALTO = "\n"

    /**
     * Transportes que implementa el lyrebird que empaquetamos.
     *
     * Salen de ejecutar el binario con `TOR_PT_CLIENT_TRANSPORTS`, no de la
     * documentación.
     */
    val SOPORTADOS = setOf("obfs4", "snowflake", "meek_lite", "webtunnel")

    /** Qué ha elegido el usuario, deducido de lo que hay guardado. */
    enum class Modo { DIRECTA, INCORPORADOS, PROPIOS }

    fun modoDe(guardado: String, incorporados: String): Modo = when {
        guardado.isBlank() -> Modo.DIRECTA
        guardado.trim() == incorporados.trim() -> Modo.INCORPORADOS
        else -> Modo.PROPIOS
    }

    /**
     * Devuelve el texto con **un puente por línea**, aunque viniera todo pegado.
     *
     * Existe por el fallo 16: al pegar desde un correo o desde la web de Tor los
     * saltos de línea se pierden con facilidad, y entonces [clasifica] veía una
     * sola línea y arti recibía cuatro puentes pegados que no entendía. El
     * usuario veía «1 puente» teniendo cuatro, y tres se tragaban sin decir
     * nada — justo el fallo que esa pantalla existe para evitar.
     *
     * La regla: dentro de una línea, un puente nuevo empieza donde aparece el
     * prefijo `Bridge`, un nombre de transporte, o una `dirección:puerto` que no
     * sea la dirección de un transporte recién nombrado. Los parámetros
     * `clave=valor` (`cert=`, `url=`, `ice=`, `iat-mode=`…) nunca abren puente,
     * aunque lleven algo con pinta de puerto dentro.
     *
     * Sobre texto ya bien partido es la identidad.
     */
    fun normaliza(texto: String): String =
        texto.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .flatMap { linea ->
                if (linea.startsWith("#")) sequenceOf(linea) else separaPegados(linea)
            }
            .joinToString(SALTO)

    private fun separaPegados(linea: String): Sequence<String> {
        val grupos = mutableListOf<MutableList<String>>()
        for (token in linea.split(Regex("\\s+")).filter { it.isNotEmpty() }) {
            val actual = grupos.lastOrNull()
            val abrePuente = when {
                actual == null -> true
                // El token que sigue al prefijo pertenece a ese puente.
                actual.size == 1 && actual[0].equals("Bridge", ignoreCase = true) -> false
                // clave=valor nunca abre puente: "url=https://x:443" o
                // "ice=stun:...:19302" llevan un puerto dentro y partir ahi
                // rompia una linea webtunnel o snowflake por la mitad.
                '=' in token -> false
                token.equals("Bridge", ignoreCase = true) -> true
                // Una direccion:puerto abre puente directo, salvo que sea la
                // direccion del transporte que se acaba de nombrar.
                esDireccion(token) -> !esNombreTransporte(actual.last())
                esNombreTransporte(token) -> true
                else -> false
            }
            if (abrePuente) grupos += mutableListOf(token) else actual!! += token
        }
        return grupos.asSequence().map { it.joinToString(" ") }
    }

    private fun esDireccion(token: String): Boolean =
        token.substringAfterLast(':', "").toIntOrNull() != null

    /**
     * Con forma de nombre de transporte, conocido o no: también un `obfs3` abre
     * puente, para que acabe en [Clasificacion.noSoportados] y no absorbido como
     * parámetro del puente anterior. Se excluyen las huellas (40 hexadecimales),
     * que pueden empezar por letra.
     */
    private fun esNombreTransporte(token: String): Boolean =
        NOMBRE_TRANSPORTE.matches(token) && !HUELLA.matches(token)

    private val NOMBRE_TRANSPORTE = Regex("^[A-Za-z][A-Za-z0-9_-]*$")
    private val HUELLA = Regex("^[0-9a-fA-F]{40}$")

    /**
     * Qué hay en lo que el usuario ha pegado.
     *
     * @param directos líneas que esta versión puede usar.
     * @param invalidos líneas que no son ni una cosa ni la otra.
     */
    data class Clasificacion(
        val directos: Int,
        /**
         * **Líneas** de puente con un transporte que lyrebird ofrece. No es
         * `transportes.size`: ese es un conjunto de nombres, y contar por él
         * hacía que cuatro puentes obfs4 salieran como «1 puente utilizable».
         */
        val conTransporte: Int,
        /** Nombres de transporte pedidos que lyrebird sí ofrece, sin repetir. */
        val transportes: List<String>,
        /** Los que pide el usuario y lyrebird no ofrece. */
        val noSoportados: List<String>,
        val invalidos: Int,
    ) {
        /** Líneas que arti va a poder usar. Si es 0, se sale por Tor directo. */
        val utilizables: Int get() = directos + conTransporte
    }

    /**
     * Separa lo que sirve de lo que no, **antes** de reiniciar Tor.
     *
     * No es un lujo: <https://bridges.torproject.org/> entrega **obfs4 por
     * defecto**. Sin esta comprobación, el lado Rust ignoraría las líneas que no
     * entiende, Tor arrancaría por conexión directa —la que se estaba
     * intentando evitar— y el programa diría «Tor arrancado». Estaría diciendo
     * la verdad y engañando a la vez.
     *
     * La comprobación es a propósito laxa: solo mira la forma del primer campo,
     * que es lo que distingue un puente directo de uno con transporte. Validar
     * de verdad es cosa de arti, que ya lo hace y perdona la línea suelta.
     */
    fun clasifica(lineas: String): Clasificacion {
        var directos = 0
        var conTransporte = 0
        var invalidos = 0
        val transportes = LinkedHashSet<String>()
        val noSoportados = LinkedHashSet<String>()
        // Normalizado antes de contar: varios puentes pegados en una linea
        // tienen que contarse como lo que son, no como una sola (fallo 16).
        for (bruta in normaliza(lineas).lineSequence()) {
            val linea = bruta.trim()
            if (linea.isEmpty() || linea.startsWith("#")) continue
            val limpia = linea.removePrefix("Bridge ").removePrefix("bridge ").trim()
            val campos = limpia.split(Regex("\\s+"))
            val primero = campos.firstOrNull().orEmpty()
            when {
                // "1.2.3.4:443" o "[::1]:443": acaba en :puerto.
                primero.substringAfterLast(':', "").toIntOrNull() != null ->
                    if (campos.size >= 2) directos++ else invalidos++
                // Cualquier otra cosa delante es un nombre de transporte. Se
                // separa lo que lyrebird ofrece de lo que no: pedir un obfs3, o
                // escribir "obsf4", acaba en conexion directa sin avisar si aqui
                // no se distingue.
                primero.isEmpty() || campos.size < 2 -> invalidos++
                primero in SOPORTADOS -> {
                    conTransporte++
                    transportes += primero
                }
                else -> noSoportados += primero
            }
        }
        return Clasificacion(
            directos,
            conTransporte,
            transportes.toList(),
            noSoportados.toList(),
            invalidos,
        )
    }

    /**
     * Los puentes que vienen con el programa, a partir del fichero tal cual:
     * se quitan los comentarios y las líneas vacías.
     *
     * Cada plataforma decide de dónde sale ese texto (un recurso `raw` en
     * Android, un fichero junto a la aplicación en un PC); lo que se hace con
     * él es lo mismo en las dos.
     */
    fun incorporadosDe(texto: String): String =
        texto.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .joinToString(SALTO)
}
