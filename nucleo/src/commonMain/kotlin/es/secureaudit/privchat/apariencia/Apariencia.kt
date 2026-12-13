package es.secureaudit.privchat.apariencia

import kotlin.math.pow

/**
 * **Ajustes → Apariencia**, el modelo común a Android, al PC y al iPhone
 * (fase 3 de docs/diseno-apariencia.md, §5).
 *
 * Aquí no hay Compose ni Android: solo los valores, el formato en que se
 * guardan y los números de color. Cada interfaz tiene su adaptador
 * (`ui/theme/` en Android, `Tema.kt` en la común). El diseño lo ponía en un
 * módulo nuevo `:interfaz`; vive en `:nucleo` porque es el módulo sin Compose
 * que ya usan las tres, y uno nuevo obligaba a tocar todos los guiones de
 * construcción (Mac, WSL, snap, msix) para nada (§14 del diseño).
 *
 * **Los valores por defecto son lo que se veía antes de la fase 3**: quien no
 * toque nada no nota nada.
 *
 * Se guarda en **un solo texto** con la misma clave ([CLAVE]) y el mismo
 * formato en las tres plataformas: `v1;tema=sistema;letra=100;…`. Un campo que
 * no se entiende, o que falta, cae en su valor por defecto; uno desconocido se
 * ignora. Así, una versión vieja que lea el texto de una nueva no se rompe, y
 * al revés tampoco.
 */
data class Apariencia(
    val tema: Tema = Tema.SISTEMA,
    /** Porcentaje que multiplica la escala de letra del sistema; uno de [LETRAS]. */
    val letra: Int = 100,
    val densidad: Densidad = Densidad.COMODA,
    val burbuja: FormaBurbuja = FormaBurbuja.REDONDEADA,
    val colorPropio: ColorBurbuja = ColorBurbuja.VERDE,
    /**
     * El fondo de chat que se usa donde el chat no tiene uno propio: uno de
     * los tokens de `FondosChat`, o null (ninguno). De serie, [FONDO_DE_SERIE]
     * (O98 de docs/diseno-apariencia.md, 14-11).
     */
    val fondo: String? = FONDO_DE_SERIE,
    val animaciones: Animaciones = Animaciones.NORMALES,
    /** Mostrar el último mensaje y el borrador en la lista de chats. */
    val vistaPrevia: Boolean = true,
    /**
     * Mostrar la línea del estado de Tor («Conectando con la red Tor…»): bajo
     * la barra de la lista en Android y el iPhone, en la barra de arriba en el
     * PC (O78 del diseño).
     */
    val estadoTor: Boolean = true,
    /**
     * El color de la app (O4, decisión del usuario del 14-11): botones,
     * enlaces, pestañas, interruptores. **No** el de «verificado», «entregado»
     * ni «conectado», que sigue en el verde de siempre ([PaletaApariencia.VERIFICADO_OSCURO]).
     */
    val acento: Acento = Acento.VERDE,
    /**
     * El color del icono de la app (19-11-2026): la burbuja del icono, con
     * el color claro de [Acento] sobre el fondo oscuro de siempre. Aparte del
     * color de la app: se puede tener la app en azul y el icono en verde. En
     * Android es el icono del lanzador (un `activity-alias` por color); en el
     * PC, el de la ventana y la barra de tareas mientras está abierta; en el
     * iPhone, un icono alternativo del sistema.
     */
    val icono: Acento = Acento.VERDE,
) {
    /** La escala que se aplica sobre la del sistema: 1,0 = 100 %. */
    val escalaLetra: Float get() = letra / 100f

    fun texto(): String = buildString {
        append(VERSION)
        append(";tema=").append(tema.texto)
        append(";letra=").append(letra)
        append(";densidad=").append(densidad.texto)
        append(";burbuja=").append(burbuja.texto)
        append(";color=").append(colorPropio.texto)
        append(";fondo=").append(fondo ?: LISO)
        append(";animaciones=").append(animaciones.texto)
        append(";previa=").append(if (vistaPrevia) "si" else "no")
        append(";tor=").append(if (estadoTor) "si" else "no")
        append(";acento=").append(acento.texto)
        append(";icono=").append(icono.texto)
    }

    /** true si no cambia nada respecto a lo de antes de la fase 3 (salvo el tema). */
    val esPorDefecto: Boolean get() = copy(tema = Tema.SISTEMA) == Apariencia()

    companion object {
        /** La clave, igual en SharedPreferences (Android) y en el almacén (común) y en la copia. */
        const val CLAVE = "apariencia"
        const val VERSION = "v1"
        /**
         * Hasta el 14-11, «ninguno» era a la vez «sin fondo» y «sin elegir»
         * (era lo de serie). Al llegar el fondo de serie nuevo, el usuario
         * decidió que lo vea todo el mundo: un «ninguno» guardado se lee como
         * [FONDO_DE_SERIE], y «Ninguno» elegido a partir de ahora se guarda
         * como [LISO]. Una versión vieja no conoce ni «liso» ni «privchat» y
         * los lee como ninguno: no se rompe.
         */
        private const val NINGUNO = "ninguno"
        private const val LISO = "liso"

        /** El fondo de serie (O98): garabatos propios de PrivChat. */
        const val FONDO_DE_SERIE = "privchat"

        /** Los tamaños de letra que se ofrecen, en %. */
        val LETRAS: List<Int> = listOf(85, 100, 115, 130, 150)

        /**
         * Lee el texto guardado. [temaGuardado] es el tema de la clave vieja
         * (`tema` en Android, `escritorio_tema` en la común), que **manda sobre
         * el del texto**: así un ajuste viejo, o una copia de antes de la fase
         * 3 restaurada encima, no se pierde. Sin texto, todo lo demás va por
         * defecto, que es la migración: quien venía de antes solo tenía tema.
         */
        fun de(texto: String?, temaGuardado: String? = null): Apariencia {
            val campos = texto.orEmpty().split(';')
                .mapNotNull { trozo ->
                    val i = trozo.indexOf('=')
                    if (i <= 0) null else trozo.substring(0, i).trim() to trozo.substring(i + 1).trim()
                }.toMap()
            val base = Apariencia()
            val temaTexto = temaGuardado?.takeIf { it.isNotBlank() } ?: campos["tema"]
            return Apariencia(
                tema = Tema.de(temaTexto),
                letra = campos["letra"]?.toIntOrNull()?.takeIf { it in LETRAS } ?: base.letra,
                densidad = Densidad.entries.firstOrNull { it.texto == campos["densidad"] } ?: base.densidad,
                burbuja = FormaBurbuja.entries.firstOrNull { it.texto == campos["burbuja"] } ?: base.burbuja,
                colorPropio = ColorBurbuja.entries.firstOrNull { it.texto == campos["color"] } ?: base.colorPropio,
                fondo = when (val f = campos["fondo"]) {
                    LISO -> null
                    in FONDOS -> f
                    else -> FONDO_DE_SERIE // sin campo, «ninguno» de antes del 14-11 o uno desconocido
                },
                animaciones = Animaciones.entries.firstOrNull { it.texto == campos["animaciones"] } ?: base.animaciones,
                vistaPrevia = campos["previa"] != "no",
                estadoTor = campos["tor"] != "no",
                acento = Acento.entries.firstOrNull { it.texto == campos["acento"] } ?: base.acento,
                icono = Acento.entries.firstOrNull { it.texto == campos["icono"] } ?: base.icono,
            )
        }

        /**
         * Los fondos que se pueden elegir, los mismos tokens que `FondosChat`
         * de las dos interfaces (seis degradados y siete dibujos, el primero
         * el de serie). Un token desconocido cae en el de serie.
         */
        val FONDOS: List<String> = listOf(
            "oceano", "bosque", "ocaso", "lavanda", "arena", "grafito",
            FONDO_DE_SERIE, "puntos", "lineas", "rejilla", "ondas", "hojas", "garabatos",
        )
    }
}

/**
 * El tema. **Negro** es el oscuro con el fondo a `#000000`: en una pantalla
 * OLED los píxeles negros están apagados (batería) y se lee menos desde el
 * asiento de al lado. El verde y el rojo son los del oscuro.
 */
enum class Tema(val texto: String) {
    SISTEMA("sistema"),
    CLARO("claro"),
    OSCURO("oscuro"),
    NEGRO("negro"),
    ;

    companion object {
        /**
         * Igual que antes de la fase 3: vacío o «sistema» → el del sistema;
         * «claro» → claro; cualquier otra cosa → oscuro (es lo que hacían Android
         * y la común con un texto desconocido).
         */
        fun de(texto: String?): Tema = when (texto?.trim()) {
            null, "", "sistema" -> SISTEMA
            "claro" -> CLARO
            "negro" -> NEGRO
            else -> OSCURO
        }
    }
}

/**
 * Cuánto aire hay en la lista y en el chat. Cómoda son las medidas de
 * siempre; compacta cabe más en la pantalla.
 */
enum class Densidad(
    val texto: String,
    /** Relleno de una fila de la lista de chats, en dp. */
    val rellenoFila: Int,
    /** Separación entre mensajes, en dp. */
    val separacion: Int,
    /** Separación entre filas de la lista de chats, en dp. */
    val separacionLista: Int,
    /** Relleno de la burbuja: horizontal y vertical, en dp. */
    val burbujaH: Int,
    val burbujaV: Int,
) {
    COMODA("comoda", rellenoFila = 14, separacion = 6, separacionLista = 8, burbujaH = 14, burbujaV = 10),
    COMPACTA("compacta", rellenoFila = 9, separacion = 2, separacionLista = 4, burbujaH = 12, burbujaV = 6),
}

/** La forma de las burbujas: el radio de las esquinas y el de la esquina de la cola, en dp. */
enum class FormaBurbuja(val texto: String, val radio: Int, val cola: Int) {
    REDONDEADA("redondeada", radio = 18, cola = 4),
    SUAVE("suave", radio = 12, cola = 4),
    RECTA("recta", radio = 6, cola = 6),
    SIN_COLA("sincola", radio = 18, cola = 18),
}

/**
 * El color de **mis** burbujas: solo su fondo y su texto. Botones,
 * interruptores y «verificado» siguen en verde, porque ahí el verde significa
 * algo. **Ningún rojo**: se leería como un aviso.
 *
 * Los colores van como ARGB: fondo y texto en claro, y fondo y texto en oscuro
 * (el negro usa los del oscuro). VERDE son `primaryContainer` y
 * `onPrimaryContainer` de siempre, exactos. Cada pareja tiene que dar al menos
 * 4,5:1 (lo comprueba `AparienciaTest`).
 */
enum class ColorBurbuja(
    val texto: String,
    val fondoClaro: Long,
    val textoClaro: Long,
    val fondoOscuro: Long,
    val textoOscuro: Long,
) {
    VERDE("verde", 0xFFD3F3E3, 0xFF0A4A31, 0xFF0E3D2A, 0xFFB6F5D6),
    AZUL("azul", 0xFFD6E8FA, 0xFF0B3A63, 0xFF0D3A5C, 0xFFC4E2FF),
    VIOLETA("violeta", 0xFFEAE3FB, 0xFF3B2470, 0xFF33245C, 0xFFE2D6FF),
    ROSA("rosa", 0xFFF9DCEC, 0xFF6A1B4D, 0xFF52193F, 0xFFFFD3EC),
    AMBAR("ambar", 0xFFFBEBC4, 0xFF553A00, 0xFF443106, 0xFFFFE3A3),
    GRAFITO("grafito", 0xFFE1E6EB, 0xFF1F262E, 0xFF2C333B, 0xFFE8EDF2),
    ;

    fun colorFondo(oscuro: Boolean): Long = if (oscuro) fondoOscuro else fondoClaro
    fun colorTexto(oscuro: Boolean): Long = if (oscuro) textoOscuro else textoClaro
}

/**
 * El color de la app (O4): el `primary` de Material y su familia, en claro y
 * en oscuro (el negro usa los del oscuro). VERDE es el de siempre, exacto
 * (`ui/theme/Color.kt` de Android y `Tema.kt` de la común). **Ningún rojo**:
 * se leería como un aviso. El verde de «verificado» no cambia con esto.
 *
 * Por tema: el color, el texto encima, el fondo suave (`primaryContainer`) y
 * su texto. Cada pareja da al menos 4,5:1, y el color sobre el fondo de la app
 * también (lo comprueba `AparienciaTest`).
 */
enum class Acento(
    val texto: String,
    val oscuro: Long,
    val sobreOscuro: Long,
    val contenedorOscuro: Long,
    val sobreContenedorOscuro: Long,
    val claro: Long,
    val sobreClaro: Long,
    val contenedorClaro: Long,
    val sobreContenedorClaro: Long,
) {
    VERDE("verde", 0xFF5EE3A1, 0xFF0B0E11, 0xFF0E3D2A, 0xFFB6F5D6, 0xFF0F7A52, 0xFFFFFFFF, 0xFFD3F3E3, 0xFF0A4A31),
    AZUL("azul", 0xFF7CC4FF, 0xFF0B0E11, 0xFF0D3A5C, 0xFFC4E2FF, 0xFF1565C0, 0xFFFFFFFF, 0xFFD6E8FA, 0xFF0B3A63),
    VIOLETA("violeta", 0xFFB9A2FF, 0xFF0B0E11, 0xFF33245C, 0xFFE2D6FF, 0xFF6A4BC4, 0xFFFFFFFF, 0xFFEAE3FB, 0xFF3B2470),
    ROSA("rosa", 0xFFFF8CC6, 0xFF0B0E11, 0xFF52193F, 0xFFFFD3EC, 0xFFB0306F, 0xFFFFFFFF, 0xFFF9DCEC, 0xFF6A1B4D),
    AMBAR("ambar", 0xFFFFC857, 0xFF0B0E11, 0xFF443106, 0xFFFFE3A3, 0xFF8A5A00, 0xFFFFFFFF, 0xFFFBEBC4, 0xFF553A00),
    ;

    fun color(oscuro: Boolean): Long = if (oscuro) this.oscuro else claro
    fun sobre(oscuro: Boolean): Long = if (oscuro) sobreOscuro else sobreClaro
    fun contenedor(oscuro: Boolean): Long = if (oscuro) contenedorOscuro else contenedorClaro
    fun sobreContenedor(oscuro: Boolean): Long = if (oscuro) sobreContenedorOscuro else sobreContenedorClaro
}

/**
 * Normales o reducidas. Reducidas quita las transiciones que pinta PrivChat
 * (desplazamientos animados, apariciones, pulsos). Las internas de Material 3
 * (el interruptor, las fichas) no se pueden apagar, y el texto de ayuda no
 * promete lo contrario. Si el sistema pide menos movimiento, se reducen
 * aunque aquí diga normales.
 */
enum class Animaciones(val texto: String) {
    NORMALES("normales"),
    REDUCIDAS("reducidas"),
}

/** Los números de la paleta que la fase 3 añade (el resto vive en cada `Tema`). */
object PaletaApariencia {
    /** Fondo y superficie del tema negro. */
    const val NEGRO_FONDO: Long = 0xFF000000
    /** Tarjetas y barras del tema negro: un escalón por encima del negro. */
    const val NEGRO_ELEVADO: Long = 0xFF0E1115

    /**
     * El verde que **significa** algo (O4): verificado en persona, entregado,
     * conectado, cifrado. No cambia con el color de la app ([Acento]): es el
     * `primary` de siempre en oscuro (y negro) y en claro.
     */
    const val VERIFICADO_OSCURO: Long = 0xFF5EE3A1
    const val VERIFICADO_CLARO: Long = 0xFF0F7A52

    fun verificado(oscuro: Boolean): Long = if (oscuro) VERIFICADO_OSCURO else VERIFICADO_CLARO
}

/** Contraste WCAG 2 entre dos colores ARGB opacos (1 a 21). */
fun contraste(a: Long, b: Long): Double {
    val la = luminancia(a)
    val lb = luminancia(b)
    return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
}

private fun luminancia(argb: Long): Double {
    fun canal(c: Long): Double {
        val s = (c and 0xFF) / 255.0
        return if (s <= 0.03928) s / 12.92 else ((s + 0.055) / 1.055).pow(2.4)
    }
    return 0.2126 * canal(argb shr 16) + 0.7152 * canal(argb shr 8) + 0.0722 * canal(argb)
}
