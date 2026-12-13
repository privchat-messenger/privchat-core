package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.comun.deHex

/**
 * Los paquetes de idioma que esta versión de la app acepta
 * (docs/diseno-traduccion-chats.md §5.2). La **huella** de cada uno va aquí,
 * dentro de la app firmada: la firma del APK, del msix, del .deb y de las
 * apps de Apple es la que da fe del modelo. Cambiar un modelo es sacar una
 * versión.
 *
 * Un paquete «texto-xx» lleva los dos sentidos con el inglés (xx→en y en→xx):
 * los modelos de Mozilla pivotan por el inglés. Todos pesan lo mismo
 * ([TROZOS_TEXTO] MiB, con relleno) para que el tamaño no diga el idioma.
 */
object ModelosConocidos {

    class Paquete(val id: String, val idioma: String, val huella: String, val trozos: Int) {
        fun huellaBytes(): ByteArray = huella.deHex()
    }

    /** 112 MiB: cabe el mayor (chino, 101,6 MiB). */
    const val TROZOS_TEXTO = 112

    /** 64 MiB: Whisper `base` q5_1 (57 MiB) y el detector de voz (0,9 MiB). */
    const val TROZOS_VOZ = 64

    /** El paquete de transcribir notas de voz (§9): uno para todos los idiomas. */
    const val ID_VOZ = "voz-base"
    const val VOZ_MODELO = "voz.modelo"
    const val VOZ_DETECTOR = "voz.detector"

    /**
     * 144 MiB: Supertonic-3 int8 (138,6 MiB entre sus siete ficheros), la voz
     * sintética de Android y Linux (F3, §4.3).
     */
    const val TROZOS_HABLA = 144

    /** El paquete de «Escuchar la traducción» donde no hay voces del sistema: uno para todos sus idiomas. */
    const val ID_HABLA = "habla-st3"
    const val HABLA_DURACION = "habla.duracion"
    const val HABLA_TEXTO = "habla.texto"
    const val HABLA_VECTOR = "habla.vector"
    const val HABLA_VOCODER = "habla.vocoder"
    const val HABLA_JSON = "habla.json"
    const val HABLA_INDICE = "habla.indice"
    const val HABLA_ESTILO = "habla.estilo"
    val HABLA_FICHEROS = listOf(HABLA_JSON, HABLA_INDICE, HABLA_ESTILO, HABLA_DURACION, HABLA_TEXTO, HABLA_VECTOR, HABLA_VOCODER)

    /** De los idiomas de la app, los que Supertonic-3 sabe leer: ni chino ni persa. */
    val IDIOMAS_HABLA = setOf("en", "es", "ru", "fr", "de", "pt", "ar", "uk", "tr", "it")

    const val PIVOTE = "en"

    fun idTexto(idioma: String) = "texto-$idioma"

    /**
     * Generado por `herramientas/modelos/empaquetar.py`, que baja los modelos
     * de Mozilla, comprueba sus SHA-256 contra el registro de Mozilla y monta
     * los paquetes. No editar a mano.
     */
    private val DE_TEXTO: List<Paquete> = listOf(
        // <paquetes>
        Paquete("texto-es", "es", "59c324bfabc9fd710c859337fa83175aca50e5ea4e5932bada4d6b874b2d2a3f", TROZOS_TEXTO),
        Paquete("texto-ru", "ru", "3504c25bba94dc2d1ba5a2829250aa4efda3ad665a795e6598967d11d3b19ef6", TROZOS_TEXTO),
        Paquete("texto-zh", "zh", "32314acb45ec36572e2c272a5bddaede6476d8db005b5a251feabbcb6a1702c3", TROZOS_TEXTO),
        Paquete("texto-fr", "fr", "d0a8f4edaa5b1078c1097383b28bbb50f970c86ef3561e1ffd49c2fd3d50d844", TROZOS_TEXTO),
        Paquete("texto-de", "de", "10d6fdd8109757107d5aae2d93c4421a111a5fd61e6fc04e1e8ba6d5e647e425", TROZOS_TEXTO),
        Paquete("texto-pt", "pt", "4e25f4fc61557b0b6409dfd01f52c0121a7eaeda2ce30e59f1be032e6f22d1ff", TROZOS_TEXTO),
        Paquete("texto-ar", "ar", "9e30caa8462bb50d51db4841b02f27adc2c805097757be2473742a721046c72f", TROZOS_TEXTO),
        Paquete("texto-uk", "uk", "3a912639d2839b46d574d927c98c50e2736864081ea2ade5ac4ff7e8f0cea3af", TROZOS_TEXTO),
        Paquete("texto-tr", "tr", "1c2e1d8f168a52e762d66fea4420294af88a04c15a268ce0cef53242a2823ce2", TROZOS_TEXTO),
        Paquete("texto-fa", "fa", "cfd42c1823db26bb987227818ebd1668013ad452c46d31e191d3d4d6cf72bb8e", TROZOS_TEXTO),
        Paquete("texto-it", "it", "5064ee7ba289c890c6ecadc86fa0773935d80086ae869a30609c3a2818a1c504", TROZOS_TEXTO),
        // </paquetes>
    )

    /**
     * Generado por `herramientas/modelos/empaquetar-voz.py` (Whisper `base`
     * q5_1 de OpenAI y Silero VAD, los dos MIT, con sus SHA-256 escritos en el
     * guion). No editar a mano.
     */
    private val DE_VOZ: List<Paquete> = listOf(
        // <voz>
        Paquete("voz-base", "", "33d9f09009c99f7e62adccb167a5a1fb12c5c24f622486abf4f76477a12bf558", TROZOS_VOZ),
        // </voz>
    )

    /**
     * Generado por `herramientas/modelos/empaquetar-habla.py` (Supertonic-3
     * int8 tal como lo reparte sherpa-onnx; pesos OpenRAIL-M, con sus SHA-256
     * escritos en el guion). No editar a mano.
     */
    private val DE_HABLA: List<Paquete> = listOf(
        // <habla>
        Paquete("habla-st3", "", "7a00adff69d31038cad3375c18ebed5251a61731cffa392d919d851c40042dc5", TROZOS_HABLA),
        // </habla>
    )

    val PAQUETES: List<Paquete> = DE_TEXTO + DE_VOZ + DE_HABLA

    fun voz(): Paquete? = PAQUETES.firstOrNull { it.id == ID_VOZ }

    fun habla(): Paquete? = PAQUETES.firstOrNull { it.id == ID_HABLA }

    fun texto(idioma: String): Paquete? = PAQUETES.firstOrNull { it.id == idTexto(idioma) }

    /** Los idiomas con paquete en esta versión, más el pivote (que no necesita ninguno). */
    fun idiomas(): List<String> = listOf(PIVOTE) + PAQUETES.filter { it.id.startsWith("texto-") }.map { it.idioma }

    /** Nombres de los ficheros de un sentido dentro de su paquete. */
    fun modelo(origen: String, destino: String) = "$origen$destino.modelo"
    fun lista(origen: String, destino: String) = "$origen$destino.lista"
    fun vocab(origen: String, destino: String) = "$origen$destino.vocab"
    fun vocabOrigen(origen: String, destino: String) = "$origen$destino.vocab_o"
    fun vocabDestino(origen: String, destino: String) = "$origen$destino.vocab_d"
}
