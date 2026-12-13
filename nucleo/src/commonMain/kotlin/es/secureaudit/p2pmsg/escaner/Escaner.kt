package es.secureaudit.p2pmsg.escaner

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.borrarRecursivo
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.mapaConcurrente
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.privchat.chat.AbridorDocumento
import es.secureaudit.privchat.chat.COPIA_LOCAL_MAX
import es.secureaudit.privchat.chat.ChatEngine

/**
 * Lo que cada plataforma pone para que el escáner funcione: descodificar un
 * JPEG (o la imagen que sea) a píxeles y codificar píxeles a JPEG. Codificar
 * desde los píxeles es lo que garantiza que no viaje nada más: ni EXIF, ni
 * GPS, ni modelo de teléfono (§5 del diseño).
 */
interface CodecImagen {
    /** A píxeles, reducida al leer hasta que el lado mayor no pase de [ladoMax]; null si no es una imagen. */
    fun descodificar(bytes: ByteArray, ladoMax: Int): Raster?

    /** A JPEG de calidad [calidad] (0..100), sin metadatos. */
    fun codificar(r: Raster, calidad: Int): ByteArray
}

/** Los números del escáner, decididos por el usuario el 11-10-2026 (§9 del diseño). */
object EscanerPdf {
    /** Tope de páginas por documento («sin tope o uno muy amplio, por ejemplo 300»). */
    const val MAX_PAGINAS = 300

    /**
     * Lado largo de cada página, en píxeles: unos 205 ppp sobre un A4. El
     * usuario pidió «más calidad» que los 150 ppp propuestos; con esto la
     * letra pequeña de un contrato sigue leyéndose al ampliar.
     */
    const val LADO_PAGINA = 2400

    /** Calidad del JPEG de cada página (la propuesta era 75). */
    const val CALIDAD = 88

    /** Por debajo de esto el PDF se arma en memoria y se manda de una vez; por encima, en flujo. */
    const val EN_MEMORIA = 16L * 1024 * 1024

    /** Filtro por defecto: color (decisión 5). */
    val FILTRO_POR_DEFECTO = FiltroEscaner.COLOR

    /** El lado mayor con el que se descodifica una foto para enderezarla: de sobra para [LADO_PAGINA]. */
    const val LADO_FOTO = 4096

    /**
     * El nombre del archivo: lo que haya escrito la persona, sin barras ni
     * caracteres que un sistema de ficheros no acepte, y acabado en `.pdf`.
     */
    fun nombreLimpio(nombre: String, porDefecto: String): String {
        var n = nombre.map { if (it.code < 32 || it in "\\/:*?\"<>|") ' ' else it }.joinToString("").trim()
        if (n.lowercase().endsWith(".pdf")) n = n.dropLast(4).trim()
        if (n.isEmpty()) n = porDefecto
        return n.take(120) + ".pdf"
    }
}

/**
 * Las páginas de un documento mientras se escanea. Viven en la carpeta
 * privada de la app ([dir]) **cifradas con una clave que solo está en
 * memoria** y se genera para cada documento: si el proceso muere a mitad, lo
 * que queda en disco es ruido sin clave, y se borra al arrancar
 * ([limpiarRestos]). Así nada de lo escaneado está nunca en claro en disco,
 * que es la regla de la casa, y 300 páginas no tienen que caber en memoria.
 */
class PaginasEscaneadas(private val dir: Fichero) {
    private val clave = CryptoPrimitives.randomBytes(32)

    /** Los ficheros de la última preparación ([preparar]). */
    private val finales = ArrayList<Fichero>()

    /** Una página guardada: la hoja ya enderezada, sin filtro ni giro (eso se aplica al final). */
    class Pagina internal constructor(val id: String, internal val fichero: Fichero)

    init {
        dir.mkdirs()
        enUso[dir.name] = true
    }

    fun anadir(jpeg: ByteArray): Pagina {
        val id = CryptoPrimitives.randomBytes(8).joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        val p = Pagina(id, Fichero(dir, "p-$id"))
        guardar(p.fichero, jpeg)
        return p
    }

    /** Cambia la imagen de una página (al volver a recortarla). */
    fun sustituir(p: Pagina, jpeg: ByteArray) = guardar(p.fichero, jpeg)

    fun leer(p: Pagina): ByteArray = abrir(p.fichero)

    fun quitar(p: Pagina) {
        p.fichero.delete()
    }

    /**
     * Borra todo. Sin borrado seguro a propósito: lo que hay en disco está
     * cifrado con una clave que desaparece con este objeto.
     */
    fun cerrar() {
        dir.borrarRecursivo()
        enUso.remove(dir.name)
    }

    /**
     * La vista reducida de una página con su filtro y su giro, para la tira
     * de miniaturas; null si no se puede leer.
     */
    fun miniatura(p: Pagina, filtro: FiltroEscaner, giro: Int, codec: CodecImagen, lado: Int = 360): Raster? {
        val r = codec.descodificar(leer(p), lado) ?: return null
        return Filtros.aplicar(r, filtro).girada(giro)
    }

    /**
     * El documento final: cada página con su filtro y su giro, codificada a
     * JPEG y guardada otra vez cifrada; el PDF se arma después en flujo
     * leyendo de una en una. [progreso] recibe (hechas, total).
     */
    fun preparar(
        orden: List<Pair<Pagina, Int>>,
        filtro: FiltroEscaner,
        codec: CodecImagen,
        titulo: String,
        progreso: (Int, Int) -> Unit = { _, _ -> },
    ): DocumentoPdf {
        require(orden.isNotEmpty()) { "sin páginas" }
        require(orden.size <= EscanerPdf.MAX_PAGINAS) { "más de ${EscanerPdf.MAX_PAGINAS} páginas" }
        // Cada preparación con sus propios ficheros: si se reintenta un envío
        // que falló, las páginas nuevas no pueden pisar las de un documento
        // anterior (lo encontró la prueba de la tubería entera). Las de la
        // preparación anterior ya no sirven y se quitan.
        finales.forEach { it.delete() }
        finales.clear()
        val tanda = CryptoPrimitives.randomBytes(4).joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        val paginas = orden.mapIndexed { i, (p, giro) ->
            progreso(i, orden.size)
            val base = codec.descodificar(leer(p), EscanerPdf.LADO_PAGINA) ?: throw IllegalStateException("página ilegible")
            val jpeg = codec.codificar(Filtros.aplicar(base, filtro).girada(giro), EscanerPdf.CALIDAD)
            val info = Jpeg.info(jpeg) ?: throw IllegalStateException("el codificador no dio un JPEG")
            val f = Fichero(dir, "f-$tanda-$i")
            guardar(f, jpeg)
            finales += f
            PaginaPdf(info.ancho, info.alto, info.componentes, jpeg.size.toLong()) { abrir(f) }
        }
        progreso(orden.size, orden.size)
        return EscritorPdf.preparar(paginas, titulo)
    }

    private fun guardar(f: Fichero, claro: ByteArray) = f.escribirBytes(CryptoPrimitives.aeadEncrypt(clave, AAD, claro))

    private fun abrir(f: Fichero): ByteArray = CryptoPrimitives.aeadDecrypt(clave, AAD, f.leerBytes())

    companion object {
        private val AAD = "privchat-escaner-v1".encodeToByteArray()

        /**
         * Las carpetas de escaneos vivos en este proceso (2.24.0): un PDF que se
         * monta en segundo plano tras volver al chat sigue usando las suyas, y
         * abrir el escáner otra vez no puede borrárselas.
         */
        private val enUso = mapaConcurrente<String, Boolean>()

        /** Lo que dejó un escaneo interrumpido (proceso muerto, teléfono apagado): ilegible, pero se borra. */
        fun limpiarRestos(dir: Fichero) {
            dir.hijos()?.filter { it.name !in enUso }?.forEach { it.borrarRecursivo() }
        }
    }
}

/**
 * El puente entre un PDF que se genera al vuelo y `sendAttachmentStream`,
 * que pide un «origen» y lo abre por el [AbridorDocumento] de la plataforma.
 * Cada plataforma envuelve su abridor con [envolver] al arrancar; un origen
 * `escaner:` solo existe mientras dura [enviar]. Con copia local (todo PDF
 * del escáner está por debajo de `COPIA_LOCAL_MAX`) el motor lo lee una sola
 * vez, dentro de la llamada, y después tira de su propia bóveda.
 */
object OrigenesEscaner {
    private const val PREFIJO = "escaner:"
    private val abiertos = mapaConcurrente<String, DocumentoPdf>()

    fun envolver(siguiente: AbridorDocumento?): AbridorDocumento = AbridorDocumento { origen, desde ->
        if (origen.startsWith(PREFIJO)) {
            abiertos[origen]?.let { doc -> doc.abrir().also { saltar(it, desde) } }
        } else {
            siguiente?.abrir(origen, desde)
        }
    }

    /**
     * Manda el documento: de una vez si es pequeño (el bucket justo, como
     * cualquier adjunto) y en flujo si no.
     */
    fun enviar(engine: ChatEngine, peerId: String, nombre: String, doc: DocumentoPdf, msgId: String? = null) {
        if (doc.tamano <= EscanerPdf.EN_MEMORIA) {
            engine.sendAttachment(peerId, nombre, doc.enMemoria(), msgId = msgId)
            return
        }
        require(doc.tamano <= COPIA_LOCAL_MAX) { "el documento no cabe" }
        val origen = PREFIJO + CryptoPrimitives.randomBytes(12).joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        abiertos[origen] = doc
        try {
            engine.sendAttachmentStream(peerId, nombre, doc.tamano, origen, msgId = msgId)
        } finally {
            abiertos.remove(origen)
        }
    }

    private fun saltar(f: FuenteBytes, n: Long) {
        var quedan = n
        val buf = ByteArray(64 * 1024)
        while (quedan > 0) {
            val r = f.read(buf, 0, minOf(buf.size.toLong(), quedan).toInt())
            if (r < 0) break
            quedan -= r
        }
    }
}
