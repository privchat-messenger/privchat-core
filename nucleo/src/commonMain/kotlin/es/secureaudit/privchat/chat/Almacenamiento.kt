package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.ImagenAnimada
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.ultimaModificacion
import es.secureaudit.p2pmsg.storage.SecureDelete

/*
 * **Ajustes → Almacenamiento** (19-11-2026): qué ocupa PrivChat en este
 * aparato y cómo liberar sitio. Común a Android, el PC y el iPhone: aquí se
 * mide y se borra; cada interfaz solo pinta y dice qué carpetas son suyas
 * ([CarpetasAlmacen]).
 *
 * Lo único que se puede borrar desde aquí es lo que no rompe nada:
 *  - archivos de un chat (fotos, vídeos, notas de voz, documentos): se
 *    borran **en este aparato**, como «Eliminar para mí»; el contacto
 *    conserva los suyos. Los que tienen fecha en la agenda se quedan.
 *  - los temporales: lo que la app deja en la caché y no está usando.
 * La base de mensajes, el monedero, los mapas y Tor solo se miden: los
 * mapas se gestionan en su pantalla, y la caché de Tor no se toca porque
 * rehacerla es volver a bajar el directorio entero de la red.
 */

/** La clase de un archivo, para agruparlos y para su icono. */
enum class ClaseArchivo {
    FOTO, VIDEO, VOZ, AUDIO, DOCUMENTO, OTRO, HISTORIA;

    companion object {
        /** Por el nombre (y el tipo de mensaje: `voz` es la nota Codec2 de la malla, `reel` una historia). */
        fun de(nombre: String, tipoMensaje: String = "attachment"): ClaseArchivo {
            if (tipoMensaje == "reel") return HISTORIA
            if (tipoMensaje == "voz") return VOZ
            val n = nombre.substringAfterLast('/')
            val ext = n.substringAfterLast('.', "").lowercase()
            return when {
                ImagenAnimada.esPegatina(n) || n.startsWith(ImagenAnimada.PREFIJO_GIF) || ext == "gif" -> FOTO
                ext in EXT_PREVIA_IMAGEN -> FOTO
                ext in EXT_PREVIA_VIDEO -> VIDEO
                (n.startsWith("nota-voz-") || n.startsWith("voz-")) && ext in EXT_PREVIA_AUDIO -> VOZ
                ext in EXT_PREVIA_AUDIO -> AUDIO
                ext in EXT_DOCUMENTO -> DOCUMENTO
                else -> OTRO
            }
        }

        private val EXT_DOCUMENTO = setOf(
            "pdf", "txt", "doc", "docx", "odt", "rtf", "xls", "xlsx", "ods", "csv", "ppt", "pptx", "odp", "epub",
        )
    }
}

/** Un archivo guardado en un chat. [chatId] es el contacto, el grupo o Mis notas. */
data class ArchivoChat(
    val msgId: String,
    val chatId: String,
    val nombre: String,
    val bytes: Long,
    /** Segundos Unix, como `created_at`. */
    val fecha: Double,
    val clase: ClaseArchivo,
    val saliente: Boolean,
    /** Con fecha en la agenda: no se borra al vaciar los archivos del chat. */
    val conAgenda: Boolean,
)

/** Lo que ocupan los archivos de un chat. */
data class UsoChat(val chatId: String, val bytes: Long, val archivos: Int, val porClase: Map<ClaseArchivo, Long>)

/** Todos los archivos de los chats, medidos. Las historias van aparte: caducan solas. */
data class UsoArchivos(val archivos: List<ArchivoChat>) {
    val historias: List<ArchivoChat> get() = archivos.filter { it.clase == ClaseArchivo.HISTORIA }
    val deChats: List<ArchivoChat> get() = archivos.filter { it.clase != ClaseArchivo.HISTORIA }
    val bytesChats: Long get() = deChats.sumOf { it.bytes }
    val bytesHistorias: Long get() = historias.sumOf { it.bytes }

    /** Los chats con algún archivo, del que más ocupa al que menos. */
    val porChat: List<UsoChat>
        get() = deChats.groupBy { it.chatId }.map { (chat, lista) ->
            UsoChat(
                chatId = chat,
                bytes = lista.sumOf { it.bytes },
                archivos = lista.size,
                porClase = lista.groupBy { it.clase }.mapValues { (_, l) -> l.sumOf { it.bytes } },
            )
        }.sortedByDescending { it.bytes }

    /** Los [cuantos] más grandes de todos los chats. */
    fun masGrandes(cuantos: Int): List<ArchivoChat> = deChats.sortedByDescending { it.bytes }.take(cuantos)

    /** Los de [chatId], del más grande al más pequeño. */
    fun deChat(chatId: String): List<ArchivoChat> = deChats.filter { it.chatId == chatId }.sortedByDescending { it.bytes }
}

/** Una parte de lo que ocupa la app, para la barra y la lista de Almacenamiento. */
enum class ParteAlmacen { MENSAJES, ARCHIVOS, HISTORIAS, CANALES, DIRECTOS, MAPAS, MONEDERO, RED_TOR, TEMPORALES }

/**
 * Las carpetas de cada parte en esta plataforma. [archivos] es la carpeta de
 * adjuntos: lo que hay en ella y no es de ningún mensaje (fragmentos de una
 * recepción a medias, por ejemplo) cuenta como archivos aunque no salga en
 * ningún chat.
 */
class CarpetasAlmacen(
    val mensajes: List<Fichero>,
    val archivos: Fichero,
    /** Otras carpetas que cuentan como archivos (en el iPhone, las copias de lo que se está enviando). */
    val archivosExtra: List<Fichero> = emptyList(),
    val canales: List<Fichero> = emptyList(),
    /** Lo guardado de los directos de mis canales (un directo, una carpeta de segmentos cifrados): va aparte de los canales. */
    val directos: List<Fichero> = emptyList(),
    val mapas: List<Fichero> = emptyList(),
    val monedero: List<Fichero> = emptyList(),
    val redTor: List<Fichero> = emptyList(),
    /** Lo que se puede vaciar con «Vaciar temporales»: sus hijos, no ellas. */
    val temporales: List<Fichero> = emptyList(),
    /**
     * Hijos de [temporales] que no se tocan nunca: la caché de Tor si vive
     * ahí, y las páginas de un escaneo, que un envío largo puede seguir
     * necesitando días después.
     */
    val nuncaVaciar: Set<String> = emptySet(),
)

/** Lo medido: bytes por parte, más los archivos de los chats con su detalle. */
data class MedidaAlmacen(val partes: Map<ParteAlmacen, Long>, val archivos: UsoArchivos) {
    val total: Long get() = partes.values.sum()
}

object Almacenamiento {

    /** Lo que ocupa [f], entero si es una carpeta. Lee el disco: fuera del hilo que pinta. */
    fun tamanoDe(f: Fichero): Long = runCatching {
        when {
            !f.exists() -> 0L
            f.isDirectory() -> f.hijos().orEmpty().sumOf { tamanoDe(it) }
            else -> f.length()
        }
    }.getOrDefault(0L)

    /**
     * Lo guardado de los directos, **sin lo que ya está apartado para sobrescribirse y borrarse** (O290, P1): eso ya
     * no es de ningún directo y se va solo en unos segundos; contarlo haría que la línea no bajara al pulsar la papelera.
     */
    private fun tamanoDeDirectos(dir: Fichero): Long = runCatching {
        dir.hijos().orEmpty().filter { !it.name.startsWith(DirectosCanal.PREFIJO_BORRAR) }.sumOf { tamanoDe(it) }
    }.getOrDefault(0L)

    /** Mide todo. [uso] viene del motor ([ChatEngine.usoDeArchivos]). */
    fun medir(carpetas: CarpetasAlmacen, uso: UsoArchivos): MedidaAlmacen {
        val carpetaArchivos = tamanoDe(carpetas.archivos) + carpetas.archivosExtra.sumOf { tamanoDe(it) }
        val historias = uso.bytesHistorias
        val partes = linkedMapOf(
            ParteAlmacen.MENSAJES to carpetas.mensajes.sumOf { tamanoDe(it) },
            ParteAlmacen.ARCHIVOS to maxOf(uso.bytesChats, carpetaArchivos - historias),
            ParteAlmacen.HISTORIAS to historias,
            ParteAlmacen.CANALES to carpetas.canales.sumOf { tamanoDe(it) },
            ParteAlmacen.DIRECTOS to carpetas.directos.sumOf { tamanoDeDirectos(it) },
            ParteAlmacen.MAPAS to carpetas.mapas.sumOf { tamanoDe(it) },
            ParteAlmacen.MONEDERO to carpetas.monedero.sumOf { tamanoDe(it) },
            ParteAlmacen.RED_TOR to carpetas.redTor.sumOf { tamanoDe(it) },
            ParteAlmacen.TEMPORALES to temporalesDe(carpetas).sumOf { tamanoDe(it) },
        )
        return MedidaAlmacen(partes, uso)
    }

    /** Los temporales que se pueden vaciar: hijos de las carpetas temporales, salvo los protegidos. */
    private fun temporalesDe(carpetas: CarpetasAlmacen): List<Fichero> =
        carpetas.temporales.flatMap { it.hijos().orEmpty() }.filter { it.getName() !in carpetas.nuncaVaciar }

    /**
     * Vacía los temporales que llevan al menos [margenMs] sin tocarse: lo que
     * se está usando ahora (una copia a medias, un escaneo, un vídeo que se
     * está mandando) se ha tocado hace nada y se queda. Devuelve los bytes
     * liberados. Fuera del hilo que pinta.
     */
    fun vaciarTemporales(carpetas: CarpetasAlmacen, margenMs: Long = MARGEN_TEMPORALES_MS): Long {
        val limite = ahoraMs() - margenMs
        var liberado = 0L
        for (f in temporalesDe(carpetas)) {
            if (recienteDentro(f, limite)) continue
            val tam = tamanoDe(f)
            runCatching { if (f.isDirectory()) SecureDelete.wipeDirectory(f) else SecureDelete.wipe(f) }
            liberado += tam - tamanoDe(f)
        }
        return liberado
    }

    /** Si [f], o algo dentro, se ha tocado después de [limite]. Ante la duda, sí: no se borra. */
    private fun recienteDentro(f: Fichero, limite: Long): Boolean = runCatching {
        if (f.ultimaModificacion() > limite) return@runCatching true
        if (f.isDirectory()) f.hijos().orEmpty().any { recienteDentro(it, limite) } else false
    }.getOrDefault(true)

    /** Lo que tiene que llevar un temporal sin tocarse para poder vaciarlo. */
    const val MARGEN_TEMPORALES_MS: Long = 15 * 60 * 1000L
}
