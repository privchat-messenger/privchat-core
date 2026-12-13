package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.HashSha256
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.sha256
import es.secureaudit.p2pmsg.comun.usableSpace
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.storage.ContentVault
import es.secureaudit.p2pmsg.storage.SecureDelete
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.coroutineContext

/**
 * La red de los modelos, y nada más: un GET por Tor a privchat.wiki. En
 * producción es `TorTransport.torHttpGetBytes`; en las pruebas, un espía.
 */
fun interface DescargadorModelos {
    /** Bloquea. Los bytes de `/m/<huella>/<que>` si el servidor contestó 200; null en cualquier otro caso. */
    fun obtener(huella: String, que: String): ByteArray?
}

/**
 * Los paquetes de idioma (docs/diseno-traduccion-chats.md §5 y §11): de dónde
 * salen, cómo se bajan y dónde se guardan.
 *
 * - Se sirven en **trozos de exactamente 1 MiB** (`/m/<huella>/<n>`), que es
 *   lo que cabe en el GET por Tor de hoy, y todos los paquetes de una clase
 *   pesan lo mismo (relleno): quien mire la conexión no distingue el idioma.
 * - La **huella** de un paquete va escrita en la app firmada
 *   ([ModelosConocidos]) y es el SHA-256 de su **índice** (`/m/<huella>/i`):
 *   los SHA-256 de cada trozo, seguidos. Así cada trozo se comprueba al
 *   llegar, uno malo se vuelve a pedir en vez de tirar 112 MiB, y nada que no
 *   salga de esa huella llega al disco.
 * - Cada trozo se escribe **cifrado** en un fichero del ContentVault por
 *   fragmentos (v3), en su sitio: si el proceso muere, se sigue donde se quedó.
 *   El nombre del fichero es al azar: en disco nada dice qué idioma es.
 * - **Nunca se baja nada solo**: solo cuando la persona lo pide ([descargar]).
 */
class GestorModelos(
    private val dir: Fichero,
    private val indice: IndiceTraduccion,
    /** La clave de contenido vigente (cambia con el PIN). */
    private val clave: () -> ByteArray,
    private val red: DescargadorModelos,
    /** true si Tor está publicado: sin eso no se pide nada. */
    private val torEnLinea: () -> Boolean,
    /** Donde corren las peticiones bloqueantes y el disco (IO en cada plataforma). */
    private val despachador: CoroutineDispatcher,
    private val conocidos: List<ModelosConocidos.Paquete> = ModelosConocidos.PAQUETES,
) {
    sealed class Estado {
        object Ausente : Estado()
        /** [hechos] de [total] trozos; [esperando] si ahora mismo no hay Tor. */
        data class Bajando(val hechos: Int, val total: Int, val esperando: Boolean = false) : Estado()
        object Listo : Estado()
        data class Fallo(val motivo: Motivo) : Estado()
    }

    enum class Motivo { SIN_ESPACIO, NO_CUADRA, RED }

    private val ambito = CoroutineScope(SupervisorJob() + despachador)
    private val cerrojo = Mutex()
    private val trabajos = HashMap<String, Job>()
    private val _estados = MutableStateFlow<Map<String, Estado>>(emptyMap())

    /** El estado de cada paquete conocido, para pintarlo. */
    val estados: StateFlow<Map<String, Estado>> = _estados.asStateFlow()

    init {
        val guardados = indice.paquetes().associateBy { it.paquete }
        _estados.value = conocidos.associate { p ->
            val g = guardados[p.id]
            p.id to when {
                g == null || g.huella != p.huella -> Estado.Ausente
                g.listo && fichero(g.fichero)?.isFile() == true -> Estado.Listo
                // A medias: no se reanuda solo. Se enseña como ausente y sigue al pedirlo.
                else -> Estado.Ausente
            }
        }
        ambito.launch { runCatching { limpiarHuerfanos() } }
    }

    fun estado(id: String): Estado = _estados.value[id] ?: Estado.Ausente
    fun listo(id: String): Boolean = estado(id) is Estado.Listo

    /** Bytes en disco de lo descargado (enteros y a medias). */
    fun bytesEnDisco(): Long = dir.hijos()?.sumOf { it.length() } ?: 0L

    /**
     * Empieza (o sigue) la descarga. No hace nada si ya está o ya baja.
     * La decisión de Wi-Fi o datos es de quien llama: aquí no se mira.
     */
    fun descargar(id: String) {
        val p = conocidos.firstOrNull { it.id == id } ?: return
        ambito.launch {
            cerrojo.withLock {
                if (estado(id) is Estado.Listo || trabajos[id]?.isActive == true) return@withLock
                trabajos[id] = ambito.launch {
                    try {
                        bajar(p)
                    } catch (e: CancellationException) {
                        poner(id, Estado.Ausente)
                        throw e
                    } catch (e: Throwable) {
                        poner(id, Estado.Fallo(Motivo.RED))
                    }
                }
            }
        }
    }

    /** Para la descarga; lo bajado se queda cifrado para seguir después. */
    fun cancelar(id: String) {
        ambito.launch { cerrojo.withLock { trabajos.remove(id)?.cancel() } }
    }

    /** «Borrar este idioma»: para la descarga si la hay y tritura el fichero. */
    suspend fun borrar(id: String) {
        cerrojo.withLock { trabajos.remove(id) }?.let { it.cancel(); it.join() }
        indice.paquete(id)?.let { g -> fichero(g.fichero)?.let { SecureDelete.wipe(it) } }
        indice.quitarPaquete(id)
        poner(id, Estado.Ausente)
    }

    /** «Borrar todos los modelos». */
    suspend fun borrarTodos() {
        for (p in conocidos) borrar(p.id)
        limpiarHuerfanos()
    }

    /**
     * Un fichero de dentro de un paquete descargado, descifrado **a memoria**
     * (nunca a disco), o null si el paquete no está o no trae ese nombre.
     */
    fun leer(id: String, nombre: String): ByteArray? {
        if (!listo(id)) return null
        val f = indice.paquete(id)?.let { fichero(it.fichero) } ?: return null
        val k = clave()
        val cabecera = ContentVault.leerFragmentoV3(k, f, 0) ?: return null
        val entrada = PaqueteIdioma.entradas(cabecera)?.firstOrNull { it.nombre == nombre } ?: return null
        if (entrada.largo <= 0 || entrada.largo > PaqueteIdioma.MAX_FICHERO) return null
        val sal = ByteArray(entrada.largo.toInt())
        var escritos = 0
        var n = (entrada.desplazamiento / TROZO).toInt()
        var dentro = (entrada.desplazamiento % TROZO).toInt()
        while (escritos < sal.size) {
            val trozo = (if (n == 0) cabecera else ContentVault.leerFragmentoV3(k, f, n)) ?: return null
            val cuanto = minOf(sal.size - escritos, trozo.size - dentro)
            if (cuanto <= 0) return null
            trozo.copyInto(sal, escritos, dentro, dentro + cuanto)
            escritos += cuanto; n++; dentro = 0
        }
        return sal
    }

    /** Las carpetas que hay que recifrar al cambiar el PIN. */
    fun directoriosCifrados(): List<Fichero> = if (dir.isDirectory()) listOf(dir) else emptyList()

    // ---------------------------------------------------------------- dentro

    private fun poner(id: String, e: Estado) = _estados.update { it + (id to e) }

    private fun fichero(nombre: String): Fichero? =
        // Un nombre que no es de los nuestros no se abre (rutas en la base: nunca).
        if (nombre.length == 32 && nombre.all { it in '0'..'9' || it in 'a'..'f' }) Fichero(dir, nombre) else null

    private fun nombreAlAzar(): String = CryptoPrimitives.randomBytes(16).joinToString("") { b ->
        val v = b.toInt() and 0xff
        "0123456789abcdef"[v ushr 4].toString() + "0123456789abcdef"[v and 0xf]
    }

    private suspend fun bajar(p: ModelosConocidos.Paquete) {
        val total = p.trozos
        poner(p.id, Estado.Bajando(0, total, esperando = !torEnLinea()))

        // Lo que hubiera de otra versión del mismo paquete ya no vale.
        var g = indice.paquete(p.id)
        if (g != null && g.huella != p.huella) {
            fichero(g.fichero)?.let { SecureDelete.wipe(it) }
            indice.quitarPaquete(p.id)
            g = null
        }
        var f = g?.let { fichero(it.fichero) }
        if (f == null || !f.isFile() || !ContentVault.esPorFragmentos(f)) {
            if (!dir.isDirectory()) dir.mkdirs()
            val falta = total.toLong() * TROZO + MARGEN_DISCO - dir.usableSpace
            if (falta > 0) { poner(p.id, Estado.Fallo(Motivo.SIN_ESPACIO)); return }
            val nombre = nombreAlAzar()
            f = Fichero(dir, nombre)
            ContentVault.crearV3(clave(), f, TROZO, total)
            indice.ponerPaquete(p.id, p.huella, nombre, listo = false)
        }

        // El índice: los SHA-256 de cada trozo. Su propio SHA-256 es la huella de la app.
        val hashes = pedir(p.id, total, 0) { red.obtener(p.huella, "i")?.takeIf { it.size == total * 32 && sha256(it).contentEquals(p.huellaBytes()) } }
            ?: run { poner(p.id, Estado.Fallo(Motivo.NO_CUADRA)); return }

        var hechos = (0 until total).count { ContentVault.fragmentoEscritoV3(f, it) }
        for (n in 0 until total) {
            coroutineContext.ensureActive()
            if (ContentVault.fragmentoEscritoV3(f, n)) continue
            poner(p.id, Estado.Bajando(hechos, total, esperando = !torEnLinea()))
            val esperado = hashes.copyOfRange(n * 32, n * 32 + 32)
            val trozo = pedir(p.id, total, hechos) { red.obtener(p.huella, n.toString())?.takeIf { it.size == TROZO && sha256(it).contentEquals(esperado) } }
                ?: run { poner(p.id, Estado.Fallo(Motivo.RED)); return }
            ContentVault.escribirFragmentoV3(clave(), f, n, trozo)
            hechos++
        }

        // Lo escrito, releído entero del disco y comprobado contra el índice:
        // lo que se va a cargar es exactamente lo que firmó la app.
        val k = clave()
        val h = HashSha256()
        for (n in 0 until total) {
            coroutineContext.ensureActive()
            val trozo = ContentVault.leerFragmentoV3(k, f, n)
            if (trozo == null || !sha256(trozo).contentEquals(hashes.copyOfRange(n * 32, n * 32 + 32))) {
                SecureDelete.wipe(f); indice.quitarPaquete(p.id)
                poner(p.id, Estado.Fallo(Motivo.NO_CUADRA)); return
            }
            h.update(sha256(trozo))
        }
        if (!h.digest().contentEquals(p.huellaBytes())) {
            SecureDelete.wipe(f); indice.quitarPaquete(p.id)
            poner(p.id, Estado.Fallo(Motivo.NO_CUADRA)); return
        }
        indice.ponerPaquete(p.id, p.huella, f.name, listo = true)
        poner(p.id, Estado.Listo)
    }

    /**
     * Una petición con sus reintentos (T44: en la F0 un trozo se quedó colgado
     * el plazo entero; se reintenta en vez de rendirse). Sin Tor, espera sin
     * gastar intentos. Null si tras [INTENTOS] no llegó nada que cuadre.
     */
    private suspend fun pedir(id: String, total: Int, hechos: Int, una: () -> ByteArray?): ByteArray? {
        var fallos = 0
        while (fallos < INTENTOS) {
            coroutineContext.ensureActive()
            if (!torEnLinea()) {
                poner(id, Estado.Bajando(hechos, total, esperando = true))
                delay(ESPERA_SIN_TOR_MS)
                continue
            }
            poner(id, Estado.Bajando(hechos, total, esperando = false))
            val r = runCatching { una() }.getOrNull()
            if (r != null) return r
            fallos++
            delay(ESPERA_REINTENTO_MS * fallos)
        }
        return null
    }

    /** Ficheros de la carpeta que no son de ningún paquete de la tabla: se trituran. */
    private fun limpiarHuerfanos() {
        val vivos = indice.paquetes().map { it.fichero }.toHashSet()
        dir.hijos()?.forEach { if (it.isFile() && it.name !in vivos) SecureDelete.wipe(it) }
    }

    companion object {
        /** La carpeta, junto a `attachments` y `mapas`; el PIN de pánico la tritura. */
        const val CARPETA = "modelos"
        const val TROZO = 1024 * 1024
        /** Sitio que tiene que sobrar además del paquete. */
        const val MARGEN_DISCO = 64L * 1024 * 1024
        const val INTENTOS = 6
        const val ESPERA_REINTENTO_MS = 2_000L
        const val ESPERA_SIN_TOR_MS = 3_000L
        /** Plazo de un trozo: corto, para que uno colgado se reintente pronto (T44). */
        const val PLAZO_TROZO_MS = 30_000
        const val HOST = "privchat.wiki"
        fun ruta(huella: String, que: String) = "/m/$huella/$que"
    }
}

/**
 * El formato de un paquete de idioma: una cabecera con la lista de ficheros,
 * los ficheros seguidos y relleno de ceros hasta el tamaño de su clase.
 * Enteros en big-endian. La cabecera cabe siempre en el primer trozo.
 *
 * `PCIDIOMA` | versión (1) | n (1) | n × ( largo del nombre (1) | nombre ASCII |
 * desplazamiento (8) | largo (8) )
 *
 * Solo se interpreta **después** de comprobar la huella: nunca bytes de fuera.
 */
object PaqueteIdioma {
    class Entrada(val nombre: String, val desplazamiento: Long, val largo: Long)

    val MAGIA = "PCIDIOMA".encodeToByteArray()
    const val VERSION = 1
    const val MAX_FICHERO = 96L * 1024 * 1024

    fun entradas(primerTrozo: ByteArray): List<Entrada>? {
        if (primerTrozo.size < MAGIA.size + 2) return null
        for (i in MAGIA.indices) if (primerTrozo[i] != MAGIA[i]) return null
        var p = MAGIA.size
        if (primerTrozo[p++].toInt() != VERSION) return null
        val n = primerTrozo[p++].toInt() and 0xff
        val sal = ArrayList<Entrada>(n)
        repeat(n) {
            if (p >= primerTrozo.size) return null
            val ln = primerTrozo[p++].toInt() and 0xff
            if (ln == 0 || p + ln + 16 > primerTrozo.size) return null
            val nombre = primerTrozo.decodeToString(p, p + ln); p += ln
            if (!nombre.all { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '_' || it == '-' }) return null
            val d = largo(primerTrozo, p); p += 8
            val l = largo(primerTrozo, p); p += 8
            if (d < 0 || l < 0 || l > MAX_FICHERO) return null
            sal.add(Entrada(nombre, d, l))
        }
        return sal
    }

    /** Monta un paquete (lo usan las pruebas y la herramienta de publicar). Sin relleno. */
    fun montar(ficheros: List<Pair<String, ByteArray>>): ByteArray {
        var cab = MAGIA.size + 2
        for ((n, _) in ficheros) cab += 1 + n.length + 16
        val total = cab + ficheros.sumOf { it.second.size }
        val sal = ByteArray(total)
        MAGIA.copyInto(sal)
        var p = MAGIA.size
        sal[p++] = VERSION.toByte(); sal[p++] = ficheros.size.toByte()
        var d = cab.toLong()
        for ((n, b) in ficheros) {
            sal[p++] = n.length.toByte()
            n.encodeToByteArray().copyInto(sal, p); p += n.length
            poner(sal, p, d); p += 8
            poner(sal, p, b.size.toLong()); p += 8
            b.copyInto(sal, d.toInt()); d += b.size
        }
        return sal
    }

    private fun largo(b: ByteArray, p: Int): Long { var v = 0L; for (i in 0 until 8) v = (v shl 8) or (b[p + i].toLong() and 0xff); return v }
    private fun poner(b: ByteArray, p: Int, v: Long) { for (i in 0 until 8) b[p + i] = (v ushr (56 - 8 * i)).toByte() }
}
