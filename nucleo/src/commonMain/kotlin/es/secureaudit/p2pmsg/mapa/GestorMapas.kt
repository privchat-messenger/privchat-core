package es.secureaudit.p2pmsg.mapa

import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.usableSpace
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.storage.ContentVault
import es.secureaudit.p2pmsg.storage.SecureDelete
import es.secureaudit.p2pmsg.storage.SecureStorage
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

/**
 * La red del mapa, y nada más: un GET por Tor. En producción es
 * `TorTransport.torHttpGetBytes` (la única puerta, §7.2); en las pruebas, un
 * espía que cuenta lo que se le pide.
 */
fun interface DescargadorTeselas {
    /** Bloquea. Null = no hubo respuesta entera; un 404 sí es respuesta. */
    fun obtener(plantilla: PlantillaTeselas, ruta: String, userAgent: String): Respuesta?

    class Respuesta(val codigo: Int, val cuerpo: ByteArray)
}

/** Las preferencias del mapa, en la base cifrada (`settings`, prefijo `mapas.`): §7.3. */
data class AjustesMapas(
    /** Apagado de fábrica (§7.2). */
    val enLinea: Boolean = false,
    /** Vacía de fábrica: PrivChat no trae ningún servidor. */
    val plantilla: String = "",
    val topeMb: Int = TOPE_POR_DEFECTO_MB,
) {
    companion object {
        const val TOPE_POR_DEFECTO_MB = 50
        val TOPES_MB = listOf(20, 50, 100, 200)
    }
}

/**
 * Las teselas: de dónde salen, dónde se guardan y cuándo se piden
 * (docs/diseno-lugar-en-mapa.md §7). Común a las tres plataformas; cada una
 * le pone su carpeta, su clave de contenido, su GET por Tor y su
 * decodificador.
 *
 * Las reglas de premisa viven aquí, en un solo sitio:
 *  - **Nada se pide que no se esté mirando**: solo [tesela], que pide el
 *    visor para lo visible y el anillo ([VistaTeselas]). Recibir un lugar no
 *    llama a nada de esta clase.
 *  - **Nada en línea si la persona no lo encendió**, ni con plantilla vacía o
 *    inválida, ni sin Tor publicado ([torEnLinea]).
 *  - **Cuatro peticiones a la vez como mucho** ([CONCURRENCIA]).
 *  - **Las teselas, cifradas** con la clave de contenido en
 *    `mapas/<fuente>/<nombre al azar>`; el índice, en SQLCipher.
 *  - **Nada se guarda que no haya decodificado bien**; un 404 se recuerda un
 *    día; la caché en línea no caduca por reloj y se poda por uso con su tope.
 */
class GestorMapas(
    private val dirMapas: Fichero,
    private val storage: SecureStorage,
    /** La clave de contenido vigente (cambia con el PIN). */
    private val clave: () -> ByteArray,
    private val red: DescargadorTeselas,
    /** true si Tor está publicado: sin eso no se pide nada (§9.2). */
    private val torEnLinea: () -> Boolean,
    /** true si la plataforma decodifica estos bytes a una imagen de 256×256. */
    private val decodifica: (ByteArray) -> Boolean,
    /** `PrivChat/<versión> (https://privchat.wiki)` (§3.3). */
    val userAgent: String,
    /** Donde corren las peticiones bloqueantes y el disco (IO en cada plataforma). */
    private val despachador: CoroutineDispatcher,
    private val reloj: () -> Long = { ahoraMs() },
) {
    val indice = IndiceMapas(storage)

    companion object {
        /**
         * Las carpetas de teselas que hay que recifrar al cambiar el PIN: una
         * por fuente, bajo [dirMapas]. Es la lista que el cambio de PIN le pasa
         * a `CambioDePin` como directorios (2.24.1, un solo camino).
         */
        fun directoriosDeTeselas(dirMapas: Fichero): List<Fichero> =
            // La papelera no: lo que hay en ella se va a triturar (2.24.2).
            dirMapas.hijos()?.filter { it.isDirectory() && !it.name.startsWith(".") }.orEmpty()

        /** 2.24.2: donde espera lo que se borra hasta triturarlo, fuera de la pantalla. */
        const val PAPELERA = ".papelera"

        const val CONCURRENCIA = 4
        const val CLAVE_EN_LINEA = "mapas.en_linea"
        const val CLAVE_PLANTILLA = "mapas.plantilla"
        const val CLAVE_TOPE = "mapas.tope_mb"
        const val CLAVE_ULTIMO = "mapas.ultimo"
        const val CLAVE_NOTA_SIN_GPS = "mapas.nota_vista"
        const val CLAVE_AVISO_PUBLICO = "mapas.aviso_publico"
        const val ACCEPT = "image/png, image/jpeg"
        const val PLAZO_MS = 20_000
        const val UN_DIA_S = 86_400.0

        /** Un fallo (sin respuesta, tesela mala) no se vuelve a pedir en este rato. */
        const val ESPERA_TRAS_FALLO_MS = 60_000L

        fun userAgentDe(version: String): String = "PrivChat/$version (https://privchat.wiki)"
    }

    sealed interface Resultado {
        class Lista(val bytes: ByteArray, val enLinea: Boolean) : Resultado
        data class Falta(val motivo: Motivo) : Resultado

        /**
         * Ninguna fuente de verdad la tiene y se pinta el **mundo de serie**
         * ([MundoDeSerie]): [bytes] son la tesela [desde], que es la pedida
         * hasta z5 y su antepasada por encima (el visor amplía su trozo).
         * [motivo] es por qué no la dio una fuente de verdad: el visor lo
         * usa igual que con [Falta] (reintentar, «fuera del mapa importado»).
         */
        class Mundo(val bytes: ByteArray, val desde: Tesela, val motivo: Motivo) : Resultado
    }

    enum class Motivo {
        /** Hay un paquete importado pero no cubre esto, y en línea está apagado. */
        FUERA_DEL_IMPORTADO,
        /** En línea encendido, pero Tor no está publicado: no se pide. */
        SIN_TOR,
        /** El servidor no la tiene, no contestó o mandó algo que no es una tesela. */
        NO_DISPONIBLE,
        /** Ni importados ni en línea. */
        SIN_MAPAS,
    }

    private val semaforo = Semaphore(CONCURRENCIA)
    private val cerrojoEnCurso = Mutex()
    private val enCurso = HashMap<Tesela, CompletableDeferred<Resultado>>()
    private val fallosRecientes = HashMap<Tesela, Long>()

    /** Protege [fallosRecientes] y los contadores: las peticiones corren en varios hilos de IO. */
    private val cerrojo = Cerrojo()

    private val _bytesPorTor = MutableStateFlow(0L)

    /** Lo que ha llegado por Tor desde que arrancó el proceso; el visor enseña la diferencia (§9.2). */
    val bytesPorTor: StateFlow<Long> = _bytesPorTor.asStateFlow()

    private val _cambios = MutableStateFlow(0)

    /** Sube cada vez que cambian las fuentes o los ajustes: para que la interfaz vuelva a leer. */
    val cambios: StateFlow<Int> = _cambios.asStateFlow()

    private fun avisar() {
        _cambios.update { it + 1 }
    }

    private var peticionesEnVuelo = 0
    private var maxEnVuelo = 0

    /** El máximo de peticiones a la vez visto (las pruebas: nunca más de [CONCURRENCIA]). */
    val maximoEnVuelo: Int get() = bloqueado(cerrojo) { maxEnVuelo }

    // ---------------- Ajustes ----------------

    fun ajustes(): AjustesMapas = AjustesMapas(
        enLinea = storage.getSetting(CLAVE_EN_LINEA) == "1",
        plantilla = storage.getSetting(CLAVE_PLANTILLA).orEmpty(),
        topeMb = storage.getSetting(CLAVE_TOPE)?.toIntOrNull()?.takeIf { it in AjustesMapas.TOPES_MB } ?: AjustesMapas.TOPE_POR_DEFECTO_MB,
    )

    /**
     * Guarda la plantilla. Si cambia, la caché del servidor anterior se borra
     * (no sirve para el nuevo y es residuo), y en línea se apaga si la
     * plantilla nueva no vale.
     */
    fun guardarPlantilla(texto: String): PlantillaTeselas.Resultado {
        val limpio = texto.trim()
        val r = PlantillaTeselas.analizar(limpio)
        val anterior = storage.getSetting(CLAVE_PLANTILLA).orEmpty()
        if (limpio != anterior) {
            borrarCacheEnLinea()
            storage.setSetting(CLAVE_PLANTILLA, limpio)
            storage.borrarAjuste(CLAVE_AVISO_PUBLICO)
        }
        if (r !is PlantillaTeselas.Resultado.Valida) storage.setSetting(CLAVE_EN_LINEA, "0")
        avisar()
        return r
    }

    /** Encender exige una plantilla válida (§9.4); apagar, nada. */
    fun ponerEnLinea(encendido: Boolean): Boolean {
        if (encendido && plantillaValida() == null) return false
        storage.setSetting(CLAVE_EN_LINEA, if (encendido) "1" else "0")
        avisar()
        return true
    }

    fun ponerTope(mb: Int) {
        require(mb in AjustesMapas.TOPES_MB)
        storage.setSetting(CLAVE_TOPE, mb.toString())
        podar()
        avisar()
    }

    /** El aviso de «servidor público» ya se vio para esta plantilla (§9.4: una vez). */
    var avisoPublicoVisto: Boolean
        get() = storage.getSetting(CLAVE_AVISO_PUBLICO) == "1"
        set(v) = if (v) storage.setSetting(CLAVE_AVISO_PUBLICO, "1") else storage.borrarAjuste(CLAVE_AVISO_PUBLICO)

    /** La nota «PrivChat no sabe dónde estás» del selector, cerrada (§9.3). */
    var notaSinGpsCerrada: Boolean
        get() = storage.getSetting(CLAVE_NOTA_SIN_GPS) == "1"
        set(v) = storage.setSetting(CLAVE_NOTA_SIN_GPS, if (v) "1" else "0")

    /** Dónde miró la persona por última vez en el selector (cifrado: dice qué zona miras). */
    fun ultimoCentro(): Triple<Double, Double, Int>? {
        val p = storage.getSetting(CLAVE_ULTIMO)?.split(',') ?: return null
        if (p.size != 3) return null
        val lat = p[0].toDoubleOrNull() ?: return null
        val lon = p[1].toDoubleOrNull() ?: return null
        val z = p[2].toIntOrNull() ?: return null
        if (lat !in -90.0..90.0 || lon !in -180.0..180.0 || z !in 0..Proyeccion.ZOOM_TESELA_MAX) return null
        return Triple(lat, lon, z)
    }

    fun guardarUltimoCentro(lat: Double, lon: Double, z: Int) {
        storage.setSetting(CLAVE_ULTIMO, "${Proyeccion.formatear(lat, 6)},${Proyeccion.formatear(lon, 6)},$z")
    }

    fun plantillaValida(): PlantillaTeselas? =
        (PlantillaTeselas.analizar(storage.getSetting(CLAVE_PLANTILLA).orEmpty()) as? PlantillaTeselas.Resultado.Valida)?.plantilla

    /** En línea de verdad: encendido y con plantilla válida. */
    fun enLineaActivo(): Boolean = ajustes().enLinea && plantillaValida() != null

    fun importados(): List<IndiceMapas.Fuente> = indice.fuentes().filter { it.tipo == IndiceMapas.Tipo.IMPORTADO && it.lista }

    /** Hay con qué pintar un mapa (§5.3: si no, no hay visor, hay la hoja de §9.5). */
    fun hayMapas(): Boolean = enLineaActivo() || importados().isNotEmpty()

    /** El rótulo de atribución (§3.3): el del paquete, o el de OSM si no dice nada. */
    fun atribucion(): String? {
        val imp = importados().mapNotNull { it.atribucion?.takeIf { a -> a.isNotBlank() } }.distinct()
        return when {
            imp.isNotEmpty() -> imp.joinToString(" · ")
            else -> null // la interfaz pone «© OpenStreetMap contributors»
        }
    }

    /** Dónde abrir el selector la primera vez con un paquete (§6.1): su centro o el medio de su recuadro. */
    fun centroDeImportados(): Triple<Double, Double, Int>? {
        val f = importados().firstOrNull() ?: return null
        f.centro?.let { return it }
        val r = f.recuadro ?: return null
        return Triple(r.centroLat, r.centroLon, maxOf(f.minzoom, minOf(f.maxzoom, 12)))
    }

    // ---------------- Las teselas ----------------

    /** Buscar o crear la fuente en línea de una plantilla, de una vez: dos visores a la vez no crean dos. */
    private val cerrojoFuente = Cerrojo()

    private fun fuenteEnLinea(plantilla: PlantillaTeselas): Long = bloqueado(cerrojoFuente) {
        indice.fuentes().firstOrNull { it.tipo == IndiceMapas.Tipo.EN_LINEA && it.plantilla == plantilla.texto }?.id
            ?: indice.crearFuente(
                IndiceMapas.Tipo.EN_LINEA, plantilla.host, plantilla.texto, null, null, null,
                0, Proyeccion.ZOOM_TESELA_MAX, reloj() / 1000.0, lista = true,
            )
    }

    private fun dirFuente(id: Long): Fichero = Fichero(dirMapas, id.toString())

    // ---------------- La papelera (2.24.2) ----------------
    //
    // Triturar es sobrescribir y `sync` fichero a fichero: con miles de
    // teselas son minutos. Hecho en el acto desde la pantalla (crear el gestor
    // al entrar en Ajustes → Mapas), Android cerraba la app por no responder
    // (teléfono ROOT, 30-10-2026). Ahora lo que sobra se aparta con un
    // renombrado, que es instantáneo y ya lo saca de las teselas y del cambio
    // de PIN, y se tritura en [despachador]. Si el proceso muere a mitad, lo
    // que queda se termina la próxima vez ([comprobarCoherencia]).

    private val papelera = Fichero(dirMapas, PAPELERA)
    private val ambito = CoroutineScope(SupervisorJob() + despachador)
    private val cerrojoPapelera = Cerrojo()

    /** La coherencia y la importación no se cruzan: una fuente a medio crear no es huérfana. */
    private val cerrojoCoherencia = Cerrojo()

    private fun aLaPapelera(dir: Fichero) {
        if (!dir.exists()) return
        papelera.mkdirs()
        val destino = Fichero(papelera, dir.name + "-" + nombreAlAzar().take(8))
        // Si no se puede mover (otro volumen, permisos), se tritura como antes.
        if (!dir.renameTo(destino)) SecureDelete.wipeDirectory(dir)
    }

    /** Tritura lo que hay en la papelera; bloquea. Las pruebas la llaman; la app, [vaciarPapeleraDespues]. */
    fun vaciarPapelera() = bloqueado(cerrojoPapelera) {
        papelera.hijos()?.forEach { h -> if (h.isDirectory()) SecureDelete.wipeDirectory(h) else SecureDelete.wipe(h) }
        papelera.delete()
        Unit
    }

    private fun vaciarPapeleraDespues() {
        if (papelera.hijos().isNullOrEmpty()) return
        ambito.launch { runCatching { vaciarPapelera() } }
    }

    private fun leerFichero(id: Long, fichero: String): ByteArray? {
        // Un nombre que no es de los nuestros no se abre (rutas en la base: nunca).
        if (!fichero.all { it in '0'..'9' || it in 'a'..'f' } || fichero.length != 32) return null
        val f = Fichero(dirFuente(id), fichero)
        if (!f.isFile()) return null
        return runCatching { ContentVault.unwrap(clave(), f.leerBytes()) }.getOrNull()
    }

    private fun nombreAlAzar(): String = CryptoPrimitives.randomBytes(16).joinToString("") { b ->
        val v = b.toInt() and 0xff
        "0123456789abcdef"[v ushr 4].toString() + "0123456789abcdef"[v and 0xf]
    }

    /** Cifra y escribe una tesela; devuelve el nombre del fichero. */
    private fun escribirFichero(id: Long, bytes: ByteArray): String {
        val dir = dirFuente(id)
        if (!dir.isDirectory()) dir.mkdirs()
        val nombre = nombreAlAzar()
        Fichero(dir, nombre).escribirBytes(ContentVault.wrap(clave(), bytes))
        return nombre
    }

    private fun borrarFichero(id: Long, fichero: String) {
        if (fichero.length == 32 && fichero.all { it in '0'..'9' || it in 'a'..'f' }) SecureDelete.wipe(Fichero(dirFuente(id), fichero))
    }

    /**
     * Los bytes de una tesela para pintarla. Primero los paquetes importados;
     * lo que no tengan, la caché en línea; lo que no esté en la caché, por Tor
     * **si y solo si** en línea está encendido, hay plantilla válida y Tor está
     * publicado. Solo lo llama el visor, para lo que se ve.
     */
    /**
     * El mapa del mundo de serie (2.22.0), o null si la plataforma no lo puso
     * (las pruebas, el bot). Lo carga la app al arrancar: [ponerMundo].
     */
    @kotlin.concurrent.Volatile
    var mundo: MundoDeSerie? = null
        private set

    /** Pone el mundo de serie; unos bytes que no son un mundo se ignoran (el visor sigue sin él). */
    fun ponerMundo(datos: ByteArray?) {
        mundo = datos?.let { runCatching { MundoDeSerie(it) }.getOrNull() }
    }

    /** Hay al menos el mundo de serie: «Ver en el mapa» abre el visor aunque no haya mapas. */
    fun hayAlgoQueVer(): Boolean = mundo != null || hayMapas()

    /**
     * Una tesela: la del paquete importado o la del servidor si la tienen, y
     * si no, la del mundo de serie (debajo de todo), con el motivo de la falta.
     */
    suspend fun tesela(t: Tesela): Resultado {
        val r = teselaDeVerdad(t)
        if (r !is Resultado.Falta) return r
        val m = mundo ?: return r
        val desde = m.cubre(t)
        val b = m.bytes(desde) ?: return r
        return Resultado.Mundo(b, desde, r.motivo)
    }

    private suspend fun teselaDeVerdad(t: Tesela): Resultado = withContext(despachador) {
        val ahora = reloj() / 1000.0
        val importados = importados()
        for (f in importados) {
            if (t.z !in f.minzoom..f.maxzoom) continue
            val fila = indice.tesela(f.id, t) ?: continue
            val nombre = fila.fichero ?: continue
            val b = leerFichero(f.id, nombre)
            if (b != null) return@withContext Resultado.Lista(b, enLinea = false)
            // Fichero que falta o no abre (mudanza, corrupción): fuera del índice.
            indice.borrarTesela(f.id, t)
        }
        val plantilla = if (ajustes().enLinea) plantillaValida() else null
        if (plantilla == null) {
            return@withContext Resultado.Falta(if (importados.isEmpty()) Motivo.SIN_MAPAS else Motivo.FUERA_DEL_IMPORTADO)
        }
        val fuente = fuenteEnLinea(plantilla)
        enCache(fuente, t, ahora)?.let { return@withContext it }
        if (!torEnLinea()) return@withContext Resultado.Falta(Motivo.SIN_TOR)
        val fallo = bloqueado(cerrojo) { fallosRecientes[t] }
        if (fallo != null && reloj() - fallo < ESPERA_TRAS_FALLO_MS) return@withContext Resultado.Falta(Motivo.NO_DISPONIBLE)
        // Una sola petición por tesela aunque la pidan dos a la vez.
        var propia = false
        val espera = cerrojoEnCurso.withLock {
            enCurso[t] ?: CompletableDeferred<Resultado>().also {
                enCurso[t] = it
                propia = true
            }
        }
        if (!propia) return@withContext espera.await()
        val r = try {
            semaforo.withPermit {
                // Pudo llegar mientras esperaba turno.
                enCache(fuente, t, reloj() / 1000.0) ?: pedir(plantilla, fuente, t)
            }
        } catch (e: Throwable) {
            espera.completeExceptionally(e)
            cerrojoEnCurso.withLock { enCurso.remove(t) }
            throw e
        }
        espera.complete(r)
        cerrojoEnCurso.withLock { enCurso.remove(t) }
        r
    }

    private fun enCache(fuente: Long, t: Tesela, ahora: Double): Resultado? {
        val fila = indice.tesela(fuente, t) ?: return null
        val nombre = fila.fichero
        if (nombre == null) {
            val hasta = fila.ausenteHasta
            return if (hasta != null && hasta > ahora) Resultado.Falta(Motivo.NO_DISPONIBLE) else null
        }
        val b = leerFichero(fuente, nombre)
        if (b == null) {
            indice.borrarTesela(fuente, t)
            return null
        }
        indice.tocar(fuente, t, ahora)
        return Resultado.Lista(b, enLinea = true)
    }

    private fun pedir(plantilla: PlantillaTeselas, fuente: Long, t: Tesela): Resultado {
        // Se vuelve a mirar justo antes de salir: si la persona apagó en línea
        // mientras esto esperaba turno, no sale nada.
        if (!ajustes().enLinea || !torEnLinea()) return Resultado.Falta(Motivo.SIN_TOR)
        bloqueado(cerrojo) {
            peticionesEnVuelo++
            if (peticionesEnVuelo > maxEnVuelo) maxEnVuelo = peticionesEnVuelo
        }
        val respuesta = try {
            red.obtener(plantilla, plantilla.rutaDe(t), userAgent)
        } catch (e: Throwable) {
            null
        } finally {
            bloqueado(cerrojo) { peticionesEnVuelo-- }
        }
        val ahora = reloj() / 1000.0
        if (respuesta != null) _bytesPorTor.update { it + respuesta.cuerpo.size }
        return when {
            respuesta == null -> {
                bloqueado(cerrojo) { fallosRecientes[t] = reloj() }
                Resultado.Falta(Motivo.NO_DISPONIBLE)
            }
            respuesta.codigo == 404 -> {
                indice.guardarAusente(fuente, t, ahora + UN_DIA_S, ahora)
                Resultado.Falta(Motivo.NO_DISPONIBLE)
            }
            respuesta.codigo == 200 && ImagenTesela.aceptable(respuesta.cuerpo) && runCatching { decodifica(respuesta.cuerpo) }.getOrDefault(false) -> {
                val nombre = escribirFichero(fuente, respuesta.cuerpo)
                indice.guardarTesela(fuente, t, nombre, respuesta.cuerpo.size.toLong(), ahora)
                podar()
                Resultado.Lista(respuesta.cuerpo, enLinea = true)
            }
            else -> {
                // Un 5xx, un 403 de un servidor que rechaza Tor, o algo que no es
                // una tesela de 256×256: no se guarda nada.
                bloqueado(cerrojo) { fallosRecientes[t] = reloj() }
                Resultado.Falta(Motivo.NO_DISPONIBLE)
            }
        }
    }

    /** Poda la caché en línea por «menos usada» hasta el 90 % del tope (§7.3). */
    fun podar() {
        val tope = ajustes().topeMb.toLong() * 1024 * 1024
        for (f in indice.fuentes().filter { it.tipo == IndiceMapas.Tipo.EN_LINEA }) {
            var (_, bytes) = indice.totales(f.id)
            if (bytes <= tope) continue
            val objetivo = tope * 9 / 10
            while (bytes > objetivo) {
                val lote = indice.menosUsadas(f.id, 200)
                if (lote.isEmpty()) break
                for ((t, fichero, b) in lote) {
                    borrarFichero(f.id, fichero)
                    indice.borrarTesela(f.id, t)
                    bytes -= b
                    if (bytes <= objetivo) break
                }
            }
        }
    }

    /** Teselas y bytes en la caché en línea (§9.4). */
    fun estadoCache(): Pair<Long, Long> {
        var n = 0L
        var b = 0L
        for (f in indice.fuentes().filter { it.tipo == IndiceMapas.Tipo.EN_LINEA }) {
            val (tn, tb) = indice.totales(f.id)
            n += tn
            b += tb
        }
        return n to b
    }

    /** «Borrar caché»: ficheros con el borrado seguro y filas (§7.3). */
    fun borrarCacheEnLinea() {
        for (f in indice.fuentes().filter { it.tipo == IndiceMapas.Tipo.EN_LINEA }) borrarFuente(f.id)
        bloqueado(cerrojo) { fallosRecientes.clear() }
    }

    /** «Borrar este mapa»: ficheros y filas. */
    fun borrarFuente(id: Long) {
        aLaPapelera(dirFuente(id))
        indice.borrarFuente(id)
        avisar()
        vaciarPapeleraDespues()
    }

    /**
     * Al abrir: lo que no cuadra entre índice y disco se quita. Una
     * importación que murió a medias; una fuente cuyos ficheros no están (la
     * base llegó por la mudanza, que no lleva los mapas: §7.3); carpetas sin
     * fila; filas «no hay tesela» caducadas.
     */
    fun comprobarCoherencia() = bloqueado(cerrojoCoherencia) {
        val fuentes = indice.fuentes()
        for (f in fuentes) {
            if (!f.lista || (f.teselas > 0 && !dirFuente(f.id).isDirectory())) borrarFuente(f.id)
            else if (f.tipo == IndiceMapas.Tipo.EN_LINEA && !dirFuente(f.id).isDirectory()) {
                indice.borrarFuente(f.id)
            }
        }
        val vivas = indice.fuentes().map { it.id.toString() }.toSet()
        // Carpetas sin fila: las de una base apartada («conservar la
        // identidad») o una importación que murió. A la papelera, no a
        // triturar aquí: esto corre al crear el gestor, desde la pantalla.
        dirMapas.hijos()?.forEach { h -> if (h.name != PAPELERA && h.name !in vivas) aLaPapelera(h) }
        indice.borrarAusentesCaducadas(reloj() / 1000.0)
        vaciarPapeleraDespues()
    }

    // 2.24.1: aquí había un `recifrar(vieja, nueva)` que nadie llamaba y que
    // reescribía en sitio, sin el todo o nada del fallo 124. El cambio de PIN
    // recifra las teselas con [CambioDePin] (fichero a fichero, probando las
    // dos claves) sobre las carpetas que da [directoriosDeTeselas]: un solo
    // camino, en Android y en el escritorio.

    // ---------------- Importar (§7.1) ----------------

    /** Tope por paquete en v1: una ciudad a z18 con 40 KB por tesela. */
    val topePaqueteBytes: Long = 4L * 1024 * 1024 * 1024

    sealed interface ResultadoImportacion {
        data class Hecha(val fuente: Long, val teselas: Long, val bytes: Long, val descartadas: Long) : ResultadoImportacion
        data class Rechazada(val motivo: ImportarMapa.Motivo) : ResultadoImportacion
        data object Cancelada : ResultadoImportacion
    }

    /** ¿Cabe? Se mira el espacio libre contra el tamaño, con margen (§7.1). */
    fun cabe(bytes: Long): Boolean {
        if (bytes > topePaqueteBytes) return false
        if (!dirMapas.isDirectory()) dirMapas.mkdirs()
        val libre = runCatching { dirMapas.usableSpace }.getOrDefault(0L)
        return libre == 0L || libre > bytes + bytes / 10 + 64L * 1024 * 1024
    }

    /**
     * Copia un paquete al almacén cifrado. Cada tesela se mira antes de
     * guardarla (formato, 256×256, 1 MiB y que decodifique); las malas se
     * descartan y se cuentan. Si se cancela o falla, no queda nada.
     */
    fun importar(
        origen: ImportarMapa.Origen,
        progreso: (hechas: Long, total: Long) -> Unit = { _, _ -> },
        cancelado: () -> Boolean = { false },
    ): ResultadoImportacion {
        val (total, bytesTotal) = origen.recuento
        if (total == 0L) return ResultadoImportacion.Rechazada(ImportarMapa.Motivo.SIN_TESELAS)
        if (total > ImportarMapa.TOPE_TESELAS || bytesTotal > topePaqueteBytes) return ResultadoImportacion.Rechazada(ImportarMapa.Motivo.DEMASIADO_GRANDE)
        if (!cabe(bytesTotal)) return ResultadoImportacion.Rechazada(ImportarMapa.Motivo.SIN_ESPACIO)
        val id = bloqueado(cerrojoCoherencia) {
            indice.crearFuente(
                IndiceMapas.Tipo.IMPORTADO, origen.nombre, null, origen.atribucion, origen.recuadro, origen.centro,
                origen.minzoom, origen.maxzoom, reloj() / 1000.0, lista = false,
            )
        }
        var hechas = 0L
        var guardadas = 0L
        var bytes = 0L
        var descartadas = 0L
        var minZ = Int.MAX_VALUE
        var maxZ = Int.MIN_VALUE
        var oeste = 180.0
        var sur = 90.0
        var este = -180.0
        var norte = -90.0
        try {
            for (e in origen.entradas()) {
                if (cancelado()) {
                    borrarFuente(id)
                    return ResultadoImportacion.Cancelada
                }
                hechas++
                val datos = runCatching { e.leer() }.getOrNull()
                if (datos == null || !ImagenTesela.aceptable(datos) || !runCatching { decodifica(datos) }.getOrDefault(false)) {
                    descartadas++
                } else {
                    val ahora = reloj() / 1000.0
                    val nombre = escribirFichero(id, datos)
                    indice.guardarTesela(id, e.tesela, nombre, datos.size.toLong(), ahora)
                    guardadas++
                    bytes += datos.size
                    minZ = minOf(minZ, e.tesela.z)
                    maxZ = maxOf(maxZ, e.tesela.z)
                    val r = Proyeccion.recuadro(e.tesela)
                    oeste = minOf(oeste, r.oeste); sur = minOf(sur, r.sur); este = maxOf(este, r.este); norte = maxOf(norte, r.norte)
                    if (bytes > topePaqueteBytes) {
                        borrarFuente(id)
                        return ResultadoImportacion.Rechazada(ImportarMapa.Motivo.DEMASIADO_GRANDE)
                    }
                }
                if (hechas % 50 == 0L) progreso(hechas, total)
            }
        } catch (e: Throwable) {
            borrarFuente(id)
            throw e
        }
        if (guardadas == 0L) {
            borrarFuente(id)
            return ResultadoImportacion.Rechazada(ImportarMapa.Motivo.SIN_TESELAS)
        }
        progreso(hechas, total)
        indice.terminarFuente(id, guardadas, bytes, Recuadro(oeste, sur, este, norte), minZ, maxZ)
        avisar()
        return ResultadoImportacion.Hecha(id, guardadas, bytes, descartadas)
    }
}
