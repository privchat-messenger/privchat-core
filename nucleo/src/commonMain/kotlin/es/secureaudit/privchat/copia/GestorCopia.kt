package es.secureaudit.privchat.copia

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.ArrayJson
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.monero.AlmacenMonedero
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.FuenteEnMemoria
import es.secureaudit.p2pmsg.comun.HashSha256
import es.secureaudit.p2pmsg.comun.ObjetoJson
import es.secureaudit.p2pmsg.comun.SumideroBytes
import es.secureaudit.p2pmsg.comun.abrirLectura
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.borrarRecursivo
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.sha256
import es.secureaudit.p2pmsg.comun.ultimaModificacion
import es.secureaudit.p2pmsg.storage.Copia
import es.secureaudit.p2pmsg.storage.PurgaCopia
import es.secureaudit.p2pmsg.storage.SecureDelete
import es.secureaudit.p2pmsg.storage.SecureStorage

/**
 * Lo que el nucleo necesita de cada plataforma para **hacer** una copia
 * (docs/diseno-copia-periodica.md §1). Es la lista de `MudanzaApp.kt`, con
 * la base como instantanea purgada y los adjuntos detras.
 */
interface FuentesCopia {
    val versionApp: String

    /** «android», «escritorio», «iphone», «bot». */
    val plataforma: String
    val peerId: String

    /** `identity.bin` sin la capa del aparato (Keystore/Llavero/frase), **con** la de contenido. */
    fun identidadSinAparato(): ByteArray

    /** `prekeys.bin`, igual. */
    fun prekeysSinAparato(): ByteArray

    /** `db_key.material`: secreto de dispositivo, salt y parametros, tal cual (`DatabaseKey.exportarMaterial`). */
    fun materialClave(): ByteArray

    /** El material esta en modo PIN: abrir la copia pedira el PIN de origen. */
    fun conPin(): Boolean

    /** `tor_hsid.bin`: la semilla de la direccion. Null si Tor aun no la creo (no hay copia que hacer). */
    val hsid: Fichero?

    /** los `.bin` de `canales/` (semilla, firma y raiz de clave de cada canal propio), tal cual. */
    val dirCanales: Fichero

    /** `attachments/`, ya cifrados con la clave de contenido: se copian tal cual. */
    val dirAdjuntos: Fichero

    /**
     * `monero/`, el monedero entero (docs/diseno-monedero-monero.md §3.4), o
     * null si esta plataforma no lo tiene. Va siempre, sin topes: es dinero.
     */
    val dirMonedero: Fichero? get() = null

    /**
     * Una instantanea consistente de la base en [destino] (`VACUUM INTO`) y,
     * sobre ella, [PurgaCopia]. Quien la implementa abre la copia temporal
     * con la misma clave que la base viva, que es la que `VACUUM INTO` deja,
     * y devuelve el recuento de la copia **purgada** (lo que de verdad va).
     */
    fun instantaneaBase(destino: Fichero): Copia.Recuento

    /** Los ajustes del aparato (Preferences) como JSON, sin los que son de este aparato; `{}` si no hay. */
    fun ajustesAparatoJson(): String

    /** Cuando se escribio por ultima vez la base o un adjunto (ms): «solo si cambio algo». */
    fun ultimaEscrituraMs(): Long
}

/**
 * La carpeta que eligio la persona: un arbol SAF en Android, una ruta en el
 * PC, una carpeta de Archivos con marcador en el iPhone. Si no esta
 * (pendrive quitado, nube sin montar) [disponible] dice false y la copia
 * **se salta sin error**.
 */
interface DestinoCopia {
    fun disponible(): Boolean

    /** Como enseñarsela a la persona («Pendrive/Copias»). */
    fun descripcion(): String

    /** Un fichero nuevo con ese nombre, para escribir. */
    fun abrir(nombre: String): SumideroBytes

    /** Lo que hay con ese nombre, o null si ya no esta. */
    fun abrirLectura(nombre: String): FuenteBytes?

    fun borrar(nombre: String): Boolean

    /** Los nombres de lo que hay en la carpeta. */
    fun listar(): List<String>
}

/**
 * Los ajustes de la copia, en `settings`. Los de la **identidad** (la mitad
 * publica, la frecuencia, cuantas se guardan, los topes, la generacion)
 * viajan dentro de la copia y una restauracion los hereda; los del
 * **aparato** (`copia.aparato.*`: carpeta, indice, fechas) no valen en otro
 * aparato y [PurgaCopia] los quita de la copia.
 */
class AjustesCopia(private val storage: SecureStorage) {

    class EntradaIndice(val nombre: String, val fechaSegundos: Long, val bytes: Long, val generacion: Long)

    private fun leer(clave: String): String? = runCatching { storage.getSetting(clave) }.getOrNull()
    private fun poner(clave: String, valor: String?) {
        if (valor == null) storage.borrarAjuste(clave) else storage.setSetting(clave, valor)
    }

    /** La mitad publica; null = la copia no esta configurada. */
    var publica: Copia.ClavePublica?
        get() = leer(PUBLICA)?.let { runCatching { Copia.ClavePublica.fromHex(it) }.getOrNull() }
        set(v) = poner(PUBLICA, v?.toHex())

    val configurada: Boolean get() = publica != null

    /** 24 (diaria) o 168 (semanal). */
    var frecuenciaHoras: Int
        get() = leer(FRECUENCIA)?.toIntOrNull()?.takeIf { it in FRECUENCIAS } ?: 24
        set(v) = poner(FRECUENCIA, v.coerceIn(1, 24 * 30).toString())

    /** Cuantas copias se conservan (1–10). */
    var conservar: Int
        get() = leer(CONSERVAR)?.toIntOrNull()?.coerceIn(1, 10) ?: 3
        set(v) = poner(CONSERVAR, v.coerceIn(1, 10).toString())

    /** Tope por adjunto en bytes; 0 = sin tope. */
    var topeFichero: Long
        get() = leer(TOPE_FICHERO)?.toLongOrNull() ?: TOPE_FICHERO_POR_DEFECTO
        set(v) = poner(TOPE_FICHERO, v.coerceAtLeast(0).toString())

    /** Tope de todos los adjuntos en bytes; 0 = sin tope. */
    var topeTotal: Long
        get() = leer(TOPE_TOTAL)?.toLongOrNull() ?: TOPE_TOTAL_POR_DEFECTO
        set(v) = poner(TOPE_TOTAL, v.coerceAtLeast(0).toString())

    /** Sube en cada copia; una restauracion la hereda y sigue contando. */
    var generacion: Long
        get() = leer(GENERACION)?.toLongOrNull() ?: 0L
        set(v) = poner(GENERACION, v.toString())

    /** Cuando se configuro (epoch s): el recordatorio de 7 dias cuenta desde aqui si no hay copia. */
    var configuradaEn: Long
        get() = leer(CONFIGURADA_EN)?.toLongOrNull() ?: 0L
        set(v) = poner(CONFIGURADA_EN, v.toString())

    // ---- del aparato ----

    /** El testigo de la carpeta que entiende la plataforma (URI del arbol SAF, ruta, marcador). */
    var carpeta: String?
        get() = leer(CARPETA)
        set(v) = poner(CARPETA, v)

    var carpetaNombre: String?
        get() = leer(CARPETA_NOMBRE)
        set(v) = poner(CARPETA_NOMBRE, v)

    /** Epoch s de la ultima copia escrita en este aparato; 0 = ninguna. */
    var ultimaCopia: Long
        get() = leer(ULTIMA)?.toLongOrNull() ?: 0L
        set(v) = poner(ULTIMA, v.toString())

    var ultimaCopiaBytes: Long
        get() = leer(ULTIMA_BYTES)?.toLongOrNull() ?: 0L
        set(v) = poner(ULTIMA_BYTES, v.toString())

    /** Epoch s de la ultima vez que se miro y no habia cambios. */
    var ultimaComprobada: Long
        get() = leer(COMPROBADA)?.toLongOrNull() ?: 0L
        set(v) = poner(COMPROBADA, v.toString())

    /** Desde cuando la carpeta no esta (epoch s); 0 = esta. */
    var falloDesde: Long
        get() = leer(FALLO_DESDE)?.toLongOrNull() ?: 0L
        set(v) = poner(FALLO_DESDE, if (v == 0L) null else v.toString())

    var ultimoError: String?
        get() = leer(ULTIMO_ERROR)
        set(v) = poner(ULTIMO_ERROR, v)

    /** Epoch s de la ultima «Probar la copia» que abrio; 0 = nunca. */
    var probadaEn: Long
        get() = leer(PROBADA)?.toLongOrNull() ?: 0L
        set(v) = poner(PROBADA, v.toString())

    /** Epoch s del ultimo recordatorio de «hace 7 dias que no se hace la copia». */
    var recordatorioEn: Long
        get() = leer(RECORDATORIO)?.toLongOrNull() ?: 0L
        set(v) = poner(RECORDATORIO, v.toString())

    /** El indice nombre ↔ fecha de las copias de este aparato, de la mas nueva a la mas vieja. */
    var indice: List<EntradaIndice>
        get() = leerIndice(INDICE)
        set(v) = ponerIndice(INDICE, v)

    /**
     * Las copias hechas con una frase **anterior** (tras «Cambiar la frase»
     * sin triturarlas): siguen en la carpeta y abren con aquella frase. La
     * rotacion no las toca —borrarlas seria perder en silencio algo que la
     * persona decidio conservar—; «Triturar las copias» si.
     */
    var indiceAnterior: List<EntradaIndice>
        get() = leerIndice(INDICE_ANTERIOR)
        set(v) = ponerIndice(INDICE_ANTERIOR, v)

    private fun leerIndice(clave: String): List<EntradaIndice> =
        runCatching {
            val arr = ObjetoJson(leer(clave) ?: """{"i":[]}""").getArray("i")
            (0 until arr.length()).map { i ->
                val o = arr.getObjeto(i)
                EntradaIndice(o.getString("n"), o.getLong("f"), o.optLong("b", 0L), o.optLong("g", 0L))
            }
        }.getOrDefault(emptyList())

    private fun ponerIndice(clave: String, v: List<EntradaIndice>) {
        val arr = ArrayJson()
        for (e in v) arr.put(ObjetoJson().put("n", e.nombre).put("f", e.fechaSegundos).put("b", e.bytes).put("g", e.generacion))
        poner(clave, if (v.isEmpty()) null else ObjetoJson().put("i", arr).toString())
    }

    /** Olvida lo del aparato (carpeta, indice, fechas): al cambiar de carpeta, al triturar, al restaurar. */
    fun olvidarAparato() = storage.borrarAjustes(PurgaCopia.PREFIJO_AJUSTES_APARATO)

    /** Olvida todo: desactivar la copia. */
    fun olvidarTodo() {
        olvidarAparato()
        storage.borrarAjustes("copia.publica")
        storage.borrarAjustes("copia.frecuencia_horas")
        storage.borrarAjustes("copia.conservar")
        storage.borrarAjustes("copia.tope_")
        storage.borrarAjustes("copia.configurada_en")
    }

    companion object {
        const val TOPE_FICHERO_POR_DEFECTO = 25L * 1024 * 1024
        const val TOPE_TOTAL_POR_DEFECTO = 1024L * 1024 * 1024
        val FRECUENCIAS = listOf(24, 168)

        const val PUBLICA = "copia.publica"
        const val FRECUENCIA = "copia.frecuencia_horas"
        const val CONSERVAR = "copia.conservar"
        const val TOPE_FICHERO = "copia.tope_fichero"
        const val TOPE_TOTAL = "copia.tope_total"
        const val GENERACION = "copia.generacion"
        const val CONFIGURADA_EN = "copia.configurada_en"

        private const val A = PurgaCopia.PREFIJO_AJUSTES_APARATO
        const val CARPETA = A + "carpeta"
        const val CARPETA_NOMBRE = A + "carpeta_nombre"
        const val ULTIMA = A + "ultima"
        const val ULTIMA_BYTES = A + "ultima_bytes"
        const val COMPROBADA = A + "comprobada"
        const val FALLO_DESDE = A + "fallo_desde"
        const val ULTIMO_ERROR = A + "ultimo_error"
        const val PROBADA = A + "probada"
        const val RECORDATORIO = A + "recordatorio"
        const val INDICE = A + "indice"
        const val INDICE_ANTERIOR = A + "indice_anterior"

        /** A los 7 dias sin copia, un recordatorio; se repite cada 7. */
        const val RECORDATORIO_SEGUNDOS = 7L * 24 * 3600

        /** A los 90 dias sin probarla, la tarjeta lo sugiere. */
        const val PROBAR_SEGUNDOS = 90L * 24 * 3600
    }
}

/** Lo que paso al intentar una copia. */
sealed class ResultadoCopia {
    class Hecha(val nombre: String, val bytes: Long, val adjuntos: Int, val excluidos: Int, val bytesExcluidos: Long, val ms: Long) : ResultadoCopia()
    object SinCambios : ResultadoCopia()
    object NoConfigurada : ResultadoCopia()
    object CarpetaAusente : ResultadoCopia()
    object SinDireccionAun : ResultadoCopia()
    class Fallo(val error: Throwable) : ResultadoCopia()
}

/**
 * Hace, rota, prueba y tritura copias. No sabe de hilos ni de relojes: la
 * plataforma lo llama desde su tick (15 min en Android, 30 s en el PC, al
 * abrir en el iPhone, la orden en el bot) **con el almacen abierto**, que es
 * la unica condicion (§4.2).
 */
/** «Probar la copia» sin ninguna hecha (2.22.1: un tipo, para que la interfaz lo diga en su idioma). */
class SinCopiasHechas : IllegalStateException("No hay ninguna copia en el indice")

/** La ultima copia del indice ya no esta en la carpeta. */
class CopiaYaNoEsta(val nombre: String) : IllegalStateException("La copia $nombre ya no esta en la carpeta")

class GestorCopia(
    private val storage: SecureStorage,
    private val fuentes: FuentesCopia,
    /** Donde vive la copia temporal de la base mientras se escribe; se tritura al acabar. */
    private val cache: Fichero,
    /** El peer de prueba, si lo hay: no va en la copia. */
    private val peerDePrueba: String? = null,
) {
    val ajustes = AjustesCopia(storage)

    /** Si toca hacer una copia ahora, por frecuencia (sin mirar si cambio algo). */
    fun toca(ahoraMs: Long = ahoraMs()): Boolean {
        if (!ajustes.configurada || ajustes.carpeta == null) return false
        val ultima = maxOf(ajustes.ultimaCopia, ajustes.ultimaComprobada)
        return ahoraMs / 1000 - ultima >= ajustes.frecuenciaHoras * 3600L
    }

    /** Si toca el recordatorio de «hace N dias que no se hace la copia». */
    fun recordatorioToca(ahoraMs: Long = ahoraMs()): Boolean {
        if (!ajustes.configurada) return false
        val ahora = ahoraMs / 1000
        val desde = maxOf(ajustes.ultimaCopia, ajustes.configuradaEn)
        if (desde == 0L || ahora - desde < AjustesCopia.RECORDATORIO_SEGUNDOS) return false
        return ahora - ajustes.recordatorioEn >= AjustesCopia.RECORDATORIO_SEGUNDOS
    }

    /** Cuantos dias lleva sin copia (0 si hoy). */
    fun diasSinCopia(ahoraMs: Long = ahoraMs()): Int {
        val desde = maxOf(ajustes.ultimaCopia, ajustes.configuradaEn)
        if (desde == 0L) return 0
        return ((ahoraMs / 1000 - desde) / 86_400).toInt()
    }

    /** Si la tarjeta debe sugerir «Probar la copia» (90 dias sin probarla). */
    fun sugerirProbar(ahoraMs: Long = ahoraMs()): Boolean {
        if (!ajustes.configurada || ajustes.ultimaCopia == 0L) return false
        val desde = maxOf(ajustes.probadaEn, ajustes.configuradaEn)
        return ahoraMs / 1000 - desde >= AjustesCopia.PROBAR_SEGUNDOS
    }

    /**
     * Hace la copia si toca y algo cambio ([forzar] salta las dos cosas: es
     * «Hacer una ahora»). Bloquea: `VACUUM INTO`, hashes de todo y la
     * escritura; **solo desde un hilo de fondo**.
     */
    /** Los ficheros del monedero que van en la copia: los de wallet2 y su clave, nada más. */
    private fun ficherosMonedero(): List<Fichero> =
        fuentes.dirMonedero?.hijos()?.filter { it.isFile() && it.name in AlmacenMonedero.FICHEROS }?.sortedBy { it.name }.orEmpty()

    private fun ultimaEscrituraMonedero(): Long = ficherosMonedero().maxOfOrNull { it.ultimaModificacion() } ?: 0L

    fun hacer(destino: DestinoCopia, forzar: Boolean = false, ahoraMs: Long = ahoraMs()): ResultadoCopia {
        val publica = ajustes.publica ?: return ResultadoCopia.NoConfigurada
        if (!destino.disponible()) {
            if (ajustes.falloDesde == 0L) ajustes.falloDesde = ahoraMs / 1000
            return ResultadoCopia.CarpetaAusente
        }
        val hsid = fuentes.hsid ?: return ResultadoCopia.SinDireccionAun
        if (!forzar && ajustes.ultimaCopia != 0L && maxOf(fuentes.ultimaEscrituraMs(), ultimaEscrituraMonedero()) <= ajustes.ultimaCopia * 1000) {
            ajustes.ultimaComprobada = ahoraMs / 1000
            ajustes.falloDesde = 0
            return ResultadoCopia.SinCambios
        }
        val comienzo = ahoraMs()
        val temporal = Fichero(cache, "copia_tmp")
        temporal.borrarRecursivo()
        temporal.mkdirs()
        var nombre: String? = null
        try {
            // 1) La base: instantanea consistente y purgada.
            val base = Fichero(temporal, Restaurador.BASE)
            val recuento = fuentes.instantaneaBase(base)

            // 2) Lo que hace que seas tu, sin la capa del aparato.
            val piezas = LinkedHashMap<String, ByteArray>()
            piezas[Restaurador.IDENTIDAD] = fuentes.identidadSinAparato()
            piezas[Restaurador.PREKEYS] = fuentes.prekeysSinAparato()
            piezas[Restaurador.MATERIAL] = fuentes.materialClave()

            val ficheros = LinkedHashMap<String, Fichero>()
            ficheros[Restaurador.HSID] = hsid
            ficheros[Restaurador.BASE] = base
            fuentes.dirCanales.hijos()?.sortedBy { it.name }?.forEach { if (it.isFile()) ficheros[Restaurador.CANALES + it.name] = it }
            // El monedero entero, sin topes (§3.4 del diseño del monedero). Si
            // wallet2 lo reescribe mientras tanto, el hash no cuadra y la copia
            // se repite, como con cualquier otro fichero.
            for (f in ficherosMonedero()) ficheros[Restaurador.MONEDERO + f.name] = f

            // 3) Los adjuntos, los mas recientes primero y hasta los topes.
            val topeFichero = ajustes.topeFichero
            val topeTotal = ajustes.topeTotal
            var total = 0L
            var incluidos = 0
            val excluidos = LinkedHashMap<String, Pair<Int, Long>>()
            for (a in storage.adjuntosParaCopia()) {
                val f = Fichero(fuentes.dirAdjuntos, a.id)
                if (!f.isFile()) continue
                val tamano = f.length()
                val cabe = (topeFichero == 0L || tamano <= topeFichero) && (topeTotal == 0L || total + tamano <= topeTotal)
                if (cabe) {
                    ficheros[Restaurador.ADJUNTOS + a.id] = f
                    total += tamano
                    incluidos++
                } else {
                    val (n, b) = excluidos[a.conversacion] ?: (0 to 0L)
                    excluidos[a.conversacion] = (n + 1) to (b + tamano)
                }
            }

            // 4) El manifiesto ANTES de abrir el destino: tamaños y hashes de
            //    todo. Si algo cambia por debajo mientras se escribe, el
            //    registro no cuadra, el fichero se borra y se reintenta.
            val entradas = piezas.map { Copia.Entrada(it.key, it.value.size.toLong(), sha256(it.value)) } +
                ficheros.map { (nombreF, f) -> Copia.Entrada(nombreF, f.length(), hashDe(f)) }
            val generacion = ajustes.generacion + 1
            val manifiesto = Copia.Manifiesto(
                versionApp = fuentes.versionApp,
                fechaSegundos = ahoraMs / 1000,
                peerId = fuentes.peerId,
                plataforma = fuentes.plataforma,
                generacion = generacion,
                conPin = fuentes.conPin(),
                recuento = recuento.copy(adjuntos = incluidos),
                excluidos = excluidos.map { (c, v) -> Copia.Excluido(c, v.first, v.second) },
                ajustesJson = fuentes.ajustesAparatoJson(),
                ficheros = entradas,
            )

            // 5) Escribir.
            val nombreNuevo = Copia.nombreAlAzar()
            nombre = nombreNuevo
            destino.abrir(nombreNuevo).use { salida ->
                Copia.escribir(salida, publica, manifiesto) { n ->
                    piezas[n]?.let { FuenteEnMemoria(it) } ?: ficheros.getValue(n).abrirLectura()
                }
            }
            val bytes = Copia.CABECERA_BYTES.toLong() + manifiesto.bytesTotales

            // 6) Anotar y rotar.
            ajustes.generacion = generacion
            ajustes.ultimaCopia = ahoraMs / 1000
            ajustes.ultimaCopiaBytes = bytes
            ajustes.ultimaComprobada = ahoraMs / 1000
            ajustes.falloDesde = 0
            ajustes.ultimoError = null
            val indice = ArrayList(ajustes.indice)
            indice.add(0, AjustesCopia.EntradaIndice(nombreNuevo, ahoraMs / 1000, bytes, generacion))
            while (indice.size > ajustes.conservar) {
                val vieja = indice.removeAt(indice.size - 1)
                if (!destino.borrar(vieja.nombre)) Log.w(TAG, "No se pudo borrar la copia vieja ${vieja.nombre}")
            }
            ajustes.indice = indice
            val ms = ahoraMs() - comienzo
            Log.i(TAG, "Copia $nombreNuevo (generacion $generacion): ${manifiesto.ficheros.size} ficheros, $bytes B, $incluidos adjuntos, ${manifiesto.adjuntosExcluidos} fuera, $ms ms")
            return ResultadoCopia.Hecha(nombreNuevo, bytes, incluidos, manifiesto.adjuntosExcluidos, manifiesto.bytesExcluidos, ms)
        } catch (e: Throwable) {
            Log.w(TAG, "Copia fallida", e)
            nombre?.let { runCatching { destino.borrar(it) } }
            ajustes.ultimoError = e.message ?: e::class.simpleName ?: "error"
            return ResultadoCopia.Fallo(e)
        } finally {
            // El temporal ha tenido dentro la identidad: no vale con borrarlo.
            triturar(temporal)
        }
    }

    /** Lo que sabe la tarjeta de la ultima copia; null si no hay. */
    class Comprobacion(val nombre: String, val fechaSegundos: Long, val ficheros: Int, val bytes: Long)

    /**
     * «Probar la copia» (§8): abre la ultima con la frase, comprueba todos
     * los hashes y dice si esta entera. Paga un Argon2id. Lanza
     * [Copia.FraseIncorrecta] si la frase no es la suya.
     */
    fun probar(destino: DestinoCopia, frase: String): Comprobacion {
        val ultima = ajustes.indice.firstOrNull() ?: throw SinCopiasHechas()
        val entrada = destino.abrirLectura(ultima.nombre) ?: throw CopiaYaNoEsta(ultima.nombre)
        return entrada.use { flujo ->
            val lector = Copia.Lector(flujo, frase)
            try {
                lector.comprobar()
            } finally {
                lector.olvidarClave()
            }
            ajustes.probadaEn = ahoraMs() / 1000
            Comprobacion(ultima.nombre, lector.manifiesto.fechaSegundos, lector.manifiesto.ficheros.size, lector.manifiesto.bytesTotales)
        }
    }

    /**
     * «Cambiar la frase» (§3.1, §6): a partir de aqui las copias van a la
     * mitad publica nueva. Las hechas con la anterior pasan a
     * [AjustesCopia.indiceAnterior]: la pantalla pregunta si triturarlas, y si
     * no, siguen abriendose con la frase vieja. Devuelve cuantas hay.
     */
    fun cambiarFrase(nueva: Copia.ClavePublica): Int {
        val actual = ajustes.publica
        if (actual != null && !actual.mismaQue(nueva)) {
            ajustes.indiceAnterior = ajustes.indiceAnterior + ajustes.indice
            ajustes.indice = emptyList()
        }
        ajustes.publica = nueva
        return ajustes.indiceAnterior.size
    }

    /** Tritura solo las copias hechas con frases anteriores. Devuelve cuantas se borraron. */
    fun triturarAnteriores(destino: DestinoCopia): Int {
        var borradas = 0
        for (e in ajustes.indiceAnterior) if (runCatching { destino.borrar(e.nombre) }.getOrDefault(false)) borradas++
        ajustes.indiceAnterior = emptyList()
        return borradas
    }

    /**
     * «Triturar las copias de esta carpeta» (§6): borra las que conoce por el
     * indice, tambien las de frases anteriores. Lo que se borra en un pendrive sigue siendo recuperable
     * forensicamente; la proteccion real es la frase, y la pantalla lo dice.
     */
    fun triturarCopias(destino: DestinoCopia): Int {
        var borradas = 0
        for (e in ajustes.indice + ajustes.indiceAnterior) if (runCatching { destino.borrar(e.nombre) }.getOrDefault(false)) borradas++
        ajustes.indice = emptyList()
        ajustes.indiceAnterior = emptyList()
        ajustes.ultimaCopia = 0
        ajustes.ultimaCopiaBytes = 0
        return borradas
    }

    private fun hashDe(f: Fichero): ByteArray {
        val h = HashSha256()
        val buf = ByteArray(64 * 1024)
        f.abrirLectura().use { e ->
            while (true) {
                val n = e.read(buf, 0, buf.size)
                if (n < 0) break
                h.update(buf, 0, n)
            }
        }
        return h.digest()
    }

    private fun triturar(dir: Fichero) {
        dir.hijos()?.forEach { if (it.isFile()) SecureDelete.wipe(it) else triturar(it) }
        dir.delete()
    }

    companion object {
        private const val TAG = "Copia"
    }
}
