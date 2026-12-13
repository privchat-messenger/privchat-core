package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.storage.ContentVault
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.path
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.parentFile
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.ahoraNanos
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

private const val TAG = "TorTransport"

/** Tope de una respuesta del GET por Tor: el mismo que recorta la parte nativa. */
const val TOPE_GET: Int = 1024 * 1024

/**
 * Estado del nodo Tor. Se expone porque el arranque no es instantáneo —el
 * bootstrap tarda decenas de segundos— y una app que se limita a "no funciona
 * todavía" sin decir por qué es indistinguible de una rota.
 */
sealed interface TorStatus {
    data object Stopped : TorStatus
    data object Bootstrapping : TorStatus
    data class Online(val onionAddress: String) : TorStatus
    data class Failed(val reason: String) : TorStatus

    /** El APK no trae la librería nativa para esta ABI. */
    data object Unavailable : TorStatus
}

/**
 * Transporte sobre un servicio onion v3 publicado por arti dentro del propio
 * proceso (§4.2 del documento de diseño: sin Orbot ni demonio externo).
 *
 * La dirección propia no existe hasta que el bootstrap termina y el servicio
 * se publica, así que [myAddress] devuelve cadena vacía mientras tanto. Quien
 * genere invitaciones debe mirar [status] antes.
 */
class TorTransport(
    private val stateDir: Fichero,
    private val cacheDir: Fichero,
    /**
     * Semilla de 32 bytes de la que sale la identidad del servicio onion,
     * cifrada con la clave de contenido. Ver [onionSeed].
     */
    private val onionKeyVault: Fichero,
    /** Clave de contenido si hay PIN; null si no. */
    contentKey: ByteArray? = null,
    /**
     * Nivel de los logs internos de arti. Vacío = apagados. Solo debería
     * llevar valor en una build depurable: dicen a qué repetidores y a qué
     * servicios onion se conecta el usuario.
     */
    private val logFilter: String = "",
    /**
     * Lineas de puente, una por linea, o vacio para entrar a Tor de forma
     * directa. Es una **funcion y no un valor** a proposito: se consulta en
     * cada [start], de modo que quien cambie los puentes y reinicie el
     * transporte entra por los nuevos sin reconstruir medio servicio.
     */
    private val bridges: () -> String = { "" },
    /** Ruta absoluta a `liblyrebird.so`; vacia si no esta. */
    private val ptBinary: String = "",
    /**
     * Se ejecuta justo antes de cada `nativeStart`, fuera del cerrojo.
     *
     * Existe para una cosa concreta: los ficheros de estado de arti
     * —`guards.json`, la cache de directorio— solo se pueden tocar cuando no
     * hay un arti vivo, porque uno en marcha los reescribe con lo que tiene en
     * memoria. Este es el unico instante del ciclo que lo cumple: el anterior
     * ya se solto y el siguiente no ha empezado. Ahi es donde «Aplicar» en la
     * pantalla de puentes tira de verdad los guardianes envenenados.
     *
     * Lo que lance se registra y no impide el arranque: preparar el terreno no
     * puede ser motivo para quedarse sin transporte.
     */
    private val antesDeArrancar: () -> Unit = {},
) : Transport, ArtiCallback, TransporteCanales, TransporteInvitaciones, AtiendeInvitaciones, TransporteLlamadas {

    private val _status = MutableStateFlow<TorStatus>(TorStatus.Stopped)
    val status: StateFlow<TorStatus> = _status.asStateFlow()

    /**
     * Si la **ultima autoprueba volvio**: el paquete salio por Tor, llego al
     * propio servicio onion y entro. Es lo unico que demuestra que este nodo
     * es alcanzable.
     *
     * [status] no lo demuestra. `TorStatus.Online` sale de que arti termino
     * el bootstrap, y con la cache de directorio en disco eso pasa en dos
     * segundos **sin abrir ni una conexion** (fallo 80): un movil con todos
     * los guardianes deshabilitados decia «en linea» durante horas con cero
     * sockets hacia la red Tor. Las pantallas pintan «alcanzable» solo con
     * esto a `true`; con `Online` y esto a `false`, «publicado, comprobando».
     *
     * Vuelve a `false` en cada arranque y en cada parada, y lo pone la propia
     * [selfTest] con su resultado, sea quien sea quien la lance.
     */
    private val _alcanzable = MutableStateFlow(false)
    val alcanzable: StateFlow<Boolean> = _alcanzable.asStateFlow()

    /**
     * Lo que pidio [pedirArranqueDeCero]: en el proximo arranque se tiran los
     * guardianes y la cache de directorio antes de `nativeStart`.
     */
    @kotlin.concurrent.Volatile
    private var arranqueDeCeroPedido = false

    /**
     * Que el proximo [start] sea **de cero**: sin `guards.json` ni la base de
     * directorio, como el «Aplicar» de la pantalla de puentes. Es la ultima
     * escala del vigilante ([VigilanteOnion.Accion.REINICIAR_DE_CERO]), para
     * cuando ni el reinicio con saneado de guardianes devuelve la autoprueba.
     *
     * Se hace en el arranque y no aqui porque solo ahi se garantiza que no hay
     * un arti vivo reescribiendo esos ficheros. `vanguards.json` no se toca:
     * los vanguards tienen que durar (auditoria 2026-09, A-2).
     */
    fun pedirArranqueDeCero() {
        arranqueDeCeroPedido = true
    }

    /**
     * Mutable porque cambia al poner o quitar el PIN. Sin el aviso de
     * migrate(), un reinicio de Tor en caliente (cambiar de puentes) tras
     * cambiar el PIN intentaba abrir `tor_hsid.bin` con la clave vieja y la
     * semilla del onion quedaba "ilegible" hasta reiniciar la app.
     */
    @kotlin.concurrent.Volatile
    private var contentKey: ByteArray? = contentKey

    fun actualizarContentKey(nueva: ByteArray?) {
        contentKey = nueva
    }

    @kotlin.concurrent.Volatile
    private var handle: Long = 0

    @kotlin.concurrent.Volatile
    private var incoming: ((ByteArray) -> Unit)? = null

    @kotlin.concurrent.Volatile
    private var address: String = ""

    private val lock = Cerrojo()

    /**
     * Arranque en curso: entre que [start] decide arrancar y que `nativeStart`
     * vuelve. Guardada por [lock].
     */
    private var arrancando = false

    /**
     * Alguien llamo a [stop] mientras se arrancaba. Guardada por [lock].
     *
     * Apuntarlo es lo unico que se puede hacer: `nativeStart` no devuelve el
     * handle hasta que el bootstrap termina --arti llama a
     * `create_bootstrapped` **antes** de registrar el nodo, ver
     * `arti-jni/src/lib.rs`--, asi que un arranque a medias no se puede
     * cancelar desde aqui. Lo que si se puede es soltar lo que levante en
     * cuanto vuelva, y no hacer esperar a quien pidio parar.
     */
    private var pararPedido = false

    /**
     * Alguien llamo a [start] **despues** de un [stop] mientras se arrancaba:
     * es «Aplicar» en la pantalla de puentes, que son las dos cosas seguidas.
     * Guardada por [lock].
     *
     * Se apunta para repetir el arranque en cuanto vuelva el que esta en
     * marcha, leyendo los puentes otra vez. Sin esto, el «Aplicar» de quien
     * esquiva censura se perderia en silencio: el arranque viejo volveria,
     * veria que se le pidio parar, soltaria el nodo y dejaria Tor apagado.
     */
    private var rearranquePedido = false

    /**
     * La parte nativa. En produccion es [ArtiNative] y no se cambia nunca;
     * solo las pruebas de este modulo ponen otra cosa, que es lo que permite
     * comprobar la coordinacion de arranque y parada sin red (fallo 71).
     *
     * No es parametro del constructor a proposito: la API publica del
     * transporte no tiene por que enterarse de que existe una costura.
     */
    internal var arti: FronteraArti = ArtiNative

    /**
     * Ver [onMessage]: nada de la app corre en los hilos de arti.
     *
     * Es `var` porque [stop] lo apaga y un ejecutor apagado no se reabre. Si
     * fuera `val`, un segundo [start] —cambiar de puentes y volver a
     * intentarlo— arrancaria Tor pero tiraria en silencio todo lo que llegase.
     */
    @kotlin.concurrent.Volatile
    private var entrantes = nuevoEjecutor()

    private fun nuevoEjecutor() = HiloUnico("privchat-tor-in")

    /**
     * Arranca el cliente Tor y publica el servicio onion. **Bloquea** durante
     * todo el bootstrap: llamar desde un hilo de fondo, nunca del principal.
     *
     * El bootstrap corre **fuera** de [lock] a proposito, y eso es el arreglo
     * del fallo 71 (`docs/implementacion.md` §6): tenerlo dentro hacia que
     * [stop] no volviera **nunca** mientras Tor arrancaba, porque pide el mismo
     * cerrojo. Y arrancar puede no terminar jamas --una red que bloquea o
     * intercepta Tor deja a `nativeStart` reintentando sin fin--, o sea que le
     * tocaba justo a quien va a poner puentes, que es [stop] y [start] seguidos.
     *
     * Aqui el cerrojo solo guarda decisiones --quien arranca, quien publica el
     * handle, quien pidio parar--, nunca una llamada que bloquee.
     */
    fun start(): TorStatus {
        while (true) {
            // 1. Decidir, con el cerrojo y sin llamar a nada que espere.
            bloqueado(lock) {
                if (handle != 0L) return _status.value
                if (arrancando) {
                    // Ya hay un bootstrap en marcha y no se puede cancelar.
                    // Si ademas alguien pidio parar, esto es el «Aplicar» de
                    // los puentes: se apunta para repetirlo al volver con la
                    // configuracion nueva. Si no lo pidio, es un arranque
                    // duplicado y el que esta en marcha ya sirve.
                    if (pararPedido) rearranquePedido = true
                    _status.value = TorStatus.Bootstrapping
                    return _status.value
                }
                if (!arti.load()) {
                    _status.value = TorStatus.Unavailable
                    Log.w(TAG, "No hay librería nativa de arti para esta ABI")
                    return TorStatus.Unavailable
                }
                arrancando = true
                pararPedido = false
                rearranquePedido = false
                _status.value = TorStatus.Bootstrapping
            }

            // 2. Arrancar de verdad, sin el cerrojo: aqui se va el tiempo.
            val intento = intentarArrancar()

            // 3. Publicar lo levantado, o deshacerlo si ya no se quiere.
            val repetir: Boolean
            bloqueado(lock) {
                arrancando = false
                if (!pararPedido) {
                    handle = intento.handle
                    address = intento.direccion
                    _status.value = when {
                        intento.fallo != null -> TorStatus.Failed(intento.fallo)
                        intento.direccion.isEmpty() ->
                            TorStatus.Failed("el servicio onion no publicó dirección")
                        else -> TorStatus.Online(intento.direccion)
                    }
                    return _status.value
                }
                // Se pidio parar mientras esto arrancaba: no se publica nada.
                // [stop] ya dejo el estado en Stopped y un ejecutor nuevo puesto.
                pararPedido = false
                repetir = rearranquePedido
                rearranquePedido = false
                handle = 0
                address = ""
                _status.value = TorStatus.Stopped
                // Soltar el nodo dentro del cerrojo es a proposito: asi nunca
                // hay dos nodos de arti sobre el mismo directorio de estado.
                // `nativeStop` devuelve enseguida --el apagado real lo hace el
                // Drop del ultimo Arc, ver `arti-jni/src/lib.rs`--, asi que esto
                // no reabre el cuelgue que se esta arreglando.
                if (intento.handle != 0L) runCatching { arti.nativeStop(intento.handle) }
            }
            if (!repetir) return TorStatus.Stopped
            Log.i(TAG, "Se pidió arrancar mientras se arrancaba: se repite con la configuración de ahora")
        }
    }

    /**
     * La parte de [start] que bloquea, aparte para que [start] se lea de un
     * tiron. **Nunca lanza**: si lanzara, [start] se quedaria con [arrancando]
     * puesto y el transporte no volveria a arrancar en la vida.
     */
    private fun intentarArrancar(): Intento {
        return try {
            stateDir.mkdirs()
            cacheDir.mkdirs()
            _alcanzable.value = false
            runCatching { antesDeArrancar() }
                .onFailure { Log.w(TAG, "Los preparativos del arranque fallaron", it) }
            // Los dos saneados de arti, en el unico instante en que se pueden
            // hacer: sin ningun arti vivo que reescriba los ficheros.
            if (arranqueDeCeroPedido) {
                arranqueDeCeroPedido = false
                Log.w(TAG, "Arranque de cero: se tiran guardianes y cache de directorio")
                runCatching { tirarGuardianesYCache() }
                    .onFailure { Log.w(TAG, "No se pudo tirar el estado de arti", it) }
            }
            val rehabilitados = runCatching { Guardianes.sanearFichero(ficheroGuardianes()) }
                .onFailure { Log.w(TAG, "No se pudo sanear guards.json", it) }
                .getOrDefault(0)
            if (rehabilitados > 0) {
                Log.w(TAG, "Guardianes rehabilitados: $rehabilitados (arti los habia deshabilitado para siempre; fallo 80)")
            }
            // El plazo de circuito aprendido en una red rapida (~270 ms) deja
            // la .onion inalcanzable al volver a abrir; ver PlazosDeCircuito.
            runCatching { PlazosDeCircuito.olvidar(stateDir) }
                .onFailure { Log.w(TAG, "No se pudo borrar circuit_timeouts.json", it) }
            val seed = try {
                onionSeed()
            } catch (e: Exception) {
                Log.e(TAG, "Semilla del servicio onion ilegible", e)
                return Intento(0L, "", "No se pudo abrir la semilla del servicio onion")
            }
            val nuevo = arti.nativeStart(
                stateDir.absolutePath,
                cacheDir.absolutePath,
                seed,
                logFilter,
                bridges(),
                ptBinary,
                this,
            )
            if (nuevo == 0L) return Intento(0L, "", "arti no pudo arrancar; ver logcat")
            // Si consultar la direccion falla, el nodo sigue siendo nuestro y
            // hay que devolverlo igual: de otro modo se quedaria levantado sin
            // que nadie pudiera pararlo.
            val direccion = try {
                arti.nativeOnionAddress(nuevo).orEmpty()
            } catch (e: Throwable) {
                Log.w(TAG, "No se pudo consultar la dirección del servicio onion", e)
                ""
            }
            Intento(nuevo, direccion, null)
        } catch (e: Throwable) {
            Log.e(TAG, "Arranque de Tor fallido", e)
            Intento(0L, "", e.message ?: e.toString())
        }
    }

    /** Lo que devuelve un arranque: el nodo, su direccion y por que no, si no. */
    private class Intento(val handle: Long, val direccion: String, val fallo: String?)

    /** `state/guards.json`: la muestra de guardianes que arti persiste. */
    private fun ficheroGuardianes(): Fichero = Fichero(Fichero(stateDir, "state"), "guards.json")

    /**
     * Lo que borra un arranque de cero: los guardianes y la base de directorio
     * con sus ficheros auxiliares de SQLite. Es la misma lista que el «Aplicar»
     * de la pantalla de puentes de la app (`PrivChatServices`), y por lo mismo
     * no incluye `vanguards.json`: los vanguards deben durar.
     */
    private fun tirarGuardianesYCache() {
        borrar(ficheroGuardianes())
        for (sufijo in listOf("", "-wal", "-shm", "-journal")) {
            borrar(Fichero(cacheDir, "dir.sqlite3$sufijo"))
        }
    }

    private fun borrar(f: Fichero) {
        if (f.exists() && !f.delete()) Log.w(TAG, "No se pudo borrar ${f.name} al arrancar de cero")
    }

    /**
     * Para el nodo y deja el transporte listo para otro [start].
     *
     * **Nunca espera a un arranque en curso** (fallo 71): si lo hay, se apunta
     * que se pidio parar y se vuelve; ese arranque soltara lo que levante en
     * cuanto `nativeStart` devuelva.
     *
     * @return `true` si al volver no queda nada de arti en marcha, `false` si
     *   hay un bootstrap en vuelo que no se puede cancelar. Importa para quien
     *   quiera **tocar los ficheros de estado de arti** —«Aplicar» en la
     *   pantalla de puentes borra `guards.json` y la base de directorio—:
     *   hacerlo con un arti vivo no sirve de nada, porque sigue escribiendo.
     */
    fun stop(): Boolean {
        bloqueado(lock) {
            val current = handle
            handle = 0
            address = ""
            pararPedido = true
            // Quien para, para: una parada explicita anula el repetir que
            // hubiera pendiente.
            rearranquePedido = false
            if (current != 0L) arti.nativeStop(current)
            entrantes.apagar()
            // Uno nuevo para el siguiente arranque; el apagado no se reabre.
            entrantes = nuevoEjecutor()
            _status.value = TorStatus.Stopped
            _alcanzable.value = false
            return !arrancando
        }
    }

    /**
     * Puentes en uso segun arti, que es el unico que lo sabe.
     *
     * Kotlin solo puede mirar la forma de una linea; arti valida la huella. Un
     * puente que parece bueno y no lo es acaba en conexion directa, y decirle a
     * quien esquiva censura que esta usando un puente cuando no lo esta seria
     * el peor error posible de esta pantalla.
     */
    fun bridgesInUse(): Int {
        val current = handle
        if (current == 0L) return 0
        return try {
            arti.nativeBridgesInUse(current)
        } catch (e: Throwable) {
            0
        }
    }

    /**
     * POST HTTP a través del circuito Tor ya construido. Devuelve el cuerpo de
     * la respuesta, o null si no hay nodo o algo falla. Bloquea: llamar desde IO.
     *
     * Existe para pedir puentes frescos a moat sin que el observador local vea
     * una conexión a `bridges.torproject.org`. Con `useTls = false` el destino
     * es un `.onion` (Tor ya cifra); con true, el clearnet por un nodo de salida.
     */
    fun torHttpPost(
        host: String,
        port: Int,
        useTls: Boolean,
        path: String,
        contentType: String,
        body: String,
    ): String? {
        val current = handle
        if (current == 0L) return null
        return try {
            arti.nativeTorHttpPost(current, host, port, useTls, path, contentType, body)
        } catch (e: Throwable) {
            Log.w(TAG, "POST HTTP por Tor fallido", e)
            null
        }
    }

    /**
     * GET HTTP a través del circuito Tor ya construido (lote de
     * endurecimiento, punto 4): el mismo camino que [torHttpPost], sin cuerpo.
     * Lo usa la comprobación de versión nueva del APK directo, que lee un
     * fichero estático de la web. Devuelve el cuerpo o null. Bloquea: IO.
     */
    fun torHttpGet(host: String, port: Int, useTls: Boolean, path: String): String? {
        // Lo de siempre: sin User-Agent, cualquier tipo, 1 MiB y 60 s; solo vale un 200.
        val r = torHttpGetBytes(host, port, useTls, path, accept = "*/*", userAgent = "", tope = TOPE_GET, plazoMs = 60_000)
        return r?.takeIf { it.codigo == 200 }?.cuerpo?.decodeToString()
    }

    /** Una respuesta HTTP por Tor: el código (404 incluido) y el cuerpo. */
    class RespuestaHttp(val codigo: Int, val cuerpo: ByteArray)

    /**
     * GET por Tor que devuelve **bytes** (las teselas del mapa en línea,
     * docs/diseno-lugar-en-mapa.md §7.2): con [accept], el [userAgent] que se
     * le pase (vacío = ninguno), un [tope] de bytes de respuesta y un plazo
     * total. Null si no hay nodo o no hubo respuesta entera; un 404 sí es
     * respuesta. Bloquea: desde IO. **Es la única puerta de red del mapa**, y
     * va siempre por el circuito de arti: no hay camino a la red directa.
     */
    fun torHttpGetBytes(
        host: String,
        port: Int,
        useTls: Boolean,
        path: String,
        accept: String,
        userAgent: String,
        tope: Int,
        plazoMs: Int,
    ): RespuestaHttp? {
        val current = handle
        if (current == 0L) return null
        return try {
            val crudo = arti.nativeTorHttpGet(current, host, port, useTls, path, accept, userAgent, tope, plazoMs) ?: return null
            if (crudo.size < 2) return null
            val codigo = ((crudo[0].toInt() and 0xff) shl 8) or (crudo[1].toInt() and 0xff)
            RespuestaHttp(codigo, crudo.copyOfRange(2, crudo.size))
        } catch (e: Throwable) {
            Log.w(TAG, "GET HTTP por Tor fallido", e)
            null
        }
    }

    /**
     * La puerta de red del monedero de Monero (docs/diseno-monedero-monero.md
     * §4.1): la petición HTTP entera que arma wallet2, a un nodo `.onion`, y
     * la respuesta entera. [paraEmitir] la saca por un circuito nuevo (§4.3).
     * Null si no hay nodo, el destino no es `.onion` o no hubo respuesta.
     * Bloquea: desde el hilo dueño del monedero, nunca desde la pantalla.
     */
    fun torPeticionCruda(host: String, port: Int, peticion: ByteArray, tope: Int, plazoMs: Int, paraEmitir: Boolean): ByteArray? {
        val current = handle
        if (current == 0L || !host.endsWith(".onion")) return null
        return try {
            arti.nativeTorPeticionCruda(current, host, port, peticion, tope, plazoMs, if (paraEmitir) 1 else 0)
        } catch (e: Throwable) {
            Log.w(TAG, "Petición del monedero por Tor fallida", e)
            null
        }
    }

    override fun listen(onMessage: (ByteArray) -> Unit) {
        incoming = onMessage
    }

    // ---------------- Canales (diseno-canales.md) ----------------

    /**
     * Atiende las peticiones que entran por los servicios onion de canal.
     * Lo pone quien gestiona los canales (lee la base cifrada, que este
     * transporte no conoce). Se invoca desde un hilo bloqueante de arti.
     */
    @kotlin.concurrent.Volatile
    var manejadorCanales: ((onion: String, request: ByteArray) -> ByteArray?)? = null

    /**
     * Atiende las peticiones de invitacion (`PCIF`) que entran por el onion
     * de mensajeria (2.0). Lo pone el motor, que es quien tiene las
     * invitaciones. Se invoca desde un hilo bloqueante de arti.
     */
    @kotlin.concurrent.Volatile
    override var manejadorInvitaciones: ((request: ByteArray) -> ByteArray?)? = null

    /** Pide el resto de una invitacion compacta. Bloquea hasta un minuto: desde IO. */
    override fun invitationFetch(onion: String, request: ByteArray): ByteArray? {
        val current = handle
        if (current == 0L) return null
        return try {
            arti.nativeChannelFetch(current, onion, request)
        } catch (e: Throwable) {
            Log.w(TAG, "Peticion de invitacion fallida", e)
            null
        }
    }

    // ---------------- Llamadas (docs/diseno-videollamadas.md §15.4) ----------------

    override fun llamadaPublicar(semilla: ByteArray): Pair<Long, String>? {
        val current = handle
        if (current == 0L) return null
        return try {
            val id = arti.nativeLlamadaPublicar(current, semilla)
            if (id == 0L) return null
            val onion = arti.nativeLlamadaOnion(id)
            if (onion == null) {
                arti.nativeLlamadaCerrar(id)
                null
            } else {
                id to onion
            }
        } catch (e: Throwable) {
            Log.w(TAG, "No se pudo publicar el onion de la llamada", e)
            null
        }
    }

    override fun salaPublicar(semilla: ByteArray, maxCaminos: Int): Pair<Long, String>? {
        val current = handle
        if (current == 0L) return null
        return try {
            val id = arti.nativeLlamadaPublicarSala(current, semilla, maxCaminos)
            if (id == 0L) return null
            val onion = arti.nativeLlamadaOnion(id)
            if (onion == null) {
                arti.nativeLlamadaCerrar(id)
                return null
            }
            id to onion
        } catch (e: Throwable) {
            // Una biblioteca nativa anterior a las salas no trae la funcion.
            Log.w(TAG, "No se pudo publicar el onion de la sala", e)
            null
        }
    }

    override fun llamadaConectar(onion: String, caminos: Int): Long? {
        val current = handle
        if (current == 0L) return null
        return try {
            arti.nativeLlamadaConectar(current, onion, caminos).takeIf { it != 0L }
        } catch (e: Throwable) {
            Log.w(TAG, "No se pudo conectar la llamada", e)
            null
        }
    }

    override fun llamadaEnviar(llamada: Long, camino: Int, datos: ByteArray): Boolean =
        try { arti.nativeLlamadaEnviar(llamada, camino, datos) } catch (e: Throwable) { false }

    override fun llamadaConfirmar(llamada: Long, camino: Int) {
        try { arti.nativeLlamadaConfirmar(llamada, camino) } catch (_: Throwable) {}
    }

    override fun llamadaRecibir(llamada: Long, plazoMs: Int): ByteArray? {
        val current = handle
        if (current == 0L) return null
        return try { arti.nativeLlamadaRecibir(current, llamada, plazoMs) } catch (e: Throwable) { null }
    }

    override fun llamadaCerrar(llamada: Long) {
        try { arti.nativeLlamadaCerrar(llamada) } catch (_: Throwable) {}
    }

    /** Publica el servicio onion de un canal propio. Null si Tor no esta o fallo. */
    override fun addChannelService(seed: ByteArray): String? {
        val current = handle
        if (current == 0L) return null
        return try {
            arti.nativeAddChannelService(current, seed)
        } catch (e: Throwable) {
            Log.w(TAG, "No se pudo publicar el canal", e)
            null
        }
    }

    override fun removeChannelService(onion: String): Boolean {
        val current = handle
        if (current == 0L) return false
        return try {
            arti.nativeRemoveChannelService(current, onion)
        } catch (e: Throwable) {
            false
        }
    }

    /**
     * Otro circuito con ese canal o directo (O286). Bloquea hasta 45 s: desde un hilo que pueda esperar. Con una
     * nativa anterior a esto (sin el símbolo) no hay otro: false, y se sigue como antes.
     */
    override fun otroCircuito(onion: String): Boolean {
        val current = handle
        if (current == 0L) return false
        return try {
            arti.nativeChannelRenew(current, onion)
        } catch (e: Throwable) {
            Log.w(TAG, "Otro circuito con el canal: no se pudo pedir", e)
            false
        }
    }

    /** Sondea un canal ajeno. Bloquea hasta un minuto: llamar desde IO. */
    override fun channelFetch(onion: String, request: ByteArray): ByteArray? {
        val current = handle
        if (current == 0L) return null
        return try {
            arti.nativeChannelFetch(current, onion, request)
        } catch (e: Throwable) {
            Log.w(TAG, "Sondeo de canal fallido", e)
            null
        }
    }

    override fun send(address: String, data: ByteArray): Boolean {
        val current = handle
        if (current == 0L) return false
        return try {
            arti.nativeSend(current, address, data)
        } catch (e: Throwable) {
            Log.w(TAG, "Envío por Tor fallido", e)
            false
        }
    }

    /** Vacía hasta que el servicio onion está publicado. */
    override fun myAddress(): String = address

    // ---------------- Callbacks desde la parte nativa ----------------

    override fun onStatus(status: String) {
        // "online <dir>" trae la direccion pegada; se corta por la misma razon
        // que en PrivChatService: no tiene por que quedar en logcat.
        Log.i(TAG, "arti: ${status.substringBefore(' ')}")
    }

    override fun onInvitationRequest(request: ByteArray): ByteArray? {
        // Como las de canal: ya llega en un hilo bloqueante, se atiende en
        // linea. Sin manejador, no se contesta: un flujo que se cierra.
        return try {
            manejadorInvitaciones?.invoke(request)
        } catch (e: Throwable) {
            Log.w(TAG, "Peticion de invitacion descartada", e)
            null
        }
    }

    override fun onChannelRequest(onion: String, request: ByteArray): ByteArray? {
        // Ya llega en un hilo bloqueante de la parte nativa, pensado para
        // hacer E/S: se atiende en linea. Sin gestor puesto, no se contesta —
        // que es exactamente lo que un servicio de canal sin canales debe
        // parecer: nada.
        return try {
            manejadorCanales?.invoke(onion, request)
        } catch (e: Throwable) {
            Log.w(TAG, "Peticion de canal descartada", e)
            null
        }
    }

    override fun onMessage(data: ByteArray) {
        // La autoprueba se resuelve aqui mismo: es un contador, no toca nada.
        if (consumeSelfTest(data)) return
        // El resto **no** puede correr en este hilo.
        //
        // Esto lo llama arti desde un hilo de su runtime de tokio. Lo que hay
        // al otro lado —`ChatEngine.onWire`— responde con un ACK, y enviar por
        // Tor hace `block_on` sobre ese mismo runtime. Llamar a `block_on`
        // desde dentro del runtime hace panico ("Cannot start a runtime from
        // within a runtime"), la frontera JNI lo atrapa y devuelve "no
        // enviado": los mensajes cruzan, los ACK no vuelven **nunca**, y no se
        // queja nadie. Solo se ve con dos peers de verdad, porque el
        // transporte loopback ya entrega en su propio hilo.
        //
        // De paso saca de los hilos de arti la escritura en la base cifrada,
        // que tampoco tiene por que bloquear el bombeo de circuitos.
        //
        // Un solo hilo, no un pool: los mensajes de una conversacion tienen
        // que procesarse en orden o el ratchet se llena de claves omitidas sin
        // motivo.
        // El `execute` puede rechazar: lo llama un hilo de arti, fuera del
        // cerrojo, y [stop] apaga el ejecutor antes de poner otro. La ventana
        // es de microsegundos, pero desde que cambiar de puentes reinicia Tor
        // en caliente es una ventana que se abre a peticion del usuario, no
        // solo al morir la app. Un rechazo sin atrapar subiria por un hilo de
        // tokio, y ahi ya nadie lo espera.
        //
        // Se descarta el paquete a proposito: durante un reinicio el otro
        // extremo no tiene circuito, su envio falla igual y lo reintenta. Un
        // mensaje perdido aqui es un mensaje que se reintenta; una excepcion
        // suelta en un hilo de arti es cualquier cosa.
        val destino = entrantes
        val aceptado = destino.ejecutar {
            try {
                incoming?.invoke(data)
            } catch (e: Throwable) {
                Log.w(TAG, "Sobre entrante descartado", e)
            }
        }
        if (!aceptado) Log.w(TAG, "Sobre entrante descartado: el transporte se esta reiniciando")
    }

    // ---------------- Autoprueba del circuito onion ----------------

    private val selfTestLock = Cerrojo()
    private var selfTestNonce: ByteArray? = null
    private var selfTestLatch: Pestillo? = null

    /**
     * Envía un paquete a la propia dirección `.onion` y espera a recibirlo.
     *
     * Es la única forma de comprobar el transporte de punta a punta sin un
     * segundo dispositivo: el paquete sale del móvil, construye un circuito de
     * rendezvous real contra el propio servicio y vuelve a entrar. Si esto
     * funciona, el cliente publica, resuelve y conecta de verdad.
     *
     * Bloquea hasta [timeoutMillis]: llamar desde un hilo de fondo.
     */
    fun selfTest(timeoutMillis: Long = 90_000): Boolean {
        val address = myAddress()
        if (address.isEmpty()) return false

        val nonce = CryptoPrimitives.randomBytes(16)
        val latch = Pestillo(1)
        bloqueado(selfTestLock) {
            selfTestNonce = nonce
            selfTestLatch = latch
        }

        val comienzo = ahoraNanos()
        return try {
            val ok = if (!send(address, SELF_TEST_PREFIX + nonce)) {
                false
            } else {
                latch.esperar(timeoutMillis).also { ok ->
                    // El tiempo es el dato interesante, no solo el sí/no: la
                    // primera vuelta paga el circuito de rendezvous y las
                    // siguientes reutilizan el flujo. Si dejan de bajar, la
                    // reutilización se ha roto.
                    val ms = (ahoraNanos() - comienzo) / 1_000_000
                    Log.i(TAG, "Autoprueba onion: ${if (ok) "ida y vuelta" else "sin respuesta"} en $ms ms")
                }
            }
            // Lo unico que dice «alcanzable» de verdad; ver [alcanzable].
            _alcanzable.value = ok
            ok
        } finally {
            bloqueado(selfTestLock) {
                selfTestNonce = null
                selfTestLatch = null
            }
        }
    }

    /** true si el paquete era de la autoprueba y no debe llegar a la mensajería. */
    private fun consumeSelfTest(data: ByteArray): Boolean {
        if (data.size != SELF_TEST_PREFIX.size + 16) return false
        for (i in SELF_TEST_PREFIX.indices) {
            if (data[i] != SELF_TEST_PREFIX[i]) return false
        }
        bloqueado(selfTestLock) {
            val expected = selfTestNonce ?: return true
            val received = data.copyOfRange(SELF_TEST_PREFIX.size, data.size)
            if (received.contentEquals(expected)) selfTestLatch?.abrir()
        }
        return true
    }

    // ---------------- Identidad del servicio onion ----------------

    /**
     * Semilla de la que arti deriva la identidad del servicio onion.
     *
     * Existe porque arti, por defecto, guarda esa clave en su propio directorio
     * de estado, en un fichero que no pasa por nuestra capa de cifrado: quien
     * tuviera el dispositivo podria levantar *tu* `.onion` aunque no pudiera
     * leer una sola conversacion. Configurando el keystore de arti en modo
     * efimero, la clave solo vive en memoria mientras el proceso corre, y lo
     * unico que queda en disco es esta semilla, cifrada como el resto del
     * contenido.
     *
     * La direccion `.onion` es una funcion determinista de estos 32 bytes: si
     * se pierden, cambia la direccion y los contactos dejan de encontrarte,
     * igual que pasa con la identidad.
     */
    private fun onionSeed(): ByteArray {
        if (onionKeyVault.exists()) {
            return ContentVault.unwrap(contentKey, onionKeyVault.leerBytes())
        }
        val seed = CryptoPrimitives.randomBytes(SEED_BYTES)
        val wrapped = ContentVault.wrap(contentKey, seed)
        val tmp = Fichero(onionKeyVault.parentFile, "${onionKeyVault.name}.tmp")
        tmp.escribirBytes(wrapped)
        if (!tmp.renameTo(onionKeyVault)) {
            onionKeyVault.escribirBytes(wrapped)
            tmp.delete()
        }
        return seed
    }

    private companion object {
        /** "PTST": marca los paquetes de autoprueba, que no son mensajería. */
        val SELF_TEST_PREFIX = byteArrayOf(0x50, 0x54, 0x53, 0x54)

        /** Lo que espera la parte nativa: una semilla ed25519 de 32 bytes. */
        const val SEED_BYTES = 32
    }
}
