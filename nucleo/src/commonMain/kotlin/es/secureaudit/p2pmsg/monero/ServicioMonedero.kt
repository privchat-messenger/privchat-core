package es.secureaudit.p2pmsg.monero

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.protocol.PagoPayload
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.privchat.chat.ChatEngine
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * El monedero de la app (docs/diseno-monedero-monero.md §3, §5, §6): lo que
 * la pantalla usa, igual en Android y en el escritorio. Encima de
 * [AlmacenMonedero] (dónde vive y con qué clave), de [MotorMonero] (wallet2) y
 * de [PagosMonero] (el chat).
 *
 * Reglas que viven aquí:
 * - **Apagado de fábrica** (D7). Encendido o no va en los ajustes **cifrados**
 *   de la base (no en las preferencias en claro): no se nota en el disco y viaja
 *   con la copia y la mudanza. Con él encendido y un monedero creado, los textos
 *   1:1 llevan `FLAG_MONERO`; apagarlo lo retira.
 * - **Abierto solo con su pantalla delante** (D6, §3.3): [abrir] al entrar,
 *   [cerrar] al salir. Mientras está abierto se sincroniza al abrir, cada
 *   [cadaMs] y cuando la persona lo pide; cerrado no sale nada a la red. La
 *   única excepción es contestar a «pídeme una dirección» (§6.1), que lo abre
 *   **sin red** un momento.
 * - **Un solo wallet2 sobre los ficheros**: todo pasa por [cerrojo]; quien
 *   llega con la pantalla cerrada lo abre sin red y lo cierra.
 * - **Nunca se envía sin haber sincronizado en esta sesión** (§5), un solo
 *   envío en vuelo (la persona impaciente) y, si el proceso muere a mitad
 *   (riesgo 8), al volver se sabe si salió ([Interrumpido]).
 *
 * Todo lo que bloquea va en [io]; nunca en el hilo de la pantalla.
 */
class ServicioMonedero(
    private val engine: ChatEngine,
    private val storage: SecureStorage,
    val almacen: AlmacenMonedero,
    private val transporte: TransporteMonero,
    private val io: CoroutineDispatcher,
    val red: Int = RedMonero.PRINCIPAL,
    private val motor: MotorMonero,
    private val nodosPorDefecto: List<String> = NODOS_PRINCIPAL,
    private val nombreDe: (peerId: String) -> String = { it.take(8) },
    private val cadaMs: Long = 120_000,
) {

    /** Lo que pinta la pantalla. */
    data class Vista(
        val encendido: Boolean = false,
        val existe: Boolean = false,
        val abierto: Boolean = false,
        val sincronizando: Boolean = false,
        /** Hasta dónde va la sincronización; mientras corre se lee cada segundo (§19.4). */
        val altura: Long = 0,
        /** La altura del nodo al empezar la vuelta; 0 = no se sabe. */
        val punta: Long = 0,
        /** La altura al empezar la vuelta, para la barra de progreso. */
        val desde: Long = 0,
        val saldo: SaldoMonero? = null,
        val historial: List<MovimientoMonero> = emptyList(),
        /** Epoch s de la última sincronización buena (de esta sesión o de antes); 0 = nunca. */
        val ultimaSincronizacion: Long = 0,
        /** Sincronizado en esta sesión: hasta entonces no se puede enviar. */
        val alDia: Boolean = false,
        val error: Fallo? = null,
        val nodo: String? = null,
        /** Creado, pero sin comprobar aún que se apuntó la semilla: hasta entonces no se puede usar. */
        val semillaPendiente: Boolean = false,
        /** Las direcciones para cobrar ya creadas. */
        val subdirecciones: List<SubdireccionMonero> = emptyList(),
    ) {
        /** Lo recibido en la subdirección [indice]. */
        fun recibidoEn(indice: Int): Long = historial.filter { it.entra && !it.fallida && it.subdireccion == indice }.sumOf { it.importe }
    }

    enum class Fallo { SIN_RED, SIN_TOR, CONTRASENA, BIBLIOTECA, OTRO }

    /**
     * Lo que el monedero sabe de una transacción, para la burbuja del pago en el
     * chat (§19.2): de la última sincronización, sin explorador ni red. Se guarda
     * en los ajustes cifrados para que la burbuja lo enseñe sin abrir el monedero.
     */
    data class EstadoPago(val entra: Boolean, val pendiente: Boolean, val fallida: Boolean, val confirmaciones: Long) {
        val disponible: Boolean get() = !pendiente && !fallida && confirmaciones >= MovimientoMonero.CONFIRMACIONES_DISPONIBLE
    }

    /** Un envío que se cortó (riesgo 8): al volver, salió o no. */
    data class Interrumpido(val direccion: String, val importe: Long, val salio: Boolean?)

    private val _vista = MutableStateFlow(Vista())
    val vista: StateFlow<Vista> = _vista

    private val _interrumpido = MutableStateFlow<Interrumpido?>(null)
    val interrumpido: StateFlow<Interrumpido?> = _interrumpido

    /** Ana: la dirección que contestó un contacto a «pídeme una dirección». */
    data class DireccionDeContacto(val peerId: String, val id: ByteArray, val direccion: String)

    private val _direcciones = MutableSharedFlow<DireccionDeContacto>(extraBufferCapacity = 8)
    val direcciones: SharedFlow<DireccionDeContacto> = _direcciones

    private val _noDisponibles = MutableSharedFlow<Pair<String, ByteArray>>(extraBufferCapacity = 8)
    val noDisponibles: SharedFlow<Pair<String, ByteArray>> = _noDisponibles

    private val _estados = MutableStateFlow(leerEstados(storage.getSetting(AJUSTE_ESTADOS)))
    /** txid (hex) → lo que el monedero sabe de él. */
    val estados: StateFlow<Map<String, EstadoPago>> = _estados

    private val cerrojo = Cerrojo()
    private var abierto: Monedero? = null
    private val envio = Mutex()
    private val alcance = CoroutineScope(SupervisorJob() + io)
    private var bucle: Job? = null
    private var cierre: Job? = null

    val pagos = PagosMonero(
        motor = engine,
        red = red,
        validar = { r, d -> runCatching { motor.validarDireccion(r, d) }.getOrDefault(0) },
        // Con la semilla sin comprobar no se da dirección a nadie: contesta «no disponible».
        usarMonedero = { bloque -> !semillaPendiente() && usarMonedero(bloque) },
        nombreDe = nombreDe,
        enFondo = { tarea -> alcance.launch { tarea() } },
    ).also { p ->
        p.alRecibirDireccion = { peer, id, d -> _direcciones.tryEmit(DireccionDeContacto(peer, id, d)) }
        p.alNoDisponible = { peer, id -> _noDisponibles.tryEmit(peer to id) }
    }

    init {
        refrescarVista()
        engine.anunciaMonero = encendido() && almacen.existe() && !semillaPendiente()
    }

    // ---------------- encender, apagar, crear, restaurar, borrar ----------------

    fun encendido(): Boolean = storage.getSetting(AJUSTE_ENCENDIDO) == "1"

    /** El monedero existe, pero la persona aún no ha comprobado que apuntó la semilla. */
    fun semillaPendiente(): Boolean = storage.getSetting(AJUSTE_SEMILLA_PENDIENTE) == "1" && almacen.existe()

    /** Ya comprobó las palabras: el monedero queda listo, se anuncia y empieza a sincronizar. */
    fun semillaConfirmada() {
        storage.borrarAjuste(AJUSTE_SEMILLA_PENDIENTE)
        engine.anunciaMonero = encendido() && almacen.existe()
        refrescarVista()
        abrir()
    }

    fun encender() {
        storage.setSetting(AJUSTE_ENCENDIDO, "1")
        engine.anunciaMonero = almacen.existe() && !semillaPendiente()
        refrescarVista()
    }

    /** Lo apaga: deja de anunciarse y se cierra. Los ficheros se quedan. */
    suspend fun apagar() {
        storage.setSetting(AJUSTE_ENCENDIDO, "0")
        engine.anunciaMonero = false
        cerrar()
        refrescarVista()
    }

    /** El nodo propio (`host.onion:puerto`), o null para la lista de la app. */
    var nodoPropio: String?
        get() = storage.getSetting(AJUSTE_NODO)?.takeIf { it.isNotBlank() }
        set(v) {
            if (v.isNullOrBlank()) storage.borrarAjuste(AJUSTE_NODO) else storage.setSetting(AJUSTE_NODO, v.trim())
        }

    private fun nodoDeSesion(): String = nodoPropio ?: nodosPorDefecto[CryptoPrimitives.randomInt(nodosPorDefecto.size)]

    /** Los nodos a probar, empezando por uno al azar: solo el propio, si la persona puso uno. */
    private fun nodosEnOrden(): List<String> {
        nodoPropio?.let { return listOf(it) }
        val i = CryptoPrimitives.randomInt(nodosPorDefecto.size)
        return nodosPorDefecto.drop(i) + nodosPorDefecto.take(i)
    }

    /**
     * Crea un monedero nuevo empezando en la altura del nodo (§13.5). Devuelve la
     * semilla (25 palabras en UTF-8): quien llama la enseña y la pone a ceros.
     *
     * Queda con la **semilla pendiente**, y por eso cerrado, sin sincronizar y sin
     * anunciarse, hasta [semillaConfirmada]. La marca se escribe antes de crearlo:
     * salir o morir a mitad no puede dejar un monedero que se saltó la comprobación.
     */
    suspend fun crear(idioma: String = "English"): ByteArray = withContext(io) {
        check(!almacen.existe()) { "ya hay un monedero" }
        // Un nodo caído no puede impedir crear: se pregunta al siguiente de la lista.
        var altura: Long? = null
        if (nodosEnOrden().none { n -> altura = NodoMonero.altura(transporte, n); altura != null }) {
            throw MoneroExcepcion(MoneroExcepcion.SIN_RED, "el nodo no contesta")
        }
        storage.setSetting(AJUSTE_SEMILLA_PENDIENTE, "1")
        val semilla = bloqueado(cerrojo) {
            val m = try {
                almacen.crear(motor, red, maxOf(1, altura!! - NodoMonero.MARGEN_INICIO), idioma, transporte)
            } catch (e: Exception) {
                if (!almacen.existe()) storage.borrarAjuste(AJUSTE_SEMILLA_PENDIENTE)
                throw e
            }
            try { m.semilla() } finally { m.cerrar() }
        }
        storage.setSetting(AJUSTE_ENCENDIDO, "1")
        engine.anunciaMonero = false
        refrescarVista()
        semilla
    }

    /** Restaura desde las 25 palabras y una altura de inicio (0 = desde el principio). */
    suspend fun restaurar(semilla: ByteArray, alturaInicio: Long) = withContext(io) {
        check(!almacen.existe()) { "ya hay un monedero" }
        val m = bloqueado(cerrojo) {
            almacen.restaurar(motor, red, semilla, alturaInicio, transporte).also { abierto = it }
        }
        storage.setSetting(AJUSTE_ENCENDIDO, "1")
        engine.anunciaMonero = true
        conectarYSincronizar(m, nodoDeSesion())
    }

    /** Las 25 palabras (la pantalla ya pidió el PIN). Quien llama las pone a ceros. */
    suspend fun semilla(): ByteArray = withContext(io) {
        // Fuera del cerrojo: lo puede tener quien espera en la fila del monedero (una dirección nueva).
        bloqueado(cerrojo) { abierto }?.semilla() ?: run {
            var s: ByteArray? = null
            usarMonedero { s = it.semilla() }
            s ?: throw MoneroExcepcion(MoneroExcepcion.ERROR, "no hay monedero")
        }
    }

    /** Borra el monedero entero (la pantalla ya pidió el PIN y avisó de que sin semilla se pierde). */
    suspend fun borrar() = withContext(io) {
        cerrar()
        bloqueado(cerrojo) { almacen.borrar() }
        storage.setSetting(AJUSTE_ENCENDIDO, "0")
        storage.borrarAjuste(AJUSTE_ULTIMA)
        storage.borrarAjuste(AJUSTE_EN_VUELO)
        storage.borrarAjuste(AJUSTE_SEMILLA_PENDIENTE)
        storage.borrarAjuste(AJUSTE_ESTADOS)
        _estados.value = emptyMap()
        engine.anunciaMonero = false
        refrescarVista()
    }

    // ---------------- abrir y cerrar con la pantalla ----------------

    /** Al entrar en la pantalla: abre, sincroniza y sigue sincronizando mientras esté abierta. */
    fun abrir() {
        if (!encendido() || !almacen.existe() || semillaPendiente()) return refrescarVista()
        val pendiente = cierre
        if (bucle?.isActive == true && pendiente?.isActive != true) return
        bucle = alcance.launch {
            // Salir y volver a entrar enseguida: primero termina de cerrarse el de antes.
            pendiente?.join()
            try {
                val m = bloqueado(cerrojo) { abierto ?: almacen.abrir(motor, red, transporte).also { abierto = it } }
                pintar(m, sincronizando = true)
                m.conectar(nodoDeSesion().also { n -> _vista.value = _vista.value.copy(nodo = n) })
                while (isActive) {
                    sincronizarUnaVez(m)
                    delay(cadaMs)
                }
            } catch (e: MoneroExcepcion) {
                if (e.codigo != MoneroExcepcion.PARADO) fallar(e)
            } catch (e: Exception) {
                if (e !is kotlinx.coroutines.CancellationException) {
                    Log.w(TAG, "No se pudo abrir el monedero", e)
                    _vista.value = _vista.value.copy(error = Fallo.OTRO, sincronizando = false)
                }
            }
        }
    }

    /** Sincronizar ahora (el botón). */
    fun sincronizarAhora() {
        val m = bloqueado(cerrojo) { abierto } ?: return
        alcance.launch { runCatching { sincronizarUnaVez(m) } }
    }

    /** Al salir de la pantalla: corta lo que esté en vuelo, guarda y cierra. */
    suspend fun cerrar() = withContext(io) {
        val m = bloqueado(cerrojo) { abierto }
        m?.parar()
        bucle?.cancel()
        bucle?.join()
        bucle = null
        bloqueado(cerrojo) {
            abierto?.cerrar()
            abierto = null
        }
        refrescarVista()
    }

    /** [cerrar] sin esperar, para quien sale de la pantalla y no puede suspender (un `onDispose`). */
    fun cerrarDespues() {
        bloqueado(cerrojo) { abierto }?.parar()
        cierre = alcance.launch { runCatching { cerrar() } }
    }

    private suspend fun conectarYSincronizar(m: Monedero, nodo: String) {
        _vista.value = _vista.value.copy(nodo = nodo)
        m.conectar(nodo)
        sincronizarUnaVez(m)
    }

    private fun sincronizarUnaVez(m: Monedero) {
        pintar(m, sincronizando = true)
        // Si el nodo no contesta, se pasa a los otros de la lista antes de dar el error.
        val otros = nodosEnOrden().filter { it != _vista.value.nodo }.take(MAX_OTROS_NODOS).iterator()
        while (true) {
            try {
                // La punta del nodo para el contador «bloque X de Y». refresh() la
                // vuelve a pedir y wallet2 la guarda un rato, así que no es tráfico
                // de más. Si el nodo no la da, es que no contesta: al siguiente.
                val punta = runCatching { m.alturaNodo() }.getOrDefault(0L)
                if (punta == 0L && otros.hasNext()) throw MoneroExcepcion(MoneroExcepcion.SIN_RED, "el nodo no contesta")
                _vista.update { it.copy(punta = punta, desde = m.alturaSincronizada) }
                // Mientras sincroniza, la altura se lee cada segundo: es un atómico de la
                // pieza nativa (on_new_block), sin pasar por la fila del monedero.
                val reloj = alcance.launch {
                    while (isActive) {
                        delay(1_000)
                        val h = m.alturaSincronizada
                        if (h > 0) _vista.update { it.copy(altura = h) }
                    }
                }
                try { m.sincronizar() } finally { reloj.cancel() }
                storage.setSetting(AJUSTE_ULTIMA, (ahoraMs() / 1000).toString())
                pintar(m, sincronizando = false, alDia = true)
                resolverInterrumpido(m)
                return
            } catch (e: MoneroExcepcion) {
                if (e.codigo == MoneroExcepcion.PARADO) throw e
                if (e.codigo == MoneroExcepcion.SIN_RED && otros.hasNext()) {
                    val n = otros.next()
                    Log.w(TAG, "Monedero: el nodo no contesta, se pasa a otro")
                    _vista.value = _vista.value.copy(nodo = n)
                    m.conectar(n)
                    continue
                }
                pintar(m, sincronizando = false)
                fallar(e)
                return
            }
        }
    }

    private fun fallar(e: MoneroExcepcion) {
        val f = when (e.codigo) {
            MoneroExcepcion.SIN_RED -> Fallo.SIN_RED
            MoneroExcepcion.CONTRASENA -> Fallo.CONTRASENA
            else -> Fallo.OTRO
        }
        Log.w(TAG, "Monedero: ${e.codigo}")
        _vista.value = _vista.value.copy(error = f, sincronizando = false)
    }

    private fun pintar(m: Monedero, sincronizando: Boolean, alDia: Boolean? = null) {
        val saldo = runCatching { m.saldo() }.getOrNull()
        val historial = runCatching { m.historial() }.getOrDefault(_vista.value.historial)
        val subdirecciones = runCatching { m.subdirecciones() }.getOrDefault(_vista.value.subdirecciones)
        guardarEstados(historial)
        _vista.value = _vista.value.copy(
            encendido = encendido(), existe = true, abierto = true, sincronizando = sincronizando,
            subdirecciones = subdirecciones,
            altura = m.alturaSincronizada, saldo = saldo ?: _vista.value.saldo,
            historial = historial.sortedWith(compareByDescending<MovimientoMonero> { it.pendiente }.thenByDescending { it.fecha }),
            ultimaSincronizacion = storage.getSetting(AJUSTE_ULTIMA)?.toLongOrNull() ?: 0,
            alDia = alDia ?: _vista.value.alDia,
            error = if (alDia == true) null else _vista.value.error,
        )
    }

    /** Los estados de las transacciones, para las burbujas del chat (las [MAX_ESTADOS] más nuevas). */
    private fun guardarEstados(historial: List<MovimientoMonero>) {
        val nuevos = LinkedHashMap<String, EstadoPago>()
        for (mov in historial.sortedByDescending { if (it.pendiente) Long.MAX_VALUE else it.fecha }) {
            if (nuevos.size >= MAX_ESTADOS) break
            // Un cobro puede llegar en varias salidas de la misma transacción: la primera vale.
            nuevos.getOrPut(mov.txid) { EstadoPago(mov.entra, mov.pendiente, mov.fallida, mov.confirmaciones) }
        }
        if (nuevos == _estados.value) return
        _estados.value = nuevos
        storage.setSetting(AJUSTE_ESTADOS, escribirEstados(nuevos))
    }

    private fun refrescarVista() {
        val abiertoAhora = bloqueado(cerrojo) { abierto != null }
        _vista.value = if (abiertoAhora) {
            _vista.value.copy(encendido = encendido(), semillaPendiente = semillaPendiente())
        } else {
            Vista(
                encendido = encendido(), existe = almacen.existe(), semillaPendiente = semillaPendiente(),
                ultimaSincronizacion = storage.getSetting(AJUSTE_ULTIMA)?.toLongOrNull() ?: 0,
            )
        }
    }

    // ---------------- recibir ----------------

    /** La dirección principal (la ficha; para cobrar se usan subdirecciones). */
    suspend fun direccionPrincipal(): String = withContext(io) {
        var d: String? = null
        if (!usarMonedero { d = it.direccion() }) throw MoneroExcepcion(MoneroExcepcion.ERROR, "monedero apagado")
        d!!
    }

    /** Una subdirección nueva para cobrar, con su etiqueta (solo en el teléfono). */
    suspend fun subdireccionNueva(etiqueta: String): String = withContext(io) {
        var d: String? = null
        var lista: List<SubdireccionMonero>? = null
        if (!usarMonedero { m -> d = m.subdireccionNueva(etiqueta).second; lista = m.subdirecciones() }) {
            throw MoneroExcepcion(MoneroExcepcion.ERROR, "monedero apagado")
        }
        lista?.let { l -> _vista.value = _vista.value.copy(subdirecciones = l) }
        d!!
    }

    // ---------------- enviar ----------------

    /**
     * Construye sin emitir y da la comisión. Solo con la pantalla abierta y
     * sincronizado en esta sesión (§5: nunca se envía con el estado sin
     * sincronizar).
     */
    suspend fun preparar(direccion: String, importe: Long, prioridad: Int = 0): Long = withContext(io) {
        val m = bloqueado(cerrojo) { abierto } ?: throw MoneroExcepcion(MoneroExcepcion.ERROR, "el monedero no está abierto")
        if (!_vista.value.alDia) throw MoneroExcepcion(MoneroExcepcion.SIN_RED, "sin sincronizar")
        try {
            m.prepararEnvio(direccion.trim(), importe, prioridad)
        } catch (e: MoneroExcepcion) {
            // Un nodo que pide una comisión por encima del tope (§19.1): se prueba
            // una vez con otro de la lista. Con el nodo propio no hay otro.
            if (e.codigo != MoneroExcepcion.COMISION || nodoPropio != null) throw e
            val otro = nodosEnOrden().firstOrNull { it != _vista.value.nodo } ?: throw e
            Log.w(TAG, "Monedero: el nodo pide una comisión por encima del tope, se pasa a otro")
            _vista.update { it.copy(nodo = otro) }
            m.conectar(otro)
            m.prepararEnvio(direccion.trim(), importe, prioridad)
        }
    }

    /**
     * Emite lo preparado (la pantalla ya pidió el PIN). Un solo envío en vuelo:
     * un segundo toque mientras el primero sale lanza en vez de emitir otra vez.
     * La marca de «en vuelo» se escribe antes de emitir y se quita después: si
     * el proceso muere en medio, al volver se sabe si salió.
     */
    suspend fun confirmar(direccion: String, importe: Long): EnvioMonero = withContext(io) {
        if (!envio.tryLock()) throw MoneroExcepcion(MoneroExcepcion.NO_PREPARADO, "ya hay un envío en vuelo")
        try {
            val m = bloqueado(cerrojo) { abierto } ?: throw MoneroExcepcion(MoneroExcepcion.ERROR, "el monedero no está abierto")
            storage.setSetting(AJUSTE_EN_VUELO, "${direccion.trim()}|$importe|${ahoraMs() / 1000}")
            val e = m.confirmarEnvio(direccion.trim(), importe)
            storage.borrarAjuste(AJUSTE_EN_VUELO)
            pintar(m, sincronizando = false)
            e
        } finally {
            envio.unlock()
        }
    }

    /** Ana paga a un contacto la dirección que este le dio, y le avisa (§6.1). */
    suspend fun pagarAContacto(peerId: String, id: ByteArray, direccion: String, importe: Long): EnvioMonero {
        val e = confirmar(direccion, importe)
        withContext(io) { pagos.avisarEnviado(peerId, id, importe, e) }
        return e
    }

    /** Ana pide a un contacto una dirección (solo si él anunció el monedero). */
    suspend fun pedirDireccion(peerId: String): ByteArray = withContext(io) { pagos.pedirDireccion(peerId) }

    /** Comprobar un pago recibido con su clave (§6.1, paso 4); null sin monedero abierto. */
    suspend fun comprobar(pago: PagoPayload.Enviado, direccion: String): ComprobacionPago? = withContext(io) {
        val m = bloqueado(cerrojo) { abierto } ?: return@withContext null
        runCatching { m.comprobarPago(pago.txidHex(), pago.claveTxHex(), direccion) }.getOrNull()
    }

    // ---------------- el detalle de un movimiento ----------------

    /** La clave de una transacción enviada desde aquí, para probar el pago; null si no la hay. */
    suspend fun claveTx(txid: String): String? = withContext(io) {
        var k: String? = null
        usarMonedero { k = it.claveTx(txid) }
        k
    }

    /** Pone la nota de un movimiento ("" la borra). Queda en el fichero del monedero. */
    suspend fun ponerNota(txid: String, nota: String) = withContext(io) {
        val texto = nota.trim().take(MAX_NOTA)
        if (!usarMonedero { it.ponerNota(txid, texto) }) throw MoneroExcepcion(MoneroExcepcion.ERROR, "monedero apagado")
        _vista.update { v -> v.copy(historial = v.historial.map { if (it.txid == txid) it.copy(nota = texto) else it }) }
    }

    /** Lo que se puede saber del envío cortado, tras sincronizar: si su transacción está en el historial. */
    private fun resolverInterrumpido(m: Monedero) {
        val marca = storage.getSetting(AJUSTE_EN_VUELO) ?: return
        val partes = marca.split('|')
        val dir = partes.getOrNull(0) ?: return
        val importe = partes.getOrNull(1)?.toLongOrNull() ?: return
        val desde = partes.getOrNull(2)?.toLongOrNull() ?: 0
        if (envio.isLocked) return // está saliendo ahora mismo: no es un corte
        val salio = runCatching { m.historial() }.getOrNull()
            ?.any { !it.entra && it.importe == importe && (it.fecha == 0L || it.fecha >= desde - 60) }
        _interrumpido.value = Interrumpido(dir, importe, salio)
        storage.borrarAjuste(AJUSTE_EN_VUELO)
    }

    /** La pantalla ya lo enseñó. */
    fun olvidarInterrumpido() {
        _interrumpido.value = null
    }

    // ---------------- el monedero para el chat ----------------

    /**
     * El de la pantalla si está abierto; si no, uno **sin red** que se abre y se
     * cierra. False si está apagado o no existe.
     */
    private fun usarMonedero(bloque: (Monedero) -> Unit): Boolean {
        if (!encendido() || !almacen.existe()) return false
        return bloqueado(cerrojo) {
            val ya = abierto
            if (ya != null) {
                bloque(ya)
            } else {
                val m = almacen.abrir(motor, red, transporte)
                try { bloque(m) } finally { m.cerrar() }
            }
            true
        }
    }

    companion object {
        private const val TAG = "Monedero"
        const val AJUSTE_ENCENDIDO = "monero.encendido"
        const val AJUSTE_NODO = "monero.nodo"
        const val AJUSTE_ULTIMA = "monero.ultima_sincronizacion"
        const val AJUSTE_EN_VUELO = "monero.envio_en_vuelo"
        const val AJUSTE_SEMILLA_PENDIENTE = "monero.semilla_pendiente"
        const val AJUSTE_ESTADOS = "monero.estados_pago"

        /** Transacciones de las que se guarda el estado para las burbujas. */
        private const val MAX_ESTADOS = 300

        /** Caracteres de una nota (la pieza nativa corta en 1000 bytes; 250 en UTF-8 caben siempre). */
        const val MAX_NOTA = 250

        /** `txid,E|S,P,F,confirmaciones` separados por `;`. */
        internal fun escribirEstados(e: Map<String, EstadoPago>): String =
            e.entries.joinToString(";") { (t, v) ->
                "$t,${if (v.entra) 'E' else 'S'},${if (v.pendiente) 1 else 0},${if (v.fallida) 1 else 0},${v.confirmaciones}"
            }

        internal fun leerEstados(texto: String?): Map<String, EstadoPago> {
            if (texto.isNullOrBlank()) return emptyMap()
            val r = LinkedHashMap<String, EstadoPago>()
            for (una in texto.split(';')) {
                val c = una.split(',')
                if (c.size != 5) continue
                val conf = c[4].toLongOrNull() ?: continue
                r[c[0]] = EstadoPago(c[1] == "E", c[2] == "1", c[3] == "1", conf)
            }
            return r
        }

        /** Nodos de más que se prueban en una vuelta de sincronizar antes de dar el error. */
        private const val MAX_OTROS_NODOS = 2

        /**
         * Nodos `.onion` de la red principal, elegidos a mano y revisados con cada
         * versión (§4.2): uno por operador, de la lista de Feather, y medidos por
         * Tor real el 01-11-2026 (docs/diseno-monedero-monero.md §18).
         */
        val NODOS_PRINCIPAL = listOf(
            "plowsoffjexmxalw73tkjmf422gq6575fc7vicuu4javzn2ynnte6tyd.onion:18089",
            "ravfxmrzi3eet62s4nkuu5sgpq6otgtffluk3ylb2kuvimtb34sonryd.onion:18089",
            "loveanvthlsepingenr7opdqy6nlhn5jidwvzzxfmwsw2rry5mn2gfqd.onion:18089",
            "rucknium757bokwv3ss35ftgc3gzb7hgbvvglbg3hisp7tsj2fkd2nyd.onion:18081",
            "a6orjo6aiotog3njppja5jwnd3rexzfjiejxnojvw74p3kma45fundid.onion:18089",
        )
    }
}
