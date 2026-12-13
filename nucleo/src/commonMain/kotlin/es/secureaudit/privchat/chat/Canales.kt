package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.MlDsa
import es.secureaudit.p2pmsg.protocol.Canal
import es.secureaudit.p2pmsg.storage.ContentVault
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.TransporteCanales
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
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.conjuntoConcurrente
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.deHex
import es.secureaudit.p2pmsg.comun.ahoraNanos

private const val TAG = "Canales"

/** Lo que devuelve [Canales.sondear] cuando no sondea porque ya hay un sondeo de ese canal en marcha (O291). */
const val SONDEO_EN_MARCHA = -2

/**
 * A los dos minutos sin soltar su turno, un sondeo se da por colgado (O291). El transporte corta la petición al minuto
 * (`CHANNEL_FETCH_TIMEOUT` en la nativa) y lo que queda —verificar y guardar— es cosa de un momento: el doble es margen.
 */
const val SONDEO_COLGADO_MS = 120_000L

/** Lo que devuelve [Canales.sondearAlAbrir] cuando no sondea porque ese canal se sondeó hace muy poco (O301). */
const val SONDEO_RECIENTE = -3

/**
 * Abrir un canal en pantalla lo sondea (O301), pero no más de una vez por minuto y canal, lo haya lanzado quien lo haya
 * lanzado (abrirlo, «Actualizar», el segundo plano o el arranque). Por qué un minuto: quien entra y sale del canal diez
 * veces seguidas hace UNA petición al onion de quien publica, que es quien paga cada sondeo (sirve la época entera);
 * y sigue siendo bastante menos que lo que tarda en verse un directo recién empezado sin esto (hasta que se pulse
 * «Actualizar»). El segundo plano, donde está activado, sondea cada 30 s. «Actualizar» no tiene este mínimo.
 */
const val SONDEO_AL_ABRIR_MIN_MS = 60_000L

/** Las filas de `settings` de los directos guardados (O290, P2). No viajan en la copia ([es.secureaudit.p2pmsg.storage.PurgaCopia]). */
internal const val PREFIJO_LLAVE_DIRECTO = es.secureaudit.p2pmsg.storage.PurgaCopia.PREFIJO_AJUSTES_DIRECTO + "llave."
internal const val AJUSTE_DIRECTOS_CON_LLAVE = es.secureaudit.p2pmsg.storage.PurgaCopia.PREFIJO_AJUSTES_DIRECTO + "con-llave-desde"

/** Lo mismo cuando el último sondeo **no contestó**: se deja volver a intentar antes (a quien publica no le cuesta nada: no le llegó). */
const val SONDEO_AL_ABRIR_TRAS_FALLO_MS = 20_000L

/**
 * Los canales que no contestan al sondeo de arranque se vuelven a sondear solos (O301): a los 2 minutos y, si
 * tampoco, 4 minutos después. Dos reintentos y no más: cada uno que falla es hasta un minuto de Tor en este aparato
 * (a quien publica no le cuesta nada), y un canal que lleva seis minutos sin contestar ya dice «no responde» en su
 * pantalla, con su botón. Por qué esos plazos: al arrancar, «en línea» llega antes de que los circuitos a otros onion
 * funcionen, y un canal que acaba de encenderse tarda uno o dos minutos en tener publicado su descriptor.
 */
val REINTENTOS_DE_ARRANQUE_MS: List<Long> = listOf(120_000L, 240_000L)

private val MAGIA_MATERIAL = "PCCM".encodeToByteArray()
private const val VERSION_MATERIAL: Byte = 2

/**
 * El gestor de canales (docs/diseno-canales.md): publica los propios y
 * sondea los suscritos. Vive aparte de [ChatEngine] a proposito — los
 * canales no tocan la mensajeria: ni sesiones, ni sobres, ni cola.
 *
 * El material sensible de cada canal propio (semilla onion, privada de
 * firma, clave de lectura) va en un fichero sellado en `files/canales/`,
 * recifrado con el PIN como la identidad, y jamas en la base.
 */
class Canales(
    private val dirCanales: Fichero,
    private val storage: SecureStorage,
    private val tor: TransporteCanales?,
    contentKey: ByteArray,
) {

    /** Mutable por el cambio de PIN, como en ChatEngine: migrate() recifra
     * los ficheros de files/canales/ y avisa aqui. */
    @kotlin.concurrent.Volatile
    private var contentKey: ByteArray = contentKey

    fun actualizarContentKey(nueva: ByteArray) {
        contentKey = nueva
    }

    private val _state = MutableStateFlow(CanalesState())
    val state: StateFlow<CanalesState> = _state.asStateFlow()

    /** Suscripciones cuyo ultimo sondeo fallo (contabilidad local, en
     * memoria: el «no responde desde…» usa ultimo_ok de la base). */
    private val inalcanzables = conjuntoConcurrente<String>()

    /** Suscripciones detenidas ante un hueco de cadena con historia ya
     * verificada: posible recorte del publicador (o manipulacion). El
     * usuario decide con el gesto de [aceptarRecorte]. */
    private val recortados = conjuntoConcurrente<String>()

    /**
     * Los canales con **un sondeo en marcha**, cada uno con el instante en que empezó (O291, 29-11-2026): en
     * milisegundos del reloj de [relojSondeo], que no es la hora. Mientras un canal está aquí, otra llamada a [sondear]
     * no lanza otro sondeo, y la pantalla apaga «Actualizar» —también si el que corre es el de segundo plano—.
     *
     * Un sondeo no puede quedarse con el turno para siempre: lo suelta al acabar, acabe como acabe, y si a los
     * [SONDEO_COLGADO_MS] sigue sin soltarlo se da por colgado: el siguiente que llega se lo queda, y la pantalla
     * vuelve a encender el botón ([loQueLeQuedaAlSondeoMs]).
     */
    private val _sondeando = MutableStateFlow<Map<String, Long>>(emptyMap())
    val sondeando: StateFlow<Map<String, Long>> = _sondeando.asStateFlow()

    /** El reloj de los turnos de sondeo: monótono, en milisegundos. Las pruebas ponen el suyo. */
    var relojSondeo: () -> Long = { ahoraNanos() / 1_000_000 }

    /** El tope de lo que se sube contestando sondeos de mis canales (O291, opción 2). Las pruebas ponen el suyo. */
    internal var topeSondeos = TopeSondeos({ relojSondeo() })

    /**
     * Guardar lo que trae un sondeo y «aceptar el recorte» no se cruzan: los dos mueven el cursor de una suscripción.
     * Solo cubre el guardado (cuentas y base, sin red); la petición al onion va fuera.
     */
    private val cerrojoCursor = Cerrojo()

    // ---- El ritmo de los sondeos que nadie pulsa (O301): el de abrir el canal y los reintentos del de arranque.
    private val cerrojoRitmo = Cerrojo()

    /** Cuándo acabó el último sondeo de cada canal (reloj de [relojSondeo]) y si contestó. En memoria. */
    private val ultimoSondeo = HashMap<String, Pair<Long, Boolean>>()

    /** Los canales que no contestaron al sondeo de arranque: cuántos reintentos llevan y cuándo toca el siguiente. */
    private val reintentosDeArranque = HashMap<String, Pair<Int, Long>>()

    /** Hay una tanda de reintentos en marcha, en su hilo: no se lanza otra encima. */
    private var reintentando = false

    private fun anotarSondeo(canalId: String, resultado: Int) {
        if (resultado == SONDEO_EN_MARCHA) return
        bloqueado(cerrojoRitmo) {
            ultimoSondeo[canalId] = relojSondeo() to (resultado >= 0)
            // Ha contestado (a quien sea que lo sondeara): ya no hay nada que reintentar.
            if (resultado >= 0) reintentosDeArranque.remove(canalId)
        }
    }

    /** Apunta el reintento número [hechos] + 1 de [canalId], si le queda alguno. */
    private fun apuntarReintento(canalId: String, hechos: Int) {
        val espera = REINTENTOS_DE_ARRANQUE_MS.getOrNull(hechos) ?: return
        bloqueado(cerrojoRitmo) { reintentosDeArranque[canalId] = hechos to relojSondeo() + espera }
    }

    /**
     * El reintento número [hechos] + 1 de [canalId] no ha salido porque ya había un sondeo suyo en marcha: vuelve a
     * la lista, para mirarlo otra vez a los [SONDEO_AL_ABRIR_TRAS_FALLO_MS]. No si el canal ha contestado desde
     * [desde] (el que corría acabó bien mientras tanto).
     */
    private fun devolverReintento(canalId: String, hechos: Int, desde: Long) {
        bloqueado(cerrojoRitmo) {
            val ultimo = ultimoSondeo[canalId]
            if (ultimo != null && ultimo.second && ultimo.first >= desde) return
            reintentosDeArranque[canalId] = hechos to relojSondeo() + SONDEO_AL_ABRIR_TRAS_FALLO_MS
        }
    }

    /**
     * Los reintentos del sondeo de arranque a los que ya les toca, **en su hilo**: cada uno que falla tarda hasta un
     * minuto y el tick de 30 s que llama aquí no puede quedarse esperándolo. Como el de arranque, no avisa de nada: lo
     * nuevo aparece en el canal y en su contador.
     */
    private fun reintentarLosQueToquen() {
        val tocan = bloqueado(cerrojoRitmo) {
            if (reintentando) return
            val ahora = relojSondeo()
            val tocan = reintentosDeArranque.filter { ahora >= it.value.second }.map { it.key to it.value.first }
            if (tocan.isEmpty()) return
            for ((canalId, _) in tocan) reintentosDeArranque.remove(canalId)
            reintentando = true
            tocan
        }
        es.secureaudit.p2pmsg.comun.HiloUnico("privchat-canales-reintento").also { h ->
            h.ejecutar {
                try {
                    for ((canalId, hechos) in tocan) {
                        val desde = relojSondeo()
                        val r = runCatching { sondear(canalId) }.getOrDefault(-1)
                        Log.i(TAG, "Canal ${canalId.take(8)}: reintento ${hechos + 1} del sondeo de arranque -> $r")
                        when (r) {
                            // Sigue sin contestar: otro más tarde, si le queda.
                            -1 -> apuntarReintento(canalId, hechos + 1)
                            // Había otro sondeo de este canal en marcha (un «Actualizar», abrir el canal): este
                            // reintento no ha salido y no se gasta. Si el que corre contesta, [anotarSondeo] lo quita
                            // de la lista; si falla —no era de arranque y no apunta nada—, sigue aquí.
                            SONDEO_EN_MARCHA -> devolverReintento(canalId, hechos, desde)
                        }
                    }
                } finally {
                    bloqueado(cerrojoRitmo) { reintentando = false }
                }
            }
            h.apagar()
        }
    }

    /** Para las pruebas y el diagnóstico: los canales con un reintento del sondeo de arranque pendiente. */
    internal fun reintentosPendientes(): Set<String> = bloqueado(cerrojoRitmo) { reintentosDeArranque.keys.toSet() }

    /** El turno de sondear [canalId], o null si ya hay un sondeo suyo en marcha y aún no se le da por colgado. */
    private fun tomarTurnoDeSondeo(canalId: String): Long? {
        while (true) {
            val ahora = relojSondeo()
            val enMarcha = _sondeando.value
            val desde = enMarcha[canalId]
            if (desde != null && ahora - desde < SONDEO_COLGADO_MS) return null
            // El turno es el instante: el de un sondeo colgado es por fuerza anterior, y no puede soltar este.
            val turno = if (desde != null && ahora <= desde) desde + 1 else ahora
            if (_sondeando.compareAndSet(enMarcha, enMarcha + (canalId to turno))) {
                if (desde != null) Log.w(TAG, "Canal ${canalId.take(8)}: el sondeo anterior lleva ${(ahora - desde) / 1000} s sin acabar; se da por colgado")
                return turno
            }
        }
    }

    /** Suelta el turno [turno] de [canalId]; si ya es de otro (se le dio por colgado), no toca nada. */
    private fun soltarTurnoDeSondeo(canalId: String, turno: Long) {
        while (true) {
            val enMarcha = _sondeando.value
            if (enMarcha[canalId] != turno) return
            if (_sondeando.compareAndSet(enMarcha, enMarcha - canalId)) return
        }
    }

    /**
     * Para la pantalla: los milisegundos que faltan para dar por colgado el sondeo en marcha de [canalId] (0 si ya se
     * cumplieron o si no hay ninguno). Pasado ese rato «Actualizar» se vuelve a encender aunque nadie haya soltado.
     */
    fun loQueLeQuedaAlSondeoMs(canalId: String): Long {
        val desde = _sondeando.value[canalId] ?: return 0
        return (SONDEO_COLGADO_MS - (relojSondeo() - desde)).coerceIn(0, SONDEO_COLGADO_MS)
    }

    /**
     * Material sellado de un canal propio, tal como vive en su fichero.
     *
     * [claveLectura] es la **raiz del tramo actual** (1.22.0,
     * docs/diseno-canales-rotacion.md): la clave de la etapa [etapaRaiz], de
     * la que se derivan hacia delante todas las posteriores. Un canal que
     * nunca ha rotado tiene la clave de siempre y `etapaRaiz = 0`, que es
     * exactamente lo que era antes de que esto existiera. Un corte pone una
     * raiz nueva aleatoria y sube [etapaRaiz]: las etapas anteriores dejan
     * de ser derivables aqui, y no hacen falta, porque un corte tambien deja
     * de servir lo anterior.
     */
    private class Material(
        val seed: ByteArray,
        val claveLectura: ByteArray,
        val ed25519Pub: ByteArray,
        val ed25519Pkcs8: ByteArray,
        /** La segunda clave de firma (2.0): publica y semilla ML-DSA-65. */
        val mlDsaPub: ByteArray,
        val mlDsaSemilla: ByteArray,
        val etapaRaiz: Int = 0,
    ) {
        val identidad: Canal.IdentidadCanal get() = Canal.IdentidadCanal(ed25519Pub, mlDsaPub)
    }

    /** La clave de una etapa concreta, derivando desde la raiz del tramo.
     * [memo] evita repetir la cadena al cifrar un lote entero al servir. */
    private fun claveDeEtapa(
        material: Material,
        etapa: Int,
        memo: MutableMap<Int, ByteArray>? = null,
    ): ByteArray {
        val objetivo = maxOf(etapa, material.etapaRaiz)
        memo?.get(objetivo)?.let { return it }
        var clave = material.claveLectura
        var n = material.etapaRaiz
        while (n < objetivo) {
            clave = Canal.derivarEtapa(clave)
            n++
            memo?.put(n, clave)
        }
        memo?.put(material.etapaRaiz, material.claveLectura)
        return clave
    }

    // ---------------- Publicador ----------------

    /**
     * Crea un canal: identidad Ed25519 propia, semilla onion propia y clave
     * de lectura nuevas — sin relacion derivable con la identidad de
     * mensajeria (§3 del diseño). Publica la cabecera (seq 0) y, si Tor esta
     * en linea, levanta su servicio.
     */
    fun crearCanal(nombre: String, descripcion: String): String {
        val limpio = nombre.trim()
        require(limpio.isNotEmpty()) { "El canal necesita un nombre" }
        require(limpio.encodeToByteArray().size <= Canal.MAX_NOMBRE_BYTES) { "Nombre demasiado largo" }

        val material = materialNuevo()
        val canalId = material.identidad.canalId
        guardarMaterial(canalId, material)
        storage.crearCanalPropio(canalId, limpio, descripcion.trim())

        // La cabecera es la publicacion 0: el nombre firmado contra el que se
        // contrasta el sugerido de la invitacion, y desde la 2.0 tambien las
        // claves del canal, que la invitacion solo lleva en hash.
        val cabecera = firmar(
            material,
            seq = 0, fechaSegundos = ahoraMs() / 1000,
            hashAnterior = Canal.HASH_GENESIS,
            cuerpo = Canal.encodeCuerpoCabecera(limpio, descripcion.trim(), material.identidad),
        )
        storage.appendPublicacion(
            canalId, cabecera.seq, cabecera.fechaSegundos.toDouble(),
            cabecera.hash, cabecera.hashAnterior, cabecera.cuerpo, cabecera.firma,
            firmaPq = cabecera.firmaPq,
        )

        publicarServicio(canalId, material)
        refresh()
        return canalId
    }

    /** Identidad de dos claves, semilla onion y clave de lectura, todo nuevo y sin relacion con nada. */
    private fun materialNuevo(): Material {
        val firma = CryptoPrimitives.generateEd25519()
        val pq = MlDsa.generar()
        return Material(
            seed = CryptoPrimitives.randomBytes(32),
            claveLectura = CryptoPrimitives.randomBytes(32),
            ed25519Pub = firma.publicKeyRaw,
            ed25519Pkcs8 = CryptoPrimitives.ed25519PrivateToPkcs8(firma.jcaPrivate),
            mlDsaPub = pq.publica,
            mlDsaSemilla = pq.semilla,
        )
    }

    /** Firma una publicacion con las dos claves del canal. */
    private fun firmar(material: Material, seq: Int, fechaSegundos: Long, hashAnterior: ByteArray, cuerpo: ByteArray): Canal.Post =
        Canal.firmarPost(
            CryptoPrimitives.ed25519PrivateFromPkcs8(material.ed25519Pkcs8), material.mlDsaSemilla, material.identidad,
            seq, fechaSegundos, hashAnterior, cuerpo,
        )

    /** Publica un texto en un canal propio. Bloquea en firma y base: IO. */
    fun publicar(canalId: String, texto: String) {
        if (texto.isBlank()) return
        publicarCuerpo(canalId, texto.trim().encodeToByteArray())
    }

    /** Publica una foto (YA recomprimida y acotada por el camino de
     * seguridad de siempre) con su pie, opcionalmente vacio. */
    fun publicarFoto(canalId: String, jpeg: ByteArray, pie: String) {
        publicarCuerpo(canalId, Canal.encodeCuerpoMedia(Canal.CUERPO_FOTO, pie.trim(), jpeg))
    }

    /** Publica una nota de voz (AAC/ADTS grabada en memoria) con su pie. */
    fun publicarVoz(canalId: String, adts: ByteArray, pie: String) {
        publicarCuerpo(canalId, Canal.encodeCuerpoMedia(Canal.CUERPO_VOZ, pie.trim(), adts))
    }

    private fun publicarCuerpo(canalId: String, cuerpo: ByteArray): Int? {
        val material = cargarMaterial(canalId) ?: return null
        val etapa = storage.listCanalesPropios().firstOrNull { it.canalId == canalId }?.etapa ?: 0
        return publicarCuerpo(canalId, material, cuerpo, etapa, refrescar = true)
    }

    /** El camino comun: firma, encadena y guarda con la etapa vigente. */
    private fun publicarCuerpo(
        canalId: String,
        material: Material,
        cuerpo: ByteArray,
        etapa: Int,
        refrescar: Boolean,
    ): Int? {
        val ultima = storage.ultimaPublicacion(canalId) ?: return null
        val post = firmar(
            material,
            seq = ultima.first + 1,
            fechaSegundos = ahoraMs() / 1000,
            hashAnterior = ultima.second,
            cuerpo = cuerpo,
        )
        storage.appendPublicacion(
            canalId, post.seq, post.fechaSegundos.toDouble(),
            post.hash, post.hashAnterior, post.cuerpo, post.firma, etapa, post.firmaPq,
        )
        if (refrescar) refresh()
        return post.seq
    }

    // ---------------- Rotacion de clave (1.22.0) ----------------

    /**
     * **Empezar una etapa**: `K_{n+1} = HKDF(K_n)`. Los lectores de siempre
     * derivan solos y no se enteran; quien reciba la invitacion a partir de
     * ahora **no puede leer lo publicado hasta hoy**, porque HKDF no va
     * hacia atras.
     *
     * Lo que NO hace, y la pantalla lo dice: echar a quien ya tenia la
     * clave. Para eso esta [cortarCanal].
     *
     * Republica la cabecera y la foto bajo la clave nueva: si no, el que
     * entre despues se encontraria un canal sin nombre firmado y sin foto,
     * que viven en publicaciones de etapas que ya no puede abrir.
     */
    fun empezarEtapa(canalId: String): Boolean {
        val canal = storage.listCanalesPropios().firstOrNull { it.canalId == canalId } ?: return false
        val material = cargarMaterial(canalId) ?: return false
        val etapa = canal.etapa + 1
        val seq = canal.seqActual
        storage.setEtapaCanal(canalId, etapa, seq, canal.corteSeq)
        republicarIdentidad(canalId, material, canal, etapa)
        refresh()
        return true
    }

    /**
     * **Cortar**: raiz nueva aleatoria, no derivable de nada anterior. Todos
     * los lectores actuales dejan de recibir el canal ahora mismo y solo
     * vuelven con una invitacion nueva repartida a mano.
     *
     * Es la unica revocacion posible aqui, y es basta a proposito: cifrarle
     * la clave nueva solo a los que se quedan exigiria una lista de
     * lectores, que es exactamente el metadato que el diseño de canales
     * evita. Ademas deja de servirse todo lo anterior al corte: abrirlo solo
     * lo pueden los que acaban de ser expulsados.
     */
    fun cortarCanal(canalId: String): Boolean {
        // Lo guardado de un directo va cifrado con la clave de antes del corte: deja de servirse, como todo lo anterior.
        runCatching { directos?.alQuitarCanal(canalId) }
        val canal = storage.listCanalesPropios().firstOrNull { it.canalId == canalId } ?: return false
        val viejo = cargarMaterial(canalId) ?: return false
        val etapa = canal.etapa + 1
        val seq = canal.seqActual
        val material = Material(
            seed = viejo.seed,
            claveLectura = CryptoPrimitives.randomBytes(32),
            ed25519Pub = viejo.ed25519Pub,
            ed25519Pkcs8 = viejo.ed25519Pkcs8,
            mlDsaPub = viejo.mlDsaPub,
            mlDsaSemilla = viejo.mlDsaSemilla,
            etapaRaiz = etapa,
        )
        guardarMaterial(canalId, material)
        storage.setEtapaCanal(canalId, etapa, seq, seq)
        republicarIdentidad(canalId, material, canal, etapa)
        refresh()
        return true
    }

    /**
     * Al restaurar de una copia (docs/diseno-copia-periodica.md §2.5): **corte
     * automatico** de cada canal propio —clave nueva, invitacion nueva que
     * repartir— y, como primera publicacion tras el corte, un aviso firmado
     * del propio canal. Sin opcion: publicar con la clave de la copia
     * repetiria `seq` y, si en el hueco hubo un corte para expulsar a alguien,
     * lo readmitiria. Devuelve cuantos canales se cortaron.
     */
    fun cortarTrasRestaurar(aviso: String): Int {
        var n = 0
        for (canal in storage.listCanalesPropios()) {
            if (!cortarCanal(canal.canalId)) continue
            runCatching { publicar(canal.canalId, aviso) }
                .onFailure { Log.w(TAG, "Aviso de restauracion del canal ${canal.canalId.take(8)} no publicado", it) }
            n++
        }
        if (n > 0) Log.i(TAG, "Restaurado de una copia: $n canales propios cortados")
        return n
    }

    /** Cambia el nombre y la descripcion firmados del canal. Sale gratis de
     * la cabecera republicable, y hasta la 1.21.0 no se podia. */
    fun renombrarCanal(canalId: String, nombre: String, descripcion: String): Boolean {
        val limpio = nombre.trim()
        if (limpio.isEmpty() || limpio.encodeToByteArray().size > Canal.MAX_NOMBRE_BYTES) return false
        val canal = storage.listCanalesPropios().firstOrNull { it.canalId == canalId } ?: return false
        val material = cargarMaterial(canalId) ?: return false
        publicarCuerpo(
            canalId, material,
            Canal.encodeCuerpoCabecera(limpio, descripcion.trim(), material.identidad),
            canal.etapa, refrescar = false,
        )
        storage.renombrarCanalPropio(canalId, limpio, descripcion.trim())
        refresh()
        return true
    }

    /** La cabecera y, si la hay, la foto, otra vez bajo la clave de [etapa]. */
    private fun republicarIdentidad(
        canalId: String,
        material: Material,
        canal: es.secureaudit.p2pmsg.storage.SecureStorage.CanalPropio,
        etapa: Int,
    ) {
        publicarCuerpo(
            canalId, material,
            Canal.encodeCuerpoCabecera(canal.nombre, canal.descripcion, material.identidad),
            etapa, refrescar = false,
        )
        val foto = canal.foto
        if (foto != null) {
            val seq = publicarCuerpo(canalId, material, Canal.encodeCuerpoPerfil(foto), etapa, refrescar = false)
            if (seq != null) storage.setCanalPropioFoto(canalId, foto, seq)
        }
    }

    /**
     * La foto del canal (docs/diseno-foto-perfil.md §11.2): una publicacion
     * mas, firmada y encadenada, que el lector guarda aparte. null = quitarla.
     */
    fun setFotoCanal(canalId: String, jpeg: ByteArray?) {
        val seq = publicarCuerpo(canalId, Canal.encodeCuerpoPerfil(jpeg)) ?: return
        storage.setCanalPropioFoto(canalId, jpeg, seq)
        refresh()
    }

    /**
     * Recorta la historia servida conservando la cabecera y las ultimas
     * [conservar] publicaciones. Gesto explicito; el diseño del lote 2
     * razona por que no regala reescritura (el hueco sigue deteniendo a
     * cualquier lector con historia verificada).
     */
    fun recortarHistoria(canalId: String, conservar: Int) {
        val ultima = storage.ultimaPublicacion(canalId) ?: return
        val desde = ultima.first - conservar + 1
        if (desde <= 1) return
        storage.recortarPublicaciones(canalId, desde)
        // Un lector nuevo tiene que encontrar la cabecera en su primera
        // respuesta —desde la 2.0 lleva las claves con las que verifica todo
        // lo demas—, y la de la seq 0 ya no se sirve entera si la epoca 0
        // quedo recortada: se vuelve a publicar bajo la clave vigente. Y si
        // la foto quedo por debajo del recorte, tambien (12 KB).
        val canal = storage.listCanalesPropios().firstOrNull { it.canalId == canalId }
        val material = cargarMaterial(canalId)
        if (canal != null && material != null) {
            publicarCuerpo(
                canalId, material,
                Canal.encodeCuerpoCabecera(canal.nombre, canal.descripcion, material.identidad),
                canal.etapa, refrescar = false,
            )
            if (canal.foto != null && canal.fotoSeq < desde) setFotoCanal(canalId, canal.foto)
        }
        refresh()
    }

    /** La invitacion del canal, lista para difundir. Null sin onion aun
     * (Tor no ha estado en linea desde que se creo). */
    fun invitacionDe(canalId: String): Canal.Invitacion? {
        val canal = storage.listCanalesPropios().firstOrNull { it.canalId == canalId } ?: return null
        val onion = canal.onion ?: return null
        val material = cargarMaterial(canalId) ?: return null
        // La clave de la etapa vigente y desde donde abre: repartir la de
        // entrada seria repartir la hemeroteca entera (§2 del diseño).
        return Canal.Invitacion(
            onion, claveDeEtapa(material, canal.etapa), material.identidad.canalHash, canal.nombre,
            desdeSeq = canal.etapaSeq,
        )
    }

    /** Borra un canal propio: despublica el servicio, tritura el material
     * sellado y borra las publicaciones. Los lectores dejan de recibir. */
    fun borrarCanal(canalId: String) {
        runCatching { directos?.alQuitarCanal(canalId) }
        topeSondeos.olvidar(canalId)
        storage.listCanalesPropios().firstOrNull { it.canalId == canalId }?.onion?.let {
            tor?.removeChannelService(it)
        }
        es.secureaudit.p2pmsg.storage.SecureDelete.wipe(ficheroDe(canalId))
        storage.borrarCanalPropio(canalId)
        refresh()
    }

    /**
     * Levanta los servicios onion de todos los canales propios. Se llama al
     * quedar Tor en linea; la direccion es funcion determinista de la
     * semilla, asi que republicar da siempre el mismo onion.
     */
    fun arrancarServicios() {
        for (canal in storage.listCanalesPropios()) {
            val material = cargarMaterial(canal.canalId) ?: continue
            publicarServicio(canal.canalId, material)
        }
        // Los directos guardados que aún se sirven, y los que se quedaron a medias al cerrarse la app.
        runCatching { directos?.arrancar() }.onFailure { Log.w(TAG, "Los directos no arrancaron", it) }
        refresh()
    }

    private fun publicarServicio(canalId: String, material: Material) {
        val onion = tor?.addChannelService(material.seed) ?: return
        storage.setCanalOnion(canalId, onion)
    }

    /**
     * Atiende una peticion de sondeo que entra por el servicio de un canal
     * propio. Corre en un hilo bloqueante de arti; el lector es un circuito
     * anonimo y aqui no se registra NADA de el — ni un log con exito. Lo
     * unico que queda es un contador total de sondeos atendidos (sin hora,
     * sin epoca, sin nada por peticion), que es volumen que el publicador
     * ya ve llegar de todas formas.
     * Null = no contestar: indistinguible de un servicio que ignora ruido.
     */
    fun servir(onion: String, peticion: ByteArray): ByteArray? {
        // El onion de un directo (fase 5) es otro servicio, con su propia petición: no es de ningún canal.
        directos?.let { d -> if (d.esDeUnDirecto(onion)) return d.servir(onion, peticion) }
        val canal = storage.listCanalesPropios().firstOrNull { it.onion == onion } ?: return null
        val material = cargarMaterial(canal.canalId) ?: return null
        val epoca = Canal.decodePeticion(peticion) ?: return null
        // El tope de lo servido (O291, opción 2): si por lo que pesó la última no cabe, ni se monta ni se contesta.
        if (!topeSondeos.cabria(canal.canalId)) {
            topeSondeos.queDecir()?.let { Log.w(TAG, it) }
            return null
        }

        // Tras un recorte no hace falta nada especial: la consulta por
        // seq >= X salta sola por encima de lo borrado y sirve lo conservado.
        // Tras un CORTE si: por debajo de corte_seq no se sirve nada, porque
        // eso solo lo abren los lectores que el corte acaba de expulsar.
        val desde = maxOf(epoca * Canal.POSTS_POR_EPOCA, canal.corteSeq)
        val publicaciones = storage.publicacionesDesde(canal.canalId, desde, max = 512)
        val memo = mutableMapOf<Int, ByteArray>()
        val canalHash = material.identidad.canalHash
        val registros = publicaciones.map { p ->
            // Cada publicacion va con la clave de SU etapa, no con la actual.
            // Y con su sello ML-DSA cifrado igual: la respuesta lleva el del
            // ultimo registro que quepa (docs/diseno-firmas-postcuanticas.md §4.5).
            val clave = claveDeEtapa(material, p.etapa, memo)
            Canal.RegistroServible(
                Canal.cifrarPost(clave, canalHash, Canal.Post(p.seq, p.fecha.toLong(), p.hashAnterior, p.cuerpo, p.hash, p.firma)),
                Canal.cifrarSello(clave, canalHash, p.seq, p.firmaPq),
            )
        }
        val epocaActual = Canal.epocaDe(maxOf(canal.seqActual - 1, 0))
        val respuesta = Canal.encodeRespuesta(epocaActual, registros)
        if (!topeSondeos.pagar(canal.canalId, respuesta.size, epocaActual = epoca >= epocaActual)) {
            topeSondeos.queDecir()?.let { Log.w(TAG, it) }
            return null
        }
        storage.registrarSondeoServido(canal.canalId, respuesta.size)
        return respuesta
    }

    // ---------------- Lector ----------------

    /** Alta desde una invitacion (texto pegado o QR). Devuelve el canal_id. */
    fun suscribirse(texto: String): String {
        val inv = Canal.decodeInvitacion(texto)
        storage.crearSuscripcion(
            inv.canalId, inv.nombreSugerido.ifBlank { TextosMotor.MARCA_CANAL }, inv.onion, inv.canalHash,
            inv.claveLectura, inv.desdeSeq,
        )
        refresh()
        return inv.canalId
    }

    /**
     * Sondea un canal suscrito: pide desde la epoca del cursor, verifica
     * firma y cadena de cada registro, y guarda lo nuevo. Bloquea hasta un
     * minuto contra el onion del canal: SIEMPRE desde IO.
     *
     * **Uno a la vez por canal** (O291): si ya hay un sondeo de este canal en marcha —el de otra pulsación o el de
     * segundo plano— esta llamada no lanza otro y vuelve en el acto con [SONDEO_EN_MARCHA]; lo nuevo lo trae el que
     * ya corre.
     *
     * @return publicaciones nuevas, -1 si el canal no respondio, o [SONDEO_EN_MARCHA].
     */
    fun sondear(canalId: String): Int {
        val turno = tomarTurnoDeSondeo(canalId) ?: return SONDEO_EN_MARCHA
        try {
            return sondearConElTurno(canalId, turno).also { anotarSondeo(canalId, it) }
        } finally {
            soltarTurnoDeSondeo(canalId, turno)
        }
    }

    /**
     * El sondeo de **abrir el canal en pantalla** (O301): quien tiene la app abierta y entra en un canal ve lo último
     * sin pulsar nada. Como [sondear], pero no más de uno cada [SONDEO_AL_ABRIR_MIN_MS] por canal —o cada
     * [SONDEO_AL_ABRIR_TRAS_FALLO_MS] si el último no contestó—, cuente quien cuente el anterior. Bloquea como
     * [sondear]: SIEMPRE desde IO.
     *
     * @return lo de [sondear], o [SONDEO_RECIENTE] si no tocaba (no sale nada a la red).
     */
    fun sondearAlAbrir(canalId: String): Int {
        // Una suscripción de 1.x se queda de solo lectura (§6.2): no se sondea.
        if (storage.suscripcion(canalId)?.versionAnterior != false) return SONDEO_RECIENTE
        val reciente = bloqueado(cerrojoRitmo) {
            val ultimo = ultimoSondeo[canalId]
            ultimo != null && relojSondeo() - ultimo.first < (if (ultimo.second) SONDEO_AL_ABRIR_MIN_MS else SONDEO_AL_ABRIR_TRAS_FALLO_MS)
        }
        return if (reciente) SONDEO_RECIENTE else sondear(canalId)
    }

    private fun sondearConElTurno(canalId: String, turno: Long): Int {
        val s = storage.suscripcion(canalId) ?: return -1
        val transporte = tor ?: return -1
        // Desde el cursor, nunca desde antes de donde abre mi clave: pedir
        // mas atras seria descargarse un archivo que no puedo abrir.
        val peticion = Canal.encodePeticion(Canal.epocaDe(maxOf(s.ultimoSeq + 1, s.desdeSeq)))
        val respuesta = transporte.channelFetch(s.onion, peticion)
        return bloqueado(cerrojoCursor) { guardarSondeo(canalId, turno, s, respuesta) }
    }

    /** Lo que trae el sondeo del turno [turno], pedido con el cursor de [s]. Bajo [cerrojoCursor]. */
    private fun guardarSondeo(canalId: String, turno: Long, s: SecureStorage.Suscripcion, respuesta: ByteArray?): Int {
        // Si mientras esperaba el turno dejó de ser mío, lo que traigo se tira: el cursor con el que pedí es el de
        // antes. Pasa cuando se me dio por colgado y otro sondeo tomó el turno (ya ha guardado lo suyo), y cuando la
        // persona aceptó el recorte a mitad ([aceptarRecorte]): con el cursor viejo, esta respuesta volvería a marcar
        // el canal como recortado.
        if (_sondeando.value[canalId] != turno) {
            Log.w(TAG, "Canal ${canalId.take(8)}: el turno de este sondeo ya no es suyo (colgado, o se aceptó el recorte); su respuesta se descarta")
            return SONDEO_EN_MARCHA
        }
        if (respuesta == null) {
            // Contabilidad local del «no responde desde…»: solo el hecho.
            if (inalcanzables.add(canalId)) refresh()
            return -1
        }

        val decodificada = try {
            Canal.decodeRespuesta(respuesta)
        } catch (e: Canal.CanalInvalido) {
            Log.w(TAG, "Respuesta de canal ilegible", e)
            if (inalcanzables.add(canalId)) refresh()
            return -1
        }
        storage.registrarSondeoRecibido(canalId, respuesta.size)
        val volvio = inalcanzables.remove(canalId)

        var ultimoSeq = s.ultimoSeq
        // Nullable a proposito: null es «aun no he verificado nada», que es
        // distinto de «encadena sobre ceros». Un lector que entra en una
        // etapa arranca en desde_seq, no en 0, y su primera publicacion NO
        // encadena sobre el genesis.
        var ultimoHash: ByteArray? = s.ultimoHash
        var nombreFirmado: String? = null
        var descripcionFirmada: String? = null
        var nuevos = 0
        var recorteNuevo = false

        // Cadena de etapas (1.22.0, docs/diseno-canales-rotacion.md §4). La
        // cadena se deriva desde la clave de ENTRADA, que es la unica que no
        // caduca nunca para este lector; `etapas` solo dice por donde
        // empezar a probar para acertar a la primera.
        //
        // Un registro que no abre con ninguna clave de la cadena NO es un
        // error: en el primer sondeo tras entrar en una etapa avanzada, el
        // publicador manda tambien lo anterior (las epocas agrupan de 32 en
        // 32), y eso es justo lo que esta rotacion impide leer. Lo que si
        // significa algo es que **no abra ninguno**: entonces el canal ha
        // cortado y hace falta una invitacion nueva.
        val cadena = CadenaEtapas(s.claveLectura)
        var etapas = s.etapas
        var avanzo = false
        val abiertos = mutableListOf<Pair<Canal.Post, Int>>()
        for (registro in decodificada.registros) {
            val abierto = cadena.abrir(s.canalHash, registro, etapas)
            if (abierto == null) continue
            if (abierto.second > etapas) {
                etapas = abierto.second
                avanzo = true
            }
            abiertos.add(abierto)
        }
        if (abiertos.isEmpty() && decodificada.registros.isNotEmpty()) {
            if (!s.caducada) {
                storage.setSuscripcionCaducada(canalId, true)
                refresh()
            }
            return 0
        }

        // Las claves del canal (2.0): las guardadas, o las de una cabecera de
        // este mismo lote cuyo hash sea el que la invitacion anclo. Sin
        // claves no se puede verificar nada, y sin verificar no entra nada:
        // el lote se ignora entero y se vuelve a pedir en el siguiente sondeo.
        var identidad = s.identidad
        if (identidad == null) {
            val delLote = abiertos.asSequence()
                .mapNotNull { Canal.cabeceraDe(it.first.cuerpo)?.identidad }
                .firstOrNull { it.canalHash.contentEquals(s.canalHash) }
            if (delLote == null) {
                Log.w(TAG, "Canal ${canalId.take(8)}: lote sin cabecera y sin claves guardadas, se ignora")
                return 0
            }
            storage.setSuscripcionIdentidad(canalId, delLote.ed25519, delLote.mlDsa)
            identidad = delLote
        }
        // Ed25519 de cada registro: un registro que no verifica se descarta
        // solo, no el lote — un byte roto en transito no cuesta el resto.
        val verificados = abiertos.filter { (post, _) ->
            val ok = Canal.verificarPost(identidad, post)
            if (!ok) Log.w(TAG, "Canal ${canalId.take(8)}: registro ${post.seq} con firma Ed25519 invalida, descartado")
            ok
        }
        if (verificados.isEmpty()) return 0
        // El sello ML-DSA del ultimo registro: **obligatorio**. Cubre por la
        // cadena todo lo anterior, y sin el, o si no verifica, o si no es del
        // ultimo, nada de este lote entra con Ed25519 sola.
        val ultimo = verificados.maxBy { it.first.seq }
        val selloCifrado = decodificada.sello
        if (selloCifrado == null) {
            Log.w(TAG, "Canal ${canalId.take(8)}: respuesta sin sello ML-DSA, descartada")
            return 0
        }
        val sello = try {
            Canal.abrirSello(cadena.clave(ultimo.second), s.canalHash, selloCifrado)
        } catch (e: Canal.CanalInvalido) {
            Log.w(TAG, "Canal ${canalId.take(8)}: sello ilegible, lote descartado", e)
            return 0
        }
        if (sello.seq != ultimo.first.seq || !Canal.verificarSello(identidad, ultimo.first, sello.firmaPq)) {
            Log.w(TAG, "Canal ${canalId.take(8)}: el sello ML-DSA no verifica (seq ${sello.seq}), lote descartado")
            return 0
        }

        if (avanzo) storage.avanzarEtapaSuscripcion(canalId, etapas)
        else if (s.caducada) storage.setSuscripcionCaducada(canalId, false)
        // En orden de secuencia; lo ya visto (solapamiento de epoca) se salta.
        val posts = verificados.map { it.first }.sortedBy { it.seq }

        for (post in posts) {
            if (post.seq <= ultimoSeq) continue
            val encaja = post.seq == ultimoSeq + 1 &&
                (ultimoHash == null || post.hashAnterior.contentEquals(ultimoHash))
            if (!encaja) {
                if (ultimoHash == null || ultimoSeq <= 0) {
                    // Historia recortada por el publicador y aqui no hay nada
                    // verificado mas alla de la cabecera: TOFU desde este
                    // punto, que es la unica garantia que un lector nuevo
                    // tuvo siempre (diseño lote 2 §2).
                    ultimoHash = post.hashAnterior
                } else {
                    // Hueco o bifurcacion CON historia verificada: se para y
                    // se dice — aceptar por encima seria darle al publicador
                    // la reescritura silenciosa que el diseño impide. El
                    // gesto «aceptar el recorte» es del usuario, nunca de
                    // este codigo.
                    Log.w(TAG, "Cadena del canal ${canalId.take(8)} rota en seq ${post.seq}: se detiene")
                    recorteNuevo = recortados.add(canalId)
                    break
                }
            }
            // La cabecera ya no vive solo en la publicacion 0: al rotar, el
            // canal la republica bajo la clave nueva (1.22.0). La ultima
            // manda, igual que la foto, y de paso un canal puede cambiar de
            // nombre.
            val cabecera = Canal.cabeceraDe(post.cuerpo)
            if (cabecera != null) {
                // Solo cuenta si son las claves que la invitacion anclo: una
                // cabecera con otras claves no es de este canal.
                if (cabecera.identidad.canalHash.contentEquals(s.canalHash)) {
                    nombreFirmado = cabecera.nombre
                    descripcionFirmada = cabecera.descripcion
                } else {
                    Log.w(TAG, "Canal ${canalId.take(8)}: cabecera con claves ajenas en seq ${post.seq}, ignorada")
                }
            }
            val fotoCanal = Canal.decodeCuerpoPerfil(post.cuerpo)
            if (cabecera != null) {
                // Una cabecera no es una publicacion que leer: la cadena
                // avanza y no se pinta nada.
            } else if (fotoCanal != null) {
                // La foto del canal no es una publicacion que leer: se guarda
                // aparte y la cadena avanza igual (la ultima manda).
                storage.setSuscripcionFoto(canalId, fotoCanal.foto, post.seq)
            } else {
                storage.insertarLectura(canalId, post.seq, post.fechaSegundos.toDouble(), post.cuerpo, post.hash)
            }
            ultimoSeq = post.seq
            ultimoHash = post.hash
            nuevos++
        }

        if (nuevos > 0 && ultimoHash != null) {
            storage.avanzarSuscripcion(canalId, ultimoSeq, ultimoHash, nombreFirmado, descripcionFirmada)
            refresh()
        } else if (volvio || recorteNuevo) {
            refresh()
        }
        return nuevos
    }

    /** Sondea todo lo suscrito. [soloFondo] limita a los canales que el
     * usuario marco para sondeo en segundo plano (opt-in, §6 del diseño).
     * @return publicaciones nuevas en total — el dato del aviso. */
    fun sondearTodos(soloFondo: Boolean): Int =
        sondearTodosDetallado(soloFondo).values.sum()

    /**
     * Como [sondearTodos], pero diciendo **de que canal** vino cada novedad.
     *
     * Existe porque un total agregado no deja silenciar: con un numero a secas
     * no se puede saber si lo que ha publicado es el canal que la persona
     * silencio o cualquier otro, y entonces «Silenciar» no puede cumplir
     * (fallo 75). Quien solo quiera contar sigue llamando a [sondearTodos].
     */
    fun sondearTodosDetallado(soloFondo: Boolean): Map<String, Int> {
        val porCanal = LinkedHashMap<String, Int>()
        for (s in storage.listSuscripciones()) {
            // Una suscripcion de 1.x apunta a un canal que ya no existe con
            // esa clave (2.0, §6.2): no se sondea, se queda de solo lectura.
            if (s.versionAnterior) continue
            if (soloFondo && !s.sondeoFondo) continue
            runCatching { sondear(s.canalId) }
                .onSuccess {
                    if (it > 0) porCanal[s.canalId] = it
                    // El sondeo de arranque de un canal que no contesta se repite solo (O301). Al que tiene el
                    // segundo plano activado no le hace falta: ya se sondea en cada tick.
                    if (!soloFondo && it == -1 && !s.sondeoFondo) apuntarReintento(s.canalId, 0)
                }
                .onFailure { Log.w(TAG, "Sondeo fallido", it) }
        }
        // El tick de segundo plano (cada 30 s, en las tres plataformas) lleva también esos reintentos.
        if (soloFondo) runCatching { reintentarLosQueToquen() }
        return porCanal
    }

    /**
     * El gesto explicito del lector rezagado ante una historia recortada:
     * vacia lo local, deja el cursor virgen y el proximo sondeo reengancha
     * por TOFU. Destructivo en local y por eso con confirmacion en la UI.
     */
    fun aceptarRecorte(canalId: String) {
        bloqueado(cerrojoCursor) {
            // Un sondeo de este canal que esté en marcha pidió con el cursor de antes: se le quita el turno, y con él
            // lo que traiga (si no, al volver marcaría el canal como recortado otra vez, y el sondeo que la pantalla
            // lanza justo después de aceptar se quedaría en «ya hay uno en marcha»).
            while (true) {
                val enMarcha = _sondeando.value
                if (canalId !in enMarcha || _sondeando.compareAndSet(enMarcha, enMarcha - canalId)) break
            }
            storage.resetSuscripcionCursor(canalId)
            recortados.remove(canalId)
        }
        refresh()
    }

    fun marcarLeido(canalId: String) {
        if (storage.marcarCanalLeido(canalId)) refresh()
    }

    fun renombrarLocal(canalId: String, nombre: String) {
        storage.setSuscripcionNombreLocal(canalId, nombre.trim().ifBlank { null })
        refresh()
    }

    fun setSondeoFondo(canalId: String, activo: Boolean) {
        storage.setSuscripcionSondeoFondo(canalId, activo)
        refresh()
    }

    fun setEphemeralTtl(canalId: String, seconds: Int?) {
        storage.setSuscripcionEphemeralTtl(canalId, seconds)
        refresh()
    }

    fun borrarSuscripcion(canalId: String) {
        storage.borrarSuscripcion(canalId)
        refresh()
    }

    fun vaciarLecturas(canalId: String) {
        storage.vaciarLecturas(canalId)
        refresh()
    }

    /** El fondo del canal, con el patron exacto de los chats: un token de
     * tinte propio en settings (base cifrada), jamas una imagen. */
    fun setFondo(canalId: String, fondo: String?) {
        storage.setSetting("fondo_$canalId", fondo.orEmpty())
        refresh()
    }

    private fun fondoDe(canalId: String): String? =
        storage.getSetting("fondo_$canalId")?.ifBlank { null }

    /** El purgado efimero de las lecturas; lo llama el tick del motor. */
    fun purgeEphemeral(): Int {
        runCatching { directos?.purgar() }
        val purgadas = storage.purgarLecturasEfimeras()
        if (purgadas > 0) refresh()
        return purgadas
    }

    // ---------------- Siembra de ejemplo (solo debug) ----------------

    /**
     * Canales de ejemplo para las capturas de la web: uno propio con claves y
     * cadena REALES (posts firmados de verdad) mas un contador de sondeos, y
     * una suscripcion con no leidos. El onion es falso: nada se publica en la
     * red. Solo lo llama el seeder de debug.
     */
    fun seedDemo(
        nombre: String,
        descripcion: String,
        posts: List<String>,
        suscNombre: String,
        suscDesc: String,
        suscPosts: List<String>,
    ) {
        for (c in storage.listCanalesPropios().filter { it.nombre == nombre }) {
            es.secureaudit.p2pmsg.storage.SecureDelete.wipe(ficheroDe(c.canalId))
            storage.borrarCanalPropio(c.canalId)
        }
        val id = crearCanal(nombre, descripcion)
        storage.setCanalOnion(id, "demo" + "a".repeat(52) + ".onion")
        for (p in posts) publicar(id, p)
        repeat(7) { storage.registrarSondeoServido(id, 2048) }

        val sid = "ce".repeat(16)
        storage.borrarSuscripcion(sid)
        storage.crearSuscripcion(
            sid, suscNombre, "demo" + "b".repeat(52) + ".onion",
            ByteArray(32) { 0x0D }, ByteArray(32) { 0x2D },
        )
        storage.setSuscripcionIdentidad(sid, ByteArray(32) { 0x0E }, ByteArray(MlDsa.PUBLIC_KEY_BYTES) { 0x0F })
        storage.avanzarSuscripcion(sid, suscPosts.size, ByteArray(32), suscNombre, suscDesc)
        val base = ahoraMs() / 1000.0 - 3600
        suscPosts.forEachIndexed { i, p ->
            storage.insertarLectura(sid, i + 1, base + i * 600, p.encodeToByteArray(), ByteArray(32))
            // El primero queda leido; los siguientes suman en la insignia.
            if (i == 0) storage.marcarCanalLeido(sid)
        }
        refresh()
    }

    // ---------------- Estado para la UI ----------------

    /** Un cuerpo guardado a su modelo de UI: texto v1, o media v2 con pie. */
    private fun postUiDe(seq: Int, cuerpo: ByteArray, fecha: Double): PostUi {
        val media = try {
            Canal.decodeCuerpoMedia(cuerpo)
        } catch (e: Canal.CanalInvalido) {
            // Un v2 que no cuadra no puede tirar la lista: se enseña vacio.
            Log.w(TAG, "Cuerpo multimedia ilegible en seq $seq", e)
            return PostUi(seq, "⚠", fecha, null, null)
        }
        return if (media == null) {
            PostUi(seq, cuerpo.decodeToString(), fecha, null, null)
        } else {
            PostUi(seq, media.pie, fecha, media.tipo, media.media)
        }
    }

    fun refresh() {
        adoptarFotosDeLecturasViejas()
        val sinLeer = storage.sinLeerPorCanal()
        val propios = storage.listCanalesPropios().map { c ->
            CanalPropioUi(
                canalId = c.canalId,
                nombre = c.nombre,
                descripcion = c.descripcion,
                onion = c.onion,
                fondo = fondoDe(c.canalId),
                foto = c.foto,
                etapa = c.etapa,
                sondeos = c.sondeos,
                bytesServidos = c.bytesServidos,
                creadoEn = c.createdAt,
                publicaciones = DirectosCanal.limpiarMuro(storage.publicacionesDesde(c.canalId, 1, 512)
                    .filterNot { Canal.esCuerpoPerfil(it.cuerpo) }
                    .filterNot { Canal.esCuerpoCabecera(it.cuerpo) }
                    .map { p ->
                    postUiDe(p.seq, p.cuerpo, p.fecha)
                }),
            )
        }
        val suscritos = storage.listSuscripciones().map { s ->
            SuscripcionUi(
                canalId = s.canalId,
                nombre = s.nombreLocal ?: TextosMotor.nombreCanalParaPintar(s.nombre),
                nombreOficial = s.nombre,
                descripcion = s.descripcion,
                sondeoFondo = s.sondeoFondo,
                ephemeralTtl = s.ephemeralTtl,
                fondo = fondoDe(s.canalId),
                foto = s.foto,
                creadoEn = s.createdAt,
                bytesRecibidos = s.bytesRecibidos,
                ultimoOk = s.ultimoOk,
                inalcanzable = s.canalId in inalcanzables,
                historiaRecortada = s.canalId in recortados,
                claveCaducada = s.caducada,
                versionAnterior = s.versionAnterior,
                unread = sinLeer[s.canalId] ?: 0,
                posts = DirectosCanal.limpiarMuro(storage.lecturas(s.canalId).filterNot { Canal.esCuerpoPerfil(it.cuerpo) }.map { l ->
                    postUiDe(l.seq, l.cuerpo, l.fecha)
                }),
            )
        }
        _state.value = CanalesState(propios, suscritos)
    }

    /**
     * Un lector que recibio la foto del canal con una version anterior la
     * guardo como una lectura mas (y la pintaba «⚠»). Al actualizar, la
     * ultima de esas lecturas pasa a ser la foto y desaparece del muro.
     */
    private fun adoptarFotosDeLecturasViejas() {
        for (s in storage.listSuscripciones()) {
            val viejas = storage.lecturas(s.canalId).filter { Canal.esCuerpoPerfil(it.cuerpo) }
            if (viejas.isEmpty()) continue
            val ultima = viejas.maxBy { it.seq }
            if (ultima.seq > s.fotoSeq) {
                storage.setSuscripcionFoto(s.canalId, Canal.decodeCuerpoPerfil(ultima.cuerpo)?.foto, ultima.seq)
            }
            for (l in viejas) storage.borrarLectura(s.canalId, l.seq)
        }
    }


    /**
     * La cadena de claves de un canal, derivada bajo demanda desde la clave
     * de entrada del lector y guardada para no derivar dos veces.
     *
     * El orden en que se prueba importa por el coste, no por el resultado:
     * primero la etapa en la que se iba (acierta en la marcha normal),
     * despues hacia delante (el canal ha rotado) y por ultimo hacia atras
     * (un registro viejo que este lector todavia tiene derecho a abrir).
     */
    private class CadenaEtapas(entrada: ByteArray) {
        private val claves = mutableListOf(entrada)

        fun clave(i: Int): ByteArray {
            while (claves.size <= i) claves.add(Canal.derivarEtapa(claves.last()))
            return claves[i]
        }

        /** (post SIN verificar, indice de la etapa) o null si no abre con ninguna. */
        fun abrir(canalHash: ByteArray, registro: ByteArray, desde: Int): Pair<Canal.Post, Int>? {
            val orden = sequence {
                for (i in desde..desde + Canal.MAX_ETAPAS_ADELANTE) yield(i)
                for (i in 0 until desde) yield(i)
            }
            for (i in orden) {
                val post = try {
                    Canal.abrirPost(clave(i), canalHash, registro)
                } catch (e: Canal.CanalInvalido) {
                    null
                }
                if (post != null) return post to i
            }
            return null
        }
    }

    // ---------------- Directo de canal (fase 5; docs/diseno-llamadas-grupo-y-directos.md §9) ----------------

    /**
     * El motor de los directos. Lo pone quien monta el proceso; sin él (el
     * bot, las pruebas de siempre) un canal ni emite ni sirve directos, y todo
     * lo demás es lo de siempre.
     */
    @kotlin.concurrent.Volatile
    var directos: DirectosCanal? = null

    /** Con qué firma y cifra un canal propio los segmentos de un directo: sus dos claves y la clave de la etapa vigente. */
    internal class LlavesEmisor(
        val canalHash: ByteArray,
        val claveEtapa: ByteArray,
        val privadaEd25519: es.secureaudit.p2pmsg.crypto.ClavePrivadaEd25519,
        val semillaMlDsa: ByteArray,
    )

    internal fun llavesParaEmitir(canalId: String): LlavesEmisor? {
        val canal = storage.listCanalesPropios().firstOrNull { it.canalId == canalId } ?: return null
        val material = cargarMaterial(canalId) ?: return null
        return LlavesEmisor(
            material.identidad.canalHash, claveDeEtapa(material, canal.etapa),
            CryptoPrimitives.ed25519PrivateFromPkcs8(material.ed25519Pkcs8), material.mlDsaSemilla,
        )
    }

    /** La semilla del onion del directo [id] de un canal propio: derivada de la del canal, que no sale de aquí. */
    internal fun semillaOnionDirecto(canalId: String, id: ByteArray): ByteArray? =
        cargarMaterial(canalId)?.let { es.secureaudit.p2pmsg.protocol.DirectoCanal.semillaOnion(it.seed, id) }

    /** Con qué verifica y abre un lector los segmentos: las claves del canal y su cadena de etapas. */
    internal class LlavesLector(val identidad: Canal.IdentidadCanal, val etapas: Int, val clave: (Int) -> ByteArray)

    /** null si no estoy suscrito, si aún no tengo las claves del canal, o si mi clave ya no abre lo nuevo. */
    internal fun llavesParaLeer(canalId: String): LlavesLector? {
        val s = storage.suscripcion(canalId) ?: return null
        if (s.caducada || s.versionAnterior) return null
        val identidad = s.identidad ?: return null
        val cadena = CadenaEtapas(s.claveLectura)
        return LlavesLector(identidad, s.etapas) { cadena.clave(it) }
    }

    /** Una publicación de un directo (su aviso de texto o su registro): por el camino de todas. */
    internal fun publicarParaDirecto(canalId: String, cuerpo: ByteArray): Int? = publicarCuerpo(canalId, cuerpo)

    /** Los registros de directo que un canal propio ha publicado, en orden: (seq, fecha en segundos, registro). */
    internal fun registrosDirectoPropios(canalId: String): List<Triple<Int, Double, es.secureaudit.p2pmsg.protocol.DirectoCanal.Registro>> =
        storage.publicacionesDesde(canalId, 1, Int.MAX_VALUE).mapNotNull { p ->
            es.secureaudit.p2pmsg.protocol.DirectoCanal.registroDe(p.cuerpo)?.let { Triple(p.seq, p.fecha, it) }
        }

    internal fun canalesPropiosIds(): List<String> = storage.listCanalesPropios().map { it.canalId }

    // ---- La llave de lo guardado de cada directo (O290, P2). Vive SOLO en la base cifrada: una fila de `settings`
    // por directo. No pasa por ningún registro. Con la base destruida (pánico, «Borrar todo») lo guardado no se abre.

    /** La llave con la que este aparato guarda el directo [idHex], o null si no la tiene (no se guarda, o es del formato de antes). */
    internal fun llaveDeDirecto(idHex: String): ByteArray? =
        storage.getSetting(PREFIJO_LLAVE_DIRECTO + idHex)?.takeIf { it.length == 64 }?.let { runCatching { it.deHex() }.getOrNull() }

    internal fun guardarLlaveDeDirecto(idHex: String, llave: ByteArray) = storage.setSetting(PREFIJO_LLAVE_DIRECTO + idHex, llave.aHex())

    internal fun olvidarLlaveDeDirecto(idHex: String) = storage.borrarAjuste(PREFIJO_LLAVE_DIRECTO + idHex)

    /** Los directos de los que este aparato tiene llave. */
    internal fun directosConLlave(): Set<String> =
        storage.ajustesConPrefijo(PREFIJO_LLAVE_DIRECTO).keys.map { it.removePrefix(PREFIJO_LLAVE_DIRECTO) }.toSet()

    /**
     * Desde cuándo este aparato guarda los directos con llave (ms): se apunta la primera vez que se pregunta, con
     * [ahora]. Lo guardado con el formato de antes (sin llave) solo se sirve hasta 24 horas después.
     */
    internal fun guardaConLlaveDesde(ahora: Long): Long {
        storage.getSetting(AJUSTE_DIRECTOS_CON_LLAVE)?.toLongOrNull()?.let { return it }
        storage.setSetting(AJUSTE_DIRECTOS_CON_LLAVE, ahora.toString())
        return ahora
    }

    /** Lo servido por el onion de un directo suma en los dos contadores de siempre del canal: peticiones y bytes, sin nada por petición. */
    internal fun contarServidoDirecto(canalId: String, bytes: Int) {
        storage.registrarSondeoServido(canalId, bytes)
    }

    // ---------------- Material sellado ----------------

    private fun ficheroDe(canalId: String): Fichero = Fichero(dirCanales, "$canalId.bin")

    /**
     * `"PCCM" | 02 | seed(32) | clave_lectura(32) | ed_pub(32) | len(2) | ed_pkcs8 |
     *  mldsa_pub(1952) | mldsa_semilla(32) | etapa_raiz(4)`
     *
     * Con magia y version desde la 2.0: el fichero de 1.x no la tenia, y asi
     * se distingue sin adivinar. Uno de 1.x no se lee: sus claves son de un
     * canal que la migracion recrea entero (§6.4).
     */
    private fun guardarMaterial(canalId: String, material: Material) {
        dirCanales.mkdirs()
        val buf = EscritorBytes(
            MAGIA_MATERIAL.size + 1 + 32 + 32 + 32 + 2 + material.ed25519Pkcs8.size +
                MlDsa.PUBLIC_KEY_BYTES + MlDsa.SEED_BYTES + 4,
        )
        buf.put(MAGIA_MATERIAL)
        buf.put(VERSION_MATERIAL)
        buf.put(material.seed)
        buf.put(material.claveLectura)
        buf.put(material.ed25519Pub)
        buf.putShort(material.ed25519Pkcs8.size.toShort())
        buf.put(material.ed25519Pkcs8)
        buf.put(material.mlDsaPub)
        buf.put(material.mlDsaSemilla)
        buf.putInt(material.etapaRaiz)
        ficheroDe(canalId).escribirBytes(ContentVault.wrap(contentKey, buf.array()))
    }

    private fun cargarMaterial(canalId: String): Material? {
        val fichero = ficheroDe(canalId)
        if (!fichero.exists()) return null
        return try {
            val claro = ContentVault.unwrap(contentKey, fichero.leerBytes())
            val buf = LectorBytes(claro)
            val magia = ByteArray(MAGIA_MATERIAL.size).also { buf.get(it) }
            if (!magia.contentEquals(MAGIA_MATERIAL) || buf.get() != VERSION_MATERIAL) {
                Log.w(TAG, "Material del canal ${canalId.take(8)} de una version anterior: no se usa")
                return null
            }
            val seed = ByteArray(32).also { buf.get(it) }
            val clave = ByteArray(32).also { buf.get(it) }
            val pub = ByteArray(32).also { buf.get(it) }
            val pkcs8 = ByteArray(buf.short.toInt() and 0xFFFF).also { buf.get(it) }
            val pq = ByteArray(MlDsa.PUBLIC_KEY_BYTES).also { buf.get(it) }
            val semilla = ByteArray(MlDsa.SEED_BYTES).also { buf.get(it) }
            val etapaRaiz = buf.int
            Material(seed, clave, pub, pkcs8, pq, semilla, etapaRaiz)
        } catch (e: Exception) {
            // Un material ilegible no puede tirar la app: el canal queda
            // inservible y se dice en el log, pero el resto sigue.
            Log.w(TAG, "Material del canal ${canalId.take(8)} ilegible", e)
            null
        }
    }

    /** true si el fichero de material de ese canal es de 1.x (sin magia) o no existe. */
    private fun materialEsDe1x(canalId: String): Boolean {
        val fichero = ficheroDe(canalId)
        if (!fichero.exists()) return true
        return try {
            val claro = ContentVault.unwrap(contentKey, fichero.leerBytes())
            claro.size < MAGIA_MATERIAL.size + 1 ||
                !claro.copyOfRange(0, MAGIA_MATERIAL.size).contentEquals(MAGIA_MATERIAL)
        } catch (e: Exception) {
            true
        }
    }

    // ---------------- Migracion a 2.0 (docs/diseno-firmas-postcuanticas.md §6.4) ----------------

    /**
     * Recrea cada canal propio de 1.x con identidad (las dos claves), clave
     * de lectura, onion e id **nuevos**, conservando las publicaciones:
     * se vuelven a firmar en orden con la cadena rehecha, la cabecera pasa a
     * llevar las claves, las fotos se copian tal cual. Etapa y corte
     * vuelven a cero. Los lectores necesitan la invitacion nueva.
     *
     * @return pares (id viejo, id nuevo), para que la app lo diga.
     */
    fun recrearCanalesDe1x(): List<Pair<String, String>> {
        val recreados = mutableListOf<Pair<String, String>>()
        for (viejo in storage.listCanalesPropios()) {
            if (!materialEsDe1x(viejo.canalId)) continue
            val material = materialNuevo()
            val nuevoId = material.identidad.canalId
            guardarMaterial(nuevoId, material)
            storage.crearCanalPropio(nuevoId, viejo.nombre, viejo.descripcion)

            val publicaciones = storage.publicacionesDesde(viejo.canalId, 0, Int.MAX_VALUE)
            var hashAnterior = Canal.HASH_GENESIS
            var seq = 0
            var fotoSeq = -1
            // La cabecera nueva va siempre la primera, con las claves; lo que
            // en 1.x era cabecera (cruda en la seq 0, o republicada) no se
            // copia: ya esta dicho, y con las claves que tocan.
            val cabecera = firmar(
                material, seq, ahoraMs() / 1000, hashAnterior,
                Canal.encodeCuerpoCabecera(viejo.nombre, viejo.descripcion, material.identidad),
            )
            storage.appendPublicacion(
                nuevoId, cabecera.seq, cabecera.fechaSegundos.toDouble(), cabecera.hash,
                cabecera.hashAnterior, cabecera.cuerpo, cabecera.firma, 0, cabecera.firmaPq,
            )
            hashAnterior = cabecera.hash
            for (p in publicaciones) {
                if (p.seq == 0 || esCabeceraDe1x(p.cuerpo)) continue
                seq++
                val post = firmar(material, seq, p.fecha.toLong(), hashAnterior, p.cuerpo)
                storage.appendPublicacion(
                    nuevoId, post.seq, post.fechaSegundos.toDouble(), post.hash,
                    post.hashAnterior, post.cuerpo, post.firma, 0, post.firmaPq,
                )
                if (Canal.esCuerpoPerfil(p.cuerpo)) fotoSeq = post.seq
                hashAnterior = post.hash
            }
            if (viejo.foto != null && fotoSeq >= 0) storage.setCanalPropioFoto(nuevoId, viejo.foto, fotoSeq)
            storage.reasignarChatId(viejo.canalId, nuevoId)
            es.secureaudit.p2pmsg.storage.SecureDelete.wipe(ficheroDe(viejo.canalId))
            storage.borrarCanalPropio(viejo.canalId)
            recreados.add(viejo.canalId to nuevoId)
            Log.i(TAG, "Canal ${viejo.canalId.take(8)} recreado como ${nuevoId.take(8)} con $seq publicaciones")
        }
        if (recreados.isNotEmpty()) refresh()
        return recreados
    }

    /** Una cabecera republicada por un 1.22–1.25 (cuerpo con tipo CABECERA sin claves dentro). */
    private fun esCabeceraDe1x(cuerpo: ByteArray): Boolean = Canal.esCuerpoCabecera(cuerpo)
}

// ---------------- El tope de lo servido por los sondeos (O291, opción 2) ----------------

/**
 * Lo más que este aparato sube contestando sondeos de **sus** canales (O291, opción 2; 29-11-2026).
 *
 * Quien publica no sabe cuántos lectores tiene (son anónimos) y un sondeo de 64 B saca la época entera: 2 KB, 16 KB,
 * 256 KB o 1 MB, cuantas veces se pida. Hasta aquí el único límite era lo que aguantara Tor. Esto es un cubo de
 * fichas **propio de los sondeos** —el del directo ([DirectosCanal]) es otro: ninguno le quita sitio al otro— y **uno
 * por aparato** para todos sus canales:
 *
 * - **se llena** al menor de dos ritmos: vez y media lo que costarían [lectores] (64) lectores de cada canal sondeando
 *   cada [periodoMs] (30 s: lo más deprisa que sondea la app, sostenido, que es el segundo plano de quien lo tiene
 *   puesto), y [techoBps] (256 KB/s: lo que ya cuesta, vez y media, un directo de voz con el aforo lleno);
 * - **cabe** lo de dos tandas de esos lectores, con [cabeMax] (2 MB) de tope y nunca menos de dos respuestas de la más
 *   pesada;
 * - **empieza lleno**.
 *
 * «Lo que costarían» sale de **R**, la suma de lo que pesa ahora la respuesta de cada canal propio (la de su época
 * actual; de un canal que nadie ha sondeado desde que se abrió la app no se sabe y no suma hasta su primer sondeo).
 *
 * **Lo que no cabe no se contesta** (para quien sondea es un «no responde»: lo reintenta). No se apunta nada de quien
 * pedía ni por petición: una cuenta de cuántas se han quedado sin contestar.
 *
 * Lo que **no** arregla: con el techo, a quien publica se le pueden seguir sacando 256 KB/s sin parar (920 MB a la
 * hora, las 24 horas: un canal se sirve siempre); y quien abusa vacía el cubo y deja sin sondeo a los lectores de
 * verdad mientras dure. De fondo, cada sondeo reenvía la época entera: lo que lo arreglaría es pedir «desde la
 * última», que cambia el cable (O300).
 */
internal class TopeSondeos(
    private val reloj: () -> Long,
    val lectores: Int = 64,
    val periodoMs: Long = 30_000L,
    val porMil: Int = 1500,
    val techoBps: Double = 256.0 * 1024,
    val cabeMax: Double = 2.0 * 1024 * 1024,
) {
    private val cerrojo = Cerrojo()

    /** Lo que pesa ahora la respuesta de cada canal propio sondeado desde que se abrió la app. */
    private val pesos = HashMap<String, Int>()

    /** Lo servido que aún no se ha repuesto, en bytes: el cubo tiene [cabe] menos esto. Cero = lleno. */
    private var deuda = 0.0
    private var deudaMs = 0L
    private var sinContestar = 0L
    private var dichoMs = 0L

    /** Bajo el cerrojo: lo que se repone en [ms] milisegundos, en bytes. (Primero se multiplica: con cifras redondas sale exacto.) */
    private fun repuesto(ms: Long): Double =
        minOf(ms.toDouble() * porMil * lectores * pesos.values.sum() / (1000.0 * periodoMs), ms * techoBps / 1000.0)

    /** Bajo el cerrojo. */
    private fun cabe(): Double = maxOf(minOf(2.0 * lectores * pesos.values.sum(), cabeMax), 2.0 * (pesos.values.maxOrNull() ?: 0))

    /** Bajo el cerrojo: repone lo que toca desde la última vez. */
    private fun alDia(ahora: Long) {
        deuda = maxOf(0.0, deuda - repuesto((ahora - deudaMs).coerceAtLeast(0)))
        deudaMs = ahora
    }

    /**
     * Antes de montar la respuesta de [canalId]: ¿cabría, por lo que pesó la última? De un canal del que aún no se
     * sabe, sí (se sabrá al pagarla). Si no cabe, cuenta una sin contestar: no hay que montar nada.
     */
    fun cabria(canalId: String): Boolean = bloqueado(cerrojo) {
        val peso = pesos[canalId] ?: return@bloqueado true
        alDia(reloj())
        (deuda + peso <= cabe() + HOLGURA).also { if (!it) sinContestar++ }
    }

    /**
     * La respuesta de [canalId] ya está montada y pesa [bytes]. True = se manda (y se descuenta); false = no cabe y
     * no se contesta. [epocaActual]: es la respuesta que recibe un lector al día, la que da la medida de ese canal.
     */
    fun pagar(canalId: String, bytes: Int, epocaActual: Boolean): Boolean = bloqueado(cerrojo) {
        // Lo pasado se repone al ritmo de antes; la medida nueva vale desde ahora.
        alDia(reloj())
        if (epocaActual || canalId !in pesos) pesos[canalId] = bytes
        if (deuda + bytes > cabe() + HOLGURA) {
            sinContestar++
            false
        } else {
            deuda += bytes
            true
        }
    }

    /** El canal ya no es mío (borrado): deja de sumar. */
    fun olvidar(canalId: String) = bloqueado(cerrojo) {
        alDia(reloj())
        pesos.remove(canalId)
    }

    /** Si toca decirlo en el registro (una línea cada diez segundos como mucho), la línea: una cuenta, nada de quien pedía. */
    fun queDecir(): String? = bloqueado(cerrojo) {
        val ahora = reloj()
        if (sinContestar == 0L || (dichoMs != 0L && ahora - dichoMs < 10_000)) {
            null
        } else {
            dichoMs = ahora
            "Tope de los sondeos servidos: $sinContestar sin contestar desde que se abrió la app"
        }
    }

    /** Para las pruebas y el papel: cuántos sin contestar, lo que queda en el cubo, lo que cabe y el ritmo (bytes/s). */
    internal fun medida(): Medida = bloqueado(cerrojo) {
        alDia(reloj())
        Medida(sinContestar, cabe() - deuda, cabe(), repuesto(1000))
    }

    class Medida(val sinContestar: Long, val quedan: Double, val cabe: Double, val ritmoBps: Double)

    private companion object {
        /** Medio byte: para que el redondeo de la cuenta no deje fuera una respuesta que cabe justa. */
        const val HOLGURA = 0.5
    }
}

// ---------------- Modelos para la UI ----------------

data class CanalesState(
    val propios: List<CanalPropioUi> = emptyList(),
    val suscritos: List<SuscripcionUi> = emptyList(),
) {
    fun propio(canalId: String): CanalPropioUi? = propios.firstOrNull { it.canalId == canalId }
    fun suscrito(canalId: String): SuscripcionUi? = suscritos.firstOrNull { it.canalId == canalId }
}

data class CanalPropioUi(
    val canalId: String,
    val nombre: String,
    val descripcion: String,
    /** Null hasta que Tor haya estado en linea una vez desde la creacion. */
    val onion: String?,
    /** Token de fondo del chat, o null (el del tema). */
    val fondo: String?,
    /** La foto del canal, o null. */
    val foto: ByteArray? = null,
    /** En que etapa de clave va el canal; 0 = nunca ha rotado (1.22.0). */
    val etapa: Int = 0,
    /** Sondeos atendidos en total — volumen, no lectores unicos. */
    val sondeos: Int,
    /** Bytes servidos en total: el coste del publicador, medido. */
    val bytesServidos: Long,
    val creadoEn: Double,
    val publicaciones: List<PostUi>,
)

data class SuscripcionUi(
    val canalId: String,
    /** Renombrado local, o el nombre firmado del canal. */
    val nombre: String,
    val nombreOficial: String,
    val descripcion: String,
    val sondeoFondo: Boolean,
    val ephemeralTtl: Int?,
    /** Token de fondo del chat, o null (el del tema). */
    val fondo: String?,
    /** La foto del canal, o null. */
    val foto: ByteArray? = null,
    /** Cuando se dio de alta la suscripcion. */
    val creadoEn: Double,
    /** Bytes recibidos en total: el coste del lector, medido. */
    val bytesRecibidos: Long,
    /** Fecha del ultimo sondeo con respuesta; null = nunca respondio. */
    val ultimoOk: Double?,
    /** true si el ULTIMO sondeo fallo (para el «no responde desde…»). */
    val inalcanzable: Boolean,
    /** true si la cadena se detuvo en un hueco con historia verificada:
     * posible recorte del publicador; el usuario decide reengancharse. */
    val historiaRecortada: Boolean,
    /** El canal corto su clave: con esta invitacion ya no se lee nada
     * nuevo y hace falta una nueva (1.22.0). Lo leido sigue estando. */
    val claveCaducada: Boolean = false,
    /** Suscripcion de PrivChat 1.x (2.0): ese canal ya no existe con esa
     * clave; la pantalla lo dice con esas palabras. Lo leido sigue estando. */
    val versionAnterior: Boolean = false,
    val unread: Int,
    val posts: List<PostUi>,
)

/** Una publicacion para la UI: texto plano, o media ([tipoMedia] de
 * Canal.CUERPO_*) con su [texto] como pie. */
data class PostUi(
    val seq: Int,
    val texto: String,
    val fechaSegundos: Double,
    val tipoMedia: Byte? = null,
    val media: ByteArray? = null,
)
