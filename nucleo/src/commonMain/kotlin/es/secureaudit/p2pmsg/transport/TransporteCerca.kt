package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.conjuntoConcurrente
import es.secureaudit.p2pmsg.comun.mapaConcurrente
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Un medio físico por el que dos aparatos cercanos se encuentran: la red
 * local (baliza multicast y TCP), Bluetooth LE (anuncio, escaneo y L2CAP) o
 * dos tuberías en memoria en las pruebas. El medio no sabe de claves ni de
 * contactos: anuncia los sellos que le dan, avisa de los sellos ajenos que
 * ve con una forma de abrir un canal hacia quien los anuncia, y entrega los
 * canales que otros abren hacia nosotros. Todo lo demás lo decide
 * [TransporteCerca].
 */
interface MedioCerca {
    val nombre: String

    /**
     * @param anuncios los sellos que hay que anunciar **ahora**; se consulta en
     *   cada anuncio porque cambian cada diez minutos y con cada contacto que
     *   se enciende o se apaga.
     * @param alVer un sello ajeno visto y cómo abrir un canal hacia él; puede
     *   llamarse muchas veces con el mismo sello, el transporte filtra.
     * @param alEntrante un canal que alguien abrió hacia nosotros.
     */
    fun activar(
        anuncios: () -> List<ByteArray>,
        alVer: (sello: ByteArray, abrir: () -> CanalCerca?) -> Unit,
        alEntrante: (CanalCerca) -> Unit,
    )

    fun desactivar()
}

/**
 * El transporte de «En persona» (docs/diseno-sin-internet.md §5–§7): un
 * [Transport] más, debajo del mismo sobre, que solo habla con los contactos
 * para los que el usuario ha encendido el modo, mientras dure, y por los
 * medios que haya.
 *
 * Lo que decide aquí y no en los medios:
 * - **quién inicia**: con un contacto, el `peer_id` menor abre el canal
 *   (así los dos no abren a la vez); con una invitación, el que escaneó el
 *   QR abre siempre y el que lo muestra solo atiende;
 * - **a quién se atiende**: al que salude con un sello esperado de un
 *   objetivo vivo; a cualquier otro se le cierra sin contestar;
 * - **un enlace por contacto**: el nuevo sustituye al viejo, salvo que el
 *   viejo sea de contacto y el nuevo de invitación;
 * - **qué pasa cuando cae**: se olvida el enlace y el enrutador vuelve a
 *   Tor en el siguiente envío; lo que estaba en vuelo lo devuelve a
 *   pendiente el backoff de siempre.
 *
 * Los enlaces se indexan por la **dirección onion del contacto**, la misma
 * con la que el motor llama a `send`: no hace falta ninguna forma de
 * dirección nueva (§5.3).
 */
class TransporteCerca(
    private val miPeerId: String,
    /** Silencio tras el que se late. Configurable solo para las pruebas. */
    private val silencioLatidoMs: Long = SILENCIO_LATIDO_MS,
    /** Silencio tras el que un enlace se da por muerto. Configurable solo para las pruebas. */
    private val silencioMuertoMs: Long = SILENCIO_MUERTO_MS,
) : Transport, TransporteInvitaciones, AtiendeInvitaciones {

    /** Un contacto (o una invitación) para el que el modo está encendido. */
    class Objetivo(
        /**
         * Las claves del par (§6.5 del diseño): con la que se anuncia y las
         * que se reconocen. Se piden al motor, porque cambian mientras el
         * modo está encendido (la semilla se renueva por el propio enlace);
         * se guardan dos segundos para no ir a la base por cada anuncio que
         * se ve. Null = el contacto se quedó sin claves: el objetivo calla.
         */
        private val proveedor: () -> Cerca.ClavesDelPar?,
        /** La dirección con la que el motor envía a este contacto; «invitacion:<id>» mientras se muestra un QR. */
        val direccion: String,
        val peerId: String?,
        val hastaMs: Long,
        val invitacion: Boolean,
        /** true = abrimos nosotros siempre (el que escaneó el QR); false con invitación = solo atendemos (el que lo muestra). */
        private val iniciarSiempre: Boolean,
        /**
         * Quién abre, cuando no se puede decidir por los `peer_id`: un Buzón
         * no conoce el del contacto (solo un alias), así que el dueño le dice
         * si le toca abrir a él (docs/diseno-buzon.md §5). Null = por `peer_id`.
         */
        private val inicia: Boolean? = null,
    ) {
        @kotlin.concurrent.Volatile
        private var cache: Pair<Long, Cerca.ClavesDelPar?>? = null

        fun claves(ahora: Long = ahoraMs()): Cerca.ClavesDelPar? {
            cache?.let { (cuando, c) -> if (ahora - cuando in 0 until CACHE_CLAVES_MS) return c }
            val c = runCatching { proveedor() }.getOrNull()
            cache = ahora to c
            return c
        }

        /** La clave del [sello] visto (de este periodo, el anterior o el siguiente), o null si no es de este objetivo. */
        fun claveDelSello(sello: ByteArray, ahora: Long): ByteArray? =
            claves(ahora)?.aceptadas?.firstOrNull { k -> Cerca.sellosEsperados(k, ahora).any { it.contentEquals(sello) } }

        /** El que muestra el QR anuncia; el que lo escaneó solo escucha; los contactos anuncian. */
        val anuncia: Boolean get() = !(invitacion && iniciarSiempre)

        fun debeIniciar(miPeerId: String): Boolean = when {
            inicia != null -> inicia
            invitacion -> iniciarSiempre
            peerId == null -> false
            else -> miPeerId < peerId
        }
    }

    private inner class EnlaceVivo(direccion: String, val enlace: EnlaceCerca, val objetivo: Objetivo, numero: Int, val medio: String) {
        val hilo = HiloUnico("cerca-enlace-$numero")

        /** Cambia una sola vez: cuando un enlace de invitación pasa a responder por el contacto nuevo. */
        @kotlin.concurrent.Volatile
        var direccion: String = direccion

        @kotlin.concurrent.Volatile
        var ultimoTrafico: Long = ahoraMs()

        /** El otro lado dijo «soy su Buzón» (docs/diseno-buzon.md §5). */
        @kotlin.concurrent.Volatile
        var esBuzon: Boolean = false

        /**
         * Este enlace esta entregando un sobre al motor AHORA (2.22.2, H8): la
         * entrega es sincrona, asi que si el apreton que crea un contacto vino
         * por aqui, el aviso de contacto nuevo llega con esto a true.
         */
        @kotlin.concurrent.Volatile
        var entregando: Boolean = false

        @kotlin.concurrent.Volatile
        private var respuesta: ByteArray? = null

        @kotlin.concurrent.Volatile
        private var esperando: Pestillo? = null

        fun arrancar() {
            hilo.ejecutar {
                try {
                    bucle()
                } finally {
                    caido(this)
                    runCatching { hilo.apagar() }
                }
            }
        }

        private fun bucle() {
            while (true) {
                val trama = enlace.recibir() ?: return
                ultimoTrafico = ahoraMs()
                when (trama.tipo) {
                    EnlaceCerca.TIPO_SOBRE -> {
                        // Un Buzón se queda con lo que le dejan (no es suyo, es de su dueño).
                        val interceptor = alSobreDe
                        if (interceptor != null && runCatching { interceptor(direccion, trama.carga) }.getOrDefault(false)) continue
                        val entregar = onMessage
                        if (entregar == null) {
                            Log.w(TAG, "Sobre por ${enlace.descripcion} sin nadie que escuche: se descarta")
                        } else {
                            entregando = true
                            try {
                                runCatching { entregar(trama.carga) }
                                    .onFailure { Log.w(TAG, "El receptor falló con un sobre de ${enlace.descripcion}", it) }
                            } finally {
                                entregando = false
                            }
                        }
                    }
                    EnlaceCerca.TIPO_PETICION -> {
                        val contestar = manejadorInvitaciones
                        val respuestaPeticion = runCatching { contestar?.invoke(trama.carga) }.getOrNull()
                        enlace.enviarRespuesta(respuestaPeticion ?: ByteArray(0))
                    }
                    EnlaceCerca.TIPO_RESPUESTA -> {
                        respuesta = trama.carga
                        esperando?.abrir()
                    }
                    EnlaceCerca.TIPO_LATIDO -> Unit
                    EnlaceCerca.TIPO_SOY_BUZON -> {
                        esBuzon = true
                        Log.i(TAG, "${direccion.take(12)} es el Buzón de ese contacto")
                        publicar()
                    }
                    EnlaceCerca.TIPO_SOBRE_BUZON -> {
                        // Solo de quien dijo ser un Buzón: nadie más puede mandar «como paquete».
                        if (esBuzon) runCatching { alSobreDeBuzon?.invoke(trama.carga) }
                            .onFailure { Log.w(TAG, "No se pudo abrir un sobre del Buzón", it) }
                    }
                    EnlaceCerca.TIPO_BUZON_SYNC -> runCatching { alTramaBuzon?.invoke(direccion, trama.carga) }
                        .onFailure { Log.w(TAG, "Trama de sincronización del Buzón fallida", it) }
                    else -> Log.w(TAG, "Trama de tipo ${trama.tipo} por ${enlace.descripcion}: se ignora")
                }
            }
        }

        /** Una petición por vez y una respuesta o nada: es el gesto de `PCIF`, que ya es así por Tor. */
        fun pedir(peticion: ByteArray, plazoMs: Long): ByteArray? {
            val pestillo = Pestillo(1)
            respuesta = null
            esperando = pestillo
            try {
                if (!enlace.enviarPeticion(peticion)) return null
                if (!pestillo.esperar(plazoMs)) return null
                return respuesta?.takeIf { it.isNotEmpty() }
            } finally {
                esperando = null
            }
        }
    }

    private val objetivos = mapaConcurrente<String, Objetivo>()
    private val enlaces = mapaConcurrente<String, EnlaceVivo>()
    private val abriendo = conjuntoConcurrente<String>()
    private val medios = mutableListOf<MedioCerca>()
    private val fallidos = conjuntoConcurrente<String>()

    /** Los medios que están encendidos ahora (los permitidos que arrancaron). */
    private val encendidos = conjuntoConcurrente<String>()

    /** «Solo Wi-Fi» o «solo Bluetooth» desde la pantalla de «En persona»; null = todos. */
    @kotlin.concurrent.Volatile
    private var soloMedios: Set<String>? = null

    /** Si esta plataforma tiene algún medio cercano (el iPhone, de momento, no: fase 2 del diseño). */
    val tieneMedios: Boolean get() = bloqueado(cerrojo) { medios.isNotEmpty() }
    private val cerrojo = Cerrojo()
    private val abridor = HiloUnico("cerca-abridor")
    private val atendedor = HiloUnico("cerca-atendedor")
    private var numeroEnlace = 0

    @kotlin.concurrent.Volatile
    private var onMessage: ((ByteArray) -> Unit)? = null

    // ---------------- Los ganchos del Buzón (docs/diseno-buzon.md) ----------------

    /** Un enlace acaba de nacer con [direccion]: el Buzón se presenta y entrega; el dueño sincroniza. */
    @kotlin.concurrent.Volatile
    var alEnlazar: ((direccion: String) -> Unit)? = null

    /** Un sobre que llega por un enlace: si devuelve true, se lo ha quedado (el Buzón guarda lo de su dueño). */
    @kotlin.concurrent.Volatile
    var alSobreDe: ((direccion: String, sobre: ByteArray) -> Boolean)? = null

    /** Un sobre del dueño que entrega su Buzón: entra como el de un paquete. */
    @kotlin.concurrent.Volatile
    var alSobreDeBuzon: ((ByteArray) -> Unit)? = null

    /** La sincronización entre el teléfono y su propio Buzón. */
    @kotlin.concurrent.Volatile
    var alTramaBuzon: ((direccion: String, carga: ByteArray) -> Unit)? = null

    /** Manda una trama por el enlace vivo con [direccion]; false si no lo hay. */
    fun enviarTrama(direccion: String, tipo: Byte, carga: ByteArray): Boolean {
        val vivo = enlaces[direccion] ?: return false
        return vivo.enlace.abierto && vivo.enlace.enviarTrama(tipo, carga)
    }

    /** Si el enlace vivo con [direccion] es el Buzón del contacto y no el contacto. */
    override fun esBuzon(address: String): Boolean = enlaces[address]?.let { it.enlace.abierto && it.esBuzon } == true

    @kotlin.concurrent.Volatile
    private var mediosActivos = false

    override var manejadorInvitaciones: ((ByteArray) -> ByteArray?)? = null

    /** Lo que la interfaz pinta: con quien esta encendido el modo y hasta cuando, y con quien hay enlace ahora. */
    data class Estado(
        val objetivos: List<ObjetivoUi> = emptyList(),
        val enlaces: Set<String> = emptySet(),
        /**
         * Encendido, pero **ningún** medio arrancó (el puerto ocupado, el
         * cortafuegos, sin Bluetooth). Antes solo iba al registro y el usuario
         * veía «buscando…» para siempre: la interfaz tiene que decirlo.
         */
        val sinMedio: Boolean = false,
        /** Por qué medio va cada enlace vivo (dirección → «red-local», «bluetooth-le»…): la pantalla lo dice. */
        val viaDe: Map<String, String> = emptyMap(),
        /** Los medios que este aparato tiene y los que arrancaron de verdad. */
        val medios: Set<String> = emptySet(),
        val mediosEnMarcha: Set<String> = emptySet(),
        /** Los medios a los que se limita el modo; null = todos (automático). */
        val soloMedios: Set<String>? = null,
        /** Las direcciones cuyo enlace es el Buzón del contacto y no el contacto (docs/diseno-buzon.md). */
        val buzones: Set<String> = emptySet(),
    )

    data class ObjetivoUi(val peerId: String?, val direccion: String, val hastaMs: Long, val invitacion: Boolean)

    private val _estado = MutableStateFlow(Estado())
    val estado: StateFlow<Estado> = _estado.asStateFlow()

    /** Se llama (desde hilos del transporte) cuando un enlace nace o muere o un objetivo caduca: la interfaz repinta. */
    @kotlin.concurrent.Volatile
    var alCambiar: (() -> Unit)? = null
        set(value) {
            field = value
            publicar()
        }

    private fun publicar() {
        val ahora = ahoraMs()
        _estado.value = Estado(
            objetivos = objetivos.values.filter { it.hastaMs > ahora }.map { ObjetivoUi(it.peerId, it.direccion, it.hastaMs, it.invitacion) },
            enlaces = enlaces.filterValues { it.enlace.abierto }.keys.toSet(),
            sinMedio = mediosActivos && mediosPermitidos().isNotEmpty() && mediosPermitidos().all { it.nombre in fallidos },
            viaDe = enlaces.filterValues { it.enlace.abierto }.mapValues { it.value.medio },
            medios = medios.map { it.nombre }.toSet(),
            mediosEnMarcha = if (mediosActivos) mediosPermitidos().map { it.nombre }.filter { it !in fallidos }.toSet() else emptySet(),
            soloMedios = soloMedios,
            buzones = enlaces.filterValues { it.enlace.abierto && it.esBuzon }.keys.toSet(),
        )
        alCambiar?.invoke()
    }

    // ---------------- Medios ----------------

    fun anadirMedio(medio: MedioCerca) {
        bloqueado(cerrojo) {
            medios.add(medio)
            if (mediosActivos && permitido(medio)) activarMedio(medio)
        }
        publicar()
    }

    /**
     * Limita el modo a unos medios («solo Wi-Fi», «solo Bluetooth»); null los
     * vuelve a usar todos. Lo que deja de estar permitido se apaga y sus
     * enlaces se cierran; lo que vuelve, se enciende.
     */
    fun usarSoloMedios(nombres: Set<String>?) {
        val cerrar = bloqueado(cerrojo) {
            soloMedios = nombres
            if (mediosActivos) {
                for (m in medios) {
                    if (permitido(m)) {
                        if (m.nombre !in encendidos) activarMedio(m)
                    } else if (m.nombre in encendidos) {
                        runCatching { m.desactivar() }
                        encendidos.remove(m.nombre)
                        fallidos.remove(m.nombre)
                    }
                }
            }
            enlaces.values.filter { it.medio !in (nombres ?: medios.map { m -> m.nombre }.toSet()) }
        }
        cerrar.forEach { it.enlace.cerrar() }
        publicar()
    }

    private fun permitido(m: MedioCerca): Boolean = soloMedios?.contains(m.nombre) ?: true

    private fun mediosPermitidos(): List<MedioCerca> = medios.filter(::permitido)

    /**
     * Qué medio es más rápido, para quedarse con su enlace si hay dos: la red
     * local (Wi-Fi, decenas de Mbit/s) antes que Bluetooth (una foto, un minuto).
     */
    private fun prioridad(medio: String): Int = when (medio) {
        "red-local" -> 2
        "bluetooth-le" -> 1
        else -> 0
    }

    private fun activarMedio(medio: MedioCerca) {
        runCatching {
            medio.activar(
                ::anunciosAhora,
                { sello, abrir -> alVer(sello, medio.nombre, abrir) },
                { canal -> alEntrante(canal, medio.nombre) },
            )
        }.onSuccess {
            encendidos.add(medio.nombre)
            fallidos.remove(medio.nombre)
        }.onFailure {
            fallidos.add(medio.nombre)
            Log.w(TAG, "No se pudo activar el medio ${medio.nombre}", it)
        }
    }

    /** Enciende los medios (se hace al primer objetivo; apagarlos es [parar]). */
    private fun asegurarMedios() {
        bloqueado(cerrojo) {
            if (mediosActivos) return@bloqueado
            mediosActivos = true
            fallidos.clear()
            mediosPermitidos().forEach(::activarMedio)
        }
        publicar()
    }

    /** Apaga los medios y cierra todos los enlaces; los objetivos se olvidan. */
    fun parar() {
        val vivos = bloqueado(cerrojo) {
            objetivos.clear()
            if (mediosActivos) {
                mediosActivos = false
                medios.filter { it.nombre in encendidos }.forEach { m -> runCatching { m.desactivar() } }
                encendidos.clear()
            }
            enlaces.values.toList()
        }
        vivos.forEach { it.enlace.cerrar() }
        publicar()
    }

    // ---------------- Objetivos ----------------

    /** Enciende «En persona» con un contacto hasta [hastaMs]. */
    fun activarContacto(
        peerId: String,
        direccion: String,
        claves: () -> Cerca.ClavesDelPar?,
        hastaMs: Long,
        inicia: Boolean? = null,
    ) {
        objetivos[direccion] = Objetivo(claves, direccion, peerId, hastaMs, invitacion = false, iniciarSiempre = false, inicia = inicia)
        asegurarMedios()
        publicar()
    }

    /** Con una clave fija: las pruebas y quien aún no tiene la renovada. */
    fun activarContacto(peerId: String, direccion: String, clave: ByteArray, hastaMs: Long) {
        val fijas = Cerca.ClavesDelPar.solo(clave)
        activarContacto(peerId, direccion, { fijas }, hastaMs)
    }

    fun desactivarContacto(direccion: String) {
        // En el cerrojo: un registrar() a medias ve o el objetivo y el enlace
        // que se cierra aquí, o ningún objetivo (y cierra el suyo).
        val vivo = bloqueado(cerrojo) {
            objetivos.remove(direccion)
            enlaces[direccion]
        }
        vivo?.enlace?.cerrar()
        apagarSiNoQuedaNada()
        publicar()
    }

    /** El que muestra el QR: anuncia el sello de la invitación y atiende a quien la escanee. */
    fun anunciarInvitacion(inviteId: String, hastaMs: Long) {
        val direccion = direccionDeInvitacion(inviteId)
        val claves = Cerca.ClavesDelPar.solo(Cerca.claveDeInvitacion(inviteId))
        objetivos[direccion] = Objetivo({ claves }, direccion, null, hastaMs, invitacion = true, iniciarSiempre = false)
        asegurarMedios()
    }

    /** El que escaneó el QR: busca el sello de la invitación y abre él hacia el onion que dice el QR. */
    fun buscarInvitacion(inviteId: String, onionInvitador: String, hastaMs: Long) {
        val claves = Cerca.ClavesDelPar.solo(Cerca.claveDeInvitacion(inviteId))
        objetivos[onionInvitador] = Objetivo({ claves }, onionInvitador, null, hastaMs, invitacion = true, iniciarSiempre = true)
        asegurarMedios()
    }

    fun quitarInvitacion(inviteId: String) {
        val direccion = direccionDeInvitacion(inviteId)
        val vivo = bloqueado(cerrojo) {
            objetivos.remove(direccion)
            enlaces[direccion]
        }
        vivo?.enlace?.cerrar()
        apagarSiNoQuedaNada()
    }

    /**
     * El que mostró el QR acaba de recibir el primer sobre por el enlace de la
     * invitación y ya sabe la dirección del contacto nuevo: el enlace pasa a
     * responder por esa dirección, para que el ACK y lo que siga salgan por
     * él y no por un Tor que puede no existir.
     */
    fun reasignarInvitacion(inviteId: String, direccionContacto: String): Boolean {
        val de = direccionDeInvitacion(inviteId)
        val vivo = bloqueado(cerrojo) {
            // H8 (2.22.2): solo el enlace que TRAJO el apreton. Con la clave del
            // enlace de invitacion (que sale del invite_id del QR) podia haber
            // otro enlace abierto en esa direccion —quien vio el QR y esta al
            // alcance—, y ese pasaba a ser la via preferente del contacto nuevo
            // (y, en un Buzon, la de su dueño).
            val candidato = enlaces[de] ?: return@bloqueado null
            if (!candidato.entregando) {
                Log.w(TAG, "El enlace de la invitación ${inviteId.take(8)} no trajo el apretón: no se reasigna")
                return@bloqueado null
            }
            val v = enlaces.remove(de) ?: return@bloqueado null
            enlaces[direccionContacto]?.enlace?.cerrar()
            // Sin arrancar otro bucle: el hilo del viejo sigue leyendo el mismo
            // enlace; solo cambia la clave por la que el enrutador lo encuentra.
            v.direccion = direccionContacto
            enlaces[direccionContacto] = v
            v
        } ?: return false
        objetivos.remove(de)
        Log.i(TAG, "Enlace de invitación ${inviteId.take(8)} ahora responde por ${direccionContacto.take(12)}")
        publicar()
        return vivo.enlace.abierto
    }

    fun objetivosActivos(): List<Objetivo> = objetivos.values.filter { it.hastaMs > ahoraMs() }
    fun enlacesVivos(): Set<String> = enlaces.keys.toSet()
    fun enlaceVivo(direccion: String): Boolean = enlaces[direccion]?.enlace?.abierto == true

    /**
     * Cada medio minuto desde el tick del servicio: caducan objetivos, se
     * cierran enlaces mudos y se late por los que llevan un rato en silencio.
     * Un enlace que no ha dicho nada en dos minutos se da por muerto aunque
     * el socket no lo sepa: es lo que pasa cuando el otro se aleja.
     */
    fun mantenimiento(ahora: Long = ahoraMs()) {
        var cambio = false
        for (o in objetivos.values.toList()) {
            if (o.hastaMs <= ahora) {
                objetivos.remove(o.direccion)
                enlaces[o.direccion]?.enlace?.cerrar()
                cambio = true
            }
        }
        for (v in enlaces.values.toList()) {
            // Cuenta la última trama entera y también el último trozo movido
            // de una trama a medias (fallo 85: las fotos por Bluetooth).
            val silencio = ahora - maxOf(v.ultimoTrafico, v.enlace.ultimaActividad)
            if (silencio > silencioMuertoMs) {
                Log.i(TAG, "Enlace con ${v.direccion.take(12)} mudo ${silencio / 1000} s: se cierra")
                v.enlace.cerrar()
            } else if (ahora - v.enlace.ultimoEnvio > silencioLatidoMs && !v.enlace.escribiendo) {
                // Se late cuando llevo un rato sin enviar yo, reciba o no: el
                // que manda una foto larga tiene que seguir oyendo al otro. Con
                // una trama saliendo no hace falta, y el latido esperaría
                // detrás de ella en el cerrojo de envío y bloquearía el tick.
                v.enlace.latido()
            }
        }
        apagarSiNoQuedaNada()
        if (cambio) publicar()
    }

    // ---------------- Transport ----------------

    override fun listen(onMessage: (ByteArray) -> Unit) {
        this.onMessage = onMessage
    }

    override fun send(address: String, data: ByteArray): Boolean =
        enlaces[address]?.enlace?.enviarSobre(data) == true

    /** Este transporte nunca es la dirección propia: el onion sigue siendo la dirección. */
    override fun myAddress(): String = ""

    override fun invitationFetch(onion: String, request: ByteArray): ByteArray? =
        enlaces[onion]?.pedir(request, PLAZO_PETICION_MS)

    // ---------------- Lo que los medios cuentan ----------------

    private fun anunciosAhora(): List<ByteArray> {
        val ahora = ahoraMs()
        return objetivos.values.filter { it.anuncia && it.hastaMs > ahora }
            .mapNotNull { o -> o.claves(ahora)?.let { Cerca.selloActual(it.anuncio, ahora) } }
    }

    /** El objetivo de un sello y la clave con la que se hizo: el apretón va con esa, en los dos lados. */
    private fun objetivoDelSello(sello: ByteArray): Pair<Objetivo, ByteArray>? {
        val ahora = ahoraMs()
        for (o in objetivos.values) {
            if (o.hastaMs <= ahora) continue
            val clave = o.claveDelSello(sello, ahora) ?: continue
            return o to clave
        }
        return null
    }

    private fun alVer(sello: ByteArray, medio: String, abrir: () -> CanalCerca?) {
        val (objetivo, clave) = objetivoDelSello(sello) ?: return
        if (!objetivo.debeIniciar(miPeerId)) return
        // Con enlace vivo no se abre otro, salvo que este medio sea más rápido (Wi-Fi tras Bluetooth).
        val vivo = enlaces[objetivo.direccion]
        if (vivo != null && vivo.enlace.abierto && prioridad(medio) <= prioridad(vivo.medio)) return
        if (!abriendo.add(objetivo.direccion)) return
        abridor.ejecutar {
            try {
                val ya = enlaces[objetivo.direccion]
                if (ya != null && ya.enlace.abierto && prioridad(medio) <= prioridad(ya.medio)) return@ejecutar
                val canal = runCatching { abrir() }.getOrNull() ?: return@ejecutar
                // Con la clave del sello que el otro anuncia: la tiene seguro.
                val enlace = EnlaceCerca(canal, clave, iniciador = true)
                if (enlace.apretar(Cerca.selloActual(clave, ahoraMs()))) registrar(objetivo, enlace, medio)
            } finally {
                abriendo.remove(objetivo.direccion)
            }
        }
    }

    private fun alEntrante(canal: CanalCerca, medio: String) {
        atendedor.ejecutar {
            val saludo = EnlaceCerca.leerSaludo(canal) ?: return@ejecutar
            val encontrado = objetivoDelSello(saludo.sello)
            if (encontrado == null) {
                // Un desconocido, o un sello de otro periodo: se cierra sin decir nada.
                runCatching { canal.cerrar() }
                return@ejecutar
            }
            val (objetivo, clave) = encontrado
            val enlace = EnlaceCerca(canal, clave, iniciador = false)
            if (enlace.responder(saludo)) registrar(objetivo, enlace, medio)
        }
    }

    private fun registrar(objetivo: Objetivo, enlace: EnlaceCerca, medio: String) {
        val vivo = bloqueado(cerrojo) {
            // Un enlace que estaba negociando cuando se apagó «En persona»
            // (parar), ese contacto (desactivarContacto) o esa invitación
            // (quitarInvitacion) termina de abrirse DESPUÉS: si su objetivo ya
            // no está, se cierra en vez de quedar vivo. Visto el 29-10 en
            // BuzonJvmTest: el teléfono «fuera de casa» recogía por un enlace
            // que la persona acababa de apagar. Dentro del cerrojo, como los
            // tres que quitan objetivos.
            if (objetivos[objetivo.direccion] == null) {
                enlace.cerrar()
                return@bloqueado null
            }
            val existente = enlaces[objetivo.direccion]
            if (existente != null && existente.enlace.abierto) {
                if (objetivo.invitacion && !existente.objetivo.invitacion) {
                    // Ya hay enlace de contacto: el de invitación sobra.
                    enlace.cerrar()
                    return@bloqueado null
                }
                if (prioridad(medio) < prioridad(existente.medio)) {
                    // Ya vamos por Wi-Fi: un enlace por Bluetooth no lo sustituye.
                    enlace.cerrar()
                    return@bloqueado null
                }
                existente.enlace.cerrar()
            }
            EnlaceVivo(objetivo.direccion, enlace, objetivo, ++numeroEnlace, medio).also { enlaces[objetivo.direccion] = it }
        } ?: return
        Log.i(TAG, "Enlace en persona con ${objetivo.direccion.take(12)} por $medio (${enlace.descripcion})")
        vivo.arrancar()
        publicar()
        runCatching { alEnlazar?.invoke(objetivo.direccion) }.onFailure { Log.w(TAG, "Fallo al avisar de un enlace nuevo", it) }
    }

    private fun caido(vivo: EnlaceVivo) {
        val quitado = bloqueado(cerrojo) {
            if (enlaces[vivo.direccion] === vivo) {
                enlaces.remove(vivo.direccion)
                true
            } else {
                false
            }
        }
        if (quitado) {
            Log.i(TAG, "Enlace en persona con ${vivo.direccion.take(12)} caído")
            publicar()
        }
    }

    private fun apagarSiNoQuedaNada() = bloqueado(cerrojo) {
        if (mediosActivos && objetivos.isEmpty()) {
            mediosActivos = false
            medios.filter { it.nombre in encendidos }.forEach { m -> runCatching { m.desactivar() } }
            encendidos.clear()
        }
    }

    companion object {
        private const val TAG = "TransporteCerca"
        const val PLAZO_PETICION_MS = 20_000L
        const val SILENCIO_LATIDO_MS = 30_000L
        const val SILENCIO_MUERTO_MS = 120_000L

        fun direccionDeInvitacion(inviteId: String): String = "invitacion:$inviteId"

        /** Cuánto se guardan las claves de un objetivo antes de volver a pedirlas. */
        const val CACHE_CLAVES_MS = 2_000L
    }
}
