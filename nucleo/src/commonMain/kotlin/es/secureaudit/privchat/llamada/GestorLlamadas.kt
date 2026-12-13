package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.llamada.CifradoLlamada
import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import es.secureaudit.p2pmsg.transport.TransporteLlamadas
import es.secureaudit.privchat.chat.MotorSubtitulos
import es.secureaudit.privchat.chat.SubtitulosVer

/**
 * Lo que la plataforma pone para una llamada: micrófono y altavoz.
 *
 * - [empezar]: desde ya, cada 20 ms, una trama **Opus 12 kbit/s CBR, 16 kHz,
 *   mono** (≤ [GestorLlamadas.MAX_TRAMA] bytes) a `alTrama`, **también con el
 *   micro silenciado** (silencio codificado: la tasa no puede seguir al habla,
 *   §15.1); y cada 20 ms pide `sacarTrama` y la reproduce (null = ocultar la
 *   pérdida con el propio Opus). Con cancelación de eco donde el sistema la da.
 * - [distorsion]: la `DistorsionVoz` de siempre entre el micro y el códec
 *   (§15.6), con factores al azar fijos para toda la llamada.
 * - [altavozAlEmpezarVideo]: si una videollamada debe empezar en altavoz. En un
 *   teléfono, sí salvo que haya auriculares; en el PC no hay nada que elegir.
 */
interface MediosLlamada {
    fun empezar(distorsion: Boolean, alTrama: (ByteArray) -> Unit, sacarTrama: () -> ByteArray?)
    fun silenciar(si: Boolean)
    fun distorsion(si: Boolean)
    fun altavoz(si: Boolean) {}
    fun altavozAlEmpezarVideo(): Boolean = false
    fun parar()

    /**
     * Una **sala** (docs/diseno-llamadas-grupo-y-directos.md §5.5): el micro,
     * igual que en [empezar]; el altavoz, en vez de descodificar una voz, pide
     * cada 20 ms a `sacarPcm` las 320 muestras (16 kHz, mono) ya mezcladas.
     * False si esta plataforma no lo hace.
     */
    fun empezarMezcla(distorsion: Boolean, alTrama: (ByteArray) -> Unit, sacarPcm: () -> ShortArray): Boolean = false

    /** Un descodificador Opus para una voz de la sala (cada voz, el suyo), o null si aquí no hay. */
    fun descodificador(): DescodificadorVoz? = null

    /**
     * Una sala **solo para escuchar** (un oyente, §5.1 del mismo diseño): el
     * altavoz como en [empezarMezcla], y **el micrófono no se abre**. False
     * si esta plataforma no lo hace. Las llamadas 1:1 no lo usan.
     */
    fun empezarEscucha(sacarPcm: () -> ShortArray): Boolean = false

    /**
     * Si en este aparato se puede abrir un micrófono ahora (lo hay, y con
     * permiso). Solo lo pregunta la sala, para entrar a escuchar en vez de
     * ocupar sitio de hablante mandando silencio (§13.3). Las llamadas 1:1
     * no lo usan: sin micro siguen mandando silencio, como siempre.
     */
    fun hayMicrofono(): Boolean = true
}

/**
 * Cámara y pantalla de una videollamada (docs/diseno-videollamadas.md §15.7).
 *
 * - [empezarCamara]: fotogramas **H.264 Baseline** (Annex-B; el clave con
 *   SPS y PPS delante, para que el otro pueda empezar por cualquiera), 320×240,
 *   15 fps, tasa constante ~140 kbit/s, un clave cada 2 s, a `alFotograma`
 *   con el giro de la imagen en grados.
 * - [pedirClave]: el siguiente fotograma, clave (el otro perdió algo).
 * - [pintar]: un fotograma del otro, a descodificar y pintar.
 * - [necesitaClaveLeida]: si desde la última vez le llegó algo que no puede
 *   descodificar sin un clave (su descodificador se rehízo, p. ej. al girar el
 *   teléfono); lo lee y lo borra. Por defecto, nunca.
 */
interface MediosVideo {
    fun empezarCamara(alFotograma: (datos: ByteArray, clave: Boolean, giro: Int) -> Unit)
    fun pedirClave()
    fun pararCamara()
    fun pintar(f: EncuadreVideo.Fotograma)
    fun parar()
    fun necesitaClaveLeida(): Boolean = false
}

/** Lo que el gestor necesita del motor de mensajes (en producción, [ChatEngine]). */
interface SenalizacionLlamadas {
    /** El otro ha dicho que acepta llamadas mías. */
    fun aceptaLlamadas(peerId: String): Boolean
    fun enviar(peerId: String, mensaje: LlamadaPayload.Mensaje)
    fun anotar(peerId: String, saliente: Boolean, resultado: String, segundos: Long, conVideo: Boolean)
}

/**
 * Cómo están las llamadas en un chat (docs/diseno-videollamadas.md,
 * «Disponibilidad por chat»). Hacen falta los dos para llamar.
 */
enum class DisponibilidadLlamada {
    /** Apagadas en Ajustes, en este aparato. */
    APAGADAS,

    /** Ninguno las ha activado (o he cerrado su invitación). */
    SIN_ACTIVAR,

    /** Él las ha activado y yo no: se le ofrece activarlas también. */
    INVITA,

    /** Las he activado yo y él todavía no. */
    ESPERANDO,

    /** Las tenemos activadas los dos. */
    LISTA,
}

/** El estado que pinta la interfaz. */
sealed class EstadoLlamada {
    object Libre : EstadoLlamada()

    /** Marcando: publicando el onion, esperando el timbre, sonando en el otro. */
    data class Saliente(val peerId: String, val sonando: Boolean, val conVideo: Boolean) : EstadoLlamada()

    /** Suena aquí. */
    data class Entrante(val peerId: String, val conVideo: Boolean) : EstadoLlamada()

    /** Contestada: abriendo caminos hasta que pasa la primera voz. */
    data class Conectando(val peerId: String, val conVideo: Boolean) : EstadoLlamada()

    data class EnCurso(
        val peerId: String,
        val desdeMs: Long,
        val conVideo: Boolean,
        val silenciado: Boolean,
        val distorsion: Boolean,
        /** Retardo de reproducción actual y voz tardía, para la línea de calidad (R4). */
        val bufferMs: Int,
        val ocultadasPorMil: Int,
        val caminos: Int,
        /** Vídeo (§15.7): mi cámara encendida y la del otro. */
        val camara: Boolean = false,
        val camaraRemota: Boolean = false,
        /** Sale por el altavoz y no por el auricular (solo en los teléfonos). */
        val altavoz: Boolean = false,
        /** Subtítulos de lo que dice el otro (F5 de la traducción): cómo están y la línea que toca ahora. */
        val subtitulos: SubtitulosVer = SubtitulosVer.APAGADOS,
        val subtitulo: String = "",
    ) : EstadoLlamada()

    data class Terminada(val peerId: String, val resultado: String) : EstadoLlamada()
}

/**
 * Las llamadas de voz 1:1 (docs/diseno-videollamadas.md §15). Una a la vez.
 *
 * Señalización por sobres del ratchet ([SenalizacionLlamadas], §15.2), clave
 * por llamada ([CifradoLlamada], §15.3), onion aparte por llamada y doble
 * camino ([TransporteLlamadas], §15.4), voz agrupada en mensajes de tamaño y
 * cadencia fijos (§15.4) y búfer adaptativo ([BuferVoz]).
 *
 * Hilos: uno lee el transporte, otro marca la cadencia de envío y los plazos.
 * Todo lo que toca el estado va bajo [cerrojo].
 */
class GestorLlamadas(
    private val senal: SenalizacionLlamadas,
    private val transporte: TransporteLlamadas,
    private val medios: () -> MediosLlamada,
    /** Distorsión de voz del contacto (el interruptor de siempre, §15.6). */
    private val distorsionDe: (peerId: String) -> Boolean = { false },
    /** Caminos que abre quien contesta: 2 si la F0 lo justifica (§15.8). */
    private val caminos: Int = 2,
    /** Tengo las llamadas activadas con este contacto. Si no, su oferta se rechaza sin sonar. */
    private val aceptoLlamadas: (peerId: String) -> Boolean = { true },
    /** Cámara y pantalla de esta plataforma, o null si aquí no hay vídeo (§15.7). */
    private val mediosVideo: () -> MediosVideo? = { null },
    /**
     * Si esta plataforma hace vídeo. Sin él, una llamada con vídeo se contesta
     * solo con voz (y el otro lo sabe por la respuesta), en vez de aceptar un
     * vídeo que aquí no se puede pintar.
     */
    private val videoDisponible: () -> Boolean = { false },
    private val reloj: () -> Long = { ahoraMs() },
    /**
     * El turno que se comparte con [GestorSala] (docs/diseno-llamadas-grupo-y-directos.md
     * §6.6): con una sala en marcha, llamar no llama y una oferta que llega
     * recibe `OCUPADO`, como si hubiera otra llamada.
     */
    private val turno: TurnoDeVoz = TurnoDeVoz(),
    /** Con qué se transcribe y se traduce lo que se oye, o null si aquí no hay subtítulos en llamadas (F5 de la traducción). */
    private val motorSubtitulos: () -> MotorSubtitulos? = { null },
) {
    companion object {
        private const val TAG = "PrivChatLlamada"

        const val HOLA: Byte = 1
        const val AUDIO: Byte = 2
        const val VIDEO: Byte = 3
        const val PING: Byte = 4
        const val PONG: Byte = 5
        const val ADIOS: Byte = 6
        /** El otro perdió vídeo: que mi codificador saque un clave. */
        const val PIDE_CLAVE: Byte = 7

        /** Tramas de 20 ms por mensaje: 240 ms, un mensaje = una celda de Tor (§15.4). */
        const val TRAMAS_POR_MENSAJE = 12
        const val MAX_TRAMA = 32

        /** secuencia(4) | n(1) | n × (largo(1) | trama), rellenado siempre a este tamaño. */
        const val TAM_AUDIO = 4 + 1 + TRAMAS_POR_MENSAJE * (1 + MAX_TRAMA)

        const val PLAZO_TIMBRE_MS = 45_000L
        const val PLAZO_RESPUESTA_MS = 60_000L
        const val PLAZO_CONECTAR_MS = 60_000L
        const val PLAZO_SIN_AUDIO_MS = 30_000L
        /** El vídeo empieza a salir este rato después que la voz (§15.7). */
        const val RETRASO_VIDEO_MS = 4_000L
    }

    private val cerrojo = Cerrojo()

    /** Lo que la interfaz escucha. Se llama fuera del cerrojo. */
    @kotlin.concurrent.Volatile
    var alCambiar: ((EstadoLlamada) -> Unit)? = null

    @kotlin.concurrent.Volatile
    var estado: EstadoLlamada = EstadoLlamada.Libre
        private set

    /**
     * Lo que la plataforma hace fuera de la pantalla al cambiar el estado: el
     * servicio con micrófono de Android, el aviso de llamada entrante. Aparte
     * de [alCambiar], que es de la interfaz y cambia con ella.
     */
    @kotlin.concurrent.Volatile
    var alCambiarSistema: ((EstadoLlamada) -> Unit)? = null

    /** La llamada en marcha: todo su material, que se borra al colgar. */
    private class Vigente(
        val peerId: String,
        val id: ByteArray,
        val saliente: Boolean,
        val conVideo: Boolean,
        val inicioMs: Long,
    ) {
        var secreto: ByteArray? = null
        var efimera: CryptoPrimitives.X25519KeyPair? = null
        var ea: ByteArray? = null
        var onion: String? = null
        var transporte: Long = 0
        var canal: CifradoLlamada.Canal? = null
        var claves: CifradoLlamada.Claves? = null
        var timbre = false
        var enCursoDesde = 0L
        var ultimaVozMs = 0L
        var silenciado = false
        var distorsion = false
        var altavoz = false
        /** Vídeo (§15.7): si esta llamada lo lleva (los dos lo quisieron). */
        var video = conVideo
        var camara = conVideo
        var camaraRemota = conVideo
        var mediosVideo: MediosVideo? = null
        val emisorVideo = EncuadreVideo.Emisor()
        val receptorVideo = EncuadreVideo.Receptor()
        var ultimoPideClave = 0L
        val confirmados = HashSet<Int>()
        /** Caminos abiertos por quien contesta antes de tener la clave (§15.8). */
        val abiertos = HashSet<Int>()
        var medios: MediosLlamada? = null
        /** Lo lee el hilo del altavoz sin cerrojo. */
        @kotlin.concurrent.Volatile
        var sub: SubtitulosLlamada? = null
        var subEstado = SubtitulosVer.APAGADOS
        val salida = ArrayList<ByteArray>()
        var secuencia = 0L
        val bufer = BuferVoz(TRAMAS_POR_MENSAJE * BuferVoz.TRAMA_MS)
        var terminada = false
    }

    private var v: Vigente? = null
    private var hiloLector: HiloUnico? = null
    private var hiloReloj: HiloUnico? = null

    private fun publicar(e: EstadoLlamada) {
        estado = e
        runCatching { alCambiar?.invoke(e) }.onFailure { Log.w(TAG, "Interfaz de llamada caída", it) }
        runCatching { alCambiarSistema?.invoke(e) }.onFailure { Log.w(TAG, "Aviso del sistema de la llamada caído", it) }
    }

    // ---------------- Lo que pide la interfaz ----------------

    /** Llama a [peerId]. False si no se puede (no acepta llamadas, ya hay una, Tor parado). */
    fun llamar(peerId: String, conVideo: Boolean = false): Boolean {
        // Hacen falta los dos: quien las tiene desactivadas tampoco llama.
        if (!aceptoLlamadas(peerId) || !senal.aceptaLlamadas(peerId)) return false
        val ll = bloqueado(cerrojo) {
            if (v != null || !turno.tomar(this)) return false
            Vigente(peerId, CryptoPrimitives.randomBytes(16), saliente = true, conVideo = conVideo && videoDisponible(), inicioMs = reloj()).also { v = it }
        }
        publicar(EstadoLlamada.Saliente(peerId, sonando = false, conVideo = conVideo))
        arrancarHilos(ll)
        hiloReloj?.ejecutar {
            val semilla = CryptoPrimitives.randomBytes(32)
            val pub = transporte.llamadaPublicar(semilla)
            semilla.fill(0)
            if (pub == null) {
                terminar(ll, "fallida", avisar = false)
                return@ejecutar
            }
            val ef = CryptoPrimitives.generateX25519()
            val secreto = CryptoPrimitives.randomBytes(32)
            bloqueado(cerrojo) {
                ll.transporte = pub.first
                ll.onion = pub.second
                ll.efimera = ef
                ll.ea = ef.publicKey
                ll.secreto = secreto
            }
            hiloLector?.ejecutar { bucleLector(ll) }
            runCatching { senal.enviar(peerId, LlamadaPayload.Oferta(ll.id, conVideo, secreto, ef.publicKey, pub.second)) }
                .onFailure {
                    Log.w(TAG, "No se pudo mandar la oferta", it)
                    terminar(ll, "fallida", avisar = false)
                }
        }
        return true
    }

    /** Contesta la llamada que está sonando; [conVideo] false contesta solo con voz. */
    fun contestar(conVideo: Boolean = true) {
        val ll = bloqueado(cerrojo) { v?.takeIf { !it.saliente && it.canal == null && !it.terminada } } ?: return
        bloqueado(cerrojo) {
            ll.video = ll.conVideo && conVideo && videoDisponible()
            ll.camara = ll.video
            ll.camaraRemota = ll.video
        }
        hiloReloj?.ejecutar {
            val ef = CryptoPrimitives.generateX25519()
            val claves = runCatching {
                CifradoLlamada.derivar(
                    ll.secreto!!, CryptoPrimitives.x25519Agree(ef.jcaPrivate, ll.ea!!), ll.id, ll.onion!!,
                    ll.ea!!, ef.publicKey, soyQuienLlama = false,
                )
            }.getOrNull()
            if (claves == null) {
                terminar(ll, "fallida", avisar = true)
                return@ejecutar
            }
            bloqueado(cerrojo) {
                ll.claves = claves
                ll.canal = CifradoLlamada.Canal(claves)
                ll.secreto?.fill(0)
                ll.secreto = null
            }
            runCatching { senal.enviar(ll.peerId, LlamadaPayload.Respuesta(ll.id, ll.video, ef.publicKey)) }
            publicar(EstadoLlamada.Conectando(ll.peerId, ll.conVideo))
            // Los caminos se empezaron a abrir al llegar la oferta (§15.8): a
            // los que ya están abiertos se les saluda ahora, con la clave.
            val (t, abiertos) = bloqueado(cerrojo) { ll.transporte to ll.abiertos.toList() }
            if (t == 0L) {
                preconectar(ll)
            } else {
                for (c in abiertos) saludar(ll, t, c)
            }
        }
    }

    fun rechazar() {
        val ll = bloqueado(cerrojo) { v?.takeIf { !it.saliente && it.enCursoDesde == 0L } } ?: return
        runCatching { senal.enviar(ll.peerId, LlamadaPayload.Rechazo(ll.id)) }
        terminar(ll, "rechazada", avisar = false)
    }

    fun colgar() {
        val ll = bloqueado(cerrojo) { v } ?: return
        val resultado = when {
            ll.enCursoDesde > 0 -> "hecha"
            ll.saliente -> "cancelada"
            else -> "rechazada"
        }
        terminar(ll, resultado, avisar = true, motivo = if (ll.enCursoDesde > 0) LlamadaPayload.MOTIVO_NORMAL else LlamadaPayload.MOTIVO_CANCELADA)
    }

    fun silenciar(si: Boolean) {
        val m = bloqueado(cerrojo) { v?.also { it.silenciado = si }?.medios } ?: return
        m.silenciar(si)
    }

    /** Auricular o altavoz (en el PC no hace nada). */
    fun altavoz(si: Boolean) {
        val (ll, m) = bloqueado(cerrojo) {
            val ll = v ?: return
            val m = ll.medios ?: return
            ll.altavoz = si
            ll to m
        }
        m.altavoz(si)
        publicarEnCurso(ll)
    }

    fun distorsion(si: Boolean) {
        val (ll, m) = bloqueado(cerrojo) {
            val ll = v ?: return
            val m = ll.medios ?: return
            ll.distorsion = si
            ll to m
        }
        m.distorsion(si)
        // Que el botón cambie al momento (01-12: en la videollamada se pone y se quita en plena llamada), como el altavoz.
        publicarEnCurso(ll)
    }

    /** Si aquí se pueden poner subtítulos en una llamada (hay motor en esta plataforma). */
    val subtitulosDisponibles: Boolean get() = runCatching { motorSubtitulos() }.getOrNull() != null

    /**
     * Pone o quita los subtítulos de lo que dice el otro en la llamada en
     * curso (docs/diseno-traduccion-chats.md §10, F5). Se hacen aquí, con la
     * voz que ya suena: no se manda ni se guarda nada. Devuelve cómo quedan.
     */
    fun subtitulos(si: Boolean): SubtitulosVer {
        val ll = bloqueado(cerrojo) { v?.takeIf { !it.terminada && it.enCursoDesde != 0L } } ?: return SubtitulosVer.NO_DISPONIBLE
        val viejo: SubtitulosLlamada?
        val queda: SubtitulosVer
        if (!si) {
            viejo = bloqueado(cerrojo) { ll.sub.also { ll.sub = null; ll.subEstado = SubtitulosVer.APAGADOS } }
            queda = SubtitulosVer.APAGADOS
        } else {
            val motor = runCatching { motorSubtitulos() }.getOrNull()
            val deco = if (motor == null) null else bloqueado(cerrojo) { ll.medios }?.let { runCatching { it.descodificador() }.getOrNull() }
            queda = when {
                motor == null || deco == null -> SubtitulosVer.NO_DISPONIBLE
                !motor.listo() -> SubtitulosVer.FALTA_PAQUETE
                else -> SubtitulosVer.ACTIVOS
            }
            val nuevo = if (queda == SubtitulosVer.ACTIVOS) SubtitulosLlamada(motor!!, deco!!, reloj, { alCambiarSubtitulos(ll) }) else null
            if (nuevo == null) runCatching { deco?.cerrar() }
            viejo = bloqueado(cerrojo) {
                if (ll.terminada) { nuevo } else ll.sub.also { ll.sub = nuevo; ll.subEstado = queda }
            }
        }
        runCatching { viejo?.cerrar() }
        publicarEnCurso(ll)
        return queda
    }

    /** Hay línea nueva, o el aparato no llega y se apagan solos. En el hilo de los subtítulos. */
    private fun alCambiarSubtitulos(ll: Vigente) {
        val viejo = bloqueado(cerrojo) {
            val s = ll.sub
            if (s != null && s.atrasado) {
                ll.sub = null
                ll.subEstado = SubtitulosVer.ATRASADO
                s
            } else null
        }
        // Cerrarlo desde su propio hilo no puede esperar a ese hilo.
        if (viejo != null) HiloUnico("privchat-llamada-subtitulos-fin").also { h -> h.ejecutar { runCatching { viejo.cerrar() } }; h.apagar() }
        publicarEnCurso(ll)
    }

    /** Para las medidas: lo que costó el último trozo, los saltados y el retraso de la última línea. Null sin subtítulos. */
    class MedidaSubtitulos(val ultimoTrozoMs: Long, val saltados: Int, val retrasoLineaMs: Long, val trozos: Int, val vacios: Int)

    fun medidaSubtitulos(): MedidaSubtitulos? = bloqueado(cerrojo) { v?.sub }?.let {
        MedidaSubtitulos(it.ultimoMs, it.saltados, it.linea(reloj())?.retrasoMs ?: 0, it.trozos, it.vacios)
    }

    // ---------------- Lo que llega por el ratchet ----------------

    /** Engánchese a `ChatEngine.alLlamada`. No bloquea: lo pesado va a otro hilo. */
    fun alRecibir(peerId: String, m: LlamadaPayload.Mensaje) {
        when (m) {
            is LlamadaPayload.Oferta -> {
                // Sin activarlas no suena nada: el otro tenía un dato viejo. El
                // aviso le dice «no disponible» y le corrige el dato; el rechazo
                // es para la 2.27.x, que no conoce el aviso y se quedaría
                // esperando (a quien ya ha leído el aviso no le hace nada).
                if (!aceptoLlamadas(peerId)) {
                    runCatching { senal.enviar(peerId, LlamadaPayload.Aviso(m.id, false, reloj())) }
                    runCatching { senal.enviar(peerId, LlamadaPayload.Rechazo(m.id)) }
                    return
                }
                val ocupado = bloqueado(cerrojo) {
                    if (v != null || !turno.tomar(this)) {
                        true
                    } else {
                        v = Vigente(peerId, m.id, saliente = false, conVideo = m.conVideo, inicioMs = reloj()).also {
                            it.secreto = m.secreto.copyOf()
                            it.ea = m.ea.copyOf()
                            it.onion = m.onion
                        }
                        false
                    }
                }
                if (ocupado) {
                    runCatching { senal.enviar(peerId, LlamadaPayload.Ocupado(m.id)) }
                    senal.anotar(peerId, false, "perdida", 0, m.conVideo)
                    return
                }
                val ll = bloqueado(cerrojo) { v }!!
                arrancarHilos(ll)
                runCatching { senal.enviar(peerId, LlamadaPayload.Timbre(m.id)) }
                publicar(EstadoLlamada.Entrante(peerId, m.conVideo))
                // Publicar un onion nuevo tarda 15–30 s (F0, §15.8): los
                // caminos empiezan a abrirse ya, mientras suena.
                hiloReloj?.ejecutar { preconectar(ll) }
            }
            is LlamadaPayload.Timbre -> {
                val ll = vigenteDe(peerId, m.id)?.takeIf { it.saliente } ?: return
                bloqueado(cerrojo) { ll.timbre = true }
                publicar(EstadoLlamada.Saliente(peerId, sonando = true, conVideo = ll.conVideo))
            }
            is LlamadaPayload.Respuesta -> {
                val ll = vigenteDe(peerId, m.id)?.takeIf { it.saliente && it.canal == null } ?: return
                hiloReloj?.ejecutar {
                    val claves = runCatching {
                        val ef = ll.efimera!!
                        CifradoLlamada.derivar(
                            ll.secreto!!, CryptoPrimitives.x25519Agree(ef.jcaPrivate, m.eb), ll.id, ll.onion!!,
                            ef.publicKey, m.eb, soyQuienLlama = true,
                        )
                    }.getOrNull()
                    if (claves == null) {
                        terminar(ll, "fallida", avisar = true)
                        return@ejecutar
                    }
                    bloqueado(cerrojo) {
                        ll.claves = claves
                        ll.canal = CifradoLlamada.Canal(claves)
                        ll.secreto?.fill(0)
                        ll.secreto = null
                        ll.efimera = null
                        ll.video = ll.conVideo && m.conVideo
                        ll.camara = ll.video
                        ll.camaraRemota = ll.video
                    }
                    publicar(EstadoLlamada.Conectando(peerId, ll.conVideo))
                }
            }
            is LlamadaPayload.Aviso -> {
                // El dato lo guarda el motor. Aquí solo importa si contesta a mi oferta.
                if (!m.activa) vigenteDe(peerId, m.id)?.takeIf { it.saliente && it.canal == null }?.let { terminar(it, "no_disponible", avisar = false) }
            }
            is LlamadaPayload.Rechazo -> vigenteDe(peerId, m.id)?.let { terminar(it, "rechazada", avisar = false) }
            is LlamadaPayload.Ocupado -> vigenteDe(peerId, m.id)?.let { terminar(it, "ocupado", avisar = false) }
            is LlamadaPayload.Colgar -> vigenteDe(peerId, m.id)?.let {
                val r = when {
                    it.enCursoDesde > 0 -> "hecha"
                    it.saliente -> "sin_respuesta"
                    else -> "perdida"
                }
                terminar(it, r, avisar = false)
            }
            is LlamadaPayload.Camara -> vigenteDe(peerId, m.id)?.let {
                bloqueado(cerrojo) { it.camaraRemota = m.encendida }
                publicarEnCurso(it)
            }
        }
    }

    private fun vigenteDe(peerId: String, id: ByteArray): Vigente? =
        bloqueado(cerrojo) { v?.takeIf { it.peerId == peerId && it.id.contentEquals(id) && !it.terminada } }

    // ---------------- Hilos ----------------

    /**
     * Tres hilos por llamada: el lector del transporte, el de las tareas
     * lentas (publicar el onion, derivar, conectar) y el de la cadencia y los
     * plazos, que va aparte para que nada lento lo retrase. Los tres acaban
     * solos cuando la llamada termina.
     */
    private fun arrancarHilos(ll: Vigente) {
        val cadencia = HiloUnico("privchat-llamada-cadencia")
        bloqueado(cerrojo) {
            hiloLector = HiloUnico("privchat-llamada-lector")
            hiloReloj = HiloUnico("privchat-llamada-tareas")
        }
        cadencia.ejecutar { bucleCadencia(ll) }
        cadencia.apagar()
    }

    /** Cada 240 ms un mensaje de voz de tamaño fijo; y los plazos. */
    private fun bucleCadencia(ll: Vigente) {
        val periodo = (TRAMAS_POR_MENSAJE * BuferVoz.TRAMA_MS).toLong()
        var proximo = reloj()
        var ultimaCalidad = 0L
        while (!ll.terminada) {
            proximo += periodo
            val espera = proximo - reloj()
            if (espera > 0) Pestillo(1).esperar(espera) else proximo = reloj()
            if (ll.terminada) break
            val ahora = reloj()
            val (canal, t, enCurso) = bloqueado(cerrojo) { Triple(ll.canal, ll.transporte, ll.enCursoDesde > 0) }
            // Plazos de la señalización (§15.2).
            if (!enCurso) {
                val transcurrido = ahora - ll.inicioMs
                when {
                    ll.saliente && !ll.timbre && transcurrido > PLAZO_TIMBRE_MS -> { terminar(ll, "sin_respuesta", avisar = true, motivo = LlamadaPayload.MOTIVO_SIN_RESPUESTA); break }
                    ll.saliente && canal == null && transcurrido > PLAZO_RESPUESTA_MS -> { terminar(ll, "sin_respuesta", avisar = true, motivo = LlamadaPayload.MOTIVO_SIN_RESPUESTA); break }
                    !ll.saliente && canal == null && transcurrido > PLAZO_RESPUESTA_MS -> { terminar(ll, "perdida", avisar = false); break }
                    canal != null && transcurrido > PLAZO_RESPUESTA_MS + PLAZO_CONECTAR_MS -> { terminar(ll, "fallida", avisar = true, motivo = LlamadaPayload.MOTIVO_ERROR); break }
                }
                // El saludo de quien contesta puede llegar por Tor ANTES que su
                // respuesta por el ratchet, y quien llama, sin clave aún, lo
                // tira. Se repite cada segundo hasta que pase algo (lo cazó
                // GestorLlamadasJvmTest).
                if (!ll.saliente && canal != null && t != 0L && ahora - ultimaCalidad >= 1000) {
                    ultimaCalidad = ahora
                    for (c in bloqueado(cerrojo) { ll.abiertos.toList() }) saludar(ll, t, c)
                }
                continue
            }
            if (ahora - ll.ultimaVozMs > PLAZO_SIN_AUDIO_MS) {
                terminar(ll, "hecha", avisar = true, motivo = LlamadaPayload.MOTIVO_SIN_AUDIO)
                break
            }
            if (canal == null || t == 0L) continue
            // El mensaje de voz: lo que haya juntado el micro (normalmente 12
            // tramas), y relleno hasta el tamaño fijo pase lo que pase.
            val lote = bloqueado(cerrojo) {
                val l = ll.salida.take(TRAMAS_POR_MENSAJE)
                // Si el micro se adelantó (no debería), lo viejo se tira.
                ll.salida.clear()
                val s = ll.secuencia
                ll.secuencia += TRAMAS_POR_MENSAJE
                s to l
            }
            transporte.llamadaEnviar(t, TransporteLlamadas.TODOS, canal.cifrar(AUDIO, codificarAudio(lote.first, lote.second)))
            if (ahora - ultimaCalidad > 1000) {
                ultimaCalidad = ahora
                publicarEnCurso(ll)
            }
        }
    }

    /** Quien recibe: empieza a abrir los caminos al onion de la llamada (sin clave aún). */
    private fun preconectar(ll: Vigente) {
        val onion = bloqueado(cerrojo) { ll.onion?.takeIf { ll.transporte == 0L && !ll.terminada } } ?: return
        val t = transporte.llamadaConectar(onion, caminos)
        if (t == null) {
            terminar(ll, "fallida", avisar = true, motivo = LlamadaPayload.MOTIVO_ERROR)
            return
        }
        val sigue = bloqueado(cerrojo) {
            if (ll.terminada) false else { ll.transporte = t; true }
        }
        if (!sigue) {
            transporte.llamadaCerrar(t)
            return
        }
        hiloLector?.ejecutar { bucleLector(ll) }
    }

    /** Quien contesta saluda por un camino con la clave de la llamada y lo da por bueno. */
    private fun saludar(ll: Vigente, t: Long, camino: Int) {
        val canal = bloqueado(cerrojo) { ll.canal } ?: return
        transporte.llamadaEnviar(t, camino, canal.cifrar(HOLA, ByteArray(0)))
        transporte.llamadaConfirmar(t, camino)
        bloqueado(cerrojo) { ll.confirmados.add(camino) }
    }

    /** Lee los eventos del transporte hasta que la llamada termine. */
    private fun bucleLector(ll: Vigente) {
        while (!ll.terminada) {
            val t = bloqueado(cerrojo) { ll.transporte }
            if (t == 0L) {
                Pestillo(1).esperar(100)
                continue
            }
            val ev = transporte.llamadaRecibir(t, 1000) ?: continue
            if (ev.size < 2) continue
            val camino = ev[1].toInt() and 0xff
            when (ev[0]) {
                TransporteLlamadas.EVENTO_CAMINO_NUEVO -> {
                    // Quien contesta abre los caminos: saluda por cada uno (con
                    // la clave de la llamada) y lo da por bueno; quien llama
                    // espera a que algo autentique por él.
                    if (!ll.saliente) {
                        val hayClave = bloqueado(cerrojo) {
                            ll.abiertos.add(camino)
                            ll.canal != null
                        }
                        if (hayClave) saludar(ll, t, camino)
                    }
                }
                TransporteLlamadas.EVENTO_CAMINO_CAIDO -> bloqueado(cerrojo) {
                    ll.confirmados.remove(camino)
                    ll.abiertos.remove(camino)
                }
                TransporteLlamadas.EVENTO_MENSAJE -> {
                    val canal = bloqueado(cerrojo) { ll.canal } ?: continue
                    val trama = canal.descifrar(ev.copyOfRange(2, ev.size)) ?: continue
                    val nuevo = bloqueado(cerrojo) { ll.confirmados.add(camino) }
                    if (nuevo && ll.saliente) {
                        transporte.llamadaConfirmar(t, camino)
                        transporte.llamadaEnviar(t, camino, canal.cifrar(HOLA, ByteArray(0)))
                    }
                    atender(ll, trama)
                }
            }
        }
    }

    private fun atender(ll: Vigente, trama: CifradoLlamada.Trama) {
        val ahora = reloj()
        val empezar = bloqueado(cerrojo) {
            ll.ultimaVozMs = ahora
            if (ll.enCursoDesde == 0L) {
                ll.enCursoDesde = ahora
                true
            } else {
                false
            }
        }
        if (empezar) empezarMedios(ll)
        when (trama.tipo) {
            AUDIO -> decodificarAudio(trama.claro)?.let { (seq, lote) -> ll.bufer.meter(seq, lote) }
            VIDEO -> {
                val mv = bloqueado(cerrojo) { ll.mediosVideo }
                for (f in ll.receptorVideo.meter(trama.claro)) runCatching { mv?.pintar(f) }
                // Las dos marcas se leen siempre (leer borra): una pérdida en el camino, o un descodificador
                // recién hecho que espera un clave (al girar el teléfono esperaba al periódico, 30-11).
                val perdido = ll.receptorVideo.pideClaveLeida()
                val sinClave = runCatching { mv?.necesitaClaveLeida() == true }.getOrDefault(false)
                if (perdido || sinClave) pedirClaveAlOtro(ll)
            }
            PIDE_CLAVE -> runCatching { bloqueado(cerrojo) { ll.mediosVideo }?.pedirClave() }
            ADIOS -> terminar(ll, "hecha", avisar = false)
            else -> {}
        }
    }

    private fun empezarMedios(ll: Vigente) {
        val m = runCatching { medios() }.getOrNull()
        if (m == null) {
            terminar(ll, "fallida", avisar = true, motivo = LlamadaPayload.MOTIVO_ERROR)
            return
        }
        val dist = distorsionDe(ll.peerId)
        bloqueado(cerrojo) {
            ll.medios = m
            ll.distorsion = dist
        }
        runCatching {
            m.empezar(
                distorsion = dist,
                alTrama = { t ->
                    if (t.size in 1..MAX_TRAMA) bloqueado(cerrojo) {
                        if (ll.salida.size < TRAMAS_POR_MENSAJE * 2) ll.salida.add(t)
                    }
                },
                sacarTrama = {
                    val t = ll.bufer.sacar()
                    // Lo que suena, tal cual suena, a los subtítulos (si están puestos): no espera a nadie.
                    ll.sub?.sonada(t)
                    t
                },
            )
        }.onFailure {
            Log.w(TAG, "El micrófono o el altavoz no arrancan", it)
            terminar(ll, "fallida", avisar = true, motivo = LlamadaPayload.MOTIVO_ERROR)
            return
        }
        if (bloqueado(cerrojo) { ll.video }) empezarVideo(ll)
        // Una videollamada no se usa pegada a la oreja: en altavoz desde el
        // principio, salvo con auriculares (visto en dos teléfonos reales, 09-11).
        if (bloqueado(cerrojo) { ll.video } && runCatching { m.altavozAlEmpezarVideo() }.getOrDefault(false)) {
            bloqueado(cerrojo) { ll.altavoz = true }
            runCatching { m.altavoz(true) }.onFailure { Log.w(TAG, "El altavoz no se enciende", it) }
        }
        publicarEnCurso(ll)
    }

    // ---------------- Vídeo (§15.7) ----------------

    private fun empezarVideo(ll: Vigente) {
        val mv = runCatching { mediosVideo() }.getOrNull() ?: run {
            bloqueado(cerrojo) { ll.video = false; ll.camara = false }
            return
        }
        bloqueado(cerrojo) { ll.mediosVideo = mv }
        if (bloqueado(cerrojo) { ll.camara }) encenderCamara(ll, mv)
        // Su propia cadencia: un mensaje de vídeo de tamaño fijo cada 100 ms
        // mientras la cámara esté encendida.
        HiloUnico("privchat-llamada-video").also { h ->
            h.ejecutar { bucleVideo(ll) }
            h.apagar()
        }
    }

    private fun encenderCamara(ll: Vigente, mv: MediosVideo) {
        runCatching {
            mv.empezarCamara { datos, clave, giro -> ll.emisorVideo.meter(datos, clave, giro) }
        }.onFailure {
            Log.w(TAG, "La cámara no arranca", it)
            bloqueado(cerrojo) { ll.camara = false }
            // El otro tiene que saberlo: si no, esperaría una imagen que no llega.
            runCatching { senal.enviar(ll.peerId, LlamadaPayload.Camara(ll.id, false)) }
            publicarEnCurso(ll)
        }
    }

    private fun bucleVideo(ll: Vigente) {
        var proximo = reloj()
        while (!ll.terminada) {
            proximo += EncuadreVideo.PERIODO_MS
            val espera = proximo - reloj()
            if (espera > 0) Pestillo(1).esperar(espera) else proximo = reloj()
            val (canal, t, camara, mv) = bloqueado(cerrojo) { CuatroVideo(ll.canal, ll.transporte, ll.camara, ll.mediosVideo) }
            if (canal == null || t == 0L || !camara) continue
            // Los primeros segundos son de la voz: el fotograma clave inicial y
            // los circuitos recién hechos la ahogaban (visto en el emulador).
            if (reloj() - ll.enCursoDesde < RETRASO_VIDEO_MS) continue
            if (ll.emisorVideo.pidaClaveLeida()) runCatching { mv?.pedirClave() }
            // Un solo camino y detrás de la voz (§15.7; el doble camino es para la voz).
            transporte.llamadaEnviar(t, TransporteLlamadas.UNO_VIDEO, canal.cifrar(VIDEO, ll.emisorVideo.siguiente()))
        }
    }

    private data class CuatroVideo(val canal: CifradoLlamada.Canal?, val t: Long, val camara: Boolean, val mv: MediosVideo?)

    private fun pedirClaveAlOtro(ll: Vigente) {
        val ahora = reloj()
        val (canal, t) = bloqueado(cerrojo) {
            if (ahora - ll.ultimoPideClave < 1000) return
            ll.ultimoPideClave = ahora
            ll.canal to ll.transporte
        }
        if (canal != null && t != 0L) transporte.llamadaEnviar(t, TransporteLlamadas.TODOS, canal.cifrar(PIDE_CLAVE, ByteArray(0)))
    }

    /** La cámara propia, encendida o apagada a mitad de llamada (el otro se entera por el ratchet). */
    fun camara(si: Boolean) {
        val ll = bloqueado(cerrojo) { v?.takeIf { it.video && it.enCursoDesde > 0 } } ?: return
        val mv = bloqueado(cerrojo) {
            if (ll.camara == si) return
            ll.camara = si
            ll.mediosVideo
        } ?: return
        if (si) {
            encenderCamara(ll, mv)
            // Si no arrancó, `encenderCamara` ya le dijo al otro que está apagada:
            // mandar ahora «encendida» dejaba al otro con la pantalla en negro
            // esperando una imagen que no llega (el iPhone del simulador, 08-11).
            if (!bloqueado(cerrojo) { ll.camara }) return
        } else {
            runCatching { mv.pararCamara() }
        }
        runCatching { senal.enviar(ll.peerId, LlamadaPayload.Camara(ll.id, si)) }
        publicarEnCurso(ll)
    }

    /** Los medios de vídeo de la llamada en curso, para que la pantalla les dé sus superficies. */
    fun mediosVideoActivos(): MediosVideo? = bloqueado(cerrojo) { v?.mediosVideo }

    private fun publicarEnCurso(ll: Vigente) {
        val e = bloqueado(cerrojo) {
            if (ll.terminada || ll.enCursoDesde == 0L) return
            val total = ll.bufer.reproducidas + ll.bufer.ocultadas
            EstadoLlamada.EnCurso(
                peerId = ll.peerId, desdeMs = ll.enCursoDesde, conVideo = ll.conVideo,
                silenciado = ll.silenciado, distorsion = ll.distorsion, altavoz = ll.altavoz,
                bufferMs = ll.bufer.objetivoMs,
                ocultadasPorMil = if (total == 0L) 0 else (ll.bufer.ocultadas * 1000 / total).toInt(),
                caminos = ll.confirmados.size,
                // Solo cuando los medios de vídeo ya existen: si no, la pantalla
                // abriría la videollamada sin superficies (carrera vista en el
                // emulador el 08-11: el hilo de cadencia publicaba antes).
                camara = ll.video && ll.camara && ll.mediosVideo != null,
                camaraRemota = ll.video && ll.camaraRemota && ll.mediosVideo != null,
                subtitulos = ll.subEstado,
                subtitulo = ll.sub?.linea(reloj())?.texto.orEmpty(),
            )
        }
        publicar(e)
    }

    /** Cuelga y lo borra todo. [avisar]: mandar COLGAR al otro (si no fue él). */
    private fun terminar(ll: Vigente, resultado: String, avisar: Boolean, motivo: Byte = LlamadaPayload.MOTIVO_NORMAL) {
        val hacer = bloqueado(cerrojo) {
            if (ll.terminada) return
            ll.terminada = true
            if (v === ll) {
                v = null
                turno.soltar(this)
            }
            true
        }
        if (!hacer) return
        val (canal, t, m) = bloqueado(cerrojo) { Triple(ll.canal, ll.transporte, ll.medios) }
        runCatching { bloqueado(cerrojo) { ll.sub.also { ll.sub = null } }?.cerrar() }
        runCatching { m?.parar() }
        runCatching { bloqueado(cerrojo) { ll.mediosVideo }?.parar() }
        if (canal != null && t != 0L) runCatching { transporte.llamadaEnviar(t, TransporteLlamadas.TODOS, canal.cifrar(ADIOS, ByteArray(0))) }
        if (avisar) runCatching { senal.enviar(ll.peerId, LlamadaPayload.Colgar(ll.id, motivo)) }
        if (t != 0L) runCatching { transporte.llamadaCerrar(t) }
        bloqueado(cerrojo) {
            ll.claves?.borrar()
            ll.secreto?.fill(0)
            ll.secreto = null
            ll.efimera = null
            ll.canal = null
        }
        val segundos = if (ll.enCursoDesde > 0) (reloj() - ll.enCursoDesde) / 1000 else 0
        runCatching { senal.anotar(ll.peerId, ll.saliente, resultado, segundos, ll.video) }
        bloqueado(cerrojo) {
            hiloLector?.apagar()
            hiloReloj?.apagar()
        }
        publicar(EstadoLlamada.Terminada(ll.peerId, resultado))
        publicar(EstadoLlamada.Libre)
    }

    // ---------------- Encuadre de la voz ----------------

    internal fun codificarAudio(seq: Long, tramas: List<ByteArray>): ByteArray {
        val w = EscritorBytes(TAM_AUDIO)
        w.putInt(seq.toInt())
        w.put(tramas.size.toByte())
        for (t in tramas) {
            w.put(t.size.toByte())
            w.put(t)
        }
        // Relleno a tamaño fijo: lo que se ve es que hay llamada, no cuánto se habla.
        return w.array()
    }

    internal fun decodificarAudio(claro: ByteArray): Pair<Long, List<ByteArray>>? = runCatching {
        if (claro.size != TAM_AUDIO) return null
        val l = LectorBytes(claro, 0, claro.size)
        val seq = l.int.toLong() and 0xffffffffL
        val n = l.get().toInt() and 0xff
        if (n > TRAMAS_POR_MENSAJE) return null
        val tramas = List(n) {
            val largo = l.get().toInt() and 0xff
            require(largo in 1..MAX_TRAMA)
            l.bytes(largo)
        }
        seq to tramas
    }.getOrNull()
}
