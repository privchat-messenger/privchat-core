package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.llamada.CifradoLlamada
import es.secureaudit.p2pmsg.protocol.Grupo
import es.secureaudit.p2pmsg.protocol.SalaPayload
import es.secureaudit.p2pmsg.transport.TransporteLlamadas

/**
 * Cámara y pantallas de una **sala** (docs/diseno-llamadas-grupo-y-directos.md §7).
 * Es la [MediosVideo] de las llamadas 1:1 con una pantalla **por persona**: el
 * mismo H.264 del sistema, 320×240 y 15 fps, y un descodificador por cada
 * cámara ajena encendida. La de las 1:1 no se toca.
 *
 * - [empezarCamara], [pedirClave], [pararCamara]: como en [MediosVideo]. Si
 *   la cámara no arranca, [empezarCamara] lanza.
 * - [pintar]: un fotograma de [peerId], a descodificar y pintar en su tesela.
 *   **False si este aparato no puede abrir otro descodificador** (Android
 *   limita los `MediaCodec` simultáneos y no garantiza un número): esa
 *   cámara se pinta «Cámara no disponible» y la llamada sigue. Lo llaman
 *   varios hilos (uno por transporte), nunca dos a la vez para el mismo
 *   [peerId].
 * - [soltar]: [peerId] ha apagado su cámara o se ha ido: su descodificador
 *   se cierra y deja sitio.
 * - [necesitaClaveLeida]: si desde la última vez llegó de [peerId] algo que no
 *   se puede descodificar sin un clave (su descodificador se rehízo, p. ej. al
 *   girar el teléfono); lo lee y lo borra. Por defecto, nunca (02-12-2026, como
 *   en la 1:1 del 30-11).
 */
interface MediosVideoSala {
    fun empezarCamara(alFotograma: (datos: ByteArray, clave: Boolean, giro: Int) -> Unit)
    fun pedirClave()
    fun pararCamara()
    fun pintar(peerId: String, f: EncuadreVideo.Fotograma): Boolean
    fun soltar(peerId: String)
    fun parar()
    fun necesitaClaveLeida(peerId: String): Boolean = false

    /**
     * Compartir pantalla (bloque 6, docs/diseno-compartir-pantalla.md): manda [fuente] en vez de la cámara, por el
     * mismo flujo. [listo] dice si lo anterior ya ha salido entero por el cable: hasta entonces no se captura otro
     * fotograma. Lanza si este aparato no comparte pantalla (lo de por defecto: Android, el iPhone, macOS…).
     * [pedirClave] vale igual para la pantalla.
     */
    fun empezarPantalla(fuente: FuentePantalla, listo: () -> Boolean, alFotograma: (datos: ByteArray, clave: Boolean, giro: Int) -> Unit) {
        throw UnsupportedOperationException("este aparato no comparte pantalla")
    }

    fun pararPantalla() {}

    /** Que la pantalla saque un fotograma clave (alguien nuevo la ve, o se le perdió algo). */
    fun pedirClavePantalla() = pedirClave()

    /**
     * Como [necesitaClaveLeida], para la pantalla compartida de [peerId]: su descodificador se rehízo (Android, al
     * cambiarla de sitio) y espera un clave. Lo lee y lo borra. Por defecto, nunca (02-12-2026).
     */
    fun necesitaClavePantallaLeida(peerId: String): Boolean = false

    /**
     * Un fotograma de la **pantalla** de [peerId] (su segundo flujo, prueba final del 30-11, opción B): a descodificar y
     * pintar aparte de su cámara. False si este aparato no puede (por defecto: no pinta pantallas).
     */
    fun pintarPantalla(peerId: String, f: EncuadreVideo.Fotograma): Boolean = false

    /** [peerId] ha dejado de compartir su pantalla, o se ha ido: su descodificador de pantalla se cierra. */
    fun soltarPantalla(peerId: String) {}

    /** Lo que llega a medias de la pantalla de [peerId] (bytes del fotograma en curso, 0 si nada): para «Actualizando…». */
    fun cargandoPantalla(peerId: String, bytes: Int) {}
}

/**
 * Lo que se comparte (bloque 6): una zona de la pantalla del escritorio. El núcleo no la mira; la eligen la interfaz y
 * los medios de cada plataforma.
 */
interface FuentePantalla

/** Lo que el gestor de salas necesita del motor de mensajes (en producción, `SenalizacionSalaMotor`). */
interface SenalizacionSala {
    val miPeerId: String

    /** Un `SALA_*` a [peerId] por su ratchet. False si no hay sesión con él (o no se pudo encolar). */
    fun enviar(peerId: String, mensaje: SalaPayload.Mensaje): Boolean
    fun haySesion(peerId: String): Boolean

    /** Los miembros activos del grupo, sin mí. */
    fun miembros(groupId: String): List<String>

    /** Si [peerId] puede hablar en el grupo: miembro activo y no en solo lectura. */
    fun puedeHablar(groupId: String, peerId: String): Boolean

    /** Si sigo siendo miembro de ese grupo (aunque esté en solo lectura). */
    fun sigoEnElGrupo(groupId: String): Boolean

    /** Si puedo **empezar** una llamada en el grupo (§6.1): puedo escribir y el permiso de llamadas no está cerrado para mí. */
    fun puedeEmpezar(groupId: String): Boolean

    /** Admin o moderador: puede quitar a alguien de la llamada. */
    fun puedeModerar(groupId: String, peerId: String): Boolean

    /** Tengo las llamadas activadas en este grupo (y encendidas en Ajustes). */
    fun activadasEn(groupId: String): Boolean

    /** El grupo de una huella de `SALA_ENTRO`, entre los míos. */
    fun grupoDe(huella: ByteArray): String?

    /** El anuncio al grupo, por el abanico (§5.2 a). */
    fun anunciar(groupId: String, idSala: ByteArray, accion: Int, marcas: Int)

    /** No hay sesión con [peerId] y está en la llamada: que la presentación salga ya, por [estafeta] si se puede (§6.5). */
    fun adelantarPresentacion(groupId: String, peerId: String, estafeta: String?)

    /** El interruptor «Voz distorsionada» que manda en una sala de este grupo con esta gente (§5.5). */
    fun distorsion(groupId: String, presentes: Collection<String>): Boolean

    /** Si [peerId] es miembro activo del grupo, pueda hablar o no: en solo lectura se puede escuchar (§6.1). */
    fun esMiembro(groupId: String, peerId: String): Boolean = peerId in miembros(groupId)

    /**
     * Directo para contactos (§10): si a [peerId] se le puede avisar de uno mío
     * y si puedo entrar en uno suyo. Es el consentimiento de las llamadas 1:1,
     * chat a chat: las tengo activadas con él y él conmigo.
     */
    fun llamadasCon(peerId: String): Boolean = false

    /**
     * El anuncio de un directo para contactos a [peerId] (`DIRECTO_AVISO`, por
     * su ratchet), con su tarjeta en mi chat con él. False si no hay sesión.
     */
    fun avisarDirecto(peerId: String, idSala: ByteArray, accion: Int, marcas: Int): Boolean = false

    /** El interruptor «Voz distorsionada» en un directo para contactos: el de cualquiera de los presentes. */
    fun distorsionContactos(presentes: Collection<String>): Boolean = false

    /**
     * Me consta que la sala [idSala] está vacía (O213): su tarjeta de mi chat
     * del grupo se cierra **aquí**, sin anunciar nada a nadie.
     */
    fun cerrarTarjeta(groupId: String, idSala: ByteArray) {}

    /** Si la tarjeta de [idSala] ya está cerrada en mi chat del grupo: el fin ya me llegó de otro (o ya lo dije yo). */
    fun tarjetaCerrada(groupId: String, idSala: ByteArray): Boolean = false
}

/** Qué clase de sala es (§5.1): las tres son la misma malla, con distinto reparto de papeles. */
enum class ClaseSala {
    /** Llamada de grupo: quien puede hablar entra hablando; se puede pasar a escuchar y volver. */
    LLAMADA,

    /** Directo para un grupo: emite quien lo empieza; los demás escuchan y pueden pedir la palabra. */
    DIRECTO_GRUPO,

    /** Directo para contactos: emite quien lo empieza y los oyentes **no se ven entre sí** (§10). */
    DIRECTO_CONTACTOS,
}

enum class EstadoEnlace {
    /** Negociando la clave o abriendo los caminos. */
    CONECTANDO,

    /** No hay sesión 1:1 con esa persona: «Aún no os oís: conectando por primera vez…». */
    SIN_SESION,
    EN_CURSO,

    /** El enlace se quedó mudo o se cayó y se está rehaciendo: «Se ha cortado: reconectando…». */
    RECONECTANDO,

    /**
     * Está dentro escuchando y yo también: entre dos oyentes no hay enlace
     * (§5.1). Se sabe por quienes hablan, que tienen enlace con los dos.
     */
    ESCUCHA,
}

data class ParticipanteSala(
    val peerId: String,
    val estado: EstadoEnlace,
    /** Se le oye ahora (calculado aquí, con lo que suena). */
    val hablando: Boolean,
    val silenciadoParaMi: Boolean,
    /** La línea de calidad de su fila. */
    val bufferMs: Int,
    val ocultadasPorMil: Int,
    val caminos: Int,
    /** Su papel: emite voz (y aquí se le deja sonar) o solo escucha. */
    val hablante: Boolean = true,
    /** Ha pedido la palabra y aún no la tiene. */
    val pidePalabra: Boolean = false,
    /** Tiene la cámara encendida (y aquí se le deja: habla). */
    val camara: Boolean = false,
    /** Su cámara está encendida pero este aparato no puede pintarla: «Cámara no disponible» (§7.1). */
    val videoNoDisponible: Boolean = false,
    /** Comparte su pantalla (por su propio flujo; puede tener además la cámara): se pinta entera y grande. */
    val pantalla: Boolean = false,
    /** Comparte su pantalla pero este aparato no puede pintarla: «No disponible». */
    val pantallaNoDisponible: Boolean = false,
    /** Tiene la cámara encendida, pero no está entre las cuatro que recibo: su tesela dice «Toca para ver su cámara» (01-12). */
    val camaraSinRecibir: Boolean = false,
)

/** Por qué se acabó la sala para mí: cada uno, su texto (§14.3, §14.4). */
enum class FinSala {
    /** He salido yo. */
    SALIDA,

    /** «La llamada ya ha terminado.» (caducada, vacía, o nadie contestó). */
    TERMINADA,

    /** «La llamada está llena.» */
    LLENA,

    /** «Te han quitado de la llamada.» */
    EXPULSADO,

    /** «Ya no estás en este grupo.» */
    FUERA_DEL_GRUPO,

    /** Me han pasado a solo lectura a mitad: no puedo seguir hablando. */
    SOLO_LECTURA,

    /** «No se ha podido preparar la llamada. Comprueba que Tor está conectado.» */
    SIN_TOR,

    /** «La llamada se ha cortado para todos: no queda nadie conectado.» */
    CORTADA,

    /** Me quedé solo: los demás se fueron. */
    SOLO,
}

sealed class EstadoSala {
    object Libre : EstadoSala()

    data class Activa(
        val groupId: String,
        val idSala: String,
        val desdeMs: Long,
        /** Nadie más todavía: «Esperando a que alguien se una…». */
        val esperando: Boolean,
        val participantes: List<ParticipanteSala>,
        val silenciado: Boolean,
        val distorsion: Boolean,
        val altavoz: Boolean,
        val clase: ClaseSala = ClaseSala.LLAMADA,
        /** En un directo, quién emite; null en una llamada. Si soy yo, mi `peer_id`. */
        val emisor: String? = null,
        val soyEmisor: Boolean = false,
        /** Mi papel: hablo (el micro va, abierto o silenciado) o solo escucho (no sale nada de mí). */
        val hablo: Boolean = true,
        /** He pedido la palabra y aún no la tengo. */
        val pidoPalabra: Boolean = false,
        /** En un directo: quien emite me ha dado la palabra y aún no la he tomado. */
        val tengoPalabra: Boolean = false,
        /**
         * En un directo: quien emite me acaba de decir «Ahora no» y aún no sabe que he retirado la petición (O202).
         * Dura un momento —lo que tarda en llegarle mi estado—; mientras, no se puede volver a pedir.
         */
        val palabraNegada: Boolean = false,
        /** Si en mi situación tiene sentido pedir la palabra (no, en solo lectura ni en un directo para contactos). */
        val puedoPedirPalabra: Boolean = false,
        /** Si puedo pasar a escuchar (no, si soy quien emite un directo o el único que habla). */
        val puedoPasarAEscuchar: Boolean = false,
        /** La sala se empezó como videollamada (lo dice su anuncio): solo cambia cómo se presenta. */
        val conVideo: Boolean = false,
        /** Si este aparato pinta y emite vídeo (el snap, no): si no, el botón de la cámara es «No disponible». */
        val videoDisponible: Boolean = false,
        /** Mi cámara está encendida. */
        val camara: Boolean = false,
        /** Cuántas cámaras hay encendidas, contando la mía, y el tope (§7.1). */
        val camaras: Int = 0,
        val topeCamaras: Int = GestorSala.MAX_CAMARAS,
        /** Si ahora mismo puedo encender la mía: hablo, hay vídeo en este aparato y queda sitio. */
        val puedoEncenderCamara: Boolean = false,
        /** Comparto mi pantalla (por su propio flujo; la cámara puede estar encendida además). */
        val pantalla: Boolean = false,
        /** Si ahora mismo puedo compartir mi pantalla: hablo, hay vídeo y queda sitio entre las [GestorSala.MAX_CAMARAS]. */
        val puedoCompartirPantalla: Boolean = false,
    ) : EstadoSala() {
        /** Cuántos hablan y cuántos escuchan, contándome: «%1$d en la llamada · %2$d escuchando». */
        val hablantes: Int get() = participantes.count { it.hablante } + (if (hablo) 1 else 0)
        val oyentes: Int get() = participantes.count { !it.hablante } + (if (hablo) 0 else 1)
    }

    data class Terminada(
        val groupId: String,
        val idSala: String,
        val motivo: FinSala,
        val tope: Int = 0,
        val clase: ClaseSala = ClaseSala.LLAMADA,
        val emisor: String? = null,
    ) : EstadoSala()
}

/** Lo que pasa en la sala y se dice una vez (un sonido corto, una línea que se va). */
sealed class EventoSala {
    data class Entro(val peerId: String) : EventoSala()
    data class Salio(val peerId: String) : EventoSala()

    /** «No hemos podido conectar con %1$s. Seguimos intentándolo.» */
    data class SinConectar(val peerId: String) : EventoSala()

    /** El micrófono no arranca: «No hay micrófono: entras solo para escuchar.» */
    object SinMicro : EventoSala()

    /** «Ya hay %1$d personas hablando. Te avisaremos cuando haya sitio.» */
    object SinSitio : EventoSala()

    /** Había pedido la palabra con todos los sitios ocupados y ha quedado uno. */
    object HaySitio : EventoSala()

    /** En un directo: «%1$s pide la palabra» (solo a quien emite). */
    data class PidePalabra(val peerId: String) : EventoSala()

    /** En un directo: quien emite me ha dado la palabra. El micro no se abre solo: hay que pulsar. */
    object TienesPalabra : EventoSala()

    /** En un directo: quien emite me ha retirado la palabra, y he vuelto a escuchar. */
    object SinPalabra : EventoSala()

    /** En un directo: había pedido la palabra y quien emite ha dicho «Ahora no» (O202). Mi petición queda retirada. */
    object AhoraNo : EventoSala()

    /** Me han pasado a solo lectura a mitad: sigo dentro, escuchando. */
    object SoloLectura : EventoSala()

    /** «Ya hay %1$d cámaras encendidas.»: la encendí a la vez que otro y no cabíamos los dos; la mía se ha apagado. */
    object CamarasCompletas : EventoSala()

    /** La cámara no arranca en este aparato (no hay, o sin permiso): se queda apagada. */
    object SinCamara : EventoSala()

    /** No se ha podido empezar a compartir la pantalla, o se ha cortado sola: «No se ha podido compartir la pantalla.» */
    object SinPantalla : EventoSala()

    /** «%1$s comparte su pantalla» / «%1$s ha dejado de compartir su pantalla» (bloque 6). */
    data class Pantalla(val peerId: String, val comparte: Boolean) : EventoSala()
}

/** Lo que contesta [GestorSala.camara] en el acto. */
enum class CamaraSala {
    ENCENDIDA,
    APAGADA,

    /** «Ya hay %1$d cámaras encendidas.» */
    COMPLETO,

    /** Solo escucho: la cámara es de quien habla. */
    NO_HABLAS,

    /** Este aparato no tiene vídeo (el snap): «No disponible». */
    NO_DISPONIBLE,

    /** La cámara no arranca (no hay, o sin permiso). */
    SIN_CAMARA,

    /** No estoy en una sala. */
    NO_SE_PUEDE,
}

/** Lo que contesta [GestorSala.pedirPalabra] en el acto. */
enum class PedirPalabra {
    /** Ya hablo: había sitio (o quien emite me la había dado). */
    HABLANDO,

    /** En un directo: pedida a quien emite. */
    PEDIDA,

    /** «Ya hay %1$d personas hablando. Te avisaremos cuando haya sitio.» */
    SIN_SITIO,

    /** «No hay micrófono» en este aparato. */
    SIN_MICRO,

    /** Aquí no se puede: en solo lectura, o en un directo para contactos. */
    NO_SE_PUEDE,
}

/** Lo que contesta [GestorSala.empezar] o [GestorSala.unirse] en el acto. */
enum class EntrarSala {
    HECHO,

    /** Ya estoy en esa misma sala: nada que hacer (la persona impaciente). */
    YA_DENTRO,

    /** «Cuelga primero la llamada en curso.» */
    EN_OTRA_LLAMADA,

    /** Sin activar en este grupo: la pantalla enseña el aviso de §14.1. */
    SIN_ACTIVAR,

    /** En solo lectura no se puede **empezar** una llamada (unirse a escuchar, sí). */
    SOLO_LECTURA,

    /** Ya no soy de ese grupo. */
    FUERA_DEL_GRUPO,

    /** Un directo no se emite sin micrófono. */
    SIN_MICRO,

    /** Empezar llamadas está reservado al admin y a los moderadores. */
    SIN_PERMISO,

    /** Directo para contactos: no queda nadie a quien avisar (ninguno con las llamadas activadas en los dos lados). */
    SIN_CONTACTOS,

    /** Directo de un contacto: no tengo las llamadas activadas con él (o él conmigo). */
    SIN_LLAMADAS,
}

/**
 * Las llamadas de voz en grupo (docs/diseno-llamadas-grupo-y-directos.md §5–§6):
 * una **sala en malla**. Una a la vez, y nunca a la vez que una llamada 1:1
 * ([TurnoDeVoz]).
 *
 * Entre cada dos personas de la sala hay **un enlace**, que es una llamada 1:1
 * de las de siempre: clave propia negociada por el ratchet de ese par
 * ([SalaPayload], [CifradoLlamada.derivarSala]), dos caminos por Tor, voz en
 * mensajes de tamaño y cadencia fijos. No hay clave de sala ni anfitrión.
 *
 * - **Un onion de sala por persona** (§5.4): quien entra se conecta al onion
 *   de quien ya estaba. En mi onion cada camino es de un par distinto, y lo
 *   sé por la **etiqueta del enlace** que abre el camino.
 * - **Voz**: lo que da el micro se cifra una vez por enlace y sale por los
 *   caminos de ese enlace; lo que llega va al [BuferVoz] de esa persona, y el
 *   altavoz pide la mezcla ([MezclaSala]).
 * - **Enlace mudo** (O169, §17.1): por cada enlace, un `PING` cada
 *   [PING_CADA_MS] y su `PONG`. Sin `PONG` en [PLAZO_ENLACE_MUDO_MS] el enlace
 *   se da por mudo **en los dos extremos** (la ida y vuelta falla para los dos
 *   a la vez, falle el sentido que falle), pasa a «reconectando» y lo rehace
 *   quien conectó, con clave nueva. Los demás enlaces no se tocan.
 *
 * Hilos: uno lee cada transporte (mi onion y uno por cada onion ajeno al que
 * me conecté), otro hace lo lento (publicar, derivar, conectar) y otro marca
 * la cadencia y los plazos. Todo el estado va bajo [cerrojo]; nada lento ni
 * ninguna llamada hacia fuera se hace con él tomado.
 */
class GestorSala(
    private val senal: SenalizacionSala,
    private val transporte: TransporteLlamadas,
    private val medios: () -> MediosLlamada,
    private val turno: TurnoDeVoz = TurnoDeVoz(),
    private val caminos: Int = 2,
    private val reloj: () -> Long = { ahoraMs() },
    /** Los plazos: los de producción son las constantes de abajo; las pruebas los acortan. */
    private val plazos: Plazos = Plazos(),
    /** Cámara y pantallas (§7); null donde no hay vídeo. Como en las 1:1, unos medios nuevos por sala. */
    private val mediosVideo: () -> MediosVideoSala? = { null },
    /** Si este aparato pinta y emite vídeo. Si no (el snap), entra con «puedo ver vídeo» apagado y nadie le manda ninguno. */
    private val videoDisponible: () -> Boolean = { false },
) {
    /** Cada plazo de la sala, con su valor de producción por defecto (el porqué de cada uno, en su constante). */
    class Plazos(
        val pingCadaMs: Long = PING_CADA_MS,
        val enlaceMudoMs: Long = PLAZO_ENLACE_MUDO_MS,
        val unirseMs: Long = PLAZO_UNIRSE_MS,
        val enlaceMs: Long = PLAZO_ENLACE_MS,
        val soloMs: Long = PLAZO_SOLO_MS,
        val entradaMinimaMs: Long = ENTRADA_MINIMA_MS,
        val presentacionCadaMs: Long = PRESENTACION_CADA_MS,
        val graciaEnlazarMs: Long = GRACIA_ENLAZAR_MS,
        val reintentoEnlazarMs: Long = REINTENTO_ENLAZAR_MS,
        /** Cada cuánto se repasan los enlaces (saludos, latidos, plazos). */
        val repasoMs: Long = 1000,
        val sobraMs: Long = SOBRA_MS,
        val asentarPalabraMs: Long = ASENTAR_PALABRA_MS,
        val asentarCamaraMs: Long = ASENTAR_CAMARA_MS,
        val retrasoVideoMs: Long = RETRASO_VIDEO_MS,
        val cederFinMs: Long = CEDER_FIN_MS,
        val preguntarAlRestoMs: Long = PLAZO_PREGUNTAR_AL_RESTO_MS,
    )

    companion object {
        private const val TAG = "PrivChatSala"

        /** Tipos de mensaje dentro del enlace: los de [GestorLlamadas] y uno más. */
        const val HOLA: Byte = GestorLlamadas.HOLA
        const val AUDIO: Byte = GestorLlamadas.AUDIO
        const val PING: Byte = GestorLlamadas.PING
        const val PONG: Byte = GestorLlamadas.PONG
        const val ADIOS: Byte = GestorLlamadas.ADIOS

        /** El vídeo de una sala es el de las 1:1 (§7.1): los mismos dos tipos dentro del enlace, con el mismo encuadre. */
        const val VIDEO: Byte = GestorLlamadas.VIDEO
        const val PIDE_CLAVE: Byte = GestorLlamadas.PIDE_CLAVE

        /**
         * La **pantalla** compartida, por su propio flujo (prueba final del 30-11, opción B, elegida por el usuario): el
         * mismo encuadre que [VIDEO] (un mensaje de [EncuadreVideo.TAM] cada [EncuadreVideo.PERIODO_MS]), aparte. Con
         * cámara y pantalla a la vez, quien vigila la red ve el doble de vídeo hacia cada uno (unos 44 KB/s por enlace).
         */
        const val VIDEO_PANTALLA: Byte = 10

        /** Se ha perdido algo de mi pantalla: que su siguiente fotograma sea clave. */
        const val PIDE_CLAVE_PANTALLA: Byte = 11

        /**
         * A quién tengo dentro: `n(1) | n × peer_id(8)`. Se manda por cada
         * enlace cuando cambia. Con esto, quien ya estaba se entera de que ha
         * entrado alguien con quien **no tiene sesión** (y lo pinta, y empuja
         * su presentación, §6.5), y dos que entraron a la vez por sitios
         * distintos acaban enlazándose. El tipo 8 queda para `ESTADO` (§5.2).
         *
         * **Solo vale donde todos pueden saber quién está**: una sala de
         * grupo, que es lo único que hay en la fase 2. En un **directo para
         * contactos** (§10, fase 3) los oyentes no pueden recibir ni un
         * `peer_id` ajeno, así que ni este mensaje ni la lista de `SALA_VALE`
         * pueden salir hacia ellos: lo corta `Sala.presentesVisibles`, y lo
         * fija `GestorSalaJvmTest.sinPresentesVisiblesNoSaleNiUnPeerIdAjeno`.
         */
        const val DENTRO: Byte = 9

        /**
         * Mi papel en la sala, `marcas(1)` (§5.2): se manda por el enlace
         * cuando cambia, y va además en cada `PING`, de modo que uno que se
         * pierda (el transporte tira lo nuevo si la cola está llena) se
         * repone en segundos. Dentro del enlace porque cambia a menudo: un
         * sobre por cambio y por participante sería ruido en la cola.
         */
        const val ESTADO: Byte = 8

        /** Hablo: emito voz. Sin este bit, solo escucho y de mí no sale nada. */
        const val ESTADO_HABLANTE = 0x01

        /** Mi cámara está encendida (fase 4; aquí siempre a cero). */
        const val ESTADO_CAMARA = 0x02

        /**
         * «No me mandes tu cámara» (01-12-2026, **cambio de cable aprobado por el usuario**: «Si, como dice la sesion»).
         * Solo por el enlace con esa persona, y en negativo a propósito: quien no conoce el bit nunca lo pone y lo recibe
         * todo, como antes, sin anunciar ninguna capacidad (como [ESTADO_AHORA_NO]). Lo pone quien mira en los enlaces
         * cuyas cámaras no están entre sus [MAX_CAMARAS] (las elegidas a mano, las de la página que ve, las últimas que
         * han hablado); quien emite no le manda su cámara mientras esté puesto. **Nunca enciende la cámara de nadie**:
         * solo pide o deja de pedir una que ya está encendida. La pantalla compartida va aparte y no la toca. Para quien
         * vigila la red, un flujo de vídeo por un enlace empieza y para también cuando el otro elige o deja de mirar esa
         * cámara (antes, solo al encenderla o apagarla).
         */
        const val ESTADO_NO_ME_MANDES_VIDEO = 0x04

        /** Pido la palabra. */
        const val ESTADO_PIDE_PALABRA = 0x08

        /**
         * Solo de quien emite un directo, y solo por el enlace con esa
         * persona: «tienes la palabra». Es un estado y no un aviso: mientras
         * el bit siga puesto se puede hablar; al quitarlo, se vuelve a
         * escuchar.
         */
        const val ESTADO_TE_DOY_PALABRA = 0x10

        /**
         * Solo de quien emite un directo, y solo por el enlace con esa persona: «Ahora no» a su petición de palabra
         * (O202, 29-11-2026). Es un estado, como el anterior: quien emite lo mantiene mientras esa persona siga
         * constándole como que la pide, y lo quita cuando ve que la ha retirado. Quien lo recibe retira su petición,
         * se lo dice a la persona, y no deja volver a pedir hasta que el bit se quita (así una petición nueva nunca
         * se confunde con la que se negó). Un aparato que no conozca el bit lo ignora y se queda como antes.
         */
        const val ESTADO_AHORA_NO = 0x20

        /**
         * Comparto **mi pantalla**, por su propio flujo ([VIDEO_PANTALLA]). Independiente de [ESTADO_CAMARA]: con los
         * dos, llevo las dos (prueba final del 30-11, opción B). Cada una cuenta como una de las [MAX_CAMARAS]. Quien lo
         * recibe la pinta entera y grande. Las salas no están en ninguna versión publicada.
         */
        const val ESTADO_PANTALLA = 0x40

        /** Hablantes a la vez (§5.1; no baja tras la fase 0, §3.11). */
        const val MAX_HABLANTES = 8

        /** Personas en la sala, contando a quienes solo escuchan (§5.1): un directo son 1 y hasta 31 oyentes. */
        const val MAX_PERSONAS = 32

        /**
         * Las cámaras encendidas a la vez (§7.1, decisión 12 del usuario). Con
         * cuatro, la voz no se entera y el vídeo llega con un 1–3 % tarde; con
         * ocho ya son 1,6 GB por hora a cada uno (§3.4, §15).
         */
        const val MAX_CAMARAS = 4

        /**
         * Lo que tarda en asentarse quién tiene la cámara cuando dos la
         * encienden a la vez con un solo sitio: en ese rato, de las recién
         * encendidas se apaga la de `peer_id` mayor (§7.1). Es una regla que
         * cada uno aplica a lo que ve, no un árbitro.
         */
        const val ASENTAR_CAMARA_MS = 5_000L

        /** Los primeros segundos de un enlace son de la voz, como en las 1:1. */
        const val RETRASO_VIDEO_MS = GestorLlamadas.RETRASO_VIDEO_MS

        /** Como mucho, un fotograma clave pedido a mi codificador cada tanto: lo piden varios a la vez. */
        const val CLAVE_CADA_MS = 500L

        /** Como mucho una petición de clave por segundo y enlace cuando mi descodificador lo espera (02-12, al girar). */
        const val PEDIR_CLAVE_SIN_DESCODIFICADOR_MS = 1_000L

        /**
         * Los caminos que admite mi onion de sala: dos por cada otra persona
         * (hasta 31) y el margen que queda hasta el tope de la biblioteca
         * nativa (80), para los que se rehacen mientras el viejo no ha muerto.
         */
        const val MAX_CAMINOS_ONION = 80

        /**
         * Tras tomar la palabra, lo que se espera a ver si otro la tomó a la
         * vez y ya no cabemos: si al acabar hablan más de los que caben, quien
         * acaba de entrar a hablar se retira.
         */
        const val ASENTAR_PALABRA_MS = 5_000L

        /** Lo que aguanta un enlace entre dos que escuchan antes de cerrarse: da tiempo a que llegue el aviso y no baila si alguien cambia de idea. */
        const val SOBRA_MS = 2_000L

        /**
         * Cada cuánto sale un `PING` por un enlace (por **un** camino, en
         * turno: con dos caminos, cada uno lo lleva cada diez segundos).
         */
        const val PING_CADA_MS = 5_000L

        /**
         * Sin `PONG` en este tiempo, el enlace está mudo (§17.1). Sale de lo
         * medido en la fase 0: los dos caminos de un enlace **sano** llegaron
         * a callar a la vez hasta 16 s; con un `PING` cada 5 s y un par de
         * segundos de ida y vuelta, el primer `PONG` tras un atasco así llega
         * a los 23 s. Treinta deja margen sobre eso, es lo mismo que una 1:1
         * espera sin voz antes de colgar ([GestorLlamadas.PLAZO_SIN_AUDIO_MS])
         * y queda muy por debajo de los 155 s que tardó el emisor en notar el
         * enlace mudo de la fase 0.
         */
        const val PLAZO_ENLACE_MUDO_MS = 30_000L

        /** «Unirse» y que nadie conteste: «La llamada ya ha terminado» (§6.2). */
        const val PLAZO_UNIRSE_MS = 45_000L

        /**
         * «Unirse» y que quien empezó no diga nada en este tiempo (O226): se pregunta también al resto del
         * grupo. Por Tor, un `SALA_ENTRO` y su respuesta tardan unos segundos con el otro conectado; diez es
         * darle su tiempo y que aún queden 35 s de [PLAZO_UNIRSE_MS] para que conteste alguien más.
         */
        const val PLAZO_PREGUNTAR_AL_RESTO_MS = 10_000L

        /**
         * A cuántos miembros más se pregunta, como mucho, cuando quien empezó no sabe nada o no contesta
         * (O226). Cada uno es un mensaje de control por su ratchet y su respuesta. Con 16 se pregunta a todo
         * un grupo de hasta 18; en uno mayor, a 16 al azar (no se sabe quién está dentro, y con que conteste
         * uno que esté basta: trae la lista de los demás).
         */
        const val MAX_PREGUNTAR_AL_RESTO = 16

        /** Un enlace que no llega a conectar en este tiempo se rehace con clave y circuitos nuevos (O168). */
        const val PLAZO_ENLACE_MS = 60_000L

        /** Veces que se rehace un enlace antes de dar a esa persona por ida. */
        const val INTENTOS_ENLACE = 3

        /** Solo en la sala este tiempo, se acaba (§6.4). */
        const val PLAZO_SOLO_MS = 60_000L

        /** Una entrada por miembro cada tanto (§12, «agotar a los demás»). */
        const val ENTRADA_MINIMA_MS = 10_000L

        /** Cada cuánto se empuja la presentación de alguien sin sesión, y cuántas veces (O167). */
        const val PRESENTACION_CADA_MS = 30_000L
        const val PRESENTACIONES_MAX = 10

        /** Lo que se espera el `SALA_ENTRO` de quien entra antes de mandarle el mío (dos que entraron a la vez). */
        const val GRACIA_ENLAZAR_MS = 4_000L

        /** Entre dos intentos míos de enlazar con la misma persona. */
        const val REINTENTO_ENLAZAR_MS = 30_000L

        /** Lo que se recuerda una sala de la que salí, para decirle a quien pregunte a quién dejé dentro (§6.4). */
        const val RECUERDO_MS = Grupo.SALA_CADUCA_MS

        /**
         * Los últimos colgamos a la vez y me consta que no queda nadie (O213):
         * el fin lo anuncia enseguida quien tiene el `peer_id` menor de los que
         * yo veía al salir; los demás esperamos esto **por cada uno que va
         * delante** (hasta [CEDER_FIN_TURNOS]), y solo lo anunciamos si para
         * entonces el anuncio de otro no ha llegado. Es lo que tarda con
         * holgura un sobre de grupo por Tor; así, lo normal es un anuncio y no
         * uno por cada uno que colgó.
         */
        const val CEDER_FIN_MS = 20_000L
        const val CEDER_FIN_TURNOS = 6

        const val TRAMAS_POR_MENSAJE = GestorLlamadas.TRAMAS_POR_MENSAJE
        const val MAX_TRAMA = GestorLlamadas.MAX_TRAMA
        const val TAM_AUDIO = GestorLlamadas.TAM_AUDIO
    }

    private val cerrojo = Cerrojo()

    /** Lo que la interfaz escucha. Se llama fuera del cerrojo. */
    @kotlin.concurrent.Volatile
    var alCambiar: ((EstadoSala) -> Unit)? = null

    /** El servicio con micrófono de Android y los avisos: aparte de la pantalla, como en [GestorLlamadas]. */
    @kotlin.concurrent.Volatile
    var alCambiarSistema: ((EstadoSala) -> Unit)? = null

    @kotlin.concurrent.Volatile
    var alEvento: ((EventoSala) -> Unit)? = null

    /** Suena el timbre de una sala (§6.2): solo a quien se eligió, y solo si no estoy en otra cosa. */
    @kotlin.concurrent.Volatile
    var alTimbre: ((groupId: String, idSala: String, de: String, conVideo: Boolean) -> Unit)? = null

    @kotlin.concurrent.Volatile
    var estado: EstadoSala = EstadoSala.Libre
        private set

    /**
     * El escritorio no cancela el eco, y en una sala el eco de uno lo sufren
     * todos: allí se entra con el micro cerrado y «mantener para hablar»
     * (§5.5). Lo pone la app al arrancar; en los teléfonos, que sí lo cancelan,
     * se queda en false.
     */
    @kotlin.concurrent.Volatile
    var microCerradoAlEntrar: Boolean = false

    private class Enlace(val peerId: String, var conecto: Boolean, val creadoMs: Long) {
        var estado = EstadoEnlace.CONECTANDO
        var secreto: ByteArray? = null
        var efimera: CryptoPrimitives.X25519KeyPair? = null
        var claves: CifradoLlamada.Claves? = null
        var canal: CifradoLlamada.Canal? = null
        var etiqueta: ByteArray? = null

        /** Si conecté yo: el transporte hacia su onion. Si atiendo, los caminos son de mi onion. */
        var transporte = 0L
        val abiertos = HashSet<Int>()
        val confirmados = HashSet<Int>()

        /** Cuándo empezó este intento (el `SALA_ENTRO` o el `SALA_VALE`). */
        var intentoMs = creadoMs
        var intentos = 0
        var enCursoDesde = 0L
        var ultimoPongMs = 0L
        var ultimoPingMs = 0L
        var pingSeq = 0
        var turnoCamino = 0
        var ultimoSaludoMs = 0L
        var secuencia = 0L
        val bufer = nuevoBufer()

        /** Quién me ha dicho que está dentro (por `SALA_VALE`, `SALA_NO` o `DENTRO`). */
        val avales = HashSet<String>()

        /**
         * Se le ha preguntado **por si está** (O226), sin que nadie diga que lo está: hasta que conteste que
         * sí no se pinta en la lista ni se le insiste.
         */
        var tanteo = false
        var presentaciones = 0
        var ultimaPresentacionMs = 0L
        var ultimoEntroMs = 0L
        var avisadoSinConectar = false
        var cerrado = false

        /**
         * Lo que él dice de sí mismo (`marcas` de su `SALA_ENTRO` o su
         * `SALA_VALE`, su `ESTADO`, sus `PING`): si habla. Mientras no lo ha
         * dicho se supone que sí: un oyente solo se enlaza con quien habla.
         */
        var hablante = true
        var pidePalabra = false

        /** Quien emite el directo me tiene dada la palabra (su `ESTADO` con [ESTADO_TE_DOY_PALABRA]). */
        var meDaPalabra = false

        /** Quien emite el directo me tiene dicho «Ahora no» (su `ESTADO` con [ESTADO_AHORA_NO]). */
        var meDiceQueNo = false

        /** Las últimas marcas mías que le mandé por el enlace; -1 = ninguna todavía. */
        var estadoEnviado = -1

        /** Si su voz está puesta en la mezcla (habla **y** aquí se le deja). */
        var suena = false

        /** Lo último que dijo en un `DENTRO`: a quién tiene dentro (su `peer_id(8)`) y con qué papel (true = habla). */
        var dice: Map<String, Boolean> = emptyMap()

        /** Cada cambio de mis marcas por este enlace lleva un número mayor: el que llega tarde no pisa al nuevo. */
        var revMia = 0
        var revSuya = -1

        /** Si en este grupo puede hablar (no está en solo lectura). Lo refresca el repaso. */
        var puedeHablar = true

        /** Desde cuándo sobra este enlace (los dos escuchamos); 0 = no sobra. */
        var sobraDesdeMs = 0L

        // ---- Vídeo (§7) ----

        /** Dijo «puedo ver vídeo» en su `SALA_ENTRO` o su `SALA_VALE`. A quien no, no se le manda ninguno. */
        var veVideo = false

        /** Su cámara está encendida (su `ESTADO`), y desde cuándo lo sé. */
        var camara = false
        var camaraDesdeMs = 0L

        /** Comparte su pantalla ([ESTADO_PANTALLA]), por su propio flujo, y desde cuándo lo sé. */
        var pantalla = false
        var pantallaDesdeMs = 0L

        /** Mi pantalla hacia él, y la suya hacia mí: como [emisorVideo] y [receptorVideo], aparte. */
        var emisorPantalla: EncuadreVideo.Emisor? = null
        var receptorPantalla = EncuadreVideo.Receptor()
        var pantallaNoDisponible = false
        var pantallaPinta = false
        var caminoPantalla = -1

        /** Mi vídeo hacia él: los mismos fotogramas que a los demás, con su encuadre y su cola. */
        var emisorVideo: EncuadreVideo.Emisor? = null

        /** Su vídeo hacia mí. Uno nuevo cada vez que enciende la cámara. */
        var receptorVideo = EncuadreVideo.Receptor()

        /** La última vez que se le pidió un clave porque mi descodificador lo esperaba (como mucho uno por segundo). */
        var pedidaClaveSinDescodificadorMs = 0L

        /** Lo mismo para su pantalla compartida (02-12-2026, final-10). */
        var pedidaClavePantallaSinDescodificadorMs = 0L

        /** Este aparato no ha podido abrir un descodificador para él: «Cámara no disponible». */
        var videoNoDisponible = false

        /** Me ha dicho «no me mandes tu cámara» ([ESTADO_NO_ME_MANDES_VIDEO]): no le sale mi cámara. */
        var noLeMando = false

        /**
         * Su cámara está entre las [MAX_CAMARAS] que quiero recibir; si no, le digo que no me la mande. Empieza en no:
         * hasta que la elija, no me llega (así nunca bajo más de cuatro, ni un momento).
         */
        var laQuiero = false
        var queridaDesdeMs = 0L

        /** Está entre las [MAX_CAMARAS] primeras cámaras que veo: las demás no se descodifican. */
        var videoPinta = false

        /** En mi onion: el camino suyo por el que le mando mi vídeo. Siempre el mismo mientras tenga sitio (el orden). */
        var caminoVideo = -1
    }

    private class Sala(
        val groupId: String,
        val id: ByteArray,
        val inicioMs: Long,
        val empezadaPorMi: Boolean,
        val clase: ClaseSala = ClaseSala.LLAMADA,
        /** En un directo, quién emite (yo, si lo empecé). */
        val emisor: String? = null,
    ) {
        /**
         * Si quienes entran pueden saber quién más está. En una sala de grupo,
         * sí (G8: todos son miembros). En un directo para contactos (§10),
         * NO: no sale ni la lista de `SALA_VALE`, ni la de `SALA_NO`, ni
         * ningún `DENTRO`. Lo fija
         * `GestorSalaJvmTest.enUnDirectoParaContactosNoSaleNiUnPeerIdAjeno`.
         */
        val presentesVisibles: Boolean get() = clase != ClaseSala.DIRECTO_CONTACTOS
        val directo: Boolean get() = clase != ClaseSala.LLAMADA

        /** Emito yo este directo. */
        val soyEmisor: Boolean get() = directo && empezadaPorMi

        /** Si en este grupo puedo hablar (no estoy en solo lectura). Lo refresca el repaso. */
        var puedoHablar = true

        /** Mi papel. Bajo el cerrojo del gestor, como todo lo de la sala. */
        var soyHablante = true
        var hablanteDesdeMs = 0L
        var pidoPalabra = false

        /** Pedí la palabra con todos los sitios ocupados: cuando quede uno, se avisa (una vez). */
        var esperoSitio = false

        /** Emito un directo para contactos: a quién avisé (los únicos que pueden entrar). */
        val invitados = LinkedHashSet<String>()

        /** Emito un directo: a quién le he dado la palabra. */
        val conPalabra = HashSet<String>()

        /** Emito un directo: peticiones de palabra a las que dije «Ahora no» (hasta que la retiren). */
        val palabraDenegada = HashSet<String>()

        /** De cuáles ya avisé a la pantalla de que piden la palabra. */
        val peticionAvisada = HashSet<String>()

        /**
         * Gente que está dentro escuchando, con la que no tengo enlace porque
         * yo también escucho: peer → quiénes (de los que hablan) me lo dicen.
         */
        val oyentesVistos = HashMap<String, HashSet<String>>()

        /** Micro y altavoz, o solo altavoz: lo que está arrancado ahora. */
        var mediosConMicro = false

        // ---- Vídeo (§7) ----

        /** Se empezó como videollamada (lo dice su anuncio o su timbre). */
        var conVideo = false

        /** Este aparato pinta vídeo: es lo que dice mi «puedo ver vídeo». Se fija al entrar. */
        var veoVideo = false

        /** Mi cámara, y desde cuándo. */
        var camara = false
        var camaraDesdeMs = 0L

        /** Mi pantalla compartida (su propio flujo), y desde cuándo. Independiente de la cámara. */
        var pantalla = false
        var pantallaDesdeMs = 0L

        /**
         * Suben cada vez que empieza o se para la cámara, y la pantalla: un fotograma de una que se está parando llega con
         * la generación vieja y se tira.
         */
        var generacionVideo = 0
        var generacionPantalla = 0
        var ultimaClavePantallaMs = 0L

        /** La empecé yo como videollamada: mi cámara se enciende sola cuando entra el primero. */
        var camaraAlEmpezar = false
        var mediosVideo: MediosVideoSala? = null
        var hiloVideo = false
        var ultimaClaveMs = 0L

        val idHex = id.aHex()
        var transporte = 0L
        var onion: String? = null
        val enlaces = LinkedHashMap<String, Enlace>()

        /** Los caminos de MI onion que ya se sabe de quién son. */
        val caminoDe = HashMap<Int, Enlace>()

        /** Gente que está dentro según otros, con quien aún no tengo ni enlace ni sitio: peer → desde cuándo lo sé. */
        val pendientes = HashMap<String, Long>()

        /** Quién me dijo que cada pendiente está dentro, y con cuáles ya esperé una vez su `SALA_ENTRO`. */
        val avalDe = HashMap<String, String>()
        val esperados = HashSet<String>()
        var medios: MediosLlamada? = null
        var mezcla: MezclaSala? = null

        /** Las cámaras que he elegido ver a mano (al tocar su tesela, 01-12), la última la primera. */
        val elegidas = ArrayList<String>()

        /** Las teselas de la página que se ve (las dice la interfaz). */
        var visibles: Set<String> = emptySet()

        /** Cuándo se le oyó por última vez a cada uno: «las últimas que han hablado». */
        val ultimaVoz = HashMap<String, Long>()
        val salida = ArrayList<ByteArray>()
        var silenciado = false
        var distorsion = false
        var altavoz = false
        var tuvoAlguien = false

        /**
         * Alguien ha contestado a mi «Unirse» (o me ha pedido enlace a mí): la
         * llamada existe. Desde entonces ya no vale «nadie contesta: ha
         * terminado»; lo que pase con ese enlace es cosa de sus reintentos.
         */
        var contestaron = false

        /** «Unirse»: quién me ha dicho ya que no está en esta sala. No se le vuelve a preguntar porque otro, que también se fue, diga que lo dejó dentro (O213). */
        val yaNoEstan = HashSet<String>()

        /** «Unirse»: alguien me ha dicho que no por otra cosa (está en otra llamada, no las tiene activadas, los dos escuchamos…): por él no se sabe si la sala sigue. */
        var otroNo = false

        /** «Unirse»: a quién le he mandado ya un `SALA_ENTRO`, y cuándo salió el primero. */
        val preguntados = HashSet<String>()
        var primerEntroMs = 0L

        /** «Unirse» (O226): ya se ha preguntado al resto del grupo (una vez por entrada), y si con eso quedó preguntado el grupo entero. */
        var restoPreguntado = false
        var restoEntero = false
        var soloDesde = 0L
        var ultimoCierrePorFallo = false
        var dentroEnviado: List<String> = emptyList()
        val ultimaEntrada = HashMap<String, Long>()
        var terminada = false
        var tareas: HiloUnico? = null
    }

    private var s: Sala? = null

    /**
     * Solo para la prueba que fija que **quien dice que habla sin tener la
     * palabra no suena** (`GestorSalaJvmTest`): con esto a true, este gestor
     * se porta como un cliente que no respeta el directo y toma la palabra
     * sin que se la den. Ninguna pantalla lo toca.
     */
    @kotlin.concurrent.Volatile
    internal var pruebaTomaLaPalabraSinPermiso = false

    /** Solo en pruebas: hace de una versión anterior al 01-12, que ni pone ni mira [ESTADO_NO_ME_MANDES_VIDEO]. */
    internal var pruebaVersionSinElBit = false

    /** Un contador que se puede sumar desde varios hilos (para el diagnóstico de abajo). */
    private class Contador {
        private val c = Cerrojo()
        private var n = 0L
        fun sumar() = bloqueado(c) { n++ }
        fun valor() = bloqueado(c) { n }
    }

    private val diagRecibidos = HashMap<String, Contador>()
    private val diagEnviados = HashMap<String, Contador>()

    /**
     * Diagnóstico, solo de lectura (01-12-2026, para medir por Tor el tope por quien mira): cuántos mensajes de vídeo de
     * cámara me han llegado de cada uno y cuántos le he mandado a cada uno desde que se creó este gestor. No sale de aquí.
     */
    fun diagnosticoVideo(): Pair<Map<String, Long>, Map<String, Long>> = bloqueado(cerrojo) {
        diagRecibidos.mapValues { it.value.valor() } to diagEnviados.mapValues { it.value.valor() }
    }

    /**
     * Solo para las pruebas que mezclan este gestor con uno **de antes del
     * arreglo de O213** (`GestorSalaJvmTest`, `SalaMotorJvmTest`): con esto a
     * true se porta como aquel. Ni atiende a quien le dice que se fue después
     * que él, ni cierra la tarjeta de una sala vacía, ni deja de volver a
     * preguntar a quien ya le dijo que no. Ninguna pantalla lo toca.
     */
    @kotlin.concurrent.Volatile
    internal var pruebaComoAntesDeO213 = false

    /** Solo para el control de las pruebas de O226: a true, «Unirse» no pregunta al resto del grupo, como antes. Ninguna pantalla lo toca. */
    @kotlin.concurrent.Volatile
    internal var pruebaComoAntesDeO226 = false

    /** A cuántos se pregunta en [preguntarAlResto]; las pruebas lo bajan para ver qué pasa cuando no llega a todo el grupo. */
    @kotlin.concurrent.Volatile
    internal var maxPreguntarAlResto = MAX_PREGUNTAR_AL_RESTO

    /** La última sala de la que salí (§6.4, O213). Todo bajo el cerrojo. */
    private class Recuerdo(
        val idHex: String,
        val id: ByteArray,
        val groupId: String,
        val cuandoMs: Long,
        enCurso: List<String>,
        aLaVista: Collection<String>,
        /** Salí por las buenas de una llamada dejando a alguien dentro: si luego me consta que se fueron todos, puedo decirlo yo. */
        val puedoAnunciar: Boolean,
    ) {
        /** A quién dejé dentro, que yo sepa: se le dice a quien pregunte, y por ellos se vuelve. Quien me dice después que también se fue sale de aquí. */
        val dentro = LinkedHashSet(enCurso)

        /** Todos los que tenía a la vista al salir (enlazados, a medio enlazar o solo vistos). */
        val alSalir: Set<String> = HashSet(aLaVista)

        /** De ellos, quién no me ha dicho aún que se fue. */
        val sinDespedirse = HashSet(aLaVista)
        var finDicho = false
    }

    private var recuerdo: Recuerdo? = null

    /** Salas a las que quise unirme y **nadie contestó** (ni que sí ni que no): idSala → cuándo. Bajo el cerrojo. */
    private val sinContestar = HashMap<String, Long>()

    private fun publicar(e: EstadoSala) {
        estado = e
        runCatching { alCambiar?.invoke(e) }.onFailure { Log.w(TAG, "Interfaz de la sala caída", it) }
        runCatching { alCambiarSistema?.invoke(e) }.onFailure { Log.w(TAG, "Aviso del sistema de la sala caído", it) }
    }

    private fun evento(e: EventoSala) {
        runCatching { alEvento?.invoke(e) }.onFailure { Log.w(TAG, "Evento de la sala sin atender", it) }
    }

    // ---------------- Lo que pide la interfaz ----------------

    /**
     * Empieza una llamada en [groupId] y avisa con timbre a [timbrar] (hasta 8, §6.2).
     * Con [directo], es un directo para el grupo (§10): emito yo y los demás
     * entran a escuchar.
     */
    fun empezar(groupId: String, timbrar: List<String> = emptyList(), directo: Boolean = false, conVideo: Boolean = false): EntrarSala {
        val yo = senal.miPeerId
        if (!senal.sigoEnElGrupo(groupId)) return EntrarSala.FUERA_DEL_GRUPO
        if (!senal.activadasEn(groupId)) return EntrarSala.SIN_ACTIVAR
        if (!senal.puedeHablar(groupId, yo)) return EntrarSala.SOLO_LECTURA
        if (!senal.puedeEmpezar(groupId)) return EntrarSala.SIN_PERMISO
        if (directo && !runCatching { medios().hayMicrofono() }.getOrDefault(true)) return EntrarSala.SIN_MICRO
        val clase = if (directo) ClaseSala.DIRECTO_GRUPO else ClaseSala.LLAMADA
        // «Videollamada» solo cambia cómo se anuncia y que mi cámara se enciende sola: la sala es la misma (§7.1).
        val video = conVideo && runCatching { videoDisponible() }.getOrDefault(false)
        val marcas = (if (directo) Grupo.SALA_MARCA_DIRECTO else 0) or (if (video) Grupo.SALA_MARCA_VIDEO else 0)
        return entrar(groupId, CryptoPrimitives.randomBytes(SalaPayload.ID_BYTES), empezadaPorMi = true, clase = clase, emisor = if (directo) yo else null, conVideo = video) { sala ->
            runCatching { senal.anunciar(groupId, sala.id, Grupo.SALA_EMPIEZA, marcas) }
                .onFailure { Log.w(TAG, "No se pudo anunciar la llamada", it) }
            val huella = SalaPayload.huellaGrupo(groupId)
            val marcasTimbre = SalaPayload.MARCA_HABLANTE or (if (directo) SalaPayload.MARCA_DIRECTO else 0) or
                (if (video) SalaPayload.MARCA_MANDO_VIDEO else 0)
            for (p in timbrar.distinct().take(MAX_HABLANTES)) {
                runCatching { senal.enviar(p, SalaPayload.Timbre(sala.id, huella, marcasTimbre)) }
            }
        }
    }

    /**
     * Empieza un **directo para contactos** (§10): emito yo, y a cada uno de
     * [contactos] le llega el aviso a su chat conmigo, sin timbre. Solo a
     * quienes tienen las llamadas activadas conmigo y yo con ellos; los demás
     * se quedan fuera sin más. **Quien escucha no sabe quién más escucha.**
     */
    fun empezarDirecto(contactos: List<String>): EntrarSala {
        val yo = senal.miPeerId
        val quienes = contactos.distinct().filter { it != yo && senal.llamadasCon(it) }.take(MAX_PERSONAS - 1)
        if (quienes.isEmpty()) return EntrarSala.SIN_CONTACTOS
        if (!runCatching { medios().hayMicrofono() }.getOrDefault(true)) return EntrarSala.SIN_MICRO
        return entrar("", CryptoPrimitives.randomBytes(SalaPayload.ID_BYTES), empezadaPorMi = true, clase = ClaseSala.DIRECTO_CONTACTOS, emisor = yo, invitados = quienes) { sala ->
            for (p in quienes) {
                runCatching { senal.avisarDirecto(p, sala.id, Grupo.SALA_EMPIEZA, Grupo.SALA_MARCA_DIRECTO) }
                    .onFailure { Log.w(TAG, "Directo sin avisar a ${p.take(8)}", it) }
            }
        }
    }

    /**
     * Se une a la sala [idSalaHex] de [groupId] preguntando a [preguntarA] (quien la empezó, o quien me timbró).
     * [directoDe]: si es un directo, quién emite (lo dice la tarjeta); se entra a escuchar.
     */
    fun unirse(groupId: String, idSalaHex: String, preguntarA: List<String>, directoDe: String? = null, conVideo: Boolean = false): EntrarSala {
        val id = runCatching { idSalaHex.hexABytes() }.getOrNull()?.takeIf { it.size == SalaPayload.ID_BYTES } ?: return EntrarSala.HECHO
        // Si salí de esa misma sala (también si la empecé yo y por eso su tarjeta no dice a quién
        // preguntar), los primeros a quienes pregunto son los que dejé dentro.
        val dejados = bloqueado(cerrojo) { recuerdo?.takeIf { it.idHex == idSalaHex.lowercase() && reloj() - it.cuandoMs < RECUERDO_MS }?.dentro?.toList() } ?: emptyList()
        val clase = if (directoDe != null) ClaseSala.DIRECTO_GRUPO else ClaseSala.LLAMADA
        // Quien se une a una videollamada entra con la cámara apagada: la enciende él si quiere.
        return entrar(groupId, id, empezadaPorMi = false, clase = clase, emisor = directoDe, conVideo = conVideo) { sala ->
            // En un directo se pregunta primero a quien emite: es el único con quien hace falta enlace.
            val candidatos = (listOfNotNull(directoDe) + preguntarA + dejados).filter { it != senal.miPeerId }.distinct()
            if (candidatos.isEmpty()) {
                // Ni la tarjeta dice a quién preguntar ni me acuerdo de nadie: al resto del grupo (O226), si lo hay.
                if (!preguntarAlResto(sala)) terminar(sala, FinSala.TERMINADA)
                return@entrar
            }
            for (p in candidatos) enlazar(sala, p, aval = p, presentar = true)
        }
    }

    /** Entra a escuchar el directo para contactos [idSalaHex] de [emisor] (§10): un solo enlace, con él. */
    fun unirseADirecto(emisor: String, idSalaHex: String): EntrarSala {
        val id = runCatching { idSalaHex.hexABytes() }.getOrNull()?.takeIf { it.size == SalaPayload.ID_BYTES } ?: return EntrarSala.HECHO
        if (emisor == senal.miPeerId) return EntrarSala.HECHO
        if (!senal.llamadasCon(emisor)) return EntrarSala.SIN_LLAMADAS
        return entrar("", id, empezadaPorMi = false, clase = ClaseSala.DIRECTO_CONTACTOS, emisor = emisor) { sala ->
            enlazar(sala, emisor, aval = emisor, presentar = false)
        }
    }

    private fun entrar(
        groupId: String,
        id: ByteArray,
        empezadaPorMi: Boolean,
        clase: ClaseSala = ClaseSala.LLAMADA,
        emisor: String? = null,
        invitados: List<String> = emptyList(),
        conVideo: Boolean = false,
        alPublicar: (Sala) -> Unit,
    ): EntrarSala {
        val yo = senal.miPeerId
        var puedoHablar = true
        if (clase != ClaseSala.DIRECTO_CONTACTOS) {
            if (!senal.sigoEnElGrupo(groupId)) return EntrarSala.FUERA_DEL_GRUPO
            if (!senal.activadasEn(groupId)) return EntrarSala.SIN_ACTIVAR
            puedoHablar = senal.puedeHablar(groupId, yo)
        }
        // Mi papel al entrar (§5.1): en una llamada, hablo si puedo (en solo
        // lectura se entra a escuchar, §6.1); en un directo, solo quien emite.
        val quiereHablar = if (clase == ClaseSala.LLAMADA) puedoHablar else emisor == yo
        val veo = runCatching { videoDisponible() }.getOrDefault(false)
        val sala = bloqueado(cerrojo) {
            val actual = s
            if (actual != null) {
                return if (actual.id.contentEquals(id)) EntrarSala.YA_DENTRO else EntrarSala.EN_OTRA_LLAMADA
            }
            if (!turno.tomar(this)) return EntrarSala.EN_OTRA_LLAMADA
            Sala(groupId, id, reloj(), empezadaPorMi, clase, emisor).also {
                it.soyHablante = quiereHablar
                it.puedoHablar = puedoHablar
                it.silenciado = microCerradoAlEntrar
                it.veoVideo = veo
                it.conVideo = conVideo
                it.camaraAlEmpezar = conVideo && empezadaPorMi && veo && quiereHablar
                it.invitados.addAll(invitados)
                it.tareas = HiloUnico("privchat-sala-tareas")
                s = it
            }
        }
        // Sin micrófono en este aparato (un PC sin él, como el Mac mini de las pruebas, o un teléfono sin el permiso).
        // En una LLAMADA se entra hablando y se manda silencio, como en la 1:1 (decisión del usuario del 08-11); cambiado
        // el 01-12-2026: entrando a escuchar (§13.3, «mandar silencio sería ocupar sitio de hablante para nada») el Mac
        // no salía en el mosaico de nadie ni tenía cámara, pantalla ni voz distorsionada. Se le dice igual. En un
        // directo, como estaba: quien no emite escucha, y quien emite lo emite igual.
        if (quiereHablar && emisor != yo && !runCatching { medios().hayMicrofono() }.getOrDefault(true)) {
            if (clase != ClaseSala.LLAMADA) bloqueado(cerrojo) { sala.soyHablante = false }
            evento(EventoSala.SinMicro)
        }
        publicarActiva(sala)
        HiloUnico("privchat-sala-cadencia").also { h ->
            h.ejecutar { bucleCadencia(sala) }
            h.apagar()
        }
        sala.tareas?.ejecutar {
            val semilla = CryptoPrimitives.randomBytes(32)
            // Dos caminos por cada otro (hasta 31 si hablo: cada oyente es un
            // enlace), y el margen para los que se rehacen mientras el viejo
            // aún no ha muerto.
            val pub = runCatching { transporte.salaPublicar(semilla, MAX_CAMINOS_ONION) }.getOrNull()
            semilla.fill(0)
            if (pub == null) {
                terminar(sala, FinSala.SIN_TOR)
                return@ejecutar
            }
            val sigue = bloqueado(cerrojo) {
                if (sala.terminada) {
                    false
                } else {
                    sala.transporte = pub.first
                    sala.onion = pub.second
                    true
                }
            }
            if (!sigue) {
                runCatching { transporte.llamadaCerrar(pub.first) }
                return@ejecutar
            }
            HiloUnico("privchat-sala-onion").also { h ->
                h.ejecutar { bucleLector(sala, pub.first, null) }
                h.apagar()
            }
            alPublicar(sala)
        }
        return EntrarSala.HECHO
    }

    // ---------------- Papeles: hablar y escuchar (§5.1, §10) ----------------

    /** «Pasar a escuchar» (§14.4): dejo de emitir y sigo oyendo a los demás. False si aquí no se puede. */
    fun pasarAEscuchar(): Boolean {
        val sala = bloqueado(cerrojo) { s } ?: return false
        if (!bloqueado(cerrojo) { puedoPasarAEscuchar(sala) }) return false
        escuchar(sala)
        return true
    }

    /**
     * «Pedir la palabra» (§14.4, §14.6). En una llamada se pasa a hablar si
     * hay sitio. En un directo para un grupo se le pide a quien emite; cuando
     * la da, **el micrófono no se abre solo**: hay que volver a pulsar (y es
     * esta misma función la que entonces contesta [PedirPalabra.HABLANDO]).
     */
    fun pedirPalabra(): PedirPalabra {
        val sala = bloqueado(cerrojo) { s } ?: return PedirPalabra.NO_SE_PUEDE
        if (bloqueado(cerrojo) { sala.soyHablante }) return PedirPalabra.HABLANDO
        // En un directo para contactos hablar sería enlazarme con todos los
        // que escuchan: enseñarles quién soy y enseñarme a mí quiénes son.
        if (sala.clase == ClaseSala.DIRECTO_CONTACTOS) return PedirPalabra.NO_SE_PUEDE
        if (!senal.puedeHablar(sala.groupId, senal.miPeerId)) return PedirPalabra.NO_SE_PUEDE
        // En una llamada se habla también sin micrófono (con silencio, 01-12); en un directo, no.
        if (sala.clase != ClaseSala.LLAMADA && !runCatching { medios().hayMicrofono() }.getOrDefault(true)) return PedirPalabra.SIN_MICRO
        val r = bloqueado(cerrojo) {
            if (sala.terminada) return PedirPalabra.NO_SE_PUEDE
            // Quien emite acaba de decir «Ahora no» y aún no le consta que retiré la petición: hasta entonces no se pide otra.
            if (sala.clase == ClaseSala.DIRECTO_GRUPO && sala.enlaces[sala.emisor]?.let { it.meDiceQueNo && !it.meDaPalabra } == true) return PedirPalabra.NO_SE_PUEDE
            when {
                sala.clase == ClaseSala.DIRECTO_GRUPO && !pruebaTomaLaPalabraSinPermiso && sala.enlaces[sala.emisor]?.meDaPalabra != true -> {
                    sala.pidoPalabra = true
                    PedirPalabra.PEDIDA
                }
                hablantesAhora(sala) >= MAX_HABLANTES -> {
                    sala.pidoPalabra = true
                    sala.esperoSitio = true
                    PedirPalabra.SIN_SITIO
                }
                else -> {
                    sala.soyHablante = true
                    sala.hablanteDesdeMs = reloj()
                    sala.pidoPalabra = false
                    sala.esperoSitio = false
                    sala.silenciado = microCerradoAlEntrar
                    PedirPalabra.HABLANDO
                }
            }
        }
        if (r == PedirPalabra.HABLANDO) {
            cambiarMedios(sala)
            if (!bloqueado(cerrojo) { sala.soyHablante }) {
                // El micrófono no ha arrancado: sigo escuchando.
                reajustar(sala)
                publicarActiva(sala)
                return PedirPalabra.SIN_MICRO
            }
            // Quien habla tiene enlace con todos: también con los que escuchan.
            val vistos = bloqueado(cerrojo) {
                sala.oyentesVistos.entries.map { it.key to it.value.firstOrNull() }.also { sala.oyentesVistos.clear() }
            }
            for ((p, aval) in vistos) sala.tareas?.ejecutar { enlazar(sala, p, aval = aval, presentar = true) }
        }
        reajustar(sala)
        publicarActiva(sala)
        return r
    }

    /** Retira mi petición de palabra. */
    fun dejarDePedir() {
        val sala = bloqueado(cerrojo) { s } ?: return
        bloqueado(cerrojo) {
            if (!sala.pidoPalabra) return
            sala.pidoPalabra = false
            sala.esperoSitio = false
        }
        reajustar(sala)
        publicarActiva(sala)
    }

    /** Emito un directo para un grupo: «Dar la palabra» a [peerId]. False si no caben más hablando o no puede hablar. */
    fun darPalabra(peerId: String): Boolean {
        val sala = bloqueado(cerrojo) { s } ?: return false
        if (sala.clase != ClaseSala.DIRECTO_GRUPO || !sala.soyEmisor) return false
        if (!senal.puedeHablar(sala.groupId, peerId)) return false
        bloqueado(cerrojo) {
            if (sala.terminada || sala.enlaces[peerId]?.cerrado != false) return false
            if (peerId !in sala.conPalabra) {
                if (1 + sala.conPalabra.size >= MAX_HABLANTES) return false
                sala.conPalabra.add(peerId)
            }
            sala.palabraDenegada.remove(peerId)
        }
        reajustar(sala)
        publicarActiva(sala)
        return true
    }

    /** Emito un directo: le retiro la palabra a [peerId], que vuelve a escuchar. */
    fun quitarPalabra(peerId: String) {
        val sala = bloqueado(cerrojo) { s } ?: return
        if (!bloqueado(cerrojo) { sala.soyEmisor && sala.conPalabra.remove(peerId) }) return
        reajustar(sala)
        publicarActiva(sala)
    }

    /**
     * Emito un directo: «Ahora no» a la petición de [peerId]. **Se le dice** (O202): por su enlace sale
     * [ESTADO_AHORA_NO] mientras siga constando que la pide; su aparato retira la petición y se lo cuenta.
     */
    fun ahoraNo(peerId: String) {
        val sala = bloqueado(cerrojo) { s } ?: return
        bloqueado(cerrojo) { if (sala.soyEmisor && sala.enlaces[peerId]?.pidePalabra == true) sala.palabraDenegada.add(peerId) }
        reajustar(sala)
        publicarActiva(sala)
    }

    /** Bajo el cerrojo. Quien emite un directo no escucha; y en una llamada no se deja la sala sin nadie que hable. */
    private fun puedoPasarAEscuchar(sala: Sala): Boolean =
        sala.soyHablante && !sala.soyEmisor && !sala.terminada &&
            (sala.directo || sala.enlaces.values.any { it.hablante && it.estado == EstadoEnlace.EN_CURSO && !it.cerrado })

    /** Bajo el cerrojo: cuántos hablan, contándome. Los que aún no han dicho su papel cuentan. */
    private fun hablantesAhora(sala: Sala): Int =
        (if (sala.soyHablante) 1 else 0) + sala.enlaces.values.count { it.hablante && !it.cerrado && it.estado != EstadoEnlace.SIN_SESION }

    /** Dejo de hablar: el micro se cierra de verdad (no es silenciar), se dice por cada enlace, y los enlaces con quienes escuchan sobran. */
    private fun escuchar(sala: Sala) {
        bloqueado(cerrojo) {
            if (sala.terminada || !sala.soyHablante) return
            sala.soyHablante = false
            sala.hablanteDesdeMs = 0L
            sala.salida.clear()
        }
        // La cámara y la pantalla son de quien habla (§5.1): al pasar a escuchar se apagan.
        apagarCamara(sala)
        apagarPantalla(sala)
        cambiarMedios(sala)
        reajustar(sala)
        publicarActiva(sala)
    }

    /** Las marcas de mi `SALA_ENTRO` o mi `SALA_VALE`: mi papel y si este aparato pinta vídeo (§7.1). Bajo el cerrojo. */
    private fun marcasDeEnlace(sala: Sala): Int =
        (if (sala.soyHablante) SalaPayload.MARCA_HABLANTE else 0) or (if (sala.veoVideo) SalaPayload.MARCA_VEO_VIDEO else 0)

    /** Las marcas que le tocan a [e] ahora mismo. Bajo el cerrojo. */
    private fun misMarcas(sala: Sala, e: Enlace): Int =
        (if (sala.soyHablante) ESTADO_HABLANTE else 0) or
            (if (sala.camara && sala.soyHablante) ESTADO_CAMARA else 0) or
            (if (sala.pantalla && sala.soyHablante) ESTADO_PANTALLA else 0) or
            (if (sala.pidoPalabra) ESTADO_PIDE_PALABRA else 0) or
            (if (sala.veoVideo && !e.laQuiero && !pruebaVersionSinElBit) ESTADO_NO_ME_MANDES_VIDEO else 0) or
            (if (sala.clase == ClaseSala.DIRECTO_GRUPO && sala.soyEmisor && e.peerId in sala.conPalabra) ESTADO_TE_DOY_PALABRA else 0) or
            (if (sala.clase == ClaseSala.DIRECTO_GRUPO && sala.soyEmisor && e.peerId in sala.palabraDenegada && e.peerId !in sala.conPalabra) ESTADO_AHORA_NO else 0)

    /**
     * Si a [e] se le deja sonar aquí. Bajo el cerrojo. Lo que alguien dice de
     * sí mismo no basta: en una llamada no habla quien está en solo lectura;
     * en un directo para un grupo, además de quien emite, solo aquellos a
     * quienes **quien emite** dice que ha dado la palabra; en uno para
     * contactos, solo quien emite.
     */
    private fun autorizado(sala: Sala, e: Enlace): Boolean {
        if (!e.hablante) return false
        return when (sala.clase) {
            ClaseSala.LLAMADA -> e.puedeHablar
            ClaseSala.DIRECTO_CONTACTOS -> e.peerId == sala.emisor
            ClaseSala.DIRECTO_GRUPO -> e.peerId == sala.emisor || (
                e.puedeHablar && if (sala.soyEmisor) e.peerId in sala.conPalabra
                else sala.enlaces[sala.emisor]?.dice?.get(SalaPayload.peerCorto(e.peerId)) == true
                )
        }
    }

    /**
     * Tras cualquier cambio de papeles (el mío, el de otro, lo que dice quien
     * emite): manda mi `ESTADO` por los enlaces donde ha cambiado, pone o
     * quita cada voz de la mezcla, apunta los enlaces que sobran (entre dos
     * que escuchan no hay enlace; los cierra el repaso, con un margen) y dice
     * a quién tengo dentro si ha cambiado.
     */
    private fun reajustar(sala: Sala) {
        val ahora = reloj()
        val estados = ArrayList<Pair<Enlace, ByteArray>>()
        val poner = ArrayList<Enlace>()
        val quitar = ArrayList<String>()
        val mezcla = bloqueado(cerrojo) {
            if (sala.terminada) return
            val mezcla = sala.mezcla
            for (e in sala.enlaces.values) {
                if (e.cerrado) continue
                val canal = e.canal
                if (e.estado == EstadoEnlace.EN_CURSO && canal != null) {
                    val marcas = misMarcas(sala, e)
                    if (marcas != e.estadoEnviado) {
                        e.estadoEnviado = marcas
                        e.revMia++
                        estados.add(e to canal.cifrar(ESTADO, EscritorBytes(5).putInt(e.revMia).put(marcas.toByte()).array()))
                    }
                }
                val debe = autorizado(sala, e) && e.estado == EstadoEnlace.EN_CURSO
                if (debe && !e.suena && mezcla != null) {
                    e.suena = true
                    poner.add(e)
                } else if (!autorizado(sala, e) && e.suena) {
                    e.suena = false
                    quitar.add(e.peerId)
                }
                if (!sala.soyHablante && !e.hablante) {
                    if (e.sobraDesdeMs == 0L) e.sobraDesdeMs = ahora
                } else {
                    e.sobraDesdeMs = 0L
                }
            }
            mezcla
        }
        for ((e, datos) in estados) mandar(sala, e, datos)
        for (e in poner) mezcla?.poner(e.peerId, e.bufer)
        for (p in quitar) mezcla?.quitar(p)
        anunciarDentro(sala)
    }

    /** Lo que [e] dice de sí mismo por el enlace (`ESTADO`, o las marcas de un `PING`), si no es más viejo que lo último que dijo. */
    private fun aplicarEstado(sala: Sala, e: Enlace, rev: Int, marcas: Int) {
        var pide = false
        var meLaDa = false
        var meLaQuita = false
        var meLaNiega = false
        var cambioCamara = false
        var soloCamara = false
        var cambioPantalla: Boolean? = null
        bloqueado(cerrojo) {
            if (e.cerrado || sala.terminada || rev <= e.revSuya) return
            e.revSuya = rev
            // «No me mandes tu cámara»: vale ya, cambie o no lo demás (el hilo del vídeo lo mira en cada vuelta).
            e.noLeMando = marcas and ESTADO_NO_ME_MANDES_VIDEO != 0 && !pruebaVersionSinElBit
            // En un directo para contactos solo emite quien lo empezó, diga lo que diga quien escucha.
            val habla = marcas and ESTADO_HABLANTE != 0 && (sala.clase != ClaseSala.DIRECTO_CONTACTOS || e.peerId == sala.emisor)
            val pidePalabra = marcas and ESTADO_PIDE_PALABRA != 0
            val meDa = marcas and ESTADO_TE_DOY_PALABRA != 0 && sala.clase == ClaseSala.DIRECTO_GRUPO && e.peerId == sala.emisor
            val meDiceNo = marcas and ESTADO_AHORA_NO != 0 && sala.clase == ClaseSala.DIRECTO_GRUPO && e.peerId == sala.emisor
            // La cámara es de quien habla: la de quien dice que escucha no cuenta.
            val camara = habla && marcas and ESTADO_CAMARA != 0
            // La pantalla, por su propio flujo (opción B): independiente de la cámara.
            val pantalla = habla && marcas and ESTADO_PANTALLA != 0
            if (camara != e.camara) {
                e.camara = camara
                e.camaraDesdeMs = if (camara) reloj() else 0L
                // Cada encendido empieza de cero: flujo nuevo, descodificador nuevo.
                e.receptorVideo = EncuadreVideo.Receptor()
                e.videoNoDisponible = false
                cambioCamara = true
            }
            if (pantalla != e.pantalla) {
                e.pantalla = pantalla
                e.pantallaDesdeMs = if (pantalla) reloj() else 0L
                e.receptorPantalla = EncuadreVideo.Receptor()
                e.pantallaNoDisponible = false
                cambioPantalla = pantalla
            }
            if (habla == e.hablante && pidePalabra == e.pidePalabra && meDa == e.meDaPalabra && meDiceNo == e.meDiceQueNo) {
                if (!cambioCamara && cambioPantalla == null) return
                soloCamara = true
            }
            if (soloCamara) return@bloqueado
            // Quien tenía la palabra en mi directo y deja de hablar la ha devuelto: para volver a hablar, la pide otra vez.
            if (e.hablante && !habla && sala.soyEmisor) sala.conPalabra.remove(e.peerId)
            if (!pidePalabra) {
                sala.palabraDenegada.remove(e.peerId)
                sala.peticionAvisada.remove(e.peerId)
            } else if (!e.pidePalabra && sala.soyEmisor && e.peerId !in sala.conPalabra && sala.peticionAvisada.add(e.peerId)) {
                pide = true
            }
            meLaDa = meDa && !e.meDaPalabra
            meLaQuita = !meDa && e.meDaPalabra
            e.hablante = habla
            e.pidePalabra = pidePalabra
            e.meDaPalabra = meDa
            if (meLaDa) sala.pidoPalabra = false
            // «Ahora no» (O202): si la estaba pidiendo, la petición se retira aquí y se le dice a la persona.
            if (meDiceNo && !e.meDiceQueNo && sala.pidoPalabra && !meDa) {
                sala.pidoPalabra = false
                sala.esperoSitio = false
                meLaNiega = true
            }
            e.meDiceQueNo = meDiceNo
        }
        if (pide) evento(EventoSala.PidePalabra(e.peerId))
        if (meLaNiega) evento(EventoSala.AhoraNo)
        if (meLaDa) evento(EventoSala.TienesPalabra)
        if (meLaQuita && bloqueado(cerrojo) { sala.soyHablante }) {
            escuchar(sala)
            evento(EventoSala.SinPalabra)
        }
        if (cambioCamara || cambioPantalla != null) {
            // Encienda o apague: lo que hubiera de su imagen se suelta (al encender, su flujo empieza de cero).
            bloqueado(cerrojo) { sala.mediosVideo }?.let { mv ->
                if (cambioCamara) runCatching { mv.soltar(e.peerId) }
                if (cambioPantalla != null) runCatching { mv.soltarPantalla(e.peerId) }
            }
            cambioPantalla?.let { evento(EventoSala.Pantalla(e.peerId, it)) }
            revisarCamaras(sala)
            reintentarNoDisponibles(sala)
            // Alguien enciende su cámara: las pantallas, listas antes de decírselo a la interfaz (que saca de ellas las imágenes).
            if (bloqueado(cerrojo) { e.camara || e.pantalla }) videoDe(sala)
        }
        reajustar(sala)
        publicarActiva(sala)
    }

    /**
     * Si puedo volver a la sala [idSalaHex] aunque su tarjeta no diga a quién preguntar (la empecé
     * yo): salí de ella dejando a alguien dentro. La pantalla lo usa para ofrecer «Unirse» en mi
     * propia tarjeta.
     */
    fun puedoVolver(idSalaHex: String): Boolean = bloqueado(cerrojo) {
        recuerdo?.let { it.idHex == idSalaHex.lowercase() && reloj() - it.cuandoMs < RECUERDO_MS && it.dentro.isNotEmpty() } == true
    }

    /**
     * Si quise unirme a la sala [idSalaHex] y **nadie contestó** (O213). No se
     * sabe si sigue: su tarjeta sigue ofreciendo «Unirse», pero el botón de
     * llamada del grupo ya no me mete en ella y ofrece empezar otra. Se olvida
     * en cuanto alguien de esa sala da señales (un timbre, un sí).
     */
    fun sinRespuesta(idSalaHex: String): Boolean = bloqueado(cerrojo) {
        sinContestar[idSalaHex.lowercase()]?.let { reloj() - it < RECUERDO_MS } == true
    }

    /** Sale de la sala. Si era el último, el anuncio de que ha terminado va al grupo. */
    fun salir() {
        val sala = bloqueado(cerrojo) { s } ?: return
        terminar(sala, FinSala.SALIDA)
    }

    fun silenciar(si: Boolean) {
        val (sala, m) = bloqueado(cerrojo) {
            val sala = s ?: return
            if (sala.silenciado == si) return
            sala.silenciado = si
            sala to sala.medios
        }
        runCatching { m?.silenciar(si) }
        publicarActiva(sala)
    }

    fun altavoz(si: Boolean) {
        val (sala, m) = bloqueado(cerrojo) {
            val sala = s ?: return
            sala.altavoz = si
            sala to sala.medios
        }
        runCatching { m?.altavoz(si) }
        publicarActiva(sala)
    }

    fun distorsion(si: Boolean) {
        val (sala, m) = bloqueado(cerrojo) {
            val sala = s ?: return
            sala.distorsion = si
            sala to sala.medios
        }
        runCatching { m?.distorsion(si) }
        publicarActiva(sala)
    }

    /** «Silenciar para mí»: local, sin avisar a nadie. */
    fun silenciarParaMi(peerId: String, si: Boolean) {
        val sala = bloqueado(cerrojo) { s } ?: return
        sala.mezcla?.silenciar(peerId, si)
        publicarActiva(sala)
    }

    /**
     * «Quitar de la llamada»: admin y moderadores en una sala de grupo; quien
     * emite, en un directo para contactos. `SALA_FUERA` a cada uno de la sala
     * y a él. En un directo para contactos **solo a él**: decírselo a los
     * demás sería decirles quién escuchaba.
     */
    fun quitar(peerId: String): Boolean {
        val sala = bloqueado(cerrojo) { s } ?: return false
        if (!puedeQuitar(sala, senal.miPeerId)) return false
        val m = SalaPayload.Fuera(sala.id, SalaPayload.peerCorto(peerId))
        val destinos = if (sala.presentesVisibles) {
            bloqueado(cerrojo) { (sala.enlaces.keys + sala.oyentesVistos.keys + peerId).distinct() }
        } else {
            listOf(peerId)
        }
        for (d in destinos) runCatching { senal.enviar(d, m) }
        // **Primero se cierra su enlace, y solo después se le quita de los avisados.** Al revés (como
        // estuvo unas horas el 26-11) queda un rato «un enlace vivo de alguien que no está avisado»,
        // y el repaso ([revisarPertenencia]) lo cierra por su cuenta DESPIDIÉNDOSE: al quitado le
        // llegaba ese `ADIOS` antes que el `SALA_FUERA` y veía «El directo ha terminado» (una de cada
        // cuatro pasadas con motores de verdad, donde avisar tarda lo que tarda la base).
        cerrarEnlace(sala, peerId, avisar = false, porFallo = false)
        val eraInvitado = bloqueado(cerrojo) {
            sala.conPalabra.remove(peerId)
            sala.oyentesVistos.remove(peerId)
            sala.invitados.remove(peerId)
        }
        // Para él, mi directo ha terminado: se le dice, y con eso se cierra su tarjeta y la mía de su
        // chat. Al terminar de verdad ya no está entre los avisados, y sin esto las dos se quedaban
        // «en directo» hasta caducar (visto en la pasada por Tor del 26-11).
        if (eraInvitado && sala.clase == ClaseSala.DIRECTO_CONTACTOS) {
            // Con la marca «quitado»: si este aviso le llega antes que el SALA_FUERA de arriba, sin ella
            // vería «el directo ha terminado» en vez de «te han quitado».
            runCatching { senal.avisarDirecto(peerId, sala.id, Grupo.SALA_TERMINA, Grupo.SALA_MARCA_DIRECTO or Grupo.SALA_MARCA_QUITADO) }
        }
        return true
    }

    /** Quién puede quitar a alguien: en un grupo, admin y moderadores; en un directo para contactos, quien emite. */
    private fun puedeQuitar(sala: Sala, quien: String): Boolean =
        if (sala.clase == ClaseSala.DIRECTO_CONTACTOS) quien == sala.emisor else senal.puedeModerar(sala.groupId, quien)

    /** Si estoy en la sala [idSalaHex] con alguien al otro lado: un `TERMINA` que llegue entonces es de quien se quedó sin red. */
    fun conGente(idSalaHex: String): Boolean = bloqueado(cerrojo) {
        s?.takeIf { it.idHex == idSalaHex && !it.terminada }?.enlaces?.values?.any { it.estado == EstadoEnlace.EN_CURSO } == true
    }

    /** El motor avisa de que la lista del grupo ha cambiado: quien ya no está, fuera (§12). */
    fun alCambiarGrupo(groupId: String) {
        val sala = bloqueado(cerrojo) { s?.takeIf { it.clase != ClaseSala.DIRECTO_CONTACTOS && it.groupId == groupId } } ?: return
        revisarPertenencia(sala)
    }

    /**
     * Quién sigue siendo de la sala y con qué papel puede estar. En un grupo
     * manda su lista (§12): quien ya no es miembro, fuera; quien pasa a solo
     * lectura deja de sonar (y si soy yo, paso a escuchar, §6.1). En un
     * directo para contactos, quien apaga las llamadas en ese chat, fuera.
     */
    private fun revisarPertenencia(sala: Sala) {
        val yo = senal.miPeerId
        val enlazados = bloqueado(cerrojo) { if (sala.terminada) return else sala.enlaces.keys.toList() }
        if (sala.clase == ClaseSala.DIRECTO_CONTACTOS) {
            for (p in enlazados) if (!esDeLaSala(sala, p)) cerrarEnlace(sala, p, avisar = true, porFallo = false)
            return
        }
        if (!senal.sigoEnElGrupo(sala.groupId)) {
            terminar(sala, FinSala.FUERA_DEL_GRUPO)
            return
        }
        val puedo = senal.puedeHablar(sala.groupId, yo)
        val hablaba = bloqueado(cerrojo) {
            sala.puedoHablar = puedo
            sala.soyHablante
        }
        if (!puedo && hablaba) {
            if (sala.soyEmisor) {
                // Quien emite un directo y pasa a solo lectura no puede seguir emitiendo.
                terminar(sala, FinSala.SOLO_LECTURA)
                return
            }
            escuchar(sala)
            evento(EventoSala.SoloLectura)
        }
        var cambio = false
        for (p in enlazados) {
            if (!senal.esMiembro(sala.groupId, p)) {
                cerrarEnlace(sala, p, avisar = false, porFallo = false)
            } else {
                val puede = senal.puedeHablar(sala.groupId, p)
                bloqueado(cerrojo) {
                    val e = sala.enlaces[p]
                    if (e != null && e.puedeHablar != puede) {
                        e.puedeHablar = puede
                        if (!puede) sala.conPalabra.remove(p)
                        cambio = true
                    }
                }
            }
        }
        val vistos = bloqueado(cerrojo) { sala.oyentesVistos.keys.toList() }
        for (p in vistos) {
            if (!senal.esMiembro(sala.groupId, p)) {
                bloqueado(cerrojo) { sala.oyentesVistos.remove(p) }
                cambio = true
            }
        }
        if (cambio) {
            reajustar(sala)
            publicarActiva(sala)
        }
    }

    /**
     * Si [peer] pertenece a esta sala. En un grupo, sus miembros (también los
     * de solo lectura, que escuchan). En un directo para contactos: si emito,
     * aquellos a quienes avisé, mientras sigan con las llamadas activadas en
     * los dos lados; si escucho, nadie más que quien emite.
     */
    private fun esDeLaSala(sala: Sala, peer: String): Boolean = when (sala.clase) {
        ClaseSala.DIRECTO_CONTACTOS ->
            if (sala.soyEmisor) bloqueado(cerrojo) { peer in sala.invitados } && senal.llamadasCon(peer) else peer == sala.emisor
        else -> senal.esMiembro(sala.groupId, peer)
    }

    /** La huella que llevan el `SALA_ENTRO` y el timbre de esta sala: la del grupo, o la de «ningún grupo». */
    private fun huella(sala: Sala): ByteArray =
        if (sala.clase == ClaseSala.DIRECTO_CONTACTOS) SalaPayload.SIN_GRUPO else SalaPayload.huellaGrupo(sala.groupId)

    /** Si [peer] puede hablar en esta sala cuando le toque (no decide si ahora suena: eso es [autorizado]). */
    private fun puedeHablarAqui(sala: Sala, peer: String): Boolean =
        if (sala.clase == ClaseSala.DIRECTO_CONTACTOS) peer == sala.emisor else senal.puedeHablar(sala.groupId, peer)

    // ---------------- Lo que llega por el ratchet ----------------

    /** Engánchese a `ChatEngine.alSala`. No bloquea: lo pesado va a otro hilo. */
    fun alRecibir(peerId: String, m: SalaPayload.Mensaje) {
        val sala = bloqueado(cerrojo) { s?.takeIf { it.id.contentEquals(m.idSala) && !it.terminada } }
        when (m) {
            is SalaPayload.Timbre -> {
                bloqueado(cerrojo) { sinContestar.remove(m.idSala.aHex()) }
                val groupId = senal.grupoDe(m.grupo) ?: return
                if (!senal.activadasEn(groupId) || !senal.puedeHablar(groupId, peerId)) return
                // En otra llamada, o ya dentro, no suena: queda la tarjeta en su chat (§6.6).
                if (bloqueado(cerrojo) { s } != null || turno.ocupadoPorOtro(this)) return
                // Con vídeo o sin él, para que el timbre lo diga (O217): lo trae el propio timbre.
                runCatching { alTimbre?.invoke(groupId, m.idSala.aHex(), peerId, m.marcas and SalaPayload.MARCA_MANDO_VIDEO != 0) }
            }
            is SalaPayload.Entro -> {
                if (sala == null) rechazarEntro(peerId, m) else sala.tareas?.ejecutar { aceptarEntro(sala, peerId, m) }
            }
            is SalaPayload.Vale -> sala?.tareas?.ejecutar { alVale(sala, peerId, m) }
            is SalaPayload.No -> sala?.tareas?.ejecutar { alNo(sala, peerId, m) }
            is SalaPayload.Salgo -> if (sala != null) {
                bloqueado(cerrojo) { sala.oyentesVistos.remove(peerId) }
                cerrarEnlace(sala, peerId, avisar = false, porFallo = false)
            } else {
                seFueTrasDeMi(peerId, m.idSala)
            }
            is SalaPayload.Fuera -> {
                if (sala == null || !puedeQuitar(sala, peerId)) return
                if (m.peer == SalaPayload.peerCorto(senal.miPeerId)) {
                    terminar(sala, FinSala.EXPULSADO)
                } else if (sala.presentesVisibles) {
                    val quien = bloqueado(cerrojo) {
                        sala.oyentesVistos.keys.firstOrNull { SalaPayload.peerCorto(it) == m.peer }?.let { sala.oyentesVistos.remove(it) }
                        sala.enlaces.keys.firstOrNull { SalaPayload.peerCorto(it) == m.peer }
                    }
                    if (quien != null) cerrarEnlace(sala, quien, avisar = false, porFallo = false) else publicarActiva(sala)
                }
            }
            // El directo de un contacto ha terminado (el aviso de que empieza lo
            // atiende el motor, que deja la tarjeta en su chat).
            is SalaPayload.DirectoAviso -> {
                if (sala != null && m.accion == Grupo.SALA_TERMINA && sala.clase == ClaseSala.DIRECTO_CONTACTOS && peerId == sala.emisor) {
                    // Con la marca «quitado» no ha terminado: me han quitado a mí (lo mismo que dice el SALA_FUERA).
                    terminar(sala, if (m.marcas and Grupo.SALA_MARCA_QUITADO != 0) FinSala.EXPULSADO else FinSala.TERMINADA)
                }
            }
        }
    }

    /**
     * Un `SALA_SALGO` de una sala de la que ya salí (O213). Quien me lo manda
     * colgó **sin haberme visto irse** (si no, yo ya no estaba en su lista y no
     * me lo mandaría): colgamos a la vez. Deja de estar entre los que dejé
     * dentro; y cuando me lo han dicho **todos** los que tenía a la vista al
     * salir, la sala está vacía y ninguno lo ha anunciado, porque cada uno vio
     * a los demás dentro. Lo anuncia entonces quien tiene el `peer_id` menor;
     * los demás esperan [Plazos.cederFinMs] por cada uno que va delante y solo
     * lo dicen si para entonces la tarjeta sigue abierta.
     *
     * Con que uno de los que dejé no me lo diga (sigue dentro, o colgó después
     * de verme salir, o no tengo sesión con él), no anuncio nada: él será el
     * último, o lo será otro.
     */
    private fun seFueTrasDeMi(peerId: String, idSala: ByteArray) {
        if (pruebaComoAntesDeO213) return
        val r = bloqueado(cerrojo) {
            val r = recuerdo?.takeIf { it.id.contentEquals(idSala) && reloj() - it.cuandoMs < RECUERDO_MS } ?: return
            r.dentro.remove(peerId)
            if (!r.sinDespedirse.remove(peerId) || r.sinDespedirse.isNotEmpty() || !r.puedoAnunciar || r.finDicho) return
            r.finDicho = true
            r
        }
        val yo = senal.miPeerId
        // Mi turno: cuántos de los que colgaron conmigo van delante. Cada turno es un plazo, para no decirlo todos a la vez.
        val delante = minOf(r.alSalir.count { it < yo }, CEDER_FIN_TURNOS)
        HiloUnico("privchat-sala-fin").also { h ->
            h.ejecutar {
                if (delante > 0) Pestillo(1).esperar(plazos.cederFinMs * delante)
                // He vuelto a entrar en ella (y entonces el fin es cosa de esa otra vez), o el fin ya me ha llegado de otro.
                val volvi = bloqueado(cerrojo) { s?.idHex == r.idHex || recuerdo.let { it != null && it !== r && it.idHex == r.idHex } }
                if (!volvi && !runCatching { senal.tarjetaCerrada(r.groupId, r.id) }.getOrDefault(false)) {
                    runCatching { senal.anunciar(r.groupId, r.id, Grupo.SALA_TERMINA, 0) }
                        .onFailure { Log.w(TAG, "No se pudo anunciar el fin de la llamada", it) }
                }
            }
            h.apagar()
        }
    }

    /** Un `SALA_ENTRO` de una sala en la que no estoy: se dice por qué no, y a quién dejé dentro si salí de ella. */
    private fun rechazarEntro(peerId: String, m: SalaPayload.Entro) {
        val ahora = reloj()
        val (enOtra, dejados) = bloqueado(cerrojo) {
            val r = recuerdo?.takeIf { it.idHex == m.idSala.aHex() && ahora - it.cuandoMs < RECUERDO_MS }
            (s != null) to r?.dentro?.toList()
        }
        val groupId = senal.grupoDe(m.grupo)
        val (motivo, lista) = when {
            dejados != null -> SalaPayload.MOTIVO_YA_NO_ESTOY to dejados.filter { it != peerId }
            enOtra || turno.ocupadoPorOtro(this) -> SalaPayload.MOTIVO_EN_OTRA_LLAMADA to emptyList()
            groupId != null && !senal.activadasEn(groupId) -> SalaPayload.MOTIVO_SIN_ACTIVAR to emptyList()
            else -> SalaPayload.MOTIVO_YA_NO_ESTOY to emptyList()
        }
        runCatching { senal.enviar(peerId, SalaPayload.No(m.idSala, motivo, lista.map { SalaPayload.peerCorto(it) }.take(SalaPayload.MAX_DENTRO))) }
    }

    private fun aceptarEntro(sala: Sala, peerId: String, m: SalaPayload.Entro) {
        val ahora = reloj()
        fun no(motivo: Byte, lista: List<String> = emptyList()) {
            runCatching {
                senal.enviar(peerId, SalaPayload.No(sala.id, motivo, lista.map { SalaPayload.peerCorto(it) }.take(SalaPayload.MAX_DENTRO)))
            }
        }
        if (!m.grupo.contentEquals(huella(sala)) || !esDeLaSala(sala, peerId)) {
            no(SalaPayload.MOTIVO_NO_ERES_DEL_GRUPO)
            return
        }
        val puede = puedeHablarAqui(sala, peerId)
        // Su papel es el que dice; en un directo para contactos solo emite quien lo empezó.
        val habla = m.marcas and SalaPayload.MARCA_HABLANTE != 0 && (sala.clase != ClaseSala.DIRECTO_CONTACTOS || peerId == sala.emisor)
        val veVideo = m.marcas and SalaPayload.MARCA_VEO_VIDEO != 0
        val onion = bloqueado(cerrojo) { sala.onion } ?: return
        var listaNo: List<String> = emptyList()
        val motivoNo: Byte = bloqueado(cerrojo) {
            if (sala.terminada) return
            val previo = sala.enlaces[peerId]
            // Los dos a la vez (§5.2): vale el del peer_id menor. Si el mío
            // está pendiente y yo soy el menor, el suyo se ignora: él
            // contestará al mío.
            if (previo != null && previo.conecto && previo.claves == null && previo.secreto != null && senal.miPeerId < peerId) return
            // Entre dos que escuchan no hay enlace (§5.1): se le dice quién habla, que es con quien lo necesita.
            if (!sala.soyHablante && !habla) {
                if (sala.presentesVisibles) {
                    listaNo = sala.enlaces.values.filter { it.peerId != peerId && it.hablante && it.enCursoDesde > 0 && !it.cerrado }.map { it.peerId }
                }
                return@bloqueado SalaPayload.MOTIVO_LOS_DOS_ESCUCHAMOS
            }
            val ultima = sala.ultimaEntrada[peerId]
            if (ultima != null && ahora - ultima < plazos.entradaMinimaMs) return
            if (previo == null) {
                // A quien solo he preguntado por si estaba (O226) no es una persona de la sala.
                val personas = 1 + sala.enlaces.values.count { it.estado != EstadoEnlace.SIN_SESION && !it.tanteo } + sala.oyentesVistos.size
                if (personas >= MAX_PERSONAS) return@bloqueado SalaPayload.MOTIVO_LLENA
            }
            // Ya hablan todos los que caben: puede entrar a escuchar (§14.4).
            if (habla) {
                val otrosHablan = (if (sala.soyHablante) 1 else 0) +
                    sala.enlaces.values.count { it.peerId != peerId && it.hablante && !it.cerrado && it.estado != EstadoEnlace.SIN_SESION }
                if (otrosHablan >= MAX_HABLANTES) return@bloqueado SalaPayload.MOTIVO_HABLANTES_COMPLETOS
            }
            sala.ultimaEntrada[peerId] = ahora
            0.toByte()
        }
        if (motivoNo != 0.toByte()) {
            no(motivoNo, listaNo)
            return
        }
        val ef = CryptoPrimitives.generateX25519()
        val derivadas = runCatching {
            CifradoLlamada.derivarSala(
                m.secreto, CryptoPrimitives.x25519Agree(ef.jcaPrivate, m.ea), sala.id, onion,
                m.ea, ef.publicKey, soyQuienEntra = false,
            )
        }.getOrNull() ?: return
        val (viejo, dentro, misMarcas) = bloqueado(cerrojo) {
            val viejo = sala.enlaces[peerId]
            val e = Enlace(peerId, conecto = false, creadoMs = viejo?.creadoMs ?: ahora)
            e.estado = if (viejo != null && viejo.enCursoDesde > 0) EstadoEnlace.RECONECTANDO else EstadoEnlace.CONECTANDO
            sala.contestaron = true
            sala.yaNoEstan.remove(peerId)
            sinContestar.remove(sala.idHex)
            e.claves = derivadas.claves
            e.canal = CifradoLlamada.Canal(derivadas.claves)
            e.etiqueta = derivadas.etiqueta
            e.intentoMs = ahora
            e.hablante = habla
            e.puedeHablar = puede
            if (viejo != null) {
                // El búfer NO se hereda: quien rehace el enlace empieza su
                // numeración de voz de cero, y con el viejo todo llegaría «tarde».
                e.intentos = viejo.intentos
                e.enCursoDesde = viejo.enCursoDesde
                e.avales.addAll(viejo.avales)
                e.avisadoSinConectar = viejo.avisadoSinConectar
                e.pidePalabra = viejo.pidePalabra
                e.meDaPalabra = viejo.meDaPalabra
                e.meDiceQueNo = viejo.meDiceQueNo
                e.dice = viejo.dice
            }
            e.veVideo = veVideo
            sala.enlaces[peerId] = e
            sala.pendientes.remove(peerId)
            sala.oyentesVistos.remove(peerId)
            // Sus caminos viejos en mi onion ya no son de nadie.
            sala.caminoDe.entries.removeAll { it.value === viejo }
            Triple(viejo, dentroPara(sala, sin = peerId, elHabla = habla), marcasDeEnlace(sala))
        }
        if (viejo != null) {
            soltar(viejo)
            if (viejo.suena) bloqueado(cerrojo) { sala.mezcla }?.quitar(peerId)
        }
        val enviado = runCatching {
            senal.enviar(peerId, SalaPayload.Vale(sala.id, misMarcas, ef.publicKey, onion, dentro.map { SalaPayload.peerCorto(it) }))
        }.getOrDefault(false)
        if (!enviado) cerrarEnlace(sala, peerId, avisar = false, porFallo = true)
        publicarActiva(sala)
    }

    private fun alVale(sala: Sala, peerId: String, m: SalaPayload.Vale) {
        val ahora = reloj()
        val e = bloqueado(cerrojo) { sala.enlaces[peerId]?.takeIf { it.conecto && it.claves == null && it.secreto != null && !it.cerrado } } ?: run {
            valeTardio(sala, peerId)
            return
        }
        val derivadas = runCatching {
            val ef = e.efimera!!
            CifradoLlamada.derivarSala(
                e.secreto!!, CryptoPrimitives.x25519Agree(ef.jcaPrivate, m.eb), sala.id, m.onion,
                ef.publicKey, m.eb, soyQuienEntra = true,
            )
        }.getOrNull()
        if (derivadas == null) {
            cerrarEnlace(sala, peerId, avisar = false, porFallo = true)
            return
        }
        bloqueado(cerrojo) {
            sala.contestaron = true
            sala.yaNoEstan.remove(peerId)
            sinContestar.remove(sala.idHex)
            e.tanteo = false
            e.claves = derivadas.claves
            e.canal = CifradoLlamada.Canal(derivadas.claves)
            e.etiqueta = derivadas.etiqueta
            e.secreto?.fill(0)
            e.secreto = null
            e.efimera = null
            e.intentoMs = ahora
            e.hablante = m.marcas and SalaPayload.MARCA_HABLANTE != 0 && (sala.clase != ClaseSala.DIRECTO_CONTACTOS || peerId == sala.emisor)
            e.veVideo = m.marcas and SalaPayload.MARCA_VEO_VIDEO != 0
        }
        // La lista de un SALA_VALE no dice papeles: a quien escucha le llegan solo los que hablan, y quien habla se enlaza con todos.
        conocer(sala, m.dentro.map { it to true }, aval = peerId, yaEntrando = true)
        val t = runCatching { transporte.llamadaConectar(m.onion, caminos) }.getOrNull()
        if (t == null) {
            rehacer(sala, e, "no se pudo conectar")
            return
        }
        val sigue = bloqueado(cerrojo) {
            if (sala.terminada || e.cerrado) false else { e.transporte = t; true }
        }
        if (!sigue) {
            runCatching { transporte.llamadaCerrar(t) }
            return
        }
        HiloUnico("privchat-sala-enlace").also { h ->
            h.ejecutar { bucleLector(sala, t, e) }
            h.apagar()
        }
    }

    /**
     * Un `SALA_VALE` a una entrada mía que ya no espero (O212): le llamé, mis
     * `SALA_ENTRO` no entraban (por Tor, una conexión a su onion puede quedarse
     * esperando minutos), lo di por ido, y ahora contesta. Ese sí ya no sirve
     * (su clave se tiró), pero dice dos cosas: **está dentro y ya nos podemos
     * hablar**. Sin esto se quedaban así para toda la llamada: yo sin enlace
     * con él, y él esperando una conexión mía que no iba a llegar.
     *
     * Se le vuelve a llamar por el camino de siempre (el de la gente que está
     * dentro y con quien no tengo nada), pasado el mínimo entre dos entradas
     * de la misma persona, que él acaba de gastar con la mía vieja.
     */
    private fun valeTardio(sala: Sala, peerId: String) {
        if (peerId == senal.miPeerId || !esDeLaSala(sala, peerId)) return
        bloqueado(cerrojo) {
            if (sala.terminada || sala.enlaces.containsKey(peerId) || sala.pendientes.containsKey(peerId)) return
            sala.pendientes[peerId] = reloj() + plazos.entradaMinimaMs
            sala.avalDe[peerId] = peerId
            // Me toca a mí aunque no sea el del `peer_id` menor: él está esperando mi conexión.
            sala.esperados.add(peerId)
        }
        Log.i(TAG, "Vale tardío de ${peerId.take(8)}: se le vuelve a llamar")
    }

    private fun alNo(sala: Sala, peerId: String, m: SalaPayload.No) {
        val e = bloqueado(cerrojo) { sala.enlaces[peerId]?.takeIf { it.conecto && it.claves == null } } ?: return
        // Quien emite un directo dice que no: no hay directo al que entrar.
        if (sala.directo && peerId == sala.emisor && m.motivo != SalaPayload.MOTIVO_HABLANTES_COMPLETOS && m.motivo != SalaPayload.MOTIVO_LOS_DOS_ESCUCHAMOS) {
            // Y si lo que dice es que ya no está en él, su tarjeta se cierra aquí: no hay nadie más a quien preguntar (O213).
            if (m.motivo == SalaPayload.MOTIVO_YA_NO_ESTOY && sala.clase == ClaseSala.DIRECTO_GRUPO && !pruebaComoAntesDeO213) {
                runCatching { senal.cerrarTarjeta(sala.groupId, sala.id) }
            }
            terminar(
                sala,
                when (m.motivo) {
                    SalaPayload.MOTIVO_LLENA -> FinSala.LLENA
                    SalaPayload.MOTIVO_NO_ERES_DEL_GRUPO -> if (sala.clase == ClaseSala.DIRECTO_GRUPO) FinSala.FUERA_DEL_GRUPO else FinSala.TERMINADA
                    else -> FinSala.TERMINADA
                },
            )
            return
        }
        when (m.motivo) {
            SalaPayload.MOTIVO_LLENA -> {
                terminar(sala, FinSala.LLENA)
                return
            }
            SalaPayload.MOTIVO_NO_ERES_DEL_GRUPO -> {
                // De alguien a quien solo se le preguntó por si estaba (O226), es un «no» más: su lista del grupo irá por detrás.
                val alguno = e.tanteo || bloqueado(cerrojo) { sala.enlaces.values.any { it.enCursoDesde > 0 } }
                if (!alguno) {
                    terminar(sala, FinSala.FUERA_DEL_GRUPO)
                    return
                }
            }
            SalaPayload.MOTIVO_HABLANTES_COMPLETOS -> {
                // Ya hablan todos los que caben (§14.4): entro a escuchar, y se me avisa cuando quede sitio.
                val bajo = bloqueado(cerrojo) {
                    val bajo = sala.soyHablante && !sala.soyEmisor
                    if (bajo) {
                        sala.soyHablante = false
                        sala.hablanteDesdeMs = 0L
                        sala.pidoPalabra = true
                        sala.esperoSitio = true
                        sala.salida.clear()
                    }
                    if (sala.enlaces[peerId] === e) sala.enlaces.remove(peerId)
                    e.cerrado = true
                    bajo
                }
                soltar(e)
                if (bajo) {
                    cambiarMedios(sala)
                    evento(EventoSala.SinSitio)
                    reajustar(sala)
                }
                // Y vuelvo a llamar a su puerta, ahora como oyente.
                enlazar(sala, peerId, aval = peerId, presentar = false)
                publicarActiva(sala)
                return
            }
        }
        // No está (o no puede, o no hace falta enlace): fuera de mi lista. Si dejó dicho a quién tiene dentro, por ellos.
        bloqueado(cerrojo) {
            if (sala.enlaces[peerId] === e) sala.enlaces.remove(peerId)
            e.cerrado = true
            for (otro in sala.enlaces.values) otro.avales.remove(peerId)
            // De alguien a quien solo se le preguntó por si estaba (O226), cualquier «no» es que no está en esta sala.
            val noEsta = m.motivo == SalaPayload.MOTIVO_YA_NO_ESTOY ||
                (e.tanteo && m.motivo != SalaPayload.MOTIVO_LOS_DOS_ESCUCHAMOS && m.motivo != SalaPayload.MOTIVO_HABLANTES_COMPLETOS)
            if (noEsta) sala.yaNoEstan.add(peerId) else sala.otroNo = true
            // Los dos escuchamos: está dentro, y no hace falta más.
            if (m.motivo == SalaPayload.MOTIVO_LOS_DOS_ESCUCHAMOS && sala.presentesVisibles && !sala.soyHablante) {
                sala.oyentesVistos.getOrPut(peerId) { HashSet() }.add(peerId)
            }
        }
        soltar(e)
        if (m.motivo == SalaPayload.MOTIVO_YA_NO_ESTOY || m.motivo == SalaPayload.MOTIVO_LOS_DOS_ESCUCHAMOS) {
            // Quien ya me ha dicho que no está no vuelve a mi lista porque otro que también se fue diga que lo
            // dejó dentro: si colgaron a la vez, cada uno «dejó dentro» a los demás, y sin esto se les estaría
            // preguntando en círculo hasta el plazo (O213).
            val idos = if (pruebaComoAntesDeO213) emptySet() else bloqueado(cerrojo) { sala.yaNoEstan.map { SalaPayload.peerCorto(it) }.toSet() }
            conocer(sala, m.dentro.filter { it !in idos }.map { it to true }, aval = peerId, yaEntrando = true)
        }
        // «Unirse» y que no quede nadie a quien preguntar…
        val nadie = bloqueado(cerrojo) { !sala.empezadaPorMi && !sala.tuvoAlguien && sala.enlaces.isEmpty() && sala.pendientes.isEmpty() }
        // …de los que me dijeron. Quien empezó puede haber reiniciado la app y no saber nada: antes de darla
        // por terminada se pregunta al resto del grupo (O226).
        if (nadie && preguntarAlResto(sala)) {
            publicarActiva(sala)
            return
        }
        if (!nadie) {
            publicarActiva(sala)
            return
        }
        val (vacia, noConsta) = bloqueado(cerrojo) {
            // Todos los que contestaron dijeron que no están y nadie queda escuchando…
            val limpio = !sala.otroNo && sala.oyentesVistos.isEmpty() && sala.clase == ClaseSala.LLAMADA && !pruebaComoAntesDeO213
            // …y eso es el grupo entero: se pudo preguntar a todos y todos contestaron (O226). Si no, no consta.
            val todos = pruebaComoAntesDeO226 || (sala.restoEntero && sala.preguntados.all { it in sala.yaNoEstan })
            if (limpio && !todos) apuntarSinContestar(sala.idHex, reloj())
            (limpio && todos) to (limpio && !todos)
        }
        // Me consta que está vacía: la tarjeta se cierra aquí, sin decir nada al grupo (O213). Lo sé por quienes me han contestado, no por haber estado.
        if (vacia) runCatching { senal.cerrarTarjeta(sala.groupId, sala.id) }
        if (noConsta) Log.i(TAG, "«Unirse»: nadie de los preguntados está, pero no se pudo preguntar a todo el grupo: la tarjeta se queda")
        terminar(sala, FinSala.TERMINADA)
    }

    /** Bajo el cerrojo: quise unirme a esa sala y no consta si sigue. El botón del grupo ya no me mete en ella ([sinRespuesta]). */
    private fun apuntarSinContestar(idHex: String, ahora: Long) {
        if (pruebaComoAntesDeO213) return
        if (sinContestar.size >= 16) sinContestar.entries.removeAll { ahora - it.value >= RECUERDO_MS }
        if (sinContestar.size >= 16) sinContestar.clear()
        sinContestar[idHex] = ahora
    }

    /**
     * «Unirse» (O226): quien empezó la llamada no sabe nada de ella (reinició la app, y contesta «ya no estoy»
     * sin lista) o no contesta. Antes de darla por terminada se pregunta, con el mismo `SALA_ENTRO`, al resto
     * del grupo con quien tengo sesión: cualquiera que esté dentro contesta con su `SALA_VALE` y la lista de
     * los demás; quien no, con un `SALA_NO`. **Una vez** por entrada y a [MAX_PREGUNTAR_AL_RESTO] como mucho,
     * al azar. A quien se pregunta así no se le pinta ni se le insiste ([Enlace.tanteo]); tampoco, desde
     * ahora, a quien se preguntó antes y sigue callado.
     *
     * Solo en una llamada: en un directo, sin quien emite no hay nada a lo que entrar.
     *
     * @return si se ha preguntado a alguien.
     */
    private fun preguntarAlResto(sala: Sala): Boolean {
        if (sala.clase != ClaseSala.LLAMADA || sala.empezadaPorMi || pruebaComoAntesDeO226) return false
        val yo = senal.miPeerId
        val otros = runCatching { senal.miembros(sala.groupId) }.getOrDefault(emptyList()).filter { it != yo }
        val conSesion = otros.filter { runCatching { senal.haySesion(it) }.getOrDefault(false) }.toSet()
        val elegidos = bloqueado(cerrojo) {
            if (sala.terminada || sala.restoPreguntado || sala.tuvoAlguien) return false
            sala.restoPreguntado = true
            for (e in sala.enlaces.values) {
                if (e.conecto && e.claves == null && e.enCursoDesde == 0L && !e.cerrado && e.estado != EstadoEnlace.SIN_SESION) e.tanteo = true
            }
            val porPreguntar = otros.filter { it !in sala.preguntados && it !in sala.yaNoEstan && !sala.enlaces.containsKey(it) }
            val elegidos = porPreguntar.filter { it in conSesion }.shuffled().take(maxPreguntarAlResto.coerceAtLeast(0))
            sala.restoEntero = elegidos.size == porPreguntar.size
            elegidos
        }
        if (elegidos.isNotEmpty()) Log.i(TAG, "«Unirse»: se pregunta a ${elegidos.size} más del grupo por si están en la llamada")
        for (p in elegidos) enlazar(sala, p, aval = null, presentar = false, tanteo = true)
        return elegidos.isNotEmpty()
    }

    /**
     * Gente que está dentro según [aval], cada uno con su papel (true = habla).
     * [yaEntrando]: soy yo quien entra (me lo dice un `SALA_VALE` o un
     * `SALA_NO`), así que me toca conectar a mí; si no (me lo dice un
     * `DENTRO`), se le da un margen a su `SALA_ENTRO`.
     *
     * Solo hace falta enlace si uno de los dos habla (§5.1): de quien escucha,
     * si yo también escucho, me basta saber que está.
     */
    private fun conocer(sala: Sala, cortos: List<Pair<String, Boolean>>, aval: String, yaEntrando: Boolean) {
        // En un directo para contactos nadie dice quién está; y si alguien lo dijera, no se le hace caso.
        if (!sala.presentesVisibles) return
        val miembros = senal.miembros(sala.groupId)
        val ahora = reloj()
        for ((corto, habla) in cortos) {
            val peer = miembros.firstOrNull { SalaPayload.peerCorto(it) == corto } ?: continue
            if (peer == senal.miPeerId) continue
            val nuevo = bloqueado(cerrojo) {
                val e = sala.enlaces[peer]
                if (e != null) {
                    e.avales.add(aval)
                    // Se le había preguntado por si estaba (O226) y alguien dice que sí: desde ahora es uno más.
                    e.tanteo = false
                    false
                } else if (!sala.soyHablante && !habla) {
                    sala.oyentesVistos.getOrPut(peer) { HashSet() }.add(aval)
                    sala.pendientes.remove(peer)
                    false
                } else {
                    sala.oyentesVistos.remove(peer)
                    if (yaEntrando) {
                        true
                    } else {
                        sala.pendientes.getOrPut(peer) { ahora }
                        sala.avalDe[peer] = aval
                        false
                    }
                }
            }
            if (nuevo) enlazar(sala, peer, aval = aval, presentar = true)
        }
    }

    /** Manda mi `SALA_ENTRO` a [peer]; sin sesión con él, lo deja a la vista como «Aún no os oís» y empuja la presentación. */
    private fun enlazar(sala: Sala, peer: String, aval: String?, presentar: Boolean, tanteo: Boolean = false) {
        val ahora = reloj()
        val onion = bloqueado(cerrojo) { sala.onion } ?: return
        if (!esDeLaSala(sala, peer)) return
        val puede = puedeHablarAqui(sala, peer)
        val haySesion = senal.haySesion(peer)
        // Preguntar por si está (O226) solo se hace con quien hay sesión: sin ella no hay a quién preguntar.
        if (tanteo && !haySesion) return
        val ef = if (haySesion) CryptoPrimitives.generateX25519() else null
        val secreto = if (haySesion) CryptoPrimitives.randomBytes(32) else null
        val (e, marcas) = bloqueado(cerrojo) {
            if (sala.terminada) return
            val previo = sala.enlaces[peer]
            // Ya hay un enlace en marcha con él (negociado o esperando su VALE): no se pisa.
            if (previo != null && previo.estado != EstadoEnlace.SIN_SESION && (previo.claves != null || previo.secreto != null) && !previo.cerrado) {
                if (aval != null) previo.avales.add(aval)
                if (!tanteo) previo.tanteo = false
                return
            }
            // Ya hay enlace (aunque sea sin sesión) y esto es solo preguntar por si está: no hace falta.
            if (previo != null && tanteo) return
            val e = previo ?: Enlace(peer, conecto = true, creadoMs = ahora).also { sala.enlaces[peer] = it }
            // Si alguien dice que está dentro, deja de ser un tanteo.
            e.tanteo = tanteo
            sala.pendientes.remove(peer)
            sala.oyentesVistos.remove(peer)
            if (aval != null) e.avales.add(aval)
            e.conecto = true
            e.ultimoEntroMs = ahora
            e.puedeHablar = puede
            if (haySesion) {
                e.estado = if (e.enCursoDesde > 0) EstadoEnlace.RECONECTANDO else EstadoEnlace.CONECTANDO
                e.efimera = ef
                e.secreto = secreto
                e.intentoMs = ahora
            } else {
                e.estado = EstadoEnlace.SIN_SESION
            }
            e to marcasDeEnlace(sala)
        }
        if (!haySesion) {
            if (presentar && sala.presentesVisibles) empujarPresentacion(sala, e)
            publicarActiva(sala)
            return
        }
        val enviado = runCatching {
            senal.enviar(peer, SalaPayload.Entro(sala.id, huella(sala), marcas, secreto!!, ef!!.publicKey, onion))
        }.getOrDefault(false)
        if (!enviado) {
            // La sesión se fue entre medias: como si no la hubiera.
            bloqueado(cerrojo) {
                e.estado = EstadoEnlace.SIN_SESION
                e.secreto?.fill(0)
                e.secreto = null
                e.efimera = null
                // Y si solo se le preguntaba por si estaba, no queda nada suyo.
                if (e.tanteo && sala.enlaces[peer] === e) {
                    sala.enlaces.remove(peer)
                    e.cerrado = true
                }
            }
        } else {
            bloqueado(cerrojo) {
                sala.preguntados.add(peer)
                if (sala.primerEntroMs == 0L) sala.primerEntroMs = ahora
            }
        }
        publicarActiva(sala)
    }

    private fun empujarPresentacion(sala: Sala, e: Enlace) {
        // Sin grupo no hay presentación que adelantar: en un directo para contactos, quien no tiene sesión no entra.
        if (!sala.presentesVisibles) return
        val ahora = reloj()
        val estafeta = bloqueado(cerrojo) {
            if (e.presentaciones >= PRESENTACIONES_MAX) return
            if (e.presentaciones > 0 && ahora - e.ultimaPresentacionMs < plazos.presentacionCadaMs) return
            e.presentaciones++
            e.ultimaPresentacionMs = ahora
            // Quien me ha dicho que está dentro tiene enlace con él: conoce a los dos.
            e.avales.firstOrNull { sala.enlaces[it]?.enCursoDesde?.let { d -> d > 0 } == true } ?: e.avales.firstOrNull()
        }
        runCatching { senal.adelantarPresentacion(sala.groupId, e.peerId, estafeta) }
            .onFailure { Log.w(TAG, "Presentación sin adelantar", it) }
    }

    // ---------------- Hilos ----------------

    /** Cada 240 ms un mensaje de voz de tamaño fijo por enlace (si hablo); y los latidos y los plazos. */
    private fun bucleCadencia(sala: Sala) {
        val periodo = (TRAMAS_POR_MENSAJE * BuferVoz.TRAMA_MS).toLong()
        var proximo = reloj()
        var ultimaPintura = 0L
        var ultimoRepaso = 0L
        while (!sala.terminada) {
            proximo += periodo
            val espera = proximo - reloj()
            if (espera > 0) Pestillo(1).esperar(espera) else proximo = reloj()
            if (sala.terminada) break
            val ahora = reloj()

            // La voz: el mismo lote, cifrado una vez por enlace. **Quien
            // escucha no manda nada**: ni voz ni silencio (§5.1; se ve en el
            // cable, y está aceptado: G4).
            val (lote, destinos) = bloqueado(cerrojo) {
                val l = sala.salida.take(TRAMAS_POR_MENSAJE)
                sala.salida.clear()
                if (!sala.soyHablante || sala.medios == null || !sala.mediosConMicro) {
                    l to emptyList()
                } else {
                    l to sala.enlaces.values.filter { it.estado == EstadoEnlace.EN_CURSO && it.canal != null }.map { e ->
                        val seq = e.secuencia
                        e.secuencia += TRAMAS_POR_MENSAJE
                        Triple(e, seq, e.canal!!)
                    }
                }
            }
            for ((e, seq, canal) in destinos) mandar(sala, e, canal.cifrar(AUDIO, codificarAudio(seq, lote)))

            if (ahora - ultimoRepaso >= plazos.repasoMs) {
                ultimoRepaso = ahora
                repasar(sala, ahora)
            }
            if (ahora - ultimaPintura >= 1000) {
                ultimaPintura = ahora
                publicarActiva(sala)
            }
        }
    }

    /** Una vez por segundo: saludos, latidos, enlaces mudos o que no conectan, enlaces que sobran, gente sin sesión, y si me he quedado solo. */
    private fun repasar(sala: Sala, ahora: Long) {
        revisarCamaras(sala)
        class Hacer(val e: Enlace, val que: Int, val datos: ByteArray? = null, val camino: Int = 0)
        val hacer = ArrayList<Hacer>()
        val enlazarCon = ArrayList<Pair<String, String?>>()
        val sobran = ArrayList<Enlace>()
        var fin: FinSala? = null
        var nadieContesto = false
        var retirarme = false
        var haySitio = false
        var alResto = false
        val tanteosMudos = ArrayList<Enlace>()
        bloqueado(cerrojo) {
            if (sala.terminada) return
            // «Unirse» y quien empezó no dice ni que sí ni que no (O226): al rato se pregunta también al resto del grupo.
            alResto = !sala.empezadaPorMi && !sala.tuvoAlguien && !sala.contestaron && !sala.restoPreguntado && sala.clase == ClaseSala.LLAMADA &&
                !pruebaComoAntesDeO226 && sala.primerEntroMs > 0 && ahora - sala.primerEntroMs > plazos.preguntarAlRestoMs
            for (e in sala.enlaces.values) {
                if (e.cerrado) continue
                // A quien solo se le preguntó por si estaba y no ha dicho nada no se le insiste: se deja de esperar.
                if (e.tanteo && e.claves == null && ahora - e.intentoMs > plazos.enlaceMs) {
                    tanteosMudos.add(e)
                    continue
                }
                // Los dos escuchamos desde hace un rato: el enlace sobra (§5.1).
                if (e.sobraDesdeMs != 0L && !sala.soyHablante && !e.hablante && ahora - e.sobraDesdeMs >= plazos.sobraMs) {
                    sobran.add(e)
                    continue
                }
                if (e.conecto && e.canal != null && e.abiertos.any { it !in e.confirmados } && ahora - e.ultimoSaludoMs >= plazos.repasoMs) {
                    e.ultimoSaludoMs = ahora
                    hacer.add(Hacer(e, 3))
                }
                when {
                    e.estado == EstadoEnlace.SIN_SESION -> hacer.add(Hacer(e, 4))
                    e.estado == EstadoEnlace.EN_CURSO -> {
                        if (ahora - e.ultimoPongMs > plazos.enlaceMudoMs) {
                            hacer.add(Hacer(e, 1))
                        } else if (ahora - e.ultimoPingMs >= plazos.pingCadaMs && e.confirmados.isNotEmpty() && e.canal != null) {
                            e.ultimoPingMs = ahora
                            val lista = e.confirmados.sorted()
                            val camino = lista[e.turnoCamino++ % lista.size]
                            val seq = ++e.pingSeq
                            // Con el latido van mis marcas y su número: si el ESTADO se perdió, aquí se repone.
                            val cuerpo = if (e.estadoEnviado >= 0) {
                                EscritorBytes(9).putInt(seq).putInt(e.revMia).put(e.estadoEnviado.toByte()).array()
                            } else {
                                EscritorBytes(4).putInt(seq).array()
                            }
                            hacer.add(Hacer(e, 2, e.canal!!.cifrar(PING, cuerpo), camino))
                        }
                    }
                    // Negociando o conectando: si no llega, se rehace.
                    ahora - e.intentoMs > plazos.enlaceMs -> hacer.add(Hacer(e, 1))
                }
            }
            // Gente que está dentro según otros y con quien no tengo nada: se
            // le da un margen a su SALA_ENTRO; si no llega, el del peer_id
            // menor da el paso (dos que entraron a la vez por sitios distintos).
            val repaso = sala.pendientes.entries.iterator()
            while (repaso.hasNext()) {
                val (peer, desde) = repaso.next()
                if (sala.enlaces.containsKey(peer)) {
                    repaso.remove()
                } else if (ahora - desde >= plazos.graciaEnlazarMs) {
                    enlazarCon.add(peer to sala.avalDe[peer])
                    repaso.remove()
                }
            }
            // Tomé la palabra y otro la tomó a la vez: si ya no cabemos, quien acaba de entrar a hablar se retira.
            if (sala.soyHablante && sala.hablanteDesdeMs > 0) {
                if (hablantesAhora(sala) > MAX_HABLANTES) {
                    retirarme = true
                } else if (ahora - sala.hablanteDesdeMs > plazos.asentarPalabraMs) {
                    sala.hablanteDesdeMs = 0L
                }
            }
            // Pedí la palabra con todo ocupado y ha quedado sitio: se avisa. El micro no se abre solo.
            if (sala.esperoSitio && !sala.soyHablante && hablantesAhora(sala) < MAX_HABLANTES) {
                sala.esperoSitio = false
                sala.pidoPalabra = false
                haySitio = true
            }
            // Solo en la sala. Quien emite un directo no está «solo»: espera a que alguien entre a escuchar.
            // Ya dentro, las preguntas «por si estaba» que nadie ha contestado no me acompañan: si se van todos, estoy solo.
            val vivos = sala.enlaces.values.count { !it.cerrado && it !in sobran && it !in tanteosMudos && !(it.tanteo && sala.tuvoAlguien) }
            if (vivos == 0 && sala.pendientes.isEmpty()) {
                if (sala.soyEmisor) {
                    sala.soloDesde = 0L
                } else if (sala.tuvoAlguien) {
                    if (sala.soloDesde == 0L) sala.soloDesde = ahora
                    if (ahora - sala.soloDesde > plazos.soloMs) fin = if (sala.ultimoCierrePorFallo) FinSala.CORTADA else FinSala.SOLO
                } else if (!sala.empezadaPorMi && sala.onion != null && ahora - sala.inicioMs > plazos.unirseMs) {
                    fin = FinSala.TERMINADA
                    nadieContesto = true
                }
            } else {
                sala.soloDesde = 0L
                // «Unirse» y que nadie conteste en 45 s (§6.2). «Nadie» es nadie nunca: un enlace que sí se
                // negoció y se está rehaciendo porque no conectó (se queda un momento sin clave) no cuenta
                // como silencio. Visto por Tor el 26-11: al oyente de un directo, que tiene un solo enlace,
                // el primer reintento le daba el directo por terminado.
                if (!sala.empezadaPorMi && !sala.tuvoAlguien && !sala.contestaron && ahora - sala.inicioMs > plazos.unirseMs &&
                    sala.enlaces.values.none { it.claves != null }
                ) {
                    fin = FinSala.TERMINADA
                    nadieContesto = true
                }
            }
            // Nadie dijo ni que sí ni que no: no se sabe si la sala sigue. Se apunta, para que el botón del grupo no vuelva a meterme en ella (O213).
            if (nadieContesto && !pruebaComoAntesDeO213) {
                if (sinContestar.size >= 16) sinContestar.entries.removeAll { ahora - it.value >= RECUERDO_MS }
                if (sinContestar.size >= 16) sinContestar.clear()
                sinContestar[sala.idHex] = ahora
            }
        }
        fin?.let {
            terminar(sala, it)
            return
        }
        for (e in sobran) cerrarCallado(sala, e)
        for (e in tanteosMudos) {
            bloqueado(cerrojo) {
                if (sala.enlaces[e.peerId] === e) sala.enlaces.remove(e.peerId)
                e.cerrado = true
            }
            soltar(e)
        }
        if (alResto) sala.tareas?.ejecutar { if (preguntarAlResto(sala)) publicarActiva(sala) }
        if (retirarme) {
            escuchar(sala)
            bloqueado(cerrojo) {
                sala.pidoPalabra = true
                sala.esperoSitio = true
            }
            evento(EventoSala.SinSitio)
            reajustar(sala)
        }
        if (haySitio) {
            evento(EventoSala.HaySitio)
            reajustar(sala)
        }
        for (h in hacer) {
            when (h.que) {
                1 -> rehacer(sala, h.e, if (h.e.enCursoDesde > 0 && h.e.estado == EstadoEnlace.EN_CURSO) "mudo" else "no conecta")
                2 -> enviarPor(sala, h.e, h.camino, h.datos!!)
                3 -> saludar(sala, h.e)
                4 -> if (senal.haySesion(h.e.peerId)) {
                    // Ya hay sesión: el del peer_id menor entra; el otro espera su SALA_ENTRO un rato.
                    val soyMenor = senal.miPeerId < h.e.peerId
                    val toca = bloqueado(cerrojo) { soyMenor || ahora - h.e.ultimoEntroMs > plazos.reintentoEnlazarMs }
                    if (toca) sala.tareas?.ejecutar { enlazar(sala, h.e.peerId, aval = null, presentar = false) }
                } else {
                    empujarPresentacion(sala, h.e)
                }
            }
        }
        for ((p, aval) in enlazarCon) {
            val yaEspere = bloqueado(cerrojo) { p in sala.esperados }
            if (!senal.haySesion(p) || senal.miPeerId < p || yaEspere) {
                sala.tareas?.ejecutar { enlazar(sala, p, aval = aval, presentar = true) }
            } else {
                // Me toca esperar su SALA_ENTRO: si no llega, lo intento yo más tarde.
                bloqueado(cerrojo) {
                    sala.esperados.add(p)
                    if (!sala.enlaces.containsKey(p)) sala.pendientes[p] = ahora + plazos.reintentoEnlazarMs - plazos.graciaEnlazarMs
                }
            }
        }
        anunciarDentro(sala)
        // La lista del grupo manda (§12): a quien ya no está se le cierra el
        // enlace sin esperar a ningún SALA_FUERA; y si quien ya no está soy yo, salgo.
        revisarPertenencia(sala)
    }

    /**
     * Dice por cada enlace a quién tengo dentro y con qué papel, cuando
     * cambia: `n(1) | n × [peer_id(8) | marcas(1)]`, con el bit
     * [ESTADO_HABLANTE] en las marcas de quien habla.
     *
     * Quien emite un directo para un grupo dice aquí **a quién le ha dado la
     * palabra**: es lo que los demás miran para dejar sonar a alguien que no
     * es quien emite ([autorizado]).
     */
    private fun anunciarDentro(sala: Sala) {
        // En un directo para contactos los oyentes no pueden recibir ni un
        // peer_id ajeno (§10): aquí no sale nada, ni de quien emite ni de nadie.
        if (!sala.presentesVisibles) return
        val (lista, destinos) = bloqueado(cerrojo) {
            val lista = sala.enlaces.values.filter { it.estado == EstadoEnlace.EN_CURSO }.sortedBy { it.peerId }.map { e ->
                val habla = if (sala.soyEmisor) e.peerId in sala.conPalabra else autorizado(sala, e)
                e.peerId to habla
            }
            val firma = lista.map { (p, h) -> if (h) "$p+" else p }
            if (firma == sala.dentroEnviado) return
            sala.dentroEnviado = firma
            lista to sala.enlaces.values.filter { it.estado == EstadoEnlace.EN_CURSO && it.canal != null }.map { it to it.canal!! }
        }
        for ((e, canal) in destinos) {
            val otros = lista.filter { it.first != e.peerId }.take(SalaPayload.MAX_DENTRO)
            val w = EscritorBytes(1 + otros.size * (SalaPayload.PEER_BYTES + 1)).put(otros.size.toByte())
            for ((p, habla) in otros) {
                w.put(SalaPayload.peerCorto(p).hexABytes())
                w.put((if (habla) ESTADO_HABLANTE else 0).toByte())
            }
            mandar(sala, e, canal.cifrar(DENTRO, w.array()))
        }
    }

    /** Lee los eventos de un transporte: el de mi onion ([fijo] null) o el de un enlace que conecté yo. */
    private fun bucleLector(sala: Sala, t: Long, fijo: Enlace?) {
        while (!sala.terminada && fijo?.cerrado != true) {
            if (fijo != null && bloqueado(cerrojo) { fijo.transporte } != t) break
            val ev = transporte.llamadaRecibir(t, 1000) ?: continue
            if (ev.size < 2) continue
            val camino = ev[1].toInt() and 0xff
            when (ev[0]) {
                TransporteLlamadas.EVENTO_CAMINO_NUEVO -> if (fijo != null) {
                    bloqueado(cerrojo) { fijo.abiertos.add(camino) }
                    saludar(sala, fijo)
                }
                TransporteLlamadas.EVENTO_CAMINO_CAIDO -> bloqueado(cerrojo) {
                    val e = fijo ?: sala.caminoDe.remove(camino)
                    e?.confirmados?.remove(camino)
                    e?.abiertos?.remove(camino)
                }
                TransporteLlamadas.EVENTO_MENSAJE -> {
                    val datos = ev.copyOfRange(2, ev.size)
                    if (fijo != null) {
                        val canal = bloqueado(cerrojo) { fijo.canal } ?: continue
                        val trama = canal.descifrar(datos) ?: continue
                        if (bloqueado(cerrojo) { fijo.confirmados.add(camino) }) transporte.llamadaConfirmar(t, camino)
                        atender(sala, fijo, trama, camino)
                    } else {
                        deMiOnion(sala, t, camino, datos)
                    }
                }
            }
        }
    }

    /** Un mensaje por un camino de mi onion: de quién es lo dice la etiqueta que abre el camino. */
    private fun deMiOnion(sala: Sala, t: Long, camino: Int, datos: ByteArray) {
        val conocido = bloqueado(cerrojo) { sala.caminoDe[camino] }
        if (conocido != null) {
            val canal = bloqueado(cerrojo) { conocido.canal } ?: return
            val trama = canal.descifrar(datos) ?: return
            atender(sala, conocido, trama, camino)
            return
        }
        val n = CifradoLlamada.ETIQUETA_BYTES
        if (datos.size < n + CifradoLlamada.CABECERA + CifradoLlamada.TAG) return
        val etiqueta = datos.copyOfRange(0, n)
        val e = bloqueado(cerrojo) {
            sala.enlaces.values.firstOrNull { !it.conecto && !it.cerrado && it.etiqueta?.contentEquals(etiqueta) == true }
        } ?: return
        val canal = bloqueado(cerrojo) { e.canal } ?: return
        // Solo lo que autentica con la clave de ese enlace le da el camino.
        val trama = canal.descifrar(datos.copyOfRange(n, datos.size)) ?: return
        bloqueado(cerrojo) {
            sala.caminoDe[camino] = e
            e.confirmados.add(camino)
        }
        transporte.llamadaConfirmar(t, camino)
        // Y se le contesta por él, para que quien conectó lo dé por bueno.
        transporte.llamadaEnviar(t, camino, canal.cifrar(HOLA, ByteArray(0)))
        atender(sala, e, trama, camino)
    }

    /** Quien conectó saluda por cada camino abierto y aún sin confirmar: la etiqueta del enlace y un `HOLA` cifrado. */
    private fun saludar(sala: Sala, e: Enlace) {
        val (t, canal, etiqueta, caminos) = bloqueado(cerrojo) {
            Cuatro(e.transporte, e.canal, e.etiqueta, (e.abiertos - e.confirmados).toList())
        }
        if (t == 0L || canal == null || etiqueta == null || sala.terminada) return
        for (c in caminos) transporte.llamadaEnviar(t, c, etiqueta + canal.cifrar(HOLA, ByteArray(0)))
    }

    private data class Cuatro(val t: Long, val canal: CifradoLlamada.Canal?, val etiqueta: ByteArray?, val caminos: List<Int>)

    /** Manda [datos] por todos los caminos confirmados del enlace (la voz va duplicada, como en una 1:1). */
    private fun mandar(sala: Sala, e: Enlace, datos: ByteArray) {
        val (t, caminos) = bloqueado(cerrojo) { (if (e.conecto) e.transporte else sala.transporte) to e.confirmados.toList() }
        if (t == 0L) return
        for (c in caminos) transporte.llamadaEnviar(t, c, datos)
    }

    private fun enviarPor(sala: Sala, e: Enlace, camino: Int, datos: ByteArray) {
        val t = bloqueado(cerrojo) { if (e.conecto) e.transporte else sala.transporte }
        if (t != 0L) transporte.llamadaEnviar(t, camino, datos)
    }

    private fun atender(sala: Sala, e: Enlace, trama: CifradoLlamada.Trama, camino: Int) {
        val ahora = reloj()
        // 0 = ya iba; 1 = vuelve tras rehacerse; 2 = es la primera vez.
        val empieza = bloqueado(cerrojo) {
            if (e.cerrado || sala.terminada) return
            if (e.estado == EstadoEnlace.EN_CURSO) {
                0
            } else {
                val primera = e.enCursoDesde == 0L
                if (primera) e.enCursoDesde = ahora
                e.estado = EstadoEnlace.EN_CURSO
                e.intentos = 0
                e.avisadoSinConectar = false
                // El plazo del enlace mudo cuenta desde que empieza a ir.
                e.ultimoPongMs = ahora
                e.ultimoPingMs = ahora - plazos.pingCadaMs + minOf(1000, plazos.pingCadaMs)
                sala.tuvoAlguien = true
                sala.soloDesde = 0L
                if (primera) 2 else 1
            }
        }
        if (empieza > 0) {
            empezarMedios(sala)
            // Mis marcas por este enlace y su voz en la mezcla, si le toca sonar.
            reajustar(sala)
            if (empieza == 2) evento(EventoSala.Entro(e.peerId))
            publicarActiva(sala)
            // La empecé como videollamada: con el primero que entra, mi cámara (una vez).
            if (bloqueado(cerrojo) { sala.camaraAlEmpezar.also { sala.camaraAlEmpezar = false } }) {
                sala.tareas?.ejecutar { camara(true) }
            }
        }
        when (trama.tipo) {
            VIDEO -> {
                bloqueado(cerrojo) { diagRecibidos.getOrPut(e.peerId) { Contador() } }.sumar()
                alVideo(sala, e, trama.claro)
            }
            // Ha perdido algo de mi vídeo: el siguiente fotograma, clave.
            PIDE_CLAVE -> pedirClaveAMiCamara(sala)
            // La pantalla, por su propio flujo (opción B).
            VIDEO_PANTALLA -> alPantalla(sala, e, trama.claro)
            PIDE_CLAVE_PANTALLA -> pedirClaveAMiPantalla(sala)
            // Solo suena quien habla y aquí puede: lo demás se tira sin descodificar.
            AUDIO -> if (bloqueado(cerrojo) { e.suena }) {
                decodificarAudio(trama.claro)?.let { (seq, lote) -> e.bufer.meter(seq, lote) }
            }
            // El PONG vuelve por donde vino el PING: ese camino acaba de entregar.
            PING -> {
                bloqueado(cerrojo) { e.canal }?.let { enviarPor(sala, e, camino, it.cifrar(PONG, trama.claro)) }
                if (trama.claro.size == 9) {
                    val l = LectorBytes(trama.claro, 0, 9)
                    l.int
                    aplicarEstado(sala, e, l.int, l.get().toInt() and 0xff)
                }
            }
            PONG -> if (trama.claro.size >= 4) {
                val seq = LectorBytes(trama.claro, 0, 4).int
                bloqueado(cerrojo) { if (seq in 1..e.pingSeq) e.ultimoPongMs = ahora }
            }
            ESTADO -> if (trama.claro.size == 5) {
                val l = LectorBytes(trama.claro, 0, 5)
                aplicarEstado(sala, e, l.int, l.get().toInt() and 0xff)
            }
            DENTRO -> if (sala.presentesVisibles) {
                runCatching {
                    val l = LectorBytes(trama.claro, 0, trama.claro.size)
                    val n = l.get().toInt() and 0xff
                    if (n <= SalaPayload.MAX_DENTRO && trama.claro.size == 1 + n * (SalaPayload.PEER_BYTES + 1)) {
                        val pares = List(n) { l.bytes(SalaPayload.PEER_BYTES).aHex() to (l.get().toInt() and ESTADO_HABLANTE != 0) }
                        val cortos = pares.map { it.first }.toSet()
                        bloqueado(cerrojo) {
                            e.dice = pares.toMap()
                            // Quien ya no figura en su lista deja de estar avalado por él.
                            for (otro in sala.enlaces.values) {
                                if (SalaPayload.peerCorto(otro.peerId) !in cortos) otro.avales.remove(e.peerId)
                            }
                            sala.enlaces.values.filter { it.estado == EstadoEnlace.SIN_SESION && it.avales.isEmpty() && it.enCursoDesde == 0L }
                                .forEach { it.cerrado = true; sala.enlaces.remove(it.peerId) }
                            // Y lo mismo quien escuchaba: si nadie de los que hablan lo tiene ya dentro, se ha ido.
                            val vistos = sala.oyentesVistos.entries.iterator()
                            while (vistos.hasNext()) {
                                val v = vistos.next()
                                if (SalaPayload.peerCorto(v.key) !in cortos) v.value.remove(e.peerId)
                                if (v.value.isEmpty()) vistos.remove()
                            }
                        }
                        conocer(sala, pares, aval = e.peerId, yaEntrando = false)
                        // Lo que dice quien emite decide quién más suena.
                        reajustar(sala)
                        publicarActiva(sala)
                    }
                }
            }
            ADIOS -> cerrarEnlace(sala, e.peerId, avisar = false, porFallo = false)
            else -> {}
        }
    }

    /** La primera vez que un enlace va: la mezcla, y el audio que toque a mi papel (micro y altavoz, o solo altavoz). */
    private fun empezarMedios(sala: Sala) {
        val presentes = bloqueado(cerrojo) {
            if (sala.mezcla != null || sala.terminada) return
            sala.enlaces.keys.toList()
        }
        val dist = runCatching {
            if (sala.clase == ClaseSala.DIRECTO_CONTACTOS) senal.distorsionContactos(presentes) else senal.distorsion(sala.groupId, presentes)
        }.getOrDefault(false)
        // Cada voz pide su descodificador a los medios que haya en ese momento: al cambiar de papel se cambian.
        val mezcla = MezclaSala({ (bloqueado(cerrojo) { sala.medios } ?: medios()).descodificador() }, reloj)
        val puesta = bloqueado(cerrojo) {
            if (sala.mezcla != null || sala.terminada) {
                false
            } else {
                sala.mezcla = mezcla
                sala.distorsion = dist
                true
            }
        }
        if (!puesta) return
        arrancarMedios(sala)
        // Quien entra a escuchar un directo lo oye por el altavoz, salvo con auriculares: no es una llamada al oído.
        val (m, porAltavoz) = bloqueado(cerrojo) { sala.medios to (sala.directo && !sala.soyEmisor && !sala.altavoz) }
        if (m != null && porAltavoz && runCatching { m.altavozAlEmpezarVideo() }.getOrDefault(false)) {
            bloqueado(cerrojo) { sala.altavoz = true }
            runCatching { m.altavoz(true) }
        }
    }

    /**
     * Arranca el audio que toca ahora: micro y altavoz si hablo, solo altavoz
     * si escucho (**el micrófono no se abre**). Si el micro no arranca, me
     * quedo escuchando y se dice.
     */
    private fun arrancarMedios(sala: Sala) {
        val (mezcla, quiereMicro, dist) = bloqueado(cerrojo) {
            if (sala.terminada || sala.medios != null) return
            Triple(sala.mezcla ?: return, sala.soyHablante, sala.distorsion)
        }
        val m = runCatching { medios() }.getOrNull() ?: run {
            evento(EventoSala.SinMicro)
            return
        }
        var conMicro = false
        var arrancado = false
        if (quiereMicro) {
            arrancado = runCatching {
                m.empezarMezcla(
                    distorsion = dist,
                    alTrama = { t ->
                        if (t.size in 1..MAX_TRAMA) bloqueado(cerrojo) {
                            if (sala.salida.size < TRAMAS_POR_MENSAJE * 2) sala.salida.add(t)
                        }
                    },
                    sacarPcm = { mezcla.siguiente() },
                )
            }.onFailure { Log.w(TAG, "El micrófono o el altavoz no arrancan", it) }.getOrDefault(false)
            conMicro = arrancado
        }
        if (!arrancado) {
            arrancado = runCatching { m.empezarEscucha { mezcla.siguiente() } }
                .onFailure { Log.w(TAG, "El altavoz no arranca", it) }.getOrDefault(false)
        }
        // 0 = puesto; 1 = puesto, pero quería hablar y no hay micro; 2 = la sala ya no está (o alguien se adelantó).
        val resultado = bloqueado(cerrojo) {
            if (sala.terminada || sala.medios != null) {
                2
            } else {
                if (arrancado) {
                    sala.medios = m
                    sala.mediosConMicro = conMicro
                }
                if (sala.soyHablante && !conMicro && !sala.soyEmisor) {
                    // Sin micro no se ocupa sitio de hablante (§13.3).
                    sala.soyHablante = false
                    sala.hablanteDesdeMs = 0L
                    1
                } else if (quiereMicro && !conMicro) {
                    1
                } else {
                    0
                }
            }
        }
        if (resultado == 2) {
            if (arrancado) runCatching { m.parar() }
            return
        }
        // Sin audio en este aparato la sala sigue: se ve quién está y se puede salir.
        if (resultado == 1 || !arrancado) evento(EventoSala.SinMicro)
        if (!arrancado) return
        val (silenciado, altavoz, otraVez) = bloqueado(cerrojo) {
            Triple(sala.silenciado, sala.altavoz, sala.soyHablante != conMicro && !(sala.soyEmisor && !conMicro))
        }
        if (conMicro && silenciado) runCatching { m.silenciar(true) }
        if (altavoz) runCatching { m.altavoz(true) }
        // Mi papel ha vuelto a cambiar mientras arrancaba.
        if (otraVez && resultado == 0) cambiarMedios(sala)
    }

    /**
     * Mi papel ha cambiado con el audio ya en marcha: se para lo que había y
     * se arranca lo que toca. Con medios nuevos: los de antes, una vez
     * parados, no se vuelven a usar. La mezcla (y lo que cada voz lleva en su
     * búfer) no se toca: el corte es el de cerrar y abrir el altavoz.
     */
    private fun cambiarMedios(sala: Sala) {
        val viejo = bloqueado(cerrojo) {
            // Aún no ha empezado el audio: arrancará con el papel que tenga entonces.
            val m = sala.medios ?: return
            if (sala.terminada || sala.mediosConMicro == sala.soyHablante) return
            sala.medios = null
            m
        }
        runCatching { viejo.parar() }
        arrancarMedios(sala)
    }

    // ---------------- Vídeo (§7) ----------------

    /** Los medios de vídeo de la sala en curso, para que la pantalla saque de ellos las imágenes (como `GestorLlamadas.mediosVideoActivos`). */
    fun mediosVideoActivos(): MediosVideoSala? = bloqueado(cerrojo) { s?.mediosVideo }

    /**
     * Bajo el cerrojo: cuántas «cámaras» hay encendidas, contando las mías. Una pantalla compartida cuenta como una
     * más (opción B: quien comparte las dos ocupa dos). Solo cuentan las de quien aquí puede hablar.
     */
    private fun pantallasAhora(sala: Sala): Int =
        (if (sala.pantalla) 1 else 0) + sala.enlaces.values.count { !it.cerrado && autorizado(sala, it) && it.pantalla }

    private fun camarasAhora(sala: Sala): Int =
        (if (sala.camara) 1 else 0) + (if (sala.pantalla) 1 else 0) +
            sala.enlaces.values.filter { !it.cerrado && autorizado(sala, it) }.sumOf { (if (it.camara) 1 else 0) + (if (it.pantalla) 1 else 0) }

    /**
     * Enciende o apaga mi cámara (§7.1). Como mucho [MAX_CAMARAS] a la vez en
     * la sala (contando las pantallas compartidas): con el tope alcanzado
     * contesta [CamaraSala.COMPLETO] y no la enciende. La cámara es de quien
     * habla. Idempotente (la persona impaciente): encender dos veces es
     * encender una. No toca mi pantalla compartida, si la hay.
     */
    fun camara(si: Boolean): CamaraSala {
        val sala = bloqueado(cerrojo) { s?.takeIf { !it.terminada } } ?: return CamaraSala.NO_SE_PUEDE
        if (!si) {
            apagarCamara(sala)
            reajustar(sala)
            publicarActiva(sala)
            return CamaraSala.APAGADA
        }
        val previo = bloqueado(cerrojo) {
            when {
                !sala.veoVideo -> CamaraSala.NO_DISPONIBLE
                !sala.soyHablante -> CamaraSala.NO_HABLAS
                sala.camara -> CamaraSala.ENCENDIDA
                // Sin tope de cámaras encendidas en la sala (01-12): el tope es por quien mira ([MAX_CAMARAS] cada uno).
                else -> null
            }
        }
        if (previo != null) return previo
        val mv = videoDe(sala) ?: return CamaraSala.NO_DISPONIBLE
        // Se apunta antes de arrancar: dos pulsaciones seguidas no arrancan dos cámaras.
        val mia = bloqueado(cerrojo) {
            if (sala.terminada || sala.camara || !sala.soyHablante) {
                false
            } else {
                sala.camara = true
                sala.camaraDesdeMs = reloj()
                sala.generacionVideo++
                true
            }
        }
        if (!mia) return if (bloqueado(cerrojo) { sala.camara }) CamaraSala.ENCENDIDA else CamaraSala.NO_SE_PUEDE
        val gen = bloqueado(cerrojo) { sala.generacionVideo }
        val arranca = runCatching {
            mv.empezarCamara { datos, clave, giro ->
                // El mismo fotograma, a la cola de cada uno que la ve.
                val emisores = bloqueado(cerrojo) {
                    if (sala.camara && sala.generacionVideo == gen) sala.enlaces.values.mapNotNull { it.emisorVideo } else emptyList()
                }
                for (em in emisores) em.meter(datos, clave, giro)
            }
        }.onFailure { Log.w(TAG, "La cámara no arranca", it) }.isSuccess
        if (!arranca) {
            bloqueado(cerrojo) { sala.camara = false; sala.camaraDesdeMs = 0L; sala.generacionVideo++ }
            evento(EventoSala.SinCamara)
            publicarActiva(sala)
            return CamaraSala.SIN_CAMARA
        }
        arrancarHiloVideo(sala)
        reajustar(sala)
        // Por si otro la encendió a la vez y ya no cabemos los dos.
        revisarCamaras(sala)
        publicarActiva(sala)
        return if (bloqueado(cerrojo) { sala.camara }) CamaraSala.ENCENDIDA else CamaraSala.COMPLETO
    }

    private fun arrancarHiloVideo(sala: Sala) {
        val arrancarHilo = bloqueado(cerrojo) { !sala.hiloVideo.also { sala.hiloVideo = true } }
        if (arrancarHilo) {
            HiloUnico("privchat-sala-video").also { h ->
                h.ejecutar { bucleVideo(sala) }
                h.apagar()
            }
        }
    }

    /** Apaga mi cámara, si estaba encendida. No toca mi pantalla. No manda el `ESTADO`: lo hace quien llama, con [reajustar]. */
    private fun apagarCamara(sala: Sala) {
        val mv = bloqueado(cerrojo) {
            sala.camaraAlEmpezar = false
            if (!sala.camara) return
            sala.camara = false
            sala.camaraDesdeMs = 0L
            sala.generacionVideo++
            for (e in sala.enlaces.values) e.emisorVideo = null
            sala.mediosVideo
        }
        runCatching { mv?.pararCamara() }
    }

    /** Deja de compartir mi pantalla, si la compartía. No toca mi cámara. Como [apagarCamara], sin mandar el `ESTADO`. */
    private fun apagarPantalla(sala: Sala) {
        val mv = bloqueado(cerrojo) {
            if (!sala.pantalla) return
            sala.pantalla = false
            sala.pantallaDesdeMs = 0L
            sala.generacionPantalla++
            for (e in sala.enlaces.values) e.emisorPantalla = null
            sala.mediosVideo
        }
        runCatching { mv?.pararPantalla() }
    }

    /**
     * Comparte mi pantalla ([fuente]), o deja de compartirla (null). Bloque 6 y opción B de la prueba final del 30-11:
     * va **por su propio flujo** ([VIDEO_PANTALLA]), independiente de mi cámara (puedo llevar las dos), y cuenta como
     * una de las [MAX_CAMARAS]. Mientras lo anterior no haya salido entero por todos los enlaces, los medios no
     * capturan otro fotograma ([pantallaVacia]). Idempotente: con la pantalla ya compartida, contesta
     * [CamaraSala.ENCENDIDA] y no cambia de fuente.
     */
    fun pantalla(fuente: FuentePantalla?): CamaraSala {
        val sala = bloqueado(cerrojo) { s?.takeIf { !it.terminada } } ?: return CamaraSala.NO_SE_PUEDE
        if (fuente == null) {
            apagarPantalla(sala)
            reajustar(sala)
            publicarActiva(sala)
            return CamaraSala.APAGADA
        }
        val previo = bloqueado(cerrojo) {
            when {
                !sala.veoVideo -> CamaraSala.NO_DISPONIBLE
                !sala.soyHablante -> CamaraSala.NO_HABLAS
                sala.pantalla -> CamaraSala.ENCENDIDA
                // Las pantallas no las corta el bit: siguen con su tope, [MAX_CAMARAS] en la sala.
                pantallasAhora(sala) >= MAX_CAMARAS -> CamaraSala.COMPLETO
                else -> null
            }
        }
        if (previo != null) return previo
        val mv = videoDe(sala) ?: return CamaraSala.NO_DISPONIBLE
        val mia = bloqueado(cerrojo) {
            if (sala.terminada || sala.pantalla || !sala.soyHablante) {
                false
            } else {
                sala.pantalla = true
                sala.pantallaDesdeMs = reloj()
                sala.generacionPantalla++
                true
            }
        }
        if (!mia) return if (bloqueado(cerrojo) { sala.pantalla }) CamaraSala.ENCENDIDA else CamaraSala.NO_SE_PUEDE
        val gen = bloqueado(cerrojo) { sala.generacionPantalla }
        val arranca = runCatching {
            mv.empezarPantalla(fuente, { pantallaVacia(sala) }) { datos, clave, giro ->
                val emisores = bloqueado(cerrojo) {
                    if (sala.pantalla && sala.generacionPantalla == gen) sala.enlaces.values.mapNotNull { it.emisorPantalla } else emptyList()
                }
                for (em in emisores) em.meter(datos, clave, giro)
            }
        }.onFailure { Log.w(TAG, "La pantalla no se puede compartir", it) }.isSuccess
        if (!arranca) {
            bloqueado(cerrojo) { sala.pantalla = false; sala.pantallaDesdeMs = 0L; sala.generacionPantalla++ }
            evento(EventoSala.SinPantalla)
            reajustar(sala)
            publicarActiva(sala)
            return CamaraSala.SIN_CAMARA
        }
        arrancarHiloVideo(sala)
        reajustar(sala)
        revisarCamaras(sala)
        publicarActiva(sala)
        return if (bloqueado(cerrojo) { sala.pantalla }) CamaraSala.ENCENDIDA else CamaraSala.COMPLETO
    }

    /** Si todo lo que he metido en mi pantalla ya ha salido por cada enlace (bloque 6: la pantalla espera a esto). */
    private fun pantallaVacia(sala: Sala): Boolean = bloqueado(cerrojo) {
        sala.enlaces.values.all { (it.emisorPantalla?.pendiente ?: 0) == 0 }
    }

    /** Los medios de vídeo de esta sala: los que haya, o unos nuevos (también para solo ver). Null donde no hay vídeo. */
    private fun videoDe(sala: Sala): MediosVideoSala? {
        bloqueado(cerrojo) {
            if (sala.terminada || !sala.veoVideo) return null
            sala.mediosVideo
        }?.let { return it }
        val nuevo = runCatching { mediosVideo() }.getOrNull() ?: return null
        val (queda, sobra) = bloqueado(cerrojo) {
            val ya = sala.mediosVideo
            when {
                sala.terminada -> null to nuevo
                ya != null -> ya to nuevo
                else -> {
                    sala.mediosVideo = nuevo
                    nuevo to null
                }
            }
        }
        if (sobra != null) runCatching { sobra.parar() }
        return queda
    }

    /** Una plaza de vídeo de la sala: la cámara o la pantalla de alguien (opción B: cada una ocupa una). */
    private class Plaza(val peerId: String, val pantalla: Boolean, val desdeMs: Long)

    /**
     * Qué vídeos recibo y pinto (§7.1; **el tope es por quien mira desde el 01-12-2026**, decisión del usuario: «que se
     * quede en 4 pero que se vean todos los participantes y que se puedan activar las cámaras seleccionando la pantalla
     * del miembro»). Antes eran las [MAX_CAMARAS] primeras que se encendían en la sala, y nadie más podía encender la
     * suya; ahora cualquiera que hable la enciende, y cada uno recibe como mucho [MAX_CAMARAS] vídeos:
     *
     * - **Las pantallas compartidas**, todas (hasta [MAX_CAMARAS], por orden de llegada): el bit no las toca.
     * - **Las cámaras**, en lo que quede: primero **las elegidas a mano** (tocar su tesela), la última la primera; luego
     *   **las de la página que veo** y **las últimas que han hablado**; por último, la que se encendió antes.
     * - **Asentado**: una cámara que entró hace menos de [plazos.asentarCamaraMs] no la saca otra elegida en automático
     *   (por hablar): así no saltan cada segundo. Lo elegido a mano sí entra al momento.
     *
     * A las que no quiero les digo «no me mandes tu cámara» ([ESTADO_NO_ME_MANDES_VIDEO]) por su enlace, en el
     * `ESTADO` de siempre. Las que una versión vieja me mande igual (no conoce el bit) llegan pero no se descodifican.
     */
    private fun revisarCamaras(sala: Sala) {
        val ahora = reloj()
        val soltar = ArrayList<String>()
        val soltarPantallas = ArrayList<String>()
        var cambio = false
        bloqueado(cerrojo) {
            if (sala.terminada) return
            val activos = sala.enlaces.values.filter { !it.cerrado && autorizado(sala, it) }
            for (e in activos) if (sala.mezcla?.hablando(e.peerId) == true) sala.ultimaVoz[e.peerId] = ahora
            val pantallas = activos.filter { it.pantalla }.sortedWith(compareBy<Enlace> { it.pantallaDesdeMs }.thenBy { it.peerId })
                .take(MAX_CAMARAS).map { it.peerId }.toSet()
            val cupo = (MAX_CAMARAS - pantallas.size).coerceAtLeast(0)
            val conCamara = activos.filter { it.camara }
            val ids = conCamara.map { it.peerId }.toSet()
            sala.elegidas.retainAll(ids)
            while (sala.elegidas.size > MAX_CAMARAS) sala.elegidas.removeAt(sala.elegidas.size - 1)
            // En automático: la página que veo, luego quien habló más tarde, luego quien la encendió antes.
            val automatico = conCamara.filter { it.peerId !in sala.elegidas }.sortedWith(
                compareByDescending<Enlace> { it.peerId in sala.visibles }
                    .thenByDescending { sala.ultimaVoz[it.peerId] ?: 0L }
                    .thenBy { it.camaraDesdeMs }
                    .thenBy { it.peerId },
            ).map { it.peerId }
            val quiero = ArrayList<String>(sala.elegidas.take(cupo))
            // Las que entraron hace nada se quedan (el asentado), antes que otras automáticas.
            val recientes = conCamara.filter { it.laQuiero && it.peerId !in quiero && ahora - it.queridaDesdeMs < plazos.asentarCamaraMs }
                .map { it.peerId }.sortedBy { automatico.indexOf(it) }
            for (p in recientes) if (quiero.size < cupo) quiero += p
            for (p in automatico) if (quiero.size < cupo && p !in quiero) quiero += p
            val quieroSet = quiero.toSet()
            for (e in sala.enlaces.values) {
                val la = e.peerId in quieroSet
                if (la != e.laQuiero) {
                    e.laQuiero = la
                    if (la) {
                        e.queridaDesdeMs = ahora
                        // Vuelve a mis cuatro: quien emite empieza un flujo nuevo, desde la secuencia 0. Con el receptor
                        // viejo se tiraba todo hasta que la cuenta nueva alcanzaba a la vieja (02-12: 55-85 s en negro en la
                        // sala de nueve de Android al volver a la página 1). Mientras estuvo fuera no se le metió nada.
                        e.receptorVideo = EncuadreVideo.Receptor()
                    }
                    cambio = true
                }
                if (e.videoPinta && !la) soltar.add(e.peerId)
                e.videoPinta = la
                val pantalla = e.peerId in pantallas
                if (e.pantallaPinta && !pantalla) soltarPantallas.add(e.peerId)
                e.pantallaPinta = pantalla
            }
        }
        bloqueado(cerrojo) { sala.mediosVideo }?.let { mv ->
            for (p in soltar) runCatching { mv.soltar(p) }
            for (p in soltarPantallas) runCatching { mv.soltarPantalla(p) }
        }
        if (cambio) {
            // Mis «no me mandes» nuevos, por su enlace (el ESTADO de siempre); y la interfaz, al día.
            reajustar(sala)
            publicarActiva(sala)
        }
    }

    /**
     * Quiero ver la cámara de [peerId] (tocar su tesela, 01-12-2026): entra en mis [MAX_CAMARAS] y sale la que lleva
     * más tiempo sin elegir ni hablar. **No enciende la cámara de nadie**: si no la tiene encendida, no pasa nada.
     */
    fun verCamara(peerId: String) {
        val sala = bloqueado(cerrojo) {
            val sala = s?.takeIf { !it.terminada } ?: return
            if (sala.enlaces[peerId]?.camara != true) return
            sala.elegidas.remove(peerId)
            sala.elegidas.add(0, peerId)
            sala
        }
        revisarCamaras(sala)
        publicarActiva(sala)
    }

    /** Ya no quiero la cámara de [peerId] elegida a mano: vuelve a decidir lo automático. */
    fun soltarCamara(peerId: String) {
        val sala = bloqueado(cerrojo) {
            val sala = s?.takeIf { !it.terminada } ?: return
            if (!sala.elegidas.remove(peerId)) return
            sala
        }
        revisarCamaras(sala)
        publicarActiva(sala)
    }

    /** Las teselas de la página que se ve (la interfaz, al pasar de página): sus cámaras van antes en lo automático. */
    fun camarasVisibles(ids: Collection<String>) {
        val sala = bloqueado(cerrojo) {
            val sala = s?.takeIf { !it.terminada } ?: return
            val nuevas = ids.toSet()
            if (nuevas == sala.visibles) return
            sala.visibles = nuevas
            sala
        }
        revisarCamaras(sala)
    }

    /**
     * Mi vídeo, a cada uno que lo ve: **un mensaje de tamaño fijo cada
     * [EncuadreVideo.PERIODO_MS]** por enlace y por flujo —la cámara por
     * [VIDEO] y la pantalla por [VIDEO_PANTALLA]— mientras cada una está
     * encendida, haya imagen nueva o no (§15.7 de las videollamadas: la red
     * ve que hay vídeo, nunca el movimiento). Por un solo camino del enlace
     * cada flujo y por la cola de vídeo, detrás de la voz; la pantalla, por
     * otro camino que la cámara si lo hay (cada camino tiene su cola). A quien
     * no dijo «puedo ver vídeo» no se le manda nada.
     */
    private fun bucleVideo(sala: Sala) {
        class Envio(
            val e: Enlace,
            val canal: CifradoLlamada.Canal,
            val emisor: EncuadreVideo.Emisor,
            val t: Long,
            val caminos: List<Int>,
            val pantalla: Boolean,
        )
        var proximo = reloj()
        while (!sala.terminada) {
            proximo += EncuadreVideo.PERIODO_MS
            val espera = proximo - reloj()
            if (espera > 0) Pestillo(1).esperar(espera) else proximo = reloj()
            if (sala.terminada) break
            val ahora = reloj()
            var nuevasCamara = false
            var nuevasPantalla = false
            val envios = bloqueado(cerrojo) {
                val lista = ArrayList<Envio>()
                for (e in sala.enlaces.values) {
                    val canal = e.canal
                    val va = !e.cerrado && e.veVideo && e.estado == EstadoEnlace.EN_CURSO && canal != null &&
                        ahora - e.enCursoDesde >= plazos.retrasoVideoMs && e.confirmados.isNotEmpty()
                    // A quien me ha dicho «no me la mandes», mi cámara no le sale; al volver a pedirla, empieza de cero (clave).
                    if (!va || !sala.camara || e.noLeMando) e.emisorVideo = null
                    if (!va || !sala.pantalla) e.emisorPantalla = null
                    if (!va) continue
                    // Si conecté yo, el transporte es de este enlace y elige él el camino. En mi onion elijo yo entre
                    // los suyos, y **siempre el mismo mientras tenga sitio**: cada camino es un circuito, no tardan lo
                    // mismo, y el receptor tira lo que llega desordenado (27-11, por Tor: repartiendo por turno, de
                    // quien atendía llegaba entre el 0 y el 49 % del vídeo).
                    val todos = e.confirmados.sorted()
                    val t = if (e.conecto) e.transporte else sala.transporte
                    if (sala.camara && !e.noLeMando) {
                        val em = e.emisorVideo ?: EncuadreVideo.Emisor().also {
                            e.emisorVideo = it
                            nuevasCamara = true
                        }
                        val fijo = e.caminoVideo.takeIf { it in todos } ?: todos.first().also { e.caminoVideo = it }
                        lista += Envio(e, canal!!, em, t, if (e.conecto) emptyList() else listOf(fijo) + todos.filter { it != fijo }, false)
                        diagEnviados.getOrPut(e.peerId) { Contador() }.sumar()
                    }
                    if (sala.pantalla) {
                        val em = e.emisorPantalla ?: EncuadreVideo.Emisor().also {
                            e.emisorPantalla = it
                            nuevasPantalla = true
                        }
                        val fijo = e.caminoPantalla.takeIf { it in todos }
                            ?: (todos.firstOrNull { it != e.caminoVideo } ?: todos.first()).also { e.caminoPantalla = it }
                        lista += Envio(e, canal!!, em, t, if (e.conecto) emptyList() else listOf(fijo) + todos.filter { it != fijo }, true)
                    }
                }
                lista
            }
            var claveCamara = nuevasCamara
            var clavePantalla = nuevasPantalla
            for (v in envios) {
                if (v.t == 0L) continue
                if (v.emisor.pidaClaveLeida()) if (v.pantalla) clavePantalla = true else claveCamara = true
                val datos = v.canal.cifrar(if (v.pantalla) VIDEO_PANTALLA else VIDEO, v.emisor.siguiente())
                if (v.e.conecto) {
                    transporte.llamadaEnviar(v.t, TransporteLlamadas.UNO_VIDEO, datos)
                } else {
                    // Por su camino de siempre; si tiene la cola de vídeo llena, por el otro, que pasa a ser el suyo.
                    for ((i, c) in v.caminos.withIndex()) {
                        if (transporte.llamadaEnviar(v.t, TransporteLlamadas.videoPor(c), datos)) {
                            if (i > 0) bloqueado(cerrojo) { if (v.pantalla) v.e.caminoPantalla = c else v.e.caminoVideo = c }
                            break
                        }
                    }
                }
            }
            // Alguien nuevo la ve, o una cola se desbordó: el siguiente fotograma, clave.
            if (claveCamara) pedirClaveAMiCamara(sala)
            if (clavePantalla) pedirClaveAMiPantalla(sala)
        }
    }

    /**
     * Ha quedado libre un descodificador (alguien apagó su cámara o su
     * pantalla, o se fue): las que este aparato no pudo abrir vuelven a
     * intentarlo, desde un fotograma clave que se les pide.
     */
    private fun reintentarNoDisponibles(sala: Sala) {
        val pedir = ArrayList<Pair<Enlace, ByteArray>>()
        bloqueado(cerrojo) {
            if (sala.terminada) return
            for (e in sala.enlaces.values) {
                if (e.cerrado) continue
                val canal = e.canal
                if (e.videoNoDisponible) {
                    e.videoNoDisponible = false
                    e.receptorVideo = EncuadreVideo.Receptor()
                    if (canal != null) pedir += e to canal.cifrar(PIDE_CLAVE, ByteArray(0))
                }
                if (e.pantallaNoDisponible) {
                    e.pantallaNoDisponible = false
                    e.receptorPantalla = EncuadreVideo.Receptor()
                    if (canal != null) pedir += e to canal.cifrar(PIDE_CLAVE_PANTALLA, ByteArray(0))
                }
            }
        }
        for ((e, datos) in pedir) mandar(sala, e, datos)
        if (pedir.isNotEmpty()) publicarActiva(sala)
    }

    private fun pedirClaveAMiCamara(sala: Sala) {
        val ahora = reloj()
        val mv = bloqueado(cerrojo) {
            if (!sala.camara || ahora - sala.ultimaClaveMs < CLAVE_CADA_MS) return
            sala.ultimaClaveMs = ahora
            sala.mediosVideo
        }
        runCatching { mv?.pedirClave() }
    }

    private fun pedirClaveAMiPantalla(sala: Sala) {
        val ahora = reloj()
        val mv = bloqueado(cerrojo) {
            if (!sala.pantalla || ahora - sala.ultimaClavePantallaMs < CLAVE_CADA_MS) return
            sala.ultimaClavePantallaMs = ahora
            sala.mediosVideo
        }
        runCatching { mv?.pedirClavePantalla() }
    }

    /**
     * Un mensaje de vídeo de [e]. Solo se pinta el de quien dijo que tiene la
     * cámara encendida, aquí puede hablar y está entre las que pinto; lo
     * demás se tira sin descodificar. Si este aparato no puede abrir otro
     * descodificador, su tesela dice «Cámara no disponible» y la llamada
     * sigue (§7.1).
     */
    private fun alVideo(sala: Sala, e: Enlace, claro: ByteArray) {
        val receptor = bloqueado(cerrojo) {
            if (sala.terminada || e.cerrado || !sala.veoVideo || !e.camara || !e.videoPinta || e.videoNoDisponible || !autorizado(sala, e)) return
            e.receptorVideo
        }
        val fotogramas = receptor.meter(claro)
        if (fotogramas.isNotEmpty()) {
            val mv = videoDe(sala)
            var puede = mv != null
            if (mv != null) {
                for (f in fotogramas) {
                    if (!runCatching { mv.pintar(e.peerId, f) }.getOrDefault(false)) {
                        puede = false
                        break
                    }
                }
            }
            if (!puede) {
                val cambia = bloqueado(cerrojo) { !e.videoNoDisponible.also { e.videoNoDisponible = true } }
                runCatching { mv?.soltar(e.peerId) }
                if (cambia) {
                    Log.w(TAG, "Sin descodificador para la cámara de ${e.peerId.take(8)}: cámara no disponible")
                    publicarActiva(sala)
                }
                return
            }
        }
        // Se perdió algo: que su siguiente fotograma sea clave. Y también si mi descodificador se rehízo (al girar el
        // teléfono) y espera un clave: sin pedirlo, esperaba al periódico (02-12: hasta 85 s en negro). Las dos marcas se
        // leen siempre (leer borra); la segunda, como mucho una petición por segundo. Es el PIDE_CLAVE de siempre.
        val perdido = receptor.pideClaveLeida()
        val sinClave = runCatching { videoDe(sala)?.necesitaClaveLeida(e.peerId) == true }.getOrDefault(false)
        val pedir = perdido || (sinClave && bloqueado(cerrojo) {
            val ahora = reloj()
            (ahora - e.pedidaClaveSinDescodificadorMs >= PEDIR_CLAVE_SIN_DESCODIFICADOR_MS).also { if (it) e.pedidaClaveSinDescodificadorMs = ahora }
        })
        if (pedir) bloqueado(cerrojo) { e.canal }?.let { mandar(sala, e, it.cifrar(PIDE_CLAVE, ByteArray(0))) }
    }

    /** Un mensaje de la **pantalla** de [e] (su segundo flujo, opción B): como [alVideo], con su propio descodificador. */
    private fun alPantalla(sala: Sala, e: Enlace, claro: ByteArray) {
        val receptor = bloqueado(cerrojo) {
            if (sala.terminada || e.cerrado || !sala.veoVideo || !e.pantalla || !e.pantallaPinta || e.pantallaNoDisponible || !autorizado(sala, e)) return
            e.receptorPantalla
        }
        val fotogramas = receptor.meter(claro)
        runCatching { videoDe(sala)?.cargandoPantalla(e.peerId, receptor.enCurso) }
        if (fotogramas.isNotEmpty()) {
            val mv = videoDe(sala)
            var puede = mv != null
            if (mv != null) {
                for (f in fotogramas) {
                    if (!runCatching { mv.pintarPantalla(e.peerId, f) }.getOrDefault(false)) {
                        puede = false
                        break
                    }
                }
            }
            if (!puede) {
                val cambia = bloqueado(cerrojo) { !e.pantallaNoDisponible.also { e.pantallaNoDisponible = true } }
                runCatching { mv?.soltarPantalla(e.peerId) }
                if (cambia) {
                    Log.w(TAG, "Sin descodificador para la pantalla de ${e.peerId.take(8)}: no disponible")
                    publicarActiva(sala)
                }
                return
            }
        }
        // Como la cámara (final-8): también si mi descodificador de su pantalla se rehízo (Android, al cambiarla de sitio:
        // 02-12, de 1 a 8,5 s en negro, y una vez 30 s) y espera un clave. Es el PIDE_CLAVE_PANTALLA de siempre; la
        // segunda marca, como mucho una petición por segundo y enlace.
        val perdido = receptor.pideClaveLeida()
        val sinClave = runCatching { videoDe(sala)?.necesitaClavePantallaLeida(e.peerId) == true }.getOrDefault(false)
        val pedir = perdido || (sinClave && bloqueado(cerrojo) {
            val ahora = reloj()
            (ahora - e.pedidaClavePantallaSinDescodificadorMs >= PEDIR_CLAVE_SIN_DESCODIFICADOR_MS)
                .also { if (it) e.pedidaClavePantallaSinDescodificadorMs = ahora }
        })
        if (pedir) bloqueado(cerrojo) { e.canal }?.let { mandar(sala, e, it.cifrar(PIDE_CLAVE_PANTALLA, ByteArray(0))) }
    }

    // ---------------- Rehacer, cerrar y terminar ----------------

    /** Suelta lo que un enlace tenía abierto y borra su clave. */
    private fun soltar(e: Enlace) {
        val t = bloqueado(cerrojo) {
            e.cerrado = true
            val t = e.transporte
            e.transporte = 0L
            e.claves?.borrar()
            e.claves = null
            e.canal = null
            e.etiqueta = null
            e.secreto?.fill(0)
            e.secreto = null
            e.efimera = null
            e.abiertos.clear()
            e.confirmados.clear()
            t
        }
        if (t != 0L) runCatching { transporte.llamadaCerrar(t) }
    }

    /**
     * El enlace está mudo o no llega a conectar: se tira (clave y caminos) y
     * se vuelve a negociar. **Lo rehace quien conectó**; quien atendía espera
     * su `SALA_ENTRO` nuevo. A los demás enlaces no se les toca nada.
     */
    private fun rehacer(sala: Sala, viejo: Enlace, porque: String) {
        val ahora = reloj()
        // Si yo escucho y quien habla dice que él también, ese enlace no se
        // rehace: sobra (su aviso de que pasaba a escuchar se perdió).
        val sobra = bloqueado(cerrojo) {
            !sala.soyHablante && sala.presentesVisibles && sala.enlaces[viejo.peerId] === viejo &&
                sala.enlaces.values.any { it !== viejo && it.hablante && it.dice[SalaPayload.peerCorto(viejo.peerId)] == false }
        }
        if (sobra) {
            cerrarCallado(sala, viejo)
            return
        }
        val (nuevo, dejar, avisar) = bloqueado(cerrojo) {
            if (sala.terminada || viejo.cerrado || sala.enlaces[viejo.peerId] !== viejo) return
            val e = Enlace(viejo.peerId, viejo.conecto, viejo.creadoMs)
            e.intentos = viejo.intentos + 1
            e.estado = if (viejo.enCursoDesde > 0) EstadoEnlace.RECONECTANDO else EstadoEnlace.CONECTANDO
            e.enCursoDesde = viejo.enCursoDesde
            e.avales.addAll(viejo.avales)
            e.intentoMs = ahora
            e.avisadoSinConectar = true
            // Su papel y lo que dijo siguen valiendo mientras el enlace se rehace.
            e.hablante = viejo.hablante
            e.pidePalabra = viejo.pidePalabra
            e.meDaPalabra = viejo.meDaPalabra
            e.meDiceQueNo = viejo.meDiceQueNo
            e.puedeHablar = viejo.puedeHablar
            e.dice = viejo.dice
            e.veVideo = viejo.veVideo
            e.camara = viejo.camara
            e.camaraDesdeMs = viejo.camaraDesdeMs
            e.pantalla = viejo.pantalla
            e.pantallaDesdeMs = viejo.pantallaDesdeMs
            sala.caminoDe.entries.removeAll { it.value === viejo }
            val dejar = e.intentos > INTENTOS_ENLACE
            if (dejar) sala.enlaces.remove(viejo.peerId) else sala.enlaces[viejo.peerId] = e
            if (dejar) sala.ultimoCierrePorFallo = true
            Triple(e, dejar, !viejo.avisadoSinConectar)
        }
        Log.w(TAG, "Enlace con ${viejo.peerId.take(8)} $porque: ${if (dejar) "se da por ido" else "se rehace (${nuevo.intentos})"}")
        soltar(viejo)
        // Su voz sale de la mezcla: al volver, el enlace nuevo trae su búfer nuevo.
        if (viejo.suena) bloqueado(cerrojo) { sala.mezcla }?.quitar(viejo.peerId)
        // Y su imagen: el enlace nuevo trae un flujo nuevo, que empieza por un fotograma clave.
        if (viejo.camara) bloqueado(cerrojo) { sala.mediosVideo }?.let { mv -> runCatching { mv.soltar(viejo.peerId) } }
        if (viejo.pantalla) bloqueado(cerrojo) { sala.mediosVideo }?.let { mv -> runCatching { mv.soltarPantalla(viejo.peerId) } }
        if (dejar) {
            bloqueado(cerrojo) { sala.conPalabra.remove(viejo.peerId) }
            if (viejo.enCursoDesde > 0) evento(EventoSala.Salio(viejo.peerId))
            // Quien escucha un directo y pierde a quien emite se queda sin directo.
            if (sala.directo && !sala.soyEmisor && viejo.peerId == sala.emisor) {
                terminar(sala, FinSala.CORTADA)
                return
            }
            reajustar(sala)
        } else {
            if (avisar) evento(EventoSala.SinConectar(viejo.peerId))
            if (nuevo.conecto) sala.tareas?.ejecutar { enlazar(sala, viejo.peerId, aval = null, presentar = false) }
        }
        publicarActiva(sala)
    }

    private fun cerrarEnlace(sala: Sala, peerId: String, avisar: Boolean, porFallo: Boolean) {
        val e = bloqueado(cerrojo) {
            val e = sala.enlaces.remove(peerId) ?: return
            sala.pendientes.remove(peerId)
            sala.caminoDe.entries.removeAll { it.value === e }
            for (otro in sala.enlaces.values) otro.avales.remove(peerId)
            sala.conPalabra.remove(peerId)
            sala.palabraDenegada.remove(peerId)
            sala.peticionAvisada.remove(peerId)
            sala.ultimoCierrePorFallo = porFallo
            e
        }
        if (avisar) despedir(sala, e)
        val estuvo = e.enCursoDesde > 0
        soltar(e)
        bloqueado(cerrojo) { sala.mezcla }?.quitar(peerId)
        if (e.camara || e.pantalla) {
            bloqueado(cerrojo) { sala.mediosVideo }?.let { mv ->
                if (e.camara) runCatching { mv.soltar(peerId) }
                if (e.pantalla) runCatching { mv.soltarPantalla(peerId) }
            }
            reintentarNoDisponibles(sala)
        }
        if (estuvo) evento(EventoSala.Salio(peerId))
        // Se ha ido quien emite: para quien escucha, el directo ha terminado
        // (aunque quede alguien a quien le había dado la palabra).
        if (sala.directo && !sala.soyEmisor && peerId == sala.emisor) {
            terminar(sala, if (porFallo) FinSala.CORTADA else FinSala.TERMINADA)
            return
        }
        reajustar(sala)
        publicarActiva(sala)
    }

    /**
     * Un enlace que sobra porque los dos escuchamos (§5.1): se cierra **sin
     * despedirse**. Él no se ha ido: sigue dentro, escuchando, y se le sigue
     * viendo por lo que dicen quienes hablan.
     */
    private fun cerrarCallado(sala: Sala, e: Enlace) {
        val sonaba = bloqueado(cerrojo) {
            if (sala.terminada || sala.enlaces[e.peerId] !== e) return
            sala.enlaces.remove(e.peerId)
            sala.pendientes.remove(e.peerId)
            sala.caminoDe.entries.removeAll { it.value === e }
            if (sala.presentesVisibles) {
                // Lo avalan quienes hablan y lo tienen dentro (o, mientras no lo digan, todos los que hablan).
                val corto = SalaPayload.peerCorto(e.peerId)
                val hablan = sala.enlaces.values.filter { it.hablante && it.estado == EstadoEnlace.EN_CURSO && !it.cerrado }
                val avales = hablan.filter { it.dice.containsKey(corto) }.ifEmpty { hablan }.map { it.peerId }
                if (avales.isNotEmpty()) sala.oyentesVistos.getOrPut(e.peerId) { HashSet() }.addAll(avales)
            }
            e.suena
        }
        soltar(e)
        if (sonaba) bloqueado(cerrojo) { sala.mezcla }?.quitar(e.peerId)
        if (e.camara) bloqueado(cerrojo) { sala.mediosVideo }?.let { mv -> runCatching { mv.soltar(e.peerId) } }
        if (e.pantalla) bloqueado(cerrojo) { sala.mediosVideo }?.let { mv -> runCatching { mv.soltarPantalla(e.peerId) } }
        publicarActiva(sala)
    }

    /** `ADIOS` por el enlace y `SALA_SALGO` por el ratchet, por si el enlace ya había muerto. */
    private fun despedir(sala: Sala, e: Enlace) {
        bloqueado(cerrojo) { e.canal }?.let { runCatching { mandar(sala, e, it.cifrar(ADIOS, ByteArray(0))) } }
        runCatching { senal.enviar(e.peerId, SalaPayload.Salgo(sala.id)) }
    }

    private fun terminar(sala: Sala, motivo: FinSala) {
        val (enlaces, invitados) = bloqueado(cerrojo) {
            if (sala.terminada) return
            sala.terminada = true
            if (s === sala) s = null
            val vivos = sala.enlaces.values.toList()
            val enCurso = if (sala.presentesVisibles) vivos.filter { it.enCursoDesde > 0 }.map { it.peerId } else emptyList()
            // A quien solo se le preguntó por si estaba (O226) no lo tenía a la vista: no cuenta para saber si colgamos a la vez.
            val aLaVista = if (sala.presentesVisibles) vivos.filter { !it.tanteo }.map { it.peerId } + sala.pendientes.keys + sala.oyentesVistos.keys else emptyList()
            recuerdo = Recuerdo(
                sala.idHex, sala.id, sala.groupId, reloj(), enCurso, aLaVista,
                // Las mismas salidas con las que el último anuncia el fin, pero dejando a alguien dentro (O213).
                puedoAnunciar = sala.clase == ClaseSala.LLAMADA && enCurso.isNotEmpty() && !pruebaComoAntesDeO213 &&
                    (motivo == FinSala.SALIDA || motivo == FinSala.SOLO_LECTURA),
            )
            sala.enlaces.clear()
            sala.pendientes.clear()
            sala.caminoDe.clear()
            sala.oyentesVistos.clear()
            vivos to sala.invitados.toList()
        }
        val (m, mezcla, t) = bloqueado(cerrojo) { Triple(sala.medios, sala.mezcla, sala.transporte) }
        val mv = bloqueado(cerrojo) { sala.camara = false; sala.pantalla = false; sala.mediosVideo.also { sala.mediosVideo = null } }
        runCatching { mv?.parar() }
        runCatching { m?.parar() }
        runCatching { mezcla?.cerrar() }
        val quedaAlguien = enlaces.any { it.enCursoDesde > 0 }
        for (e in enlaces) {
            despedir(sala, e)
            soltar(e)
        }
        if (t != 0L) runCatching { transporte.llamadaCerrar(t) }
        when {
            // Un directo se acaba cuando se va quien emite, quede quien quede (§14.5): se dice siempre.
            sala.soyEmisor && sala.clase == ClaseSala.DIRECTO_GRUPO ->
                runCatching { senal.anunciar(sala.groupId, sala.id, Grupo.SALA_TERMINA, Grupo.SALA_MARCA_DIRECTO) }
            sala.soyEmisor ->
                for (p in invitados) runCatching { senal.avisarDirecto(p, sala.id, Grupo.SALA_TERMINA, Grupo.SALA_MARCA_DIRECTO) }
            // Una llamada: el último que sale lo dice al grupo (§5.2); también
            // quien la empezó y no llegó a tener a nadie. Solo saliendo por
            // las buenas: a quien se le corta todo no le consta que los demás
            // no sigan entre ellos.
            sala.clase == ClaseSala.LLAMADA && !quedaAlguien &&
                (motivo == FinSala.SALIDA || motivo == FinSala.SOLO || motivo == FinSala.SOLO_LECTURA) &&
                (sala.tuvoAlguien || sala.empezadaPorMi) ->
                runCatching { senal.anunciar(sala.groupId, sala.id, Grupo.SALA_TERMINA, 0) }
        }
        turno.soltar(this)
        bloqueado(cerrojo) { sala.tareas }?.apagar()
        publicar(EstadoSala.Terminada(sala.groupId, sala.idHex, motivo, MAX_PERSONAS, sala.clase, sala.emisor))
        publicar(EstadoSala.Libre)
    }

    // ---------------- Estado para la pantalla ----------------

    /**
     * A quién tengo dentro, para decírselo a [sin] en un `SALA_VALE`. Bajo el
     * cerrojo. A quien entra a escuchar, solo quienes hablan: son los únicos
     * con los que tiene que enlazarse. **Vacía en un directo para contactos**:
     * decir a un contacto quién más escucha sería enseñarle la agenda (§10).
     */
    private fun dentroPara(sala: Sala, sin: String, elHabla: Boolean): List<String> {
        if (!sala.presentesVisibles) return emptyList()
        val enlazados = sala.enlaces.values
            .filter { it.peerId != sin && it.enCursoDesde > 0 && !it.cerrado && (elHabla || it.hablante) }
            .map { it.peerId }
        val vistos = if (elHabla) sala.oyentesVistos.keys.filter { it != sin } else emptyList()
        return (enlazados + vistos).take(SalaPayload.MAX_DENTRO)
    }

    private fun publicarActiva(sala: Sala) {
        val e = bloqueado(cerrojo) {
            if (sala.terminada) return
            val mezcla = sala.mezcla
            // A quien solo se le ha preguntado por si está (O226) no se le pinta hasta que diga que sí.
            val gente = sala.enlaces.values.filter { !it.cerrado && !it.tanteo }.map { en ->
                // Lo que no sonó: lo que Opus tuvo que ocultar y el silencio de volver a llenar el búfer.
                val perdidas = en.bufer.ocultadas + en.bufer.rellenando
                val total = en.bufer.reproducidas + perdidas
                val habla = autorizado(sala, en)
                ParticipanteSala(
                    peerId = en.peerId, estado = en.estado,
                    hablando = habla && en.estado == EstadoEnlace.EN_CURSO && mezcla?.hablando(en.peerId) == true,
                    silenciadoParaMi = mezcla?.silenciada(en.peerId) == true,
                    bufferMs = en.bufer.objetivoMs,
                    ocultadasPorMil = if (total == 0L) 0 else (perdidas * 1000 / total).toInt(),
                    caminos = en.confirmados.size,
                    hablante = habla,
                    // A quien emite: quién la pide, salvo que ya la tenga o le haya dicho «Ahora no».
                    pidePalabra = en.pidePalabra && !habla && en.peerId !in sala.conPalabra && en.peerId !in sala.palabraDenegada,
                    // Quien no pinta vídeo (el snap) no ve cámaras: para él es una llamada de voz.
                    camara = sala.veoVideo && habla && en.camara,
                    videoNoDisponible = sala.veoVideo && habla && en.camara && en.videoNoDisponible,
                    // Encendida, pero no está entre mis cuatro: «Toca para ver su cámara» (01-12).
                    camaraSinRecibir = sala.veoVideo && habla && en.camara && !en.videoPinta && !en.videoNoDisponible,
                    pantalla = sala.veoVideo && habla && en.pantalla,
                    pantallaNoDisponible = sala.veoVideo && habla && en.pantalla && (en.pantallaNoDisponible || !en.pantallaPinta),
                )
            }
            // Los que escuchan como yo: sin enlace, se sabe que están por quienes hablan.
            val escuchan = if (!sala.presentesVisibles) emptyList() else sala.oyentesVistos.keys.filter { it !in sala.enlaces }.sorted().map { p ->
                ParticipanteSala(
                    peerId = p, estado = EstadoEnlace.ESCUCHA, hablando = false, silenciadoParaMi = false,
                    bufferMs = 0, ocultadasPorMil = 0, caminos = 0, hablante = false,
                )
            }
            EstadoSala.Activa(
                groupId = sala.groupId, idSala = sala.idHex, desdeMs = sala.inicioMs,
                esperando = !sala.tuvoAlguien, participantes = gente + escuchan,
                silenciado = sala.silenciado, distorsion = sala.distorsion, altavoz = sala.altavoz,
                clase = sala.clase, emisor = sala.emisor, soyEmisor = sala.soyEmisor,
                hablo = sala.soyHablante, pidoPalabra = sala.pidoPalabra,
                tengoPalabra = sala.clase == ClaseSala.DIRECTO_GRUPO && !sala.soyHablante && sala.enlaces[sala.emisor]?.meDaPalabra == true,
                palabraNegada = sala.clase == ClaseSala.DIRECTO_GRUPO && !sala.soyHablante && sala.enlaces[sala.emisor]?.let { it.meDiceQueNo && !it.meDaPalabra } == true,
                puedoPedirPalabra = !sala.soyHablante && sala.clase != ClaseSala.DIRECTO_CONTACTOS && sala.puedoHablar,
                puedoPasarAEscuchar = puedoPasarAEscuchar(sala),
                conVideo = sala.conVideo, videoDisponible = sala.veoVideo, camara = sala.camara,
                camaras = camarasAhora(sala),
                // Sin tope global (01-12): el «Ya hay 4 cámaras encendidas» ya no sale.
                topeCamaras = Int.MAX_VALUE,
                puedoEncenderCamara = sala.veoVideo && sala.soyHablante && !sala.camara,
                pantalla = sala.pantalla,
                puedoCompartirPantalla = sala.veoVideo && sala.soyHablante && !sala.pantalla && pantallasAhora(sala) < MAX_CAMARAS,
            )
        }
        publicar(e)
    }

    // ---------------- Encuadre de la voz: el de una llamada 1:1 ----------------

    internal fun codificarAudio(seq: Long, tramas: List<ByteArray>): ByteArray {
        val w = EscritorBytes(TAM_AUDIO)
        w.putInt(seq.toInt())
        w.put(tramas.size.toByte())
        for (t in tramas) {
            w.put(t.size.toByte())
            w.put(t)
        }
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

/**
 * El búfer de una voz de la sala: el de las llamadas, pero recupera margen en
 * cuanto se queda vacío (O166). El de las 1:1 espera un segundo entero antes
 * de volver a llenarse, y mientras tanto todo lo que llega va tarde; en una
 * sala son N−1 búferes, cada uno con su suerte en el primer lote.
 */
internal fun nuevoBufer(): BuferVoz =
    BuferVoz(GestorLlamadas.TRAMAS_POR_MENSAJE * BuferVoz.TRAMA_MS, vacioParaRellenar = 1)

private fun String.hexABytes(): ByteArray {
    require(length % 2 == 0) { "hexadecimal impar" }
    return ByteArray(length / 2) { i ->
        ((digito(this[2 * i]) shl 4) or digito(this[2 * i + 1])).toByte()
    }
}

private fun digito(c: Char): Int = when (c) {
    in '0'..'9' -> c - '0'
    in 'a'..'f' -> c - 'a' + 10
    in 'A'..'F' -> c - 'A' + 10
    else -> throw IllegalArgumentException("no es hexadecimal")
}
