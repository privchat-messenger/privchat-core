package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.protocol.Grupo
import es.secureaudit.p2pmsg.protocol.RetryPolicy
import es.secureaudit.p2pmsg.comun.formatearDecimales
import es.secureaudit.p2pmsg.comun.aHex

/**
 * Modelos que consume la UI. Se mantienen aparte de los tipos del protocolo
 * a propósito: la pantalla no debe poder tocar un RatchetState ni una clave.
 */
data class ChatState(
    val contacts: List<ContactUi> = emptyList(),
    val conversations: Map<String, List<MessageUi>> = emptyMap(),
    val invitations: List<InvitationUi> = emptyList(),
    val grupos: List<GrupoUi> = emptyList(),
    /** Mis notas (1.17.0): el chat con uno mismo, bajo mi propio peer_id. Solo local. */
    val notas: ContactUi? = null,
    /**
     * Historias del perfil (2.9.0, docs/diseno-reels.md): las vivas de mis
     * contactos, por autor y con las que tienen algo sin ver primero; y las
     * mias, con lo que les ha llegado. Todo local: quien las ha visto no
     * viaja, solo lo que cada uno decide mandar (reaccion o respuesta).
     */
    val historias: List<HistoriasAutorUi> = emptyList(),
    val misHistorias: List<ClipUi> = emptyList(),
    /** Restaurado de una copia (docs/diseno-copia-periodica.md §5.1.7): la tarjeta, hasta que se cierre. */
    val restauracion: RestauracionUi? = null,
) {
    fun contact(peerId: String): ContactUi? =
        contacts.firstOrNull { it.peerId == peerId } ?: notas?.takeIf { it.peerId == peerId }
    fun grupo(groupId: String): GrupoUi? = grupos.firstOrNull { it.groupId == groupId }
    fun messages(peerId: String): List<MessageUi> = conversations[peerId].orEmpty()
}

/**
 * Un grupo tal como lo pinta la interfaz. El nombre mostrado es el local si
 * el usuario renombro; el oficial (el de la lista firmada del admin) queda
 * disponible para ensenarlo al lado, como con los contactos.
 */
data class GrupoUi(
    val groupId: String,
    /** Grupo de la identidad de 1.x (2.0): de solo lectura; el admin lo crea de nuevo. */
    val caducado: Boolean = false,
    /** Lo que se pinta: renombrado local, o el nombre del admin. */
    val nombre: String,
    /** El nombre que viaja en la lista firmada. */
    val nombreOficial: String,
    val soyAdmin: Boolean,
    /** invitado | activo | salido */
    val estado: String,
    val adminPeerId: String,
    /** Nombre local del admin; null si el admin soy yo. */
    val adminNombre: String?,
    /** La foto del grupo que puso el admin, o null. */
    val foto: ByteArray? = null,
    /** Mensajes marcados como pendientes en este grupo (local). */
    val pendientes: Int = 0,
    /** Yo estoy en solo lectura en este grupo (lote B): sin compositor. */
    val soloLectura: Boolean = false,
    /**
     * true si la lista firmada vigente me incluye. Tras aceptar una
     * invitacion y hasta que el admin publique la lista con uno dentro, se
     * esta "activo" pero fuera de lista: se ve el grupo, no se puede escribir.
     */
    val enLista: Boolean,
    val miembros: List<MiembroGrupoUi>,
    val lastMessage: String?,
    val unread: Int = 0,
    /** Retencion local, como la de un contacto. */
    val ephemeralTtl: Int?,
    /** Fondo elegido para este chat (token de ui/FondoChat), o null. */
    val fondo: String? = null,
    /** El coste del abanico, medido: bytes de copias cifradas encoladas. */
    val bytesEnviados: Long = 0,
    /**
     * 1.19.0 (docs/diseno-grupos-moderacion.md): soy moderador; los bits
     * PERMISO_* vigentes (firmados por el admin); sin leer que me mencionan.
     */
    val soyModerador: Boolean = false,
    val permisos: Int = 0,
    val mencionesSinLeer: Int = 0,
    /**
     * 2.15 (docs/diseno-grupos-200.md): con cuantos de los demas miembros
     * activos tengo ya sesion (mientras falte alguno, la pantalla lo dice);
     * cuantos mensajes del grupo siguen con un hueco delante (§3.4); y si el
     * grupo esta en el regimen grande (formatos v3).
     */
    val conectados: Int = 0,
    val huecos: Int = 0,
    val grande: Boolean = false,
    /** Mis notas de voz a este grupo salen distorsionadas (local; docs/diseno-llamadas-grupo-y-directos.md §8.3). */
    val vozDistorsionada: Boolean = false,
    /** Tengo activadas las llamadas en este grupo (local, tras aceptar su aviso; §6.3 y §14.1 del mismo diseño). */
    val llamadasActivas: Boolean = false,
) {
    val pendienteAceptar: Boolean get() = estado == "invitado"
    val puedoEscribir: Boolean get() = estado == "activo" && enLista
    val miembrosActivos: Int get() = miembros.count { it.estado == "activo" }

    /** Los demas miembros activos: con los que hay que tener sesion para que todo llegue. */
    val companeros: Int get() = miembros.count { it.estado == "activo" && it.nombre != null }

    /** Admin o moderador: exento de los permisos y con mano sobre lo de otros. */
    val soyPrivilegiado: Boolean get() = soyAdmin || soyModerador
    private fun abierto(bit: Int): Boolean = soyPrivilegiado || (permisos and bit) == 0

    /** Lo que puedo hacer hoy, con el solo lectura y los permisos ya aplicados. */
    val puedoEscribirTexto: Boolean get() = puedoEscribir && !soloLectura && abierto(Grupo.PERMISO_ESCRIBIR)
    val puedoEncuestar: Boolean get() = puedoEscribir && !soloLectura && abierto(Grupo.PERMISO_ENCUESTAS)
    val puedoReaccionar: Boolean get() = puedoEscribir && !soloLectura && abierto(Grupo.PERMISO_REACCIONAR)
    val puedoEditar: Boolean get() = puedoEscribir && !soloLectura && abierto(Grupo.PERMISO_EDITAR)

    /** Escribir cerrado a «solo admin y moderadores» y no lo soy: la banda lo dice. */
    val escribirCerrado: Boolean get() = !soloLectura && !abierto(Grupo.PERMISO_ESCRIBIR)
}

data class MiembroGrupoUi(
    val peerId: String,
    /** Nombre local del contacto, "Miembro xxxxxxxx" si no lo es, o null si soy yo. */
    val nombre: String?,
    /** invitado | activo | salido */
    val estado: String,
    val esAdmin: Boolean,
    /** false mientras la presentacion entre este par este en curso. */
    val tieneSesion: Boolean,
    /** Solo lectura (lote B): el admin decidio que no escribe. */
    val soloLectura: Boolean = false,
    /** 1.21.0: propuesto por un moderador y a la espera de que el admin lo invite. */
    val propuesto: Boolean = false,
    /** Moderador (1.19.0): nombrado por el admin en PERMISOS. */
    val moderador: Boolean = false,
    /** Una peticion mia al admin sobre este miembro sigue sin respuesta (Grupo.PETICION_*), o null. */
    val peticionPendiente: Int? = null,
)

/** Una opcion de encuesta ya contada: cuantos la votaron y si yo. */
data class OpcionEncuestaUi(val texto: String, val votos: Int, val mia: Boolean)

/** Una encuesta de grupo doblada sobre su fila de la conversacion (lote B). */
data class EncuestaUi(
    val id: String,
    val pregunta: String,
    val opciones: List<OpcionEncuestaUi>,
    val multiple: Boolean,
    /** Cuantos miembros han votado (personas, no marcas). */
    val votantes: Int,
    /** Cerrada (1.21.0): ya no se vota y las opciones dejan de ser tocables. */
    val cerrada: Boolean = false,
    /** Puedo cerrarla: la cree yo o soy el admin del grupo. */
    val puedoCerrar: Boolean = false,
)

/**
 * El estado de la curacion automatica de una sesion (2.24.0,
 * docs/diseno-recuperacion-invisible.md §4.3 y §6), tal como lo ve la
 * interfaz. Todo sale del ajuste `curacion.<peer>` y de `restablecida.<peer>`.
 */
data class CuracionUi(
    /**
     * [ESTADO_RESTABLECIENDO]: hay un intento en curso (nada se pinta, §6);
     * [ESTADO_ESPERANDO_PAQUETE]: no hay paquete con margen ni respuesta a C-3
     * (se vuelve a pedir solo; con la banda, T3);
     * [ESTADO_SIN_CURA]: pasadas 24 h sin exito y con el contacto vivo (banda T2).
     */
    val estado: String,
    /** Cuando empezo el intento (epoch s). */
    val desde: Double,
    /** Apretones ya mandados en este intento (como mucho dos). */
    val apretones: Int,
    /** T1: cuando se restablecio por ultima vez (epoch s), o null si nunca. */
    val restablecidaEn: Double? = null,
    /** T4: veces que se ha tenido que restablecer con este contacto en los ultimos 7 dias. */
    val vecesEstaSemana: Int = 0,
    /** Hoy no hay ningun paquete suyo con margen (ni fresco, ni C-4, ni invitacion guardada). */
    val sinPaquete: Boolean = false,
    /**
     * Quien no puede leer es EL (2.24.1): durante el intento he podido leer
     * algo suyo, por la sesion vigente o por la anterior, y aun asi no se
     * cura. La banda T2 lo dice al reves que cuando soy yo quien no le lee
     * (S3): «{nombre} no puede leer lo que le escribes». Visto por Tor real
     * el 29-10 con una 2.23.1 al otro lado.
     */
    val noMeLee: Boolean = false,
) {
    /**
     * Hay un intento abierto ahora mismo (lote 5 de la 2.24.0). El motor
     * devuelve una [CuracionUi] tambien cuando no hay intento pero si una
     * restauracion en los ultimos 7 dias (para T1 y T4), y entonces la pone
     * en [ESTADO_RESTABLECIENDO] con `desde == restablecidaEn` y ningun
     * apreton. Eso no es «restableciendo»: es «restablecida».
     */
    val intentoEnCurso: Boolean
        get() = estado != ESTADO_RESTABLECIENDO || apretones > 0 || restablecidaEn == null || desde != restablecidaEn

    companion object {
        const val ESTADO_RESTABLECIENDO = "restableciendo"
        const val ESTADO_ESPERANDO_PAQUETE = "esperando_paquete"
        const val ESTADO_SIN_CURA = "sin_cura"
    }
}

data class ContactUi(
    val peerId: String,
    val name: String,
    val address: String?,
    val verified: Boolean,
    val fingerprint: String,
    val lastMessage: String?,
    /** Hay mensajes salientes que el peer todavía no ha confirmado. */
    val pending: Boolean,
    /**
     * Hay sesion Double Ratchet con el peer. false mientras no acepte la
     * invitacion o si la sesion se perdio: entonces no se puede enviar y la
     * conversacion lo dice (1.11.2, §8.24). Por defecto true para quien
     * construya el modelo sin motor.
     */
    val tieneSesion: Boolean = true,
    /**
     * La sesión con este contacto está rota: sus sobres llegan y **ninguno
     * descifra** (1.25.0, docs/diseno-recuperacion-sesion.md). Pasa cuando
     * los dos extremos dejan de compartir el estado del ratchet, y hasta
     * ahora se quedaba así para siempre, en silencio.
     */
    val sesionRota: Boolean = false,
    /**
     * Se puede rehacer desde aquí: guardamos su invitación, así que se puede
     * volver a hacer X3DH contra la misma identidad ya verificada. Si es
     * false, quien tiene que rehacerla es la otra persona.
     */
    val puedoRehacerSesion: Boolean = false,
    /**
     * La sesion viene de una copia restaurada y esta en cuarentena
     * (docs/diseno-copia-periodica.md §2.1): lo suyo se lee, lo mio espera.
     * Con [puedoRehacerSesion] la app la rehace sola; si no, es el quien
     * tiene que pulsar desde su aparato.
     */
    val cuarentena: Boolean = false,
    /**
     * 2.24.0 (docs/diseno-recuperacion-invisible.md §6): la curacion
     * automatica de la sesion con este contacto, o null si no hay nada que
     * contar. La interfaz pinta con esto la linea T1, la banda T2/T3, T4 y el
     * estado de «Arreglar la conversacion» (lote 5); el motor no pinta nada.
     */
    val curacion: CuracionUi? = null,
    /** Su foto de perfil (JPEG cuadrado ≤ 12 KB) o null (la inicial). */
    val foto: ByteArray? = null,
    /** Bloqueado por ti (1.14.0): no le escribes y sus sobres se descartan. */
    val bloqueado: Boolean = false,
    /** Ha enseñado el bit FLAG_UNAVEZ: se le puede mandar una foto de un solo uso (1.16.0). */
    val soportaUnaVez: Boolean = false,
    /** Mis notas (1.17.0): este «contacto» soy yo; nada sale por el cable. */
    val esPropio: Boolean = false,
    /**
     * Contacto de la identidad de PrivChat 1.x (2.0, docs/diseno-firmas-postcuanticas.md
     * §6.2): la conversacion se lee, no se escribe, y hay que volver a añadirle.
     */
    val caducado: Boolean = false,
    /** QR compacto escaneado y claves aun sin pedir al onion del otro (2.0, §4.2). */
    val pendienteClaves: Boolean = false,
    /** El onion contesto que esa invitacion ya no vale, o lo que llego no cuadra con el QR. */
    val pendienteRechazada: Boolean = false,
    /** Mensajes marcados como pendientes en este chat (local). */
    val pendientes: Int = 0,
    /** Segundos hasta el autoborrado tras el ack; null = retención indefinida. */
    val ephemeralTtl: Int?,
    /** Etiqueta de la invitación **tuya** que esta persona usó para llegar a ti. */
    val viaInvitation: String?,
    /** true si fuiste tú quien escaneó la invitación del otro. */
    val usedTheirInvitation: Boolean,
    /**
     * Mensajes entrantes sin leer. Estado local: nunca sale del dispositivo,
     * a diferencia de una confirmación de lectura. 0 = todo leído.
     */
    val unread: Int = 0,
    /**
     * Nombre del grupo cuya presentación creó este contacto, o null. Cuando
     * existe, la pantalla dice «os conocisteis por el grupo X» en vez de
     * fingir un intercambio de invitaciones que nadie hizo.
     */
    val viaGrupo: String? = null,
    /** Fondo elegido para este chat (token de ui/FondoChat), o null. */
    val fondo: String? = null,
    /** Historias (2.9.0): sabe recibirlas; lo excluyo de mi audiencia; no quiero ver las suyas. */
    val soportaReels: Boolean = false,
    val reelsExcluido: Boolean = false,
    val reelsOcultos: Boolean = false,
    /**
     * Contactos de pánico y voz distorsionada (docs/diseno-panico-y-voz.md):
     * le aviso si uso el PIN de pánico (§3.1); mis notas de voz hacia él van
     * distorsionadas (§4.6); y cuándo nos llegó SU aviso de pánico (epoch s,
     * §3.7): su PrivChat se borró, la conversación enseña la banda y lo que
     * se le escriba no llegará. Todo local.
     */
    val avisoPanico: Boolean = false,
    val vozDistorsionada: Boolean = false,
    val panicoRecibido: Double? = null,
    /**
     * 2.15 (docs/diseno-grupos-200.md §7): el nombre visible que el eligio y
     * nos mando (o null); si el nombre local sigue siendo el automatico de la
     * presentacion («Miembro ab12cd34»), en cuyo caso [name] ya lleva el
     * visible con «~» delante; y si lee los formatos de grupo grande.
     */
    val nombreVisible: String? = null,
    val nombreAutomatico: Boolean = false,
    val soportaGrande: Boolean = false,
    /** 2.30 (docs/diseno-apariencia.md §19): su frase de estado y su portada (un fondo de chat), o null. */
    val estado: String? = null,
    val portada: String? = null,
    /**
     * 2.15: el nombre local tal cual esta guardado (lo que se ofrece al
     * renombrar); el mostrado SIN el grupo, para dentro de un grupo, donde el
     * grupo ya se sabe; y los grupos activos que compartis, por su nombre, que
     * [name] lleva detras cuando el nombre sigue siendo el automatico de la
     * presentacion: «Miembro ab12cd34 · Tres». Lo pidio el usuario el
     * 05-10-2026: con 200 miembros, un «Miembro» suelto no dice de donde es.
     */
    val nombreLocal: String = name,
    val nombreCorto: String = name,
    val grupos: List<String> = emptyList(),
)

/**
 * Una invitación emitida por ti. La etiqueta es privada: no viaja en el QR,
 * solo sirve para que al usarla la app sepa a quién estás viendo llegar.
 */
data class InvitationUi(
    val inviteId: String,
    val label: String,
    val createdAt: Double,
    val usedByPeerId: String?,
    val usedByName: String?,
    val useCount: Int,
    val revoked: Boolean,
)

data class AttachmentUi(
    val id: String,
    val name: String,
    val sizeBytes: Long,
    /**
     * Avance de subida (fragmentos confirmados, total) para un adjunto propio
     * aún en curso. `null` cuando ya está entregado o es entrante: no se pinta
     * barra. Ver [ChatEngine] y [SecureStorage.fragmentProgress].
     */
    val progreso: Pair<Int, Int>? = null,
    /** Fragmentos propios que ya salieron (con o sin ACK), para la barra (1.18.0). */
    val salidas: Int = 0,
    /** Pie que viaja con la foto (cable v2, 1.12.1); vacio si no lleva. */
    val pie: String = "",
    /**
     * Foto de un solo uso (1.16.0, docs/diseno-foto-un-solo-uso.md): sin
     * miniatura, fuera de la galeria y del reenvio. [vista] = ya se abrio y
     * su fichero se borro. En la propia no hay fichero nunca.
     */
    val unaVez: Boolean = false,
    val vista: Boolean = false,
    /**
     * Adjunto entrante a medio llegar (1.18.0): [progreso] dice cuantos
     * fragmentos hay de cuantos y [name] es el nombre si ya llego el primero.
     * No hay fichero todavia; la burbuja lo dice y no se abre.
     */
    val enCurso: Boolean = false,
    /**
     * Transferencia grande rendida (1.20.0): el documento ya no esta o
     * pasaron 24 h sin confirmar nada. No se ha perdido: sigue por donde iba
     * y «Continuar» la retoma.
     */
    val rendida: Boolean = false,
    /**
     * Solo en la burbuja provisional de un adjunto propio (2.24.0, la
     * construcción del fallo 114 para todo lo que se envía): la preparación
     * en curso —recomprimir la foto, cerrar el vídeo, montar el PDF—, de 0 a 1,
     * o -1 si no se sabe cuánto falta. Vive solo en memoria: ninguna fila de
     * la base lo rellena, y en la burbuja de verdad siempre es null.
     */
    val preparando: Float? = null,
) {
    fun humanSize(): String = when {
        sizeBytes >= 1024 * 1024 -> formatearDecimales(sizeBytes / (1024.0 * 1024.0), 1) + " MB"
        sizeBytes >= 1024 -> formatearDecimales(sizeBytes / 1024.0, 0) + " KB"
        else -> "$sizeBytes B"
    }
}

/**
 * Un mensaje citado, ya resuelto contra la conversacion local.
 *
 * @property mia si el mensaje citado lo escribio el usuario.
 */
data class CitaUi(
    val id: String,
    val texto: String,
    val mia: Boolean,
    /** La cita apunta a un clip de historia (2.9.0): el texto es su pie, o nada. */
    val historia: Boolean = false,
)

/**
 * Un clip de historia tal como lo pinta el carrusel (2.9.0). [entrega],
 * [reacciones] y [respuestas] solo tienen sentido en uno propio: son lo que
 * cada contacto decidio mandar, nunca un «visto».
 */
data class ClipUi(
    val id: String,
    val reelId: String,
    val indice: Int,
    val publicadoEn: Long,
    val caducaEn: Long,
    val pie: String,
    /** Local: ya lo abri. Solo en los ajenos. */
    val visto: Boolean,
    val propio: Boolean,
    val autorPeerId: String,
    /** Hora de publicacion, ya formateada (como MessageUi.time). */
    val hora: String,
    /** (copias confirmadas, copias) de un clip propio; null si no es mio o no salio a nadie. */
    val entrega: Pair<Int, Int>? = null,
    val reacciones: List<ReaccionHistoriaUi> = emptyList(),
    val respuestas: Int = 0,
)

data class ReaccionHistoriaUi(val peerId: String, val nombre: String, val emoji: String)

/** Las historias vivas de un contacto, en orden de cadena. */
data class HistoriasAutorUi(
    val peerId: String,
    val nombre: String,
    val foto: ByteArray?,
    val clips: List<ClipUi>,
    /** Hay algun clip sin abrir: el anillo de color. */
    val sinVer: Boolean,
)

/**
 * Una reaccion ya agrupada para pintarla: el emoji, cuantos la han puesto y
 * si una de esas soy yo (para poder quitarla tocandola).
 */
data class ReaccionUi(val emoji: String, val cuantas: Int, val mia: Boolean)

/**
 * Una mencion ya resuelta para pintarla (1.19.0): el tramo [inicio, fin) del
 * texto se sustituye por «@» + [nombre] (el local, o «Miembro ab12cd34»;
 * vacio si [soyYo] y no tengo nombre de perfil: la pantalla pone «Tu»).
 */
data class MencionUi(
    val peerId: String,
    val nombre: String,
    val inicio: Int,
    val fin: Int,
    val soyYo: Boolean = false,
    /** «@todos» (1.21.0): no apunta a nadie en concreto; la pantalla pone la palabra en su idioma. */
    val esTodos: Boolean = false,
)

/**
 * La tarjeta de una llamada de grupo en el chat (docs/diseno-llamadas-grupo-y-directos.md
 * §14.3): quién la empezó, cuándo, y si ya ha terminado. **No guarda quién
 * estuvo** (§12).
 */
data class SalaUi(
    val idSala: String,
    /** `peer_id` de quien la empezó; null si fui yo. */
    val autor: String?,
    /** Cuándo supe de ella, en mi reloj. */
    val empezadaMs: Long,
    /** Cuándo supe que terminó; 0 mientras no se sabe. */
    val terminadaMs: Long,
    val conVideo: Boolean = false,
    val directo: Boolean = false,
) {
    val terminada: Boolean get() = terminadaMs > 0

    /** Sin su final, la tarjeta se apaga sola a las cuatro horas (§6.2). */
    fun activa(ahoraMs: Long): Boolean =
        !terminada && ahoraMs - empezadaMs < es.secureaudit.p2pmsg.protocol.Grupo.SALA_CADUCA_MS

    /** Lo que duró, para «Llamada de grupo · 12:34». */
    val segundos: Long get() = if (terminada) ((terminadaMs - empezadaMs) / 1000).coerceAtLeast(0) else 0

    companion object {
        /** De `idSala;autor;empezada;terminada;marcas` (`ChatEngine.anunciarSala`). */
        fun de(cuerpo: String): SalaUi? {
            val p = cuerpo.split(';')
            if (p.size != 5 || p[0].length != 32) return null
            val marcas = p[4].toIntOrNull() ?: return null
            return SalaUi(
                idSala = p[0], autor = p[1].ifEmpty { null },
                empezadaMs = p[2].toLongOrNull() ?: return null, terminadaMs = p[3].toLongOrNull() ?: return null,
                conVideo = marcas and es.secureaudit.p2pmsg.protocol.Grupo.SALA_MARCA_VIDEO != 0,
                directo = marcas and es.secureaudit.p2pmsg.protocol.Grupo.SALA_MARCA_DIRECTO != 0,
            )
        }

        fun cuerpo(idSala: String, autor: String?, empezadaMs: Long, terminadaMs: Long, marcas: Int): String =
            "$idSala;${autor.orEmpty()};$empezadaMs;$terminadaMs;$marcas"
    }
}

/** Una llamada del historial: hacia dónde, cómo acabó, cuánto duró y si llevaba vídeo. */
data class LlamadaUi(val saliente: Boolean, val resultado: String, val segundos: Long, val conVideo: Boolean) {
    companion object {
        /** De `saliente|entrante;resultado;segundos;video` (`ChatEngine.anotarLlamada`). */
        fun de(cuerpo: String): LlamadaUi? {
            val p = cuerpo.split(';')
            if (p.size != 4) return null
            return LlamadaUi(p[0] == "saliente", p[1], p[2].toLongOrNull() ?: 0, p[3] == "1")
        }
    }
}

data class MessageUi(
    val id: String,
    val outgoing: Boolean,
    val body: String,
    val attachment: AttachmentUi?,
    /** Id del mensaje al que responde, o null. */
    val replyTo: String? = null,
    /** La cita resuelta. Null con [replyTo] puesto = el original ya no esta. */
    val cita: CitaUi? = null,
    /** peer_id del autor en un mensaje entrante de grupo; null en 1:1. */
    val remitente: String? = null,
    /** El nombre local con el que pintar al autor. Resuelto en refresh(),
     * nunca traido del cable: los nombres no viajan. */
    val remitenteNombre: String? = null,
    /**
     * (entregadas, total) de un mensaje de grupo propio — "entregado a n de
     * m". Es estado local calculado con los ACK de siempre; no viaja nada
     * nuevo y no existe ningun "leido por".
     */
    val entrega: Pair<Int, Int>? = null,
    val state: MessageState,
    val attemptCount: Int,
    val createdAt: Double,
    /**
     * Hora ya formateada.
     *
     * Se calcula aqui —fuera del hilo principal, en `refresh`— y no en la
     * pantalla: hacerlo por burbuja significaba construir un `SimpleDateFormat`
     * y dos `Calendar` en cada pasada de composicion y medida, que es de lo mas
     * caro que hay en Java para lo poco que aporta.
     */
    val time: String,
    /**
     * Las reacciones a este mensaje, ya agrupadas por emoji. Vacio casi
     * siempre. No son mensajes de la conversacion: viven en filas aparte con
     * `msg_type='reaccion'` y se doblan aqui al refrescar.
     */
    val reacciones: List<ReaccionUi> = emptyList(),
    /** Lote A (1.14.0), local: fijado arriba del chat, pendiente, recordatorio
     * (epoch s) y, en un texto aun sin enviar, la hora programada. */
    val fijado: Boolean = false,
    val pendiente: Boolean = false,
    val recordatorio: Double? = null,
    val programadoPara: Double? = null,
    /** Lote B: editado por su autor; lapida a peticion de su autor; encuesta de grupo. */
    val editado: Boolean = false,
    val borradoRemoto: Boolean = false,
    val encuesta: EncuestaUi? = null,
    /** 1.19.0: las menciones del texto, resueltas a nombres locales; y si una me apunta. */
    val menciones: List<MencionUi> = emptyList(),
    val meMenciona: Boolean = false,
    /** 1.19.0: mi mensaje quedo como lapida porque lo elimino el admin o un moderador. */
    val borradoPorOtro: Boolean = false,
    /**
     * En Mis notas, lo que es de calendario de una nota con fecha
     * (docs/diseno-calendario-notas.md). Null en todo lo demas. Solo local.
     */
    val agenda: es.secureaudit.privchat.agenda.Entrada? = null,
    /**
     * 2.15 (docs/diseno-grupos-200.md §3.4): al llegar faltaba el mensaje
     * anterior del mismo autor; la pantalla pone un separador discreto
     * encima. Se quita solo cuando ese anterior aparece.
     */
    val hueco: Boolean = false,
    /**
     * Aviso de pánico (docs/diseno-panico-y-voz.md §3.7): el texto llegó con
     * el bit FLAG_PANICO; se pinta como tarjeta de aviso, no como burbuja.
     */
    val esPanico: Boolean = false,
    /**
     * Un pago de Monero hecho en este chat (docs/diseno-monedero-monero.md
     * §6.1), ya leído de la carga: importe, txid y la clave para comprobarlo.
     * Con él puesto, [body] va vacío y la pantalla pinta la burbuja de pago.
     */
    val pago: es.secureaudit.p2pmsg.protocol.PagoPayload.Enviado? = null,
    /**
     * Una llamada en el historial (docs/diseno-videollamadas.md §15.5). Con
     * ella puesta, [body] va vacío y la pantalla pinta la fila de la llamada.
     */
    val llamada: LlamadaUi? = null,
    /**
     * La tarjeta de una llamada de grupo (docs/diseno-llamadas-grupo-y-directos.md
     * §14.3). Con ella puesta, [body] va vacío y la pantalla pinta la línea
     * con su botón «Unirse».
     */
    val sala: SalaUi? = null,
) {
    // En el idioma de la app (§4.125): el motor no tiene recursos, los pone la plataforma.
    // La línea de la lista de chats (18-11-2026): cada tipo con su icono y su
    // nombre, como en el chat; antes un lugar salía como `geo:…` en crudo, una
    // foto como «Adjunto: x.jpg» y un pago, una llamada o una lápida, en blanco.
    fun preview(): String {
        return when {
            borradoRemoto -> "🚫 " + TextosMotor.texto(TextosMotor.Clave.PREVIA_ELIMINADO)
            sala != null -> if (sala.directo) TextoAviso.deDirecto() else TextoAviso.deSala(sala.conVideo)
            llamada != null -> when {
                llamada.resultado == "perdida" ->
                    (if (llamada.conVideo) "📹 " else "📞 ") + TextosMotor.texto(TextosMotor.Clave.PREVIA_LLAMADA_PERDIDA)
                llamada.conVideo -> "📹 " + TextosMotor.texto(TextosMotor.Clave.PREVIA_VIDEOLLAMADA)
                else -> "📞 " + TextosMotor.texto(TextosMotor.Clave.PREVIA_LLAMADA)
            }
            pago != null -> "💰 " + TextosMotor.texto(
                if (outgoing) TextosMotor.Clave.PREVIA_PAGO_ENVIADO else TextosMotor.Clave.PREVIA_PAGO_RECIBIDO,
                textoXmr(pago.importe),
            )
            attachment == null -> previaDeTexto(body)
            attachment.enCurso -> TextosMotor.texto(
                TextosMotor.Clave.PREVIA_RECIBIENDO,
                attachment.name.ifBlank { TextosMotor.texto(TextosMotor.Clave.ARCHIVO) },
            )
            attachment.unaVez -> "📷 " + TextosMotor.texto(TextosMotor.Clave.PREVIA_UNA_VEZ)
            else -> previaDeAdjunto(attachment)
        }
    }
}

/** Un texto que es **solo** un lugar sale con su nombre o «Lugar»; lo demás, tal cual. */
internal fun previaDeTexto(body: String): String {
    if (!body.contains("geo:", ignoreCase = true)) return body
    val lugar = es.secureaudit.p2pmsg.mapa.Lugares.soloLugar(body) ?: return body
    return "📍 " + (lugar.etiqueta?.takeIf { it.isNotBlank() } ?: TextosMotor.texto(TextosMotor.Clave.PREVIA_UBICACION))
}

/**
 * Los textos de las notificaciones (19-11-2026): lo mismo que la línea de la
 * lista, para que el aviso y la lista digan lo mismo. Antes el aviso de un
 * adjunto decía «Adjunto: IMG_2041.jpg», el de un lugar el `geo:` en crudo,
 * y un pago recibido o una llamada perdida no avisaban.
 */
object TextoAviso {
    /** Un texto: un lugar sale como «📍 nombre»; lo demás, tal cual. */
    fun deTexto(cuerpo: String): String = previaDeTexto(cuerpo)

    /** Un adjunto recibido entero, con su nombre y su pie. Una foto de un solo uso nunca enseña el pie. */
    fun deAdjunto(nombre: String, pie: String, unaVez: Boolean): String =
        if (unaVez) "📷 " + TextosMotor.texto(TextosMotor.Clave.PREVIA_UNA_VEZ)
        else previaDeAdjunto(AttachmentUi(id = "", name = nombre, sizeBytes = 0, pie = pie))

    /** Un pago de Monero que acaba de llegar. */
    fun dePagoRecibido(atomicas: Long): String =
        "💰 " + TextosMotor.texto(TextosMotor.Clave.PREVIA_PAGO_RECIBIDO, textoXmr(atomicas))

    /** Alguien ha empezado una llamada en un grupo: sin nombres, como cualquier aviso. Con vídeo se dice (O217). */
    fun deSala(conVideo: Boolean = false): String =
        if (conVideo) "📹 " + TextosMotor.texto(TextosMotor.Clave.PREVIA_SALA_VIDEO) else "📞 " + TextosMotor.texto(TextosMotor.Clave.PREVIA_SALA)

    /** Un directo, de un grupo o de un contacto (§10 del mismo diseño). */
    fun deDirecto(): String = "🔴 " + TextosMotor.texto(TextosMotor.Clave.PREVIA_DIRECTO)

    /** Una llamada que sonó y nadie cogió. */
    fun deLlamadaPerdida(conVideo: Boolean): String =
        (if (conVideo) "📹 " else "📞 ") + TextosMotor.texto(TextosMotor.Clave.PREVIA_LLAMADA_PERDIDA)

    /** Una encuesta nueva en un grupo. */
    fun deEncuesta(pregunta: String): String = "📊 $pregunta"
}

/**
 * Un adjunto ya entero: el icono de su clase y su pie, o si no lleva, el
 * nombre de la clase (foto, vídeo, nota de voz, pegatina, GIF) o el del
 * archivo. Las extensiones son las de `Multimedia` de Android.
 */
internal fun previaDeAdjunto(a: AttachmentUi): String {
    val nombre = a.name.substringAfterLast('/')
    val ext = nombre.substringAfterLast('.', "").lowercase()
    val pie = a.pie.trim()
    fun con(icono: String, clase: TextosMotor.Clave?): String =
        "$icono " + pie.ifEmpty { clase?.let { TextosMotor.texto(it) } ?: nombre.ifBlank { TextosMotor.texto(TextosMotor.Clave.ARCHIVO) } }
    return when {
        es.secureaudit.p2pmsg.comun.ImagenAnimada.esPegatina(nombre) -> con("✨", TextosMotor.Clave.PREVIA_PEGATINA)
        nombre.startsWith(es.secureaudit.p2pmsg.comun.ImagenAnimada.PREFIJO_GIF) || ext == "gif" -> "🎞️ " + pie.ifEmpty { "GIF" }
        ext in EXT_PREVIA_IMAGEN -> con("📷", TextosMotor.Clave.PREVIA_FOTO)
        ext in EXT_PREVIA_VIDEO -> con("🎬", TextosMotor.Clave.PREVIA_VIDEO)
        (nombre.startsWith("nota-voz-") || nombre.startsWith("voz-")) && ext in EXT_PREVIA_AUDIO ->
            con("🎤", TextosMotor.Clave.PREVIA_NOTA_VOZ)
        ext in EXT_PREVIA_AUDIO -> con("🎵", null)
        ext == "pdf" -> con("📄", null)
        else -> con("📎", null)
    }
}

internal val EXT_PREVIA_IMAGEN = setOf("jpg", "jpeg", "png", "webp", "bmp", "heic", "heif")
internal val EXT_PREVIA_VIDEO = setOf("mp4", "m4v", "webm", "3gp", "mkv", "mov")
internal val EXT_PREVIA_AUDIO = setOf("aac", "m4a", "mp3", "ogg", "opus", "wav", "flac", "c2")

/** 1 500 000 000 000 atómicas → «1.5»: con punto y sin ceros de más, como lo escribe Monero. */
internal fun textoXmr(atomicas: Long): String {
    val porXmr = 1_000_000_000_000L
    val entero = atomicas / porXmr
    val resto = (atomicas % porXmr).toString().padStart(12, '0').trimEnd('0')
    return if (resto.isEmpty()) entero.toString() else "$entero.$resto"
}

/**
 * Si un mensaje propio merece alarma (1.16.0): sin confirmar despues de la
 * ventana previsible de reintentos ([RetryPolicy.CALMA_SECONDS]) o rendido
 * ('failed'). Dentro de la ventana el mensaje esta haciendo lo normal
 * —esperar su turno o su ACK por Tor— y avisar seria alarmar por nada. Es
 * lo que enciende la banda «sin confirmar», el chip de la lista y el boton
 * «Ahora»; el boton sigue existiendo porque cuando hace falta, hace falta.
 */
fun MessageUi.entregaEnDuda(ahoraSegundos: Double): Boolean = outgoing && when (state) {
    MessageState.FAILED -> true
    MessageState.PENDING, MessageState.SENT_UNCONFIRMED -> ahoraSegundos - createdAt > RetryPolicy.CALMA_SECONDS
    else -> false
}

/**
 * Estados del documento de diseño (§9.2). `PENDING` y `SENT_UNCONFIRMED` se
 * distinguen porque significan cosas distintas para el usuario: el primero
 * es "no ha salido del dispositivo", el segundo "salió pero el otro extremo
 * no ha confirmado".
 */
enum class MessageState {
    /** En cola: aún no ha salido, o el último intento no llegó al peer. */
    PENDING,

    /** Salió al transporte; esperando el ack cifrado del otro extremo. */
    SENT_UNCONFIRMED,

    /** El otro extremo confirmó la recepción con un ACK cifrado. */
    ACKED,

    /** Se agotaron los intentos razonables. */
    FAILED,

    /** Texto programado (1.14.0): guardado sin cifrar, saldra a la cola a su hora. */
    PROGRAMADO,

    /**
     * No llego y ya no puede llegar (fallo 79): estaba en la cola cifrado con
     * una sesion que se rehizo, y no se pudo volver a cifrar con la nueva (una
     * foto de un solo uso, que no deja copia local; un control de grupo). Es
     * terminal: ni se reintenta, ni lo revive «Ahora», ni cuenta para las
     * bandas de «sin confirmar» o «no puede leerme». Se pinta para que quien
     * lo mando sepa que tiene que volver a mandarlo.
     */
    PERDIDO,

    /** Congelado para Tor: alguien lo lleva a mano en un paquete (docs/diseno-sin-internet.md §11). */
    EN_PAQUETE,

    /** Lo recogió el Buzón del contacto (docs/diseno-buzon.md): llegará cuando el contacto vuelva a casa. */
    EN_BUZON,

    /** Salió por la malla LoRa (docs/diseno-meshtastic.md §7) y el contacto aún no lo ha confirmado. */
    POR_RADIO,
    ;

    companion object {
        fun of(state: String): MessageState = when (state) {
            "acked" -> ACKED
            "sent_unconfirmed" -> SENT_UNCONFIRMED
            "failed" -> FAILED
            "programado" -> PROGRAMADO
            "perdido" -> PERDIDO
            "en_paquete" -> EN_PAQUETE
            "por_radio" -> POR_RADIO
            else -> PENDING
        }
    }
}

/** Paquetes de relleno intercambiados desde que arranco el proceso. */
data class DummyTrafficStats(val sent: Int = 0, val received: Int = 0)

/**
 * Modo captura: oculta los elementos **solo-debug** de la interfaz (p. ej. el
 * boton «Crear peer de prueba») para que las capturas de la web se vean igual
 * que la app publicada. Lo activa [es.secureaudit.privchat.debug.DemoReceiver],
 * que solo existe en debug; en release nadie lo pone a true, asi que no cambia
 * nada de lo que ve el usuario.
 */
object ScreenshotMode {
    @kotlin.concurrent.Volatile
    var on: Boolean = false
}

/**
 * Guion de la conversacion de ejemplo para las capturas de la web. Lo rellena
 * el receptor de debug con cadenas ya localizadas; ver
 * [ChatEngine.seedDemoConversation]. Vive aqui (no en src/debug) solo porque el
 * seeder es codigo de `main`; en release el seeder no se llama y R8 lo elimina.
 */
data class DemoScript(
    val contactName: String,
    val inMsg1: String,
    val outMsg1: String,
    val inMsg2: String,
    val attachName: String,
    val outMsg2: String,
    val outMsg3: String,
    val inviteFreeLabel: String,
)

// ---------------- La burbuja propia al instante (fallo 114, docs/implementacion.md §4.126) ----------------

/**
 * Un identificador de mensaje nuevo, con la misma forma que los del motor
 * (un UUID v4 en hex, como `Packet.newMessage`): la interfaz lo elige al
 * pulsar «Enviar», pinta la burbuja con él en ese mismo fotograma y se lo
 * pasa al motor, que cifra y guarda con ESE id. Así la fila guardada
 * sustituye a la provisional sin parpadeo ni duplicado. Viaja dentro del
 * paquete cifrado exactamente igual que antes: el otro extremo no puede
 * distinguir un id elegido aquí de uno elegido en el motor.
 */
@OptIn(kotlin.uuid.ExperimentalUuidApi::class)
fun nuevoIdDeMensaje(): String = kotlin.uuid.Uuid.random().toByteArray().aHex()

/** Un id de mensaje bien formado: 16 bytes en hex minúsculo. */
fun esIdDeMensaje(id: String): Boolean = id.length == 32 && id.all { it in '0'..'9' || it in 'a'..'f' }

/**
 * La burbuja provisional de un texto propio que todavía no ha llegado a la
 * base: «enviando…», con la hora de ahora y la cita si la hay. Solo vive en
 * la pantalla hasta que la fila de verdad (mismo [id]) aparece en el estado.
 */
fun mensajePropioProvisional(id: String, texto: String, citado: MessageUi?, ahoraSegundos: Double): MessageUi =
    MessageUi(
        id = id,
        outgoing = true,
        body = texto,
        attachment = null,
        replyTo = citado?.id,
        cita = citado?.let { CitaUi(id = it.id, texto = it.body, mia = it.outgoing) },
        state = MessageState.PENDING,
        attemptCount = 0,
        createdAt = ahoraSegundos,
        time = es.secureaudit.p2pmsg.comun.formatearHoraDeMensaje(ahoraSegundos),
    )

/**
 * La burbuja provisional de un adjunto propio (2.24.0, docs/diagnostico-
 * fluidez-calculadora.md §4.3): sale en el mismo fotograma del gesto con lo
 * que ya se sabe —el nombre, el tamaño si se conoce, el pie— y el estado
 * «enviando…». Con [preparando] la burbuja dice que aún se está preparando
 * (de 0 a 1, o -1 sin avance conocido). Solo vive en la pantalla, como la del
 * texto: la miniatura, si la hay, la pinta quien la tenga en memoria bajo este
 * [id]; nada de esto se escribe en disco.
 */
fun mensajeAdjuntoProvisional(
    id: String,
    nombre: String,
    tamano: Long,
    pie: String,
    ahoraSegundos: Double,
    preparando: Float? = null,
    unaVez: Boolean = false,
): MessageUi =
    MessageUi(
        id = id,
        outgoing = true,
        body = nombre,
        attachment = AttachmentUi(
            id = id,
            name = nombre,
            sizeBytes = tamano.coerceAtLeast(0),
            pie = pie.trim(),
            unaVez = unaVez,
            preparando = preparando,
        ),
        state = MessageState.PENDING,
        attemptCount = 0,
        createdAt = ahoraSegundos,
        time = es.secureaudit.p2pmsg.comun.formatearHoraDeMensaje(ahoraSegundos),
    )

/**
 * El clip provisional de una historia mía (2.24.1, la construcción del fallo
 * 114 llevada a las historias): sale en la fila y en «mis historias» en el
 * mismo fotograma de «Publicar», con el [id] que luego tendrá la fila de
 * verdad. Solo vive en la pantalla; el vídeo sigue en memoria de quien lo
 * grabó y no se escribe nada en disco por esto.
 */
fun clipProvisional(id: String, autorPeerId: String, pie: String, ahoraMs: Long, indice: Int = 0): ClipUi =
    ClipUi(
        id = id,
        reelId = "",
        indice = indice,
        publicadoEn = ahoraMs,
        caducaEn = ahoraMs + 24L * 3600 * 1000,
        pie = pie.trim(),
        visto = false,
        propio = true,
        autorPeerId = autorPeerId,
        hora = es.secureaudit.p2pmsg.comun.formatearHoraDeMensaje(ahoraMs / 1000.0),
        entrega = null,
    )

/** Mis historias como se pintan: las guardadas y, detrás, las provisionales cuya fila aún no está. */
fun fusionarClips(guardados: List<ClipUi>, provisionales: List<ClipUi>): List<ClipUi> {
    if (provisionales.isEmpty()) return guardados
    val ids = guardados.mapTo(HashSet()) { it.id }
    val faltan = provisionales.filter { it.id !in ids }
    return if (faltan.isEmpty()) guardados else guardados + faltan
}

/**
 * La conversación que se pinta: lo guardado y, detrás, las burbujas
 * provisionales cuya fila aún no está. En cuanto el motor publica la fila
 * con el mismo id, la provisional deja de añadirse.
 */
fun fusionarOptimistas(guardados: List<MessageUi>, provisionales: List<MessageUi>): List<MessageUi> {
    if (provisionales.isEmpty()) return guardados
    val ids = guardados.mapTo(HashSet()) { it.id }
    val faltan = provisionales.filter { it.id !in ids }
    return if (faltan.isEmpty()) guardados else guardados + faltan
}

/** En este chat tiene sentido ofrecer llamar: es una persona con la que hay sesión viva. */
fun ContactUi.admiteLlamadas(): Boolean = !esPropio && tieneSesion && !caducado && !bloqueado
