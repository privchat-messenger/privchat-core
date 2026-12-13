package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.protocol.Paquete
import es.secureaudit.p2pmsg.transport.Cerca
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.AlmacenPrekeys
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.PrekeysEnMemoria
import es.secureaudit.p2pmsg.crypto.PublicIdentity
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.crypto.SobreAtrasado
import es.secureaudit.p2pmsg.protocol.ToqueSesion
import es.secureaudit.p2pmsg.protocol.PaqueteClaves
import es.secureaudit.p2pmsg.protocol.PagoPayload
import es.secureaudit.p2pmsg.protocol.LlamadaPayload
import es.secureaudit.p2pmsg.protocol.SalaPayload
import es.secureaudit.privchat.llamada.DisponibilidadLlamada
import es.secureaudit.p2pmsg.protocol.PeticionPaqueteV3
import es.secureaudit.p2pmsg.crypto.X3DH
import es.secureaudit.p2pmsg.crypto.X3DHInitialMessage
import es.secureaudit.p2pmsg.protocol.AttachmentPayload
import es.secureaudit.p2pmsg.protocol.Envelope
import es.secureaudit.p2pmsg.protocol.Grupo
import es.secureaudit.p2pmsg.protocol.HandshakeBlock
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.protocol.MsgType
import es.secureaudit.p2pmsg.protocol.Buckets
import es.secureaudit.p2pmsg.protocol.Capacidades
import es.secureaudit.p2pmsg.protocol.HEADER_SIZE
import es.secureaudit.p2pmsg.protocol.Packet
import es.secureaudit.p2pmsg.protocol.VozMalla
import es.secureaudit.p2pmsg.protocol.pickBucket
import es.secureaudit.p2pmsg.protocol.PacketError
import es.secureaudit.p2pmsg.protocol.PerfilPayload
import es.secureaudit.p2pmsg.protocol.ReelBloque
import es.secureaudit.p2pmsg.protocol.Reels
import es.secureaudit.p2pmsg.protocol.TextPayload
import es.secureaudit.p2pmsg.protocol.RetryPolicy
import es.secureaudit.p2pmsg.protocol.Verification
import es.secureaudit.p2pmsg.protocol.conversationAad
import es.secureaudit.p2pmsg.protocol.decryptPacket
import es.secureaudit.p2pmsg.protocol.encryptPacket
import es.secureaudit.p2pmsg.protocol.fragmentAttachment
import es.secureaudit.p2pmsg.protocol.capacidadBucket
import es.secureaudit.p2pmsg.protocol.singleFragmentAttachment
import es.secureaudit.p2pmsg.protocol.reassembleAttachment
import es.secureaudit.p2pmsg.storage.ContentVault
import es.secureaudit.p2pmsg.storage.RatchetStateCodec
import es.secureaudit.p2pmsg.storage.SecureDelete
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.RoutingTransport
import es.secureaudit.p2pmsg.transport.Transport
import es.secureaudit.p2pmsg.transport.AtiendeInvitaciones
import es.secureaudit.p2pmsg.transport.TransporteInvitaciones
import es.secureaudit.p2pmsg.crypto.MlDsa
import es.secureaudit.p2pmsg.crypto.ENCRYPTED_HEADER_SIZE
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
import es.secureaudit.p2pmsg.comun.SumideroEnMemoria
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.SumideroBytes
import es.secureaudit.p2pmsg.comun.FinDeDatos
import es.secureaudit.p2pmsg.comun.copiarA
import es.secureaudit.p2pmsg.comun.leerTodo
import es.secureaudit.p2pmsg.comun.deLatin1
import es.secureaudit.p2pmsg.comun.igualesTiempoConstante
import es.secureaudit.p2pmsg.comun.Base64Estandar
import es.secureaudit.p2pmsg.comun.conjuntoSincronizado
import es.secureaudit.p2pmsg.comun.mapaConcurrente
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.ahoraNanos
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.PuertaDeFicheros
import es.secureaudit.p2pmsg.comun.formatearHoraDeMensaje
import es.secureaudit.p2pmsg.comun.sha256
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.deHex
import es.secureaudit.p2pmsg.comun.usableSpace
import es.secureaudit.p2pmsg.comun.read

private const val TAG = "ChatEngine"

/** Lo mas lejos que se puede programar un envio: un año (docs/diseno-calendario-notas.md §11.2). */
const val PROGRAMADO_MAX_S = 366 * 24 * 3600.0

/**
 * No hay sesion Double Ratchet con ese peer: o todavia no ha aceptado la
 * invitacion, o la sesion se perdio (un peer borrado y vuelto a añadir, una
 * sesion v1 ilegible). Tipada para que la interfaz lo diga en lenguaje de
 * persona en vez de enseñar el mensaje crudo (implementacion.md §8.24).
 */
class SinSesion(val peerId: String) : IllegalStateException("No hay sesión con $peerId")

/** 1.16.0: el contacto no ha enseñado que sabe abrir una foto de un solo uso; no se le manda. */
class SinSoporteUnaVez(val peerId: String) : IllegalStateException("$peerId no ha enseñado FLAG_UNAVEZ")

/** El contacto no ha enseñado FLAG_VOZ: no entiende la nota de voz Codec2 por la malla. */
class SinSoporteVoz(val peerId: String) : IllegalStateException("$peerId no entiende la nota de voz por la malla")

/**
 * Fragmentos cifrados por delante del ultimo confirmado en un archivo grande
 * (docs/diseno-archivos-gb.md §2.2). Por Tor se miden ~400 KB/s, asi que
 * 16 MB son unos 40 s de tuberia llena: de sobra para no dejar el enlace
 * esperando, y a la vez 16 MB de sobres en la base en lugar del archivo
 * entero, y 16 eslabones de salto del ratchet en lugar de miles.
 */
const val VENTANA_FRAGMENTOS = 16

/**
 * Hasta aqui el emisor guarda copia local del adjunto, como siempre. Por
 * encima no: una segunda copia de 10 GB no cabe en un telefono, y ademas es
 * el tope por debajo del cual cualquier version anterior sabe recibir.
 */
const val COPIA_LOCAL_MAX = 512L * 1024 * 1024

/** El contador de fragmentos del cable son dos bytes. Ese es el techo real. */
const val MAX_FRAGMENTOS = 65535

/**
 * Sobres seguidos de un contacto que no descifran antes de decir que la sesion
 * esta rota (1.25.0, docs/diseno-recuperacion-sesion.md).
 *
 * Tres y no uno: un byte roto en transito pasa, y no hay que alarmar por eso.
 * Tres seguidos ya no es mala suerte, es que los dos extremos han dejado de
 * compartir el estado del ratchet.
 */
const val FALLOS_SESION_ROTA = 3

/** El msg_id con que se recuerda la huella de un relleno con apreton (2.22.2, H1): sin ACK. */
const val HUELLA_RELLENO = "relleno"

/** Estados de un apreton en el registro (2.22.2, H1). */
const val APRETON_ADOPTADO = "adoptado"
const val APRETON_RECHAZADO = "rechazado"
const val APRETON_TENTATIVA = "tentativa"

/** Sesiones candidatas por contacto, como mucho (docs/revision-atribucion-sobres.md §2.1). */
const val MAX_CANDIDATAS = 2

/** Una candidata sin demostrar caduca a los 7 dias: se queda la vigente y se dice. */
const val CANDIDATA_CADUCA_S = 7 * 86400.0

/** Freno del toque autenticado (C-1): un lote de toques por contacto cada 24 h. */
const val FRENO_TOQUE_S = 24 * 3600L

/** Ajuste donde espera el apreton de una sesion rehecha que aun no llego (2.22.0). */
const val PREFIJO_APRETON = "apreton."

/** Ajuste con la invitacion compacta NUEVA de un contacto, hasta rehacer la sesion con ella (2.23.1, A). */
const val PREFIJO_REEMPAREJO = "reemparejo."

/** Ajuste con el sondeo a una candidata que aun no llego (2.23.1, E). */
const val PREFIJO_SONDEO = "sondeo."

/** Ajuste con la respuesta al sondeo que aun no llego (2.23.1, E). */
const val PREFIJO_RESPUESTA_SONDEO = "sondeo.respuesta."

/** Ajuste con el inicio y la cuenta del ultimo lote de toques aceptado de cada contacto (C-1). */
const val PREFIJO_TOQUE_LOTE = "toque.lote."

/**
 * Epocas del ratchet que puede avanzar una conversacion por otra via antes
 * de que un paquete (docs/diseno-sin-internet.md §11.3) deje de poder
 * abrirse: el receptor guarda las claves omitidas cinco epocas
 * (`DoubleRatchet.EPOCAS_VIVAS`) y su cuenta va como mucho una por delante
 * de la nuestra, asi que a las cuatro se recifra con margen.
 */
const val EPOCAS_PAQUETE = 4

/**
 * Intentos entregados sin ACK a partir de los cuales, si ese contacto me ha
 * escrito despues, se da por hecho que no puede leerme: es la senal
 * simetrica de [FALLOS_SESION_ROTA], y llega al lado que si puede rehacer
 * la sesion (auditoria 2026-09, C-1c).
 */
const val INTENTOS_SIN_ACK = 3

/** El relleno evita a un contacto cuyo ultimo envio fallo hace menos de esto (C-1b). */
private const val RELLENO_EVITA_MS = 10 * 60_000L

/**
 * 2.15 (docs/diseno-grupos-200.md §4): cuantos peers se atienden a la vez en
 * la cola de envio. Cuatro: con 199 copias y circuitos calientes son 25–100 s
 * en vez de 100–400, y la rafaga de rendezvous queda escalonada igual (antes
 * la escalonaba el envio en serie). Medible; el valor sale de la fase 0.
 */
private const val CARRILES_ENVIO = 4

/**
 * 2.15 (§4): una copia de grupo hacia un peer que acaba de no contestar no
 * gasta otro plazo en el tick general durante este tiempo. Su backoff sigue,
 * y `retryNow` —el peer nos habla, o un relleno suyo nos llega— la adelanta.
 */
private const val EVITA_COPIA_TRAS_FALLO_MS = 5 * 60_000L

/** 2.15 (§5): una presentacion que a las 48 h no ha dado sesion se repite. */
private const val REPETIR_PRESENTACION_S = 48 * 3600.0

/**
 * O225: cuantas presentaciones que llegaron antes que su lista se guardan a la
 * espera, y cuanto. En memoria: si la app se cierra antes, queda lo de siempre
 * (quien se presenta lo repite a las 48 h).
 */
private const val MAX_PRESENTACIONES_ADELANTADAS = 256
private const val PRESENTACION_ADELANTADA_MS = 48 * 3600_000L

/** Cuanto dura la bajada a PCIF v1 con un contacto que no contesto v2 (auditoria 2026-09, M-4). */
private const val PEDIR_V1_MS = 60 * 60_000L

/** Lo mismo, pero ajustable desde las pruebas del nucleo. */
internal var pedirV1Ms = PEDIR_V1_MS

/** Margen de disco que se exige antes de aceptar un adjunto entrante. */
private const val MARGEN_DISCO = 64L * 1024 * 1024

/** Origen de una transferencia que sale de la boveda propia, no de un documento. */
private const val PREFIJO_VAULT = "vault:"

/** Clave de `settings` con el texto del aviso de pánico (docs/diseno-panico-y-voz.md §6). */
private const val AJUSTE_TEXTO_PANICO = "panico.texto"

/**
 * Si ni el usuario escribió un texto ni la plataforma pasó el de fábrica de
 * su idioma: el de fábrica en español, que es el idioma de la casa. Nunca se
 * manda un aviso vacío.
 */
private const val TEXTO_PANICO_RESERVA =
    "He usado mi PIN de pánico. PrivChat se ha borrado en mi teléfono: no respondas a este chat ni me escribas aquí."

/** El contacto tiene una version anterior a la 1.20.0: no sabe recibir varios GB. */
class SinSoporteGb(val peerId: String, val topeBytes: Long) :
    IllegalStateException("$peerId no ha enseñado FLAG_GB")

/** Por encima del techo del protocolo (65 535 fragmentos, ~64 GiB). */
class DemasiadoGrande(val bytes: Long, val techoBytes: Long) :
    IllegalStateException("$bytes B por encima del techo de $techoBytes B")

/**
 * Abre un documento del sistema por su URI. La app lo implementa con el
 * `ContentResolver` y un permiso **persistente**; el nucleo no sabe de
 * Android y solo necesita poder volver a abrirlo despues de que el proceso
 * muera (docs/diseno-archivos-gb.md §2.2).
 */
fun interface AbridorDocumento {
    /** Un flujo posicionado en el byte [desde], o null si el documento ya no esta. */
    fun abrir(origen: String, desde: Long): FuenteBytes?
}

/** Estas en solo lectura en ese grupo (lote B): el admin decide quien escribe. */
class SoloLectura(val groupId: String) : IllegalStateException("Solo lectura en el grupo $groupId")

/** La encuesta ya esta cerrada (1.21.0): no se vota y no se reabre. */
class EncuestaCerrada(val encuestaId: String) : IllegalStateException("Encuesta cerrada")

/** El admin cerro esto a «solo admin y moderadores» (1.19.0) y no lo soy. */
class SinPermiso(val groupId: String) : IllegalStateException("Sin permiso en el grupo $groupId")

/**
 * La nota de voz pasa del tope de ese grupo (docs/diseno-llamadas-grupo-y-directos.md
 * §8.1): dos minutos hasta 16 miembros, ocho segundos en los mayores.
 */
class NotaVozDemasiadoLarga(val groupId: String, val topeMs: Int) :
    IllegalStateException("Nota de voz de mas de ${topeMs / 1000} s en el grupo $groupId")

/**
 * Lo que cuesta a quien la manda una nota de voz de grupo (§8.1, §14.9): a
 * cuantas [personas] sale y cuantos [bytes] ocupa en el cable entre todas. La
 * pantalla lo enseña antes de enviar cuando pasa de [AVISAR_DESDE_BYTES].
 */
data class CosteNotaVoz(val personas: Int, val bytes: Long) {
    val hayQueAvisar: Boolean get() = bytes > AVISAR_DESDE_BYTES

    companion object {
        const val AVISAR_DESDE_BYTES = 1_000_000L

        /**
         * Si en un grupo de [miembros] personas (contando a quien graba) una
         * nota cortada por su tope sale sin aviso de coste aunque todos la
         * oigan: es cuando la pantalla puede empezar la siguiente sola
         * (§14.9). Solo cuentas, sin tocar la base: vale en el hilo que pinta.
         */
        fun cabeEncadenar(miembros: Int): Boolean {
            val porCopia = Buckets.SIZES.getValue(Grupo.vozBucketMaximo(miembros)) + SOBRECARGA_SOBRE_BYTES
            return (miembros - 1).toLong() * porCopia <= AVISAR_DESDE_BYTES
        }
    }
}

/**
 * Lo que un sobre añade a su cuanto en el cable: 16 561 B el de 16 KB y
 * 262 321 B el de 256 KB (medido en la fase 0, informe §8.2).
 */
private const val SOBRECARGA_SOBRE_BYTES = 177

/**
 * Lo que una nota de voz puede pasarse de su tope sin rechazarse: la
 * pantalla corta al llegar al tope y el codificador aun vacia lo que tenia.
 */
private const val MARGEN_TOPE_VOZ_MS = 1_000

/** El ajuste local «Voz distorsionada» de un grupo: esta clave mas su group_id; "1" = encendido. */
private const val AJUSTE_VOZ_DISTORSIONADA_GRUPO = "voz_dist_"

/** El ajuste local «Llamadas en este grupo» (docs/diseno-llamadas-grupo-y-directos.md §6.3): esta clave mas su group_id; "1" = activadas. */
private const val AJUSTE_LLAMADAS_GRUPO = "llamadas_grupo_"

/**
 * En una llamada de grupo, una presentacion que no ha dado sesion en este
 * tiempo se repite ya (O167 de las llamadas en grupo): fuera de ella son 48 h,
 * y esos dos no se oirian en toda la llamada.
 */
private const val REPETIR_PRESENTACION_SALA_S = 90.0

/** El cuerpo de la fila en cola que lleva mi mapa de capacidades: `cap:<mapa>`. */
private const val CUERPO_CAPACIDADES = "cap:"

/**
 * 2.15 (docs/diseno-grupos-200.md §3.1): el grupo pasaria de 16 miembros y
 * alguno de los implicados no ha enseñado que lee los formatos del regimen
 * grande. [peerIds] son quienes tienen que actualizar antes; la pantalla los
 * nombra.
 */
class SinCapacidadGrande(val groupId: String, val peerIds: List<String>) :
    IllegalStateException("Hay miembros sin la version de grupos grandes")

/** Intento de escribir a un contacto que tienes bloqueado (1.14.0). */
class Bloqueado(val peerId: String) : IllegalStateException("Contacto bloqueado: $peerId")

/** Ya hay [MAX_CONTACTOS_PANICO] contactos de pánico (docs/diseno-panico-y-voz.md §3.1). */
class TopePanico : IllegalStateException("Como mucho $MAX_CONTACTOS_PANICO contactos de pánico")

/**
 * Tope de contactos de pánico (docs/diseno-panico-y-voz.md §3.1, B7): los
 * cuatro carriles de la cola salen en paralelo; un quinto se encolaría detrás
 * y no saldría dentro de la ventana.
 */
const val MAX_CONTACTOS_PANICO = 4

/** Tope de la ventana del aviso de pánico en milisegundos (§3.3, A1): 10 s; 0 sin vía viva. */
const val TOPE_PANICO_MS = 10_000L

/** Caracteres como mucho del texto del aviso (un texto de un cuanto). */
const val MAX_TEXTO_PANICO = 200

// Los peer_id se truncan a 8 caracteres en los logs. Un peer_id completo es un
// identificador estable de con quien hablas, y logcat lo lee la propia app,
// cualquiera con adb, y los recolectores de logs de algunos fabricantes. Es
// justo el metadato que esta app existe para no filtrar.

/** Cuanto se guarda la huella de un sobre entrante para poder re-confirmarlo. */
private const val HUELLAS_MAX_EDAD_SEGUNDOS = 7.0 * 24 * 60 * 60

// ---------------- 2.24.0: la recuperacion invisible (docs/diseno-recuperacion-invisible.md) ----------------

/** Ajuste con el estado de la curacion de una sesion: `curacion.<peer>` (§4.3). */
const val PREFIJO_CURACION = "curacion."

/** Ajuste con los instantes en que se restablecio la sesion con un contacto: `restablecida.<peer>` (T1, T4). */
const val PREFIJO_RESTABLECIDA = "restablecida."

/** Ajuste con el inicio y la cuenta de las peticiones C-3 servidas a cada contacto (freno de tres, §3.1). */
const val PREFIJO_PCIF_LOTE = "pcif.lote."

/**
 * Prefijo del id de las OTP que se sirven por C-3 (§3.1): `c3` + peer_id, en
 * hexadecimal porque `prekeys.bin` guarda ese id en binario. 34 caracteres:
 * no puede coincidir con un invite_id (32).
 */
const val ID_OTP_C3 = "c3"

/** Ajuste con la generacion (hash de la spk) cuyo paquete C-4 ya se encolo a todos los contactos (§3.2). */
const val AJUSTE_CLAVES_ANUNCIADAS = "claves.anunciadas"

/** Tipo de fila de la cola con el paquete de prekeys por el ratchet (C-4). Oculto; con ACK. */
const val TIPO_CLAVES = "claves"

/** El aviso de un pago de Monero hecho (docs/diseno-monedero-monero.md §6.1): una burbuja. */
const val TIPO_PAGO = "pago"

/** Pedir dirección, dirección y no disponible: control que no se pinta. */
const val TIPO_PAGO_CONTROL = "pago_control"

/**
 * Señalización de una llamada (docs/diseno-videollamadas.md §15.2): control
 * que no se pinta y cuya fila se borra al confirmarse. El cuerpo es solo el
 * nombre del subtipo: el secreto de la llamada viaja en el sobre cifrado y
 * nunca se guarda en claro.
 */
const val TIPO_LLAMADA_CONTROL = "llamada_control"

/**
 * Un aviso de disponibilidad de llamadas: como [TIPO_LLAMADA_CONTROL], pero
 * sin su caducidad de 90 s, porque tiene que llegar aunque el otro esté días
 * sin conexión. El cuerpo es `activa:marca`, y con eso se vuelve a cifrar si
 * se rehace la sesión.
 */
const val TIPO_LLAMADA_AVISO = "llamada_aviso"

/**
 * Una llamada en el historial del chat (§15.5): fila local que no viaja. El
 * cuerpo es `saliente|entrante;resultado;segundos;video`.
 */
const val TIPO_LLAMADA = "llamada"

/**
 * La tarjeta de una llamada de grupo en el chat del grupo
 * (docs/diseno-llamadas-grupo-y-directos.md §14.3): fila local, con el id de
 * la sala como id. El cuerpo es el de [SalaUi.cuerpo].
 */
const val TIPO_SALA = "sala"

/** Tipo de fila local que marca «la conversacion se ha restablecido» (T1); la interfaz la pinta (lote 5). */
const val TIPO_AVISO_SESION = "aviso_sesion"

/** Retardo aleatorio maximo del paquete C-4 tras rotar: repartido en un dia, la rafaga no revela cuantos contactos hay (§3.2, §10.2). */
const val RETARDO_CLAVES_MAX_S = 24.0 * 3600

/** Silencio de un contacto a partir del cual su primera señal de vida recifra lo entregado sin confirmar (§4.8 regla 3). */
const val SILENCIO_RECIFRAR_S = 3600.0

/** Tope absoluto del horizonte de la cola: pasado esto desde que se escribio (o se curo), `failed` es definitivo (§10.3). */
const val TOPE_REVIVIR_S = 7.0 * 86400

/** Sin señal de vida en este tiempo, el relleno evita al contacto si queda otro (§4.8 regla 4). */
const val MUDO_RELLENO_S = 24.0 * 3600

/** Un intento de curacion automatica por contacto cada 24 h (§4.3, §5.4). */
const val FRENO_CURAR_S = 24.0 * 3600

/** «Arreglar la conversacion» salta el freno como mucho una vez por hora (§6, T5). */
const val FRENO_MANUAL_S = 3600.0

/** Apretones por intento, como mucho: el primero con la mejor copia, el segundo solo con paquete fresco (§4.3). */
const val MAX_APRETONES_INTENTO = 2

/** Lo que espera el que NO rehace tras tocar, antes de rehacer el (§4.3). */
const val ESPERA_TOQUE_S = 15.0 * 60

/** Un apreton con OTP que lleve esto sin entregarse se olvida y se vuelve a pedir paquete (§10.6: la OTP vive 7 dias). */
const val APRETON_OTP_CADUCA_S = 5.0 * 86400

/** Dias de validez que le tienen que quedar a un paquete para rehacer con el (§4.2). */
const val MARGEN_PAQUETE_DIAS = 7

/** Peticiones C-3 servidas por contacto cada 24 h, como mucho (§3.1). */
const val FRENO_PCIF = 3

/** Fases de una curacion (§4.3). */
const val FASE_REHACIENDO = "rehaciendo"
const val FASE_ESPERANDO_TOQUE = "esperando_toque"
const val FASE_ESPERANDO_PAQUETE = "esperando_paquete"
const val FASE_SIN_CURA = "sin_cura"

/**
 * Orquesta identidad + X3DH + Double Ratchet + framing + cola de reintentos
 * sobre un [Transport] cualquiera. No sabe nada de la UI ni de Tor.
 *
 * Concurrencia: este es el ÚNICO sitio que carga, muta y guarda el ratchet de
 * un peer, y siempre dentro de [sessionLock]. Es la misma decisión que
 * documenta el PoC de referencia (retry_queue.py): con tráfico dummy en un
 * hilo de fondo tocando el mismo peer que un mensaje real en curso, cargar el
 * estado fuera del lock abre una carrera que produce claves de mensaje
 * repetidas — la forma más rápida de romper el cifrado.
 *
 * Ciclo de vida de un envío (§8 del documento de diseño):
 *   cifrar UNA vez -> encolar 'pending' -> enviar -> 'sent_unconfirmed' con
 *   backoff -> ack -> 'acked'. Un reintento retransmite exactamente los
 *   mismos bytes; nunca vuelve a cifrar.
 */
class ChatEngine(
    val identity: IdentityKeyPair,
    /**
     * Las prekeys propias con sus generaciones y sus OTP (2.2,
     * docs/diseno-cierre-criptografia.md §5): el `PrekeyStore` en la app y
     * el demonio, en memoria en las pruebas.
     */
    private val prekeys: AlmacenPrekeys,
    private val storage: SecureStorage,
    private val transport: Transport,
    private val displayName: String,
    private val attachmentsDir: Fichero,
    /** Clave para cifrar los adjuntos en disco; null si no hay PIN. */
    /** Nunca null: ver DatabaseKey.Keys.contentKey. */
    contentKey: ByteArray,
) {

    /** Una sola generacion y sin fichero: las pruebas de motor y el peer de prueba. */
    constructor(
        identity: IdentityKeyPair,
        prekeys: PrekeyBundle.Companion.GeneratedBundle,
        storage: SecureStorage,
        transport: Transport,
        displayName: String,
        attachmentsDir: Fichero,
        contentKey: ByteArray,
    ) : this(identity, PrekeysEnMemoria(prekeys), storage, transport, displayName, attachmentsDir, contentKey)

    /**
     * Mutable porque cambia al poner o quitar el PIN: migrate() recifra los
     * ficheros con la clave nueva y AVISA aqui. Sin este aviso, el motor
     * seguia escribiendo adjuntos con la clave vieja sobre un almacen ya
     * recifrado — ilegibles para siempre tras el siguiente arranque. Fallo
     * latente encontrado al construir los canales (02-09-2026).
     */
    @kotlin.concurrent.Volatile
    private var contentKey: ByteArray = contentKey

    fun actualizarContentKey(nueva: ByteArray) {
        contentKey = nueva
        // Lo que se pinta de un adjunto a medias sale del fichero con esta
        // clave: la caché del refresco ya no vale para ninguna conversación.
        generacionCache++
    }

    // ---------------- La caché del refresco (2.24.0) ----------------

    /**
     * Lo que [refresh] calculó para una conversación y con qué lo calculó:
     * el contador de esa conversación en la base
     * ([SecureStorage.versionesDeChat]), la clave que vale para todas y lo
     * que no está en la base (nombres de los miembros para un grupo).
     */
    private class EnCache(val version: Long, val global: Any, val extra: Any?, val mensajes: List<MessageUi>)

    /** La parte de la clave que vale para todas las conversaciones. */
    private data class ClaveGlobal(
        /** El contador `'*'` de la base (historias, agenda huérfana). */
        val base: Long,
        /** Cambios del motor que no pasan por la base (la clave de contenido). */
        val local: Long,
        /** La hora de un instante fijo: cambia con la zona horaria o el formato de 12/24 h. */
        val hora: String,
        /**
         * El día local de hoy: la hora de un mensaje se pinta «HH:mm» si es de
         * hoy y con la fecha delante si no (`formatearHoraDeMensaje`), así que
         * a medianoche cambian los de ayer sin que nada se escriba.
         */
        val dia: Long,
        /** El traductor del idioma de la app: otro idioma, otros textos («Miembro …»). */
        val traductor: Any?,
    )

    private val cacheConversaciones = mapaConcurrente<String, EnCache>()

    @kotlin.concurrent.Volatile
    private var generacionCache = 0L

    /** Cuántas conversaciones reutilizó el refresco (para la prueba: que la caché de verdad se use). */
    @kotlin.concurrent.Volatile
    internal var aciertosCache = 0L

    /**
     * Los mensajes de [chat] reutilizados si nada de lo que los pinta ha
     * cambiado desde el último [refresh]; si no, [calcular] y se guardan.
     * Sin [versiones] (o con [refrescoSinCache]) siempre se calculan.
     */
    private fun desdeCache(
        chat: String,
        versiones: Map<String, Long>?,
        global: ClaveGlobal?,
        extra: Any?,
        calcular: () -> List<MessageUi>,
    ): List<MessageUi> {
        if (versiones == null || global == null) return calcular()
        val version = versiones[chat] ?: 0L
        val guardado = cacheConversaciones[chat]
        if (guardado != null && guardado.version == version && guardado.global == global && guardado.extra == extra) {
            aciertosCache++
            return guardado.mensajes
        }
        // El contador se leyó ANTES que los mensajes: si algo se escribe entre
        // medias, lo calculado ya lo incluye y el próximo refresco, al ver el
        // contador nuevo, lo vuelve a calcular. Nunca al revés.
        val mensajes = calcular()
        cacheConversaciones[chat] = EnCache(version, global, extra, mensajes)
        return mensajes
    }

    /**
     * La «pausa de ficheros» del cambio de PIN (fallo 124): todo lo que
     * escribe un fichero cifrado con [contentKey] entra por
     * [puertaFicheros], y [conFicherosParados] ejecuta su bloque sin ningun
     * escritor dentro. Asi un adjunto que empezo a escribirse con la clave
     * vieja no puede terminar despues de conmutar el material.
     */
    private val puertaFicheros = PuertaDeFicheros()

    fun <T> conFicherosParados(alEsperar: (Int) -> Unit = {}, bloque: () -> T): T =
        puertaFicheros.parados(alEsperar = alEsperar, bloque = bloque)

    val peerId: String get() = identity.peerId

    /** La clave del par renovada de «En persona» (docs/diseno-sin-internet.md §6.5). */
    private val clavesPar by lazy { ClavesPar(storage, peerId) }

    /**
     * De donde sale la zona horaria de la agenda. La del sistema; las pruebas
     * ponen la suya **antes** de tocar [agenda].
     */
    var zonasAgenda: es.secureaudit.privchat.agenda.Zonas = es.secureaudit.privchat.agenda.ZonasDelSistema

    /** La agenda de Mis notas (docs/diseno-calendario-notas.md): solo local, nada viaja. */
    val agenda by lazy { es.secureaudit.privchat.agenda.AgendaMotor(storage, peerId, zonasAgenda) }

    /** false = se porta como una versión anterior: ni manda ni lee la cola. Solo para las pruebas. */
    internal var colaCercaActiva: Boolean = true

    // ---------------- El Buzón con internet (docs/diseno-buzon.md §6) ----------------

    /** La cola con la dirección de mi Buzón para [destino] (la pone [es.secureaudit.privchat.buzon.ClienteBuzon]); null = ninguna. */
    @kotlin.concurrent.Volatile
    var colaBuzonProveedor: ((destino: String) -> ByteArray?)? = null

    /** Un mensaje de control del Buzón (entre un teléfono y su Buzón, por Tor). */
    @kotlin.concurrent.Volatile
    var alControlBuzon: ((peerId: String, carga: ByteArray) -> Unit)? = null

    /**
     * Un sobre cuya cabecera no abre: no es para mí. En un Buzón, eso es lo
     * que un contacto deja para su dueño por Tor. Si devuelve true, se lo ha
     * quedado.
     */
    @kotlin.concurrent.Volatile
    var sobreAjeno: ((ByteArray) -> Boolean)? = null

    /**
     * Encola un mensaje de control para mi Buzón o para mi dueño: una fila
     * 'buzon' que no se pinta ni se cuenta y se borra al confirmarse.
     */
    fun enviarControlBuzon(peerId: String, carga: ByteArray): Boolean {
        bloqueado(sessionLock) {
            val ratchet = session(peerId) ?: return false
            val packet = Packet.newMessage(carga, MsgType.BUZON)
            enqueueOutgoing(
                peerId = peerId, ratchet = ratchet, packet = packet,
                storageId = packet.msgId.hex(), body = null, msgType = "buzon", ttl = null,
            )
        }
        diferido.ejecutar { runCatching { processRetryTick(peerId) } }
        return true
    }

    /**
     * Si [peerId] no contesta y tiene Buzón con internet, el sobre se deja
     * allí (docs/diseno-buzon.md §6). True si el Buzón lo recogió.
     */
    private fun dejarEnSuBuzon(peerId: String, sobre: ByteArray): Boolean {
        val buzon = storage.buzonDeContacto(peerId) ?: return false
        val ok = runCatching { transport.send(buzon, sobre) }.getOrDefault(false)
        if (ok) Log.i(TAG, "Dejado en el Buzón de ${peerId.take(8)}: ${sobre.size} B")
        return ok
    }

    /**
     * Cifra un paquete para [destino] con la cola de «En persona» en el
     * relleno (§6.5). Si la cola no se puede preparar, el paquete sale sin
     * ella: nunca se deja de enviar un mensaje por esto.
     */
    private fun cifrar(ratchet: RatchetState, packet: Packet, destino: String): ByteArray {
        // La regla central de la copia (§2.1): un ratchet restaurado NUNCA
        // cifra. Es la unica puerta por la que sale algo cifrado con una
        // sesion, y por eso la guardia esta aqui y no repartida.
        if (destino in enCuarentena) throw SesionEnCuarentena(destino)
        // La nota de voz (bucket EXACTO) va sola, sin relleno y sin la cola de
        // «En persona»: no hay hueco donde meterla, y además solo sale por la
        // malla (docs/diseno-codec2-voip.md §2).
        if (packet.bucket == Buckets.EXACTO) {
            return encryptPacket(ratchet, packet, conversationAad(this.peerId, destino), cola = null)
        }
        val cola = if (!colaCercaActiva) null else runCatching { clavesPar.colaPara(destino) }
            .onFailure { Log.w(TAG, "Sin cola de «En persona» para ${destino.take(8)}", it) }
            .getOrNull()
        // Delante, la dirección de mi Buzón (docs/diseno-buzon.md §6), si cabe
        // junto a la otra: si no, esta vez va solo la de «En persona».
        val hueco = Buckets.SIZES.getValue(packet.bucket) - HEADER_SIZE - packet.payload.size
        val buzon = if (cola == null) null else colaBuzonProveedor?.let { p -> runCatching { p(destino) }.getOrNull() }
        val colas = if (cola != null && buzon != null && hueco >= buzon.size + cola.size) buzon + cola else cola
        return encryptPacket(ratchet, packet, conversationAad(this.peerId, destino), cola = colas)
    }
    val address: String get() = transport.myAddress()

    private val sessionLock = Cerrojo()
    private val sessions = mutableMapOf<String, RatchetState>()

    /**
     * Solo para pruebas (2.24.0): se llama dentro de la transacción de
     * [encolarAdjunto], después de encolar todo y antes de confirmar, para
     * simular un fallo a mitad. En producción es null.
     */
    internal var pruebaCorteEncolarAdjunto: (() -> Unit)? = null

    /**
     * Contactos cuya sesion esta en **cuarentena** (docs/diseno-copia-periodica.md
     * §2.1): viene de una copia restaurada y el otro extremo siguio. Descifra
     * lo que llegue; **no cifra nada** —ni mensajes, ni ACK, ni relleno—
     * hasta que la sesion se rehaga por uno de los dos lados. Espejo en
     * memoria de `contacts.cuarentena`.
     */
    private val enCuarentena: MutableSet<String> = conjuntoSincronizado()

    private val _state = MutableStateFlow(ChatState())
    val state: StateFlow<ChatState> = _state.asStateFlow()

    /**
     * El orden de las fotos del estado (fallo 111, docs/implementacion.md §4.125).
     *
     * `refresh()` lo llaman a la vez varios hilos —el envío, el tick del
     * servicio, el relleno, la recepción— y cada uno lee la base entera, que
     * en un teléfono con historia y grupos grandes son segundos. Hasta la
     * 2.22.0 cada uno escribía su foto al terminar, sin más: una que había
     * empezado ANTES de encolar un mensaje y terminaba DESPUÉS pisaba la que
     * ya lo tenía, y el mensaje propio desaparecía de la pantalla hasta el
     * siguiente refresco (el del final del envío por Tor, o el del siguiente
     * relleno: «aparece antes en el otro que en el mío», y el interruptor de
     * voz que «responde a los 20 s»).
     *
     * Ahora cada foto coge un **turno** al empezar a leer, y solo se publica
     * si ninguna foto con un turno posterior se ha publicado ya: una foto que
     * empezó después ha leído todo lo que esta leyó y más. Los parches
     * ([pintarYa], [parchearContacto]) cogen turno después de escribir, así
     * que ninguna foto vieja los deshace. Nadie espera a nadie para leer.
     */
    private val cerrojoFotos = Cerrojo()
    private var turnosDados = 0L
    private var turnoPublicado = 0L

    private fun turnoDeFoto(): Long = bloqueado(cerrojoFotos) { ++turnosDados }

    /** Publica lo que devuelva [nuevo] sobre el estado actual si [turno] es el más reciente; null = nada. */
    private fun publicarFoto(turno: Long, nuevo: (ChatState) -> ChatState?): Boolean = bloqueado(cerrojoFotos) {
        if (turno <= turnoPublicado) return false
        val siguiente = nuevo(_state.value) ?: return false
        _state.value = siguiente
        turnoPublicado = turno
        true
    }

    /**
     * Pinta YA la conversación [chatId] (1:1, grupo o Mis notas) con lo que
     * hay en la base, sin esperar al refresco de todas (fallo 111): lo llaman
     * los envíos justo después de encolar y antes del `refresh()` completo, y
     * cuesta las consultas de UNA conversación. La lista de chats (último
     * mensaje, orden) llega con el refresco completo que va detrás.
     */
    private fun pintarYa(chatId: String) {
        runCatching {
            val turno = turnoDeFoto()
            val actual = _state.value
            val grupo = if (chatId == peerId) null else storage.group(chatId)
            val mensajes = when {
                chatId == peerId -> mensajesDeNotas()
                grupo != null -> mensajesDeGrupo(grupo, actual.contacts.associate { it.peerId to it.nombreCorto })
                else -> mensajesDeContacto(chatId)
            }
            publicarFoto(turno) { s -> s.copy(conversations = s.conversations + (chatId to mensajes)) }
        }.onFailure { Log.w(TAG, "No se pudo pintar la conversacion al instante", it) }
    }

    /** Un cambio local de un contacto (un interruptor), pintado en el acto (fallo 111). */
    private fun parchearContacto(peerId: String, cambio: (ContactUi) -> ContactUi) {
        val turno = turnoDeFoto()
        publicarFoto(turno) { s ->
            if (s.contacts.none { it.peerId == peerId }) null
            else s.copy(contacts = s.contacts.map { if (it.peerId == peerId) cambio(it) else it })
        }
    }

    /**
     * Contadores del tráfico de relleno. Se exponen porque una función de
     * privacidad que no se puede observar es indistinguible de una que no
     * está funcionando.
     */
    private val _dummyTraffic = MutableStateFlow(DummyTrafficStats())
    val dummyTraffic: StateFlow<DummyTrafficStats> = _dummyTraffic.asStateFlow()

    /**
     * Quien sabe abrir un documento del sistema por su URI (la app). Sin
     * esto, un archivo grande solo se puede enviar mientras el proceso siga
     * vivo; con esto, la transferencia continua tras un reinicio.
     */
    var abridorDocumento: AbridorDocumento? = null

    /** Se invoca con (peerId, texto) por cada mensaje entrante nuevo. */
    var onIncomingText: ((String, String) -> Unit)? = null

    /** (groupId, texto) de un mensaje de grupo que me menciona (1.19.0); si es null, va por [onIncomingText]. */
    var onMencion: ((String, String) -> Unit)? = null

    /**
     * Ganchos para quien monta el motor sin pantalla (el demonio de bots,
     * docs/diseno-bots.md §7.4): con el identificador del mensaje, que es lo
     * que una API necesita para confirmar, leer un adjunto o casar un ACK.
     * La app no los usa; [onIncomingText] sigue igual.
     */
    var onMensajeEntrante: ((peerId: String, msgId: String) -> Unit)? = null
    var onEntregado: ((msgId: String) -> Unit)? = null

    /**
     * Ha llegado una nota de voz de grupo (docs/diseno-llamadas-grupo-y-directos.md
     * §8, §13.1): el grupo, quien la manda y el id con el que se lee el
     * adjunto. Es el gancho del demonio de bots; la app no lo usa (le llega
     * por [onIncomingText], como un mensaje de grupo).
     */
    var alNotaVozGrupo: ((groupId: String, remitente: String, msgId: String) -> Unit)? = null

    /** Un recordatorio sobre un mensaje ha vencido (1.14.0): chat y texto del mensaje. */
    var onRecordatorio: ((chatId: String, texto: String) -> Unit)? = null

    /**
     * Los avisos vencidos en un tick, **todos juntos**: los de la agenda de
     * Mis notas y los recordatorios de cualquier chat
     * (docs/diseno-calendario-notas.md §3.6 y §9). Quien lo pone decide como
     * enseñarlos —uno por uno, o un resumen si son mas de
     * [es.secureaudit.privchat.agenda.AgendaMotor.RAFAGA_MAX]— y lleva el
     * identificador del mensaje, que [onRecordatorio] no daba. Si es null, cada
     * aviso va por [onRecordatorio], como siempre.
     */
    var onAvisos: ((List<es.secureaudit.privchat.agenda.AvisoVencido>) -> Unit)? = null

    /**
     * Ha cambiado cuando toca el proximo aviso (una entrada nueva, un aviso
     * dado, un recordatorio puesto o quitado). Es el momento de reprogramar
     * lo que despierta al proceso; el motor no sabe de alarmas.
     */
    var onAgendaCambia: (() -> Unit)? = null
    var onContactoNuevo: ((peerId: String, inviteId: String?) -> Unit)? = null

    /**
     * Politica de invitaciones multiuso (docs/diseno-bots.md §8): true para
     * una invitacion que debe aceptar handshakes de CUALQUIER peer, no solo
     * del primero que la uso. La app nunca la activa; el demonio la activa
     * para las invitaciones creadas como publicas. Se decide aqui, en el
     * receptor del handshake, y por eso un cliente 1.9.0 no cambia nada.
     */
    var invitacionMultiuso: (inviteId: String) -> Boolean = { false }

    /**
     * Historias (2.9.0): si la red de ahora mismo es de pago (datos moviles).
     * Lo pone la app; con «publicar solo con Wi-Fi» los clips esperan
     * mientras esto diga true. El motor no sabe de redes.
     */
    @kotlin.concurrent.Volatile
    var redMedida: () -> Boolean = { false }

    /**
     * Solo pruebas: con false, los textos y reacciones 1:1 salen SIN el bit
     * FLAG_REELS, como los de un cliente anterior a la 2.9.0. Asi se
     * comprueba que a ese cliente no le llega ninguna historia.
     */
    @kotlin.concurrent.Volatile
    var anunciaReels: Boolean = true

    /** 2.15: idem con FLAG_GRANDE; las pruebas lo apagan para simular un 2.14. */
    var anunciaGrande: Boolean = true

    /** 2.20: idem con FLAG_VOZ (entiende la nota de voz por la malla); las pruebas lo apagan. */
    var anunciaVoz: Boolean = true

    /** 2.30: idem con FLAG_PERFIL2 (lee la frase de estado y la portada); las pruebas lo apagan. */
    var anunciaPerfil2: Boolean = true

    /**
     * Solo pruebas: con true este motor manda su perfil como la 2.31 publicada —las tres formas con el mismo
     * contador— y no hace la cura del arranque (O297). Es el fallo, tal cual, para poder probar contra él.
     */
    @kotlin.concurrent.Volatile
    var perfilComoLa231: Boolean = false

    /**
     * Solo pruebas: con false este motor se porta como la 2.31, que no conoce
     * las capacidades (docs/diseno-llamadas-grupo-y-directos.md §13): no pone
     * FLAG_CAPACIDADES en ningun texto, no manda su mapa, confirma y tira el
     * de otro, y confirma e ignora una nota de voz de grupo.
     */
    @kotlin.concurrent.Volatile
    var anunciaCapacidades: Boolean = true

    /**
     * Todo `TextPayload` que sale de este motor pasa por aqui, para que
     * [anunciaCapacidades] valga igual en un texto 1:1 que en uno de grupo, en
     * una reaccion o en lo que se recifra tras rehacer una sesion.
     */
    private fun codificarTexto(
        texto: String,
        respuestaA: String? = null,
        esReaccion: Boolean = false,
        esEdicion: Boolean = false,
        esBorrado: Boolean = false,
        menciones: List<TextPayload.Mencion> = emptyList(),
        anunciaReels: Boolean = true,
        anunciaGrande: Boolean = true,
        anunciaVoz: Boolean = true,
        esPanico: Boolean = false,
        anunciaMonero: Boolean = false,
        anunciaLlamadas: Boolean = false,
        anunciaPerfil2: Boolean = true,
    ): ByteArray = TextPayload.encode(
        texto = texto, respuestaA = respuestaA, esReaccion = esReaccion, esEdicion = esEdicion,
        esBorrado = esBorrado, menciones = menciones, anunciaReels = anunciaReels,
        anunciaGrande = anunciaGrande, anunciaVoz = anunciaVoz, esPanico = esPanico,
        anunciaMonero = anunciaMonero, anunciaLlamadas = anunciaLlamadas,
        anunciaPerfil2 = anunciaPerfil2, anunciaCapacidades = anunciaCapacidades,
    )

    /**
     * Monedero de Monero (docs/diseno-monedero-monero.md §6.1): FLAG_MONERO va
     * en los textos 1:1 mientras esto sea true. Lo pone la app, solo con el
     * monedero encendido y nunca en Apple (D9). No es pegajosa: apagarlo la
     * retira en el siguiente texto.
     */
    @kotlin.concurrent.Volatile
    var anunciaMonero: Boolean = false

    /**
     * Llamadas en este aparato (el ajuste general, que apaga todas): sin esto
     * no se acepta ninguna. Lo cambia [ponerLlamadasGeneral]. FLAG_LLAMADAS va
     * en los textos 1:1 mientras esto sea true y estén activadas con ese
     * contacto ([anunciaLlamadasA]).
     */
    @kotlin.concurrent.Volatile
    var anunciaLlamadas: Boolean = false

    /** Sube cuando cambia la disponibilidad de llamadas de algún chat: las pantallas la vuelven a leer. */
    private val _versionLlamadas = MutableStateFlow(0L)
    val versionLlamadas: StateFlow<Long> = _versionLlamadas.asStateFlow()

    /**
     * Lo que llega en un `LLAMADA` (oferta, timbre, respuesta, rechazo,
     * ocupado, colgar, cámara): lo atiende el gestor de llamadas de la app.
     * Se llama desde el hilo de recepción: quien lo pone no puede bloquear.
     */
    @kotlin.concurrent.Volatile
    var alLlamada: ((peerId: String, mensaje: LlamadaPayload.Mensaje) -> Unit)? = null

    /**
     * Lo que llega en un `PAGO` que no es un aviso de enviado (pedir
     * dirección, dirección, no disponible): lo atiende el monedero de la app,
     * que contesta con [enviarPago]. Se llama desde el hilo de recepción: quien
     * lo pone no puede bloquear aquí (abrir el monedero tarda).
     */
    @kotlin.concurrent.Volatile
    var alPago: ((peerId: String, pago: PagoPayload.Pago) -> Unit)? = null

    /** 2.15 (§4): [EVITA_COPIA_TRAS_FALLO_MS], que las pruebas ponen a cero para no esperar cinco minutos. */
    internal var evitaCopiaTrasFalloMs: Long = EVITA_COPIA_TRAS_FALLO_MS

    /**
     * En depuracion (peer de prueba, arneses) las direcciones `loopback://`
     * cuentan como alcanzables para las presentaciones de grupo. Lo pone
     * quien monta el motor: el motor no sabe si es una build de debug.
     */
    @kotlin.concurrent.Volatile
    var direccionesLocalesPermitidas: Boolean = false

    /**
     * @param retenidos los sobres que la recepcion bloqueada guardo sin abrir
     *   con el almacen cerrado (Android, docs/diseno-buzon-bloqueado.md), en
     *   orden de llegada. Entran AQUI y no despues (2.24.0,
     *   docs/diseno-recuperacion-invisible.md §4.8 regla 5): el mantenimiento
     *   de prekeys purga las OTP de mas de 7 dias y rota, y un apreton con OTP
     *   que esperara en el buzon mas de una semana se descartaba siempre. Donde
     *   no hay recepcion bloqueada la lista llega vacia y nada cambia.
     */
    fun start(retenidos: List<ByteArray> = emptyList()) {
        attachmentsDir.mkdirs()
        // Lo retenido, ANTES del mantenimiento: la OTP que gasto un apreton
        // sigue viva para el, y la rotacion de despues conserva la generacion.
        if (retenidos.isNotEmpty()) runCatching { procesarRetenidos(retenidos) }.onFailure { Log.w(TAG, "Los sobres retenidos no se pudieron procesar", it) }
        // Rotar si toca, antes de servir nada: la generacion vigente es la
        // que se copia y la que se sirve por Tor.
        runCatching { prekeys.mantenimiento() }.onFailure { Log.w(TAG, "Mantenimiento de prekeys fallido", it) }
        // Restaurado de una copia (docs/diseno-copia-periodica.md §5.1.6): la
        // parte local va ANTES de escuchar nada, para que ningun sobre salga
        // con una sesion de la copia.
        enCuarentena.addAll(storage.enCuarentena())
        if (Restauracion.fase(storage) == Restauracion.FASE_COLOCADA) {
            runCatching { aplicarRestauracionLocal() }.onFailure { Log.e(TAG, "La parte local de la restauracion fallo", it) }
        }
        transport.listen { onWire(it) }
        // 2.0: quien escanee mi QR compacto me pedira el resto por el onion.
        (transport as? AtiendeInvitaciones)?.manejadorInvitaciones = ::atenderPeticionInvitacion
        // Barre las invitaciones de presentacion que un grupo caducado pudo
        // fabricar antes del arreglo de la 2.0.1 (fuga de "Miembro xxxx").
        val barridas = storage.borrarInvitacionesDeGruposCaducados()
        if (barridas > 0) Log.i(TAG, "Limpieza: $barridas invitaciones de grupos caducados borradas")
        // C-4 (§3.2): si la generacion vigente aun no se le ha mandado a los
        // contactos (acaba de rotar, se restauro una copia, o es la primera
        // vez con la 2.24.0), se les encola con su retardo.
        runCatching { anunciarClavesSiToca() }.onFailure { Log.w(TAG, "No se pudo anunciar el paquete de claves", it) }
        runCatching { curarPerfilesAtascados() }.onFailure { Log.w(TAG, "La cura de los perfiles atascados fallo", it) }
        refresh()
    }

    /**
     * Crea una invitacion nueva con la etiqueta con la que quieres reconocer a
     * esa persona ("Ana", "trabajo", "publica").
     *
     * Una invitacion por contacto y no una permanente para todos: cuando
     * alguien la usa, su handshake devuelve el identificador y la app puede
     * ponerle ya el nombre correcto. Con un unico codigo repartido a diez
     * personas, la primera vez que una escribe solo se ve un peer_id que no
     * has visto nunca.
     */
    private fun esMarcaDePerfil(label: String) =
        label == TextosMotor.MARCA_INVITACION_QR || label == TextosMotor.MARCA_INVITACION_ENLACE

    /**
     * «Mi QR» y «Compartir enlace» de Mi perfil (2.30, docs/diseno-apariencia.md
     * §19.1): una invitación sin preguntar a quién, para enseñarla o mandarla
     * en el acto. Devuelve su `inviteId`.
     *
     * El QR se reaprovecha: si la última de «Mi QR» tiene menos de una hora y
     * nadie la ha usado ni revocado, se enseña esa (abrir el QR tres veces no
     * deja tres invitaciones sin usar). Un QR solo lo ve quien está delante.
     * El enlace **siempre** es nuevo: ya ha salido del aparato hacia alguien.
     */
    fun invitacionDePerfil(enlace: Boolean): String {
        if (!enlace) {
            val ahora = ahoraMs() / 1000.0
            storage.listInvitations().firstOrNull {
                it.label == TextosMotor.MARCA_INVITACION_QR && it.groupId == null &&
                    it.useCount == 0 && !it.revoked && ahora - it.createdAt < 3600
            }?.let { return it.inviteId }
        }
        val inviteId = CryptoPrimitives.randomBytes(Invitation.INVITE_ID_BYTES).hex()
        storage.createInvitation(inviteId, if (enlace) TextosMotor.MARCA_INVITACION_ENLACE else TextosMotor.MARCA_INVITACION_QR)
        refresh()
        return inviteId
    }

    fun createInvitation(label: String): String {
        val inviteId = CryptoPrimitives.randomBytes(Invitation.INVITE_ID_BYTES).hex()
        storage.createInvitation(inviteId, label.ifBlank { "Sin nombre" })
        refresh()
        return invitationText(inviteId)
    }

    /**
     * El texto de una invitacion ya creada, para copiar y pegar. Desde la
     * 2.2 **nunca** lleva OTP y va en la forma v5 con la generacion vigente
     * (docs/diseno-cierre-criptografia.md §5): el texto se copia sin saber
     * cuantas manos lo veran, y una OTP compartida no es de un solo uso.
     */
    fun invitationText(inviteId: String): String =
        Invitation.encode(inviteId, address, displayName, bundleParaInvitacion(null))

    /** El dia Unix en que deja de valer el texto de invitacion que se copie ahora (2.2, §5.2). */
    fun caducidadInvitacion(): Int = prekeys.vigente().bundle.caduca

    /**
     * El paquete de prekeys que va en una invitacion: la generacion vigente
     * y, si [inviteIdParaOtp] no es null, **una** OTP nueva creada para esa
     * respuesta y guardada con ella; se borrara al usarse (§5.3). Sin
     * `inviteIdParaOtp` no lleva ninguna: X3DH sin OTP es el modo que Signal
     * documenta para cuando se agotan (docs/diseno-bots.md §8.3).
     */
    private fun bundleParaInvitacion(inviteIdParaOtp: String?): PrekeyBundle {
        val b = prekeys.vigente().bundle
        val otps = if (inviteIdParaOtp != null) listOf(prekeys.nuevaOtp(inviteIdParaOtp)) else emptyList()
        return PrekeyBundle(b.identity, b.signedPrekeyPublic, otps, b.kemPublic, b.firma, b.capacidades, b.caduca, b.firmaV3)
    }

    /**
     * La invitacion para el QR: la forma **compacta** (2.0), un solo codigo
     * de 115 bytes con el compromiso de mi identidad; el resto lo pide quien
     * escanea a mi onion ([atenderPeticionInvitacion]). Se devuelve como
     * String en ISO-8859-1 porque es lo que espera ZXing para su modo
     * binario: cada caracter es un byte.
     */
    fun invitationQrPayload(inviteId: String): String =
        deLatin1(Invitation.encodeCompactaBytes(inviteId, identity.publicBundle(), address))

    /**
     * El enlace de una invitación (docs/diseno-enlace-invitacion.md): la
     * misma compacta del QR, pegable, detrás de `https://privchat.wiki/i#`
     * (o `/es/i#`, `/ru/i#`, `/zh/i#` según `idiomaApp`, el idioma de la app
     * de quien invita en ese momento; null: inglés). Cero bytes nuevos: quien
     * lo abre con la app lo trata como si lo hubiera pegado, y pide el resto
     * al onion como con el QR.
     */
    fun invitationLink(inviteId: String, idiomaApp: String? = null): String =
        Invitation.enlaceDe(Invitation.encodeCompacta(inviteId, identity.publicBundle(), address), idiomaApp)

    /**
     * Atiende una peticion `PCIF` llegada a mi onion de mensajeria
     * (docs/diseno-firmas-postcuanticas.md §4.3). **Siempre** contesta con
     * el mismo tamano: exista o no la invitacion, este revocada o ya usada,
     * nadie que mire el flujo distingue los casos. Se sirve la invitacion
     * completa si existe, no esta revocada y nadie la ha consumido (o es
     * multiuso, que es cosa del demonio). Corre en un hilo de arti.
     */
    fun atenderPeticionInvitacion(request: ByteArray): ByteArray? {
        // 2.24.0 (C-3, §3.1): la peticion autenticada de un contacto. Una
        // version anterior no la conoce y cierra el flujo sin contestar.
        if (Invitation.esPeticionV3(request)) return if (compatibilidad2231) null else atenderPeticionDeContacto(request)
        val peticion = Invitation.decodePeticion(request) ?: return null
        val inviteId = peticion.inviteId
        val inv = storage.invitation(inviteId)
        val multiuso = invitacionMultiuso(inviteId)
        // Desde la 2.3 solo se sirve a quien pide con v2: una PCI v4 va firmada
        // sin capacidades ni caducidad, y servirla a cualquiera que tuviera un
        // invite_id vivo era regalar un blob de esta identidad que nunca
        // caduca y forzar el primer sobre clasico (auditoria 2026-09, M-4). A
        // una 2.1 que pida v1 se le contesta lo mismo que si la invitacion no
        // existiera, con el mismo tamano: tiene que actualizar. Se sigue
        // LEYENDO v4 (texto de una 2.1, presentaciones de grupo).
        val sirve = inv != null && !inv.revoked && (inv.useCount == 0 || multiuso) &&
            peticion.versionInvitacion == Invitation.VERSION_5
        val bytes = if (sirve) {
            Invitation.encodeBytes(inviteId, address, displayName, bundleParaInvitacion(inviteId), peticion.versionInvitacion)
        } else {
            null
        }
        return Invitation.encodeRespuesta(bytes)
    }

    /**
     * Pide al onion de cada contacto pendiente (QR compacto) el resto de su
     * invitacion, la comprueba contra el hash que el QR anclo y, si cuadra,
     * lo añade por el camino de siempre. Bloquea (Tor): desde IO. Lo dispara
     * el tick general y el propio escaneo.
     *
     * @return cuantos contactos quedaron listos.
     */
    fun completarPendientes(): Int {
        val transporte = transport as? TransporteInvitaciones ?: return 0
        var listos = 0
        var cambios = 0
        for (c in storage.listContacts().filter { it.pendiente && !it.pendienteRechazada }) {
            val inviteId = c.pendienteInviteId ?: continue
            val hash = c.pendienteHash ?: continue
            val direccion = c.address ?: continue
            val compacta = Invitation.Compacta(inviteId, hash, direccion)
            // Primero se pide con v2 (2.2); una 2.1 no contesta a eso, y se le
            // pide con v1. Pero no a la primera: un tropiezo de Tor (circuito
            // que no sale, onion recien publicado) tambien es «sin respuesta»,
            // y bajar a v1 por eso entre dos 2.2 es un primer sobre clasico y
            // sin OTP sin que nadie lo pida (fallo 66). Hacen falta dos v2 sin
            // respuesta separadas en el tiempo: dos minutos mas, una vez, solo
            // con invitadores 2.1.
            val conV1 = (pendientesEnV1[c.peerId] ?: 0L) > ahoraMs() - pedirV1Ms
            val version: Byte = if (conV1) 1 else Invitation.VERSION_PETICION_2
            val respuesta = transporte.invitationFetch(direccion, Invitation.encodePeticion(inviteId, version))
            if (respuesta == null) {
                if (!conV1) anotarFalloV2(c.peerId)
                continue
            }
            primerFalloV2.remove(c.peerId)
            // Contesto a v2: no era una 2.1, y la bajada a v1, si la hubo, sobra.
            if (!conV1) pendientesEnV1.remove(c.peerId)
            val bytes = try {
                Invitation.decodeRespuesta(respuesta)
            } catch (e: Invitation.InvalidInvitation) {
                Log.w(TAG, "Respuesta de invitacion de ${c.peerId.take(8)} ilegible", e)
                continue
            }
            if (bytes == null) {
                if (conV1) {
                    // Un 2.3 o posterior contesta «no» a toda peticion v1 (M-4):
                    // que no haya contestado a las v2 solo dice que no estaba
                    // (el onion aun sin publicar, Tor a medias), no que la
                    // invitacion se haya gastado. Con un enlace esto es lo
                    // normal, porque quien lo abre lo hace horas despues de
                    // crearse (docs/diseno-enlace-invitacion.md §3.2): se
                    // vuelve a v2 y se sigue esperando. Solo un «no» a una v2
                    // significa revocada o usada.
                    pendientesEnV1.remove(c.peerId)
                    Log.i(TAG, "Sin invitacion v1 de ${c.peerId.take(8)}: no es una 2.1, se vuelve a pedir con v2")
                    continue
                }
                // «No disponible»: revocada, o ya la uso otro. Se dice, no se
                // insiste: insistir seria sondear a esa persona cada tick.
                Log.i(TAG, "Invitacion de ${c.peerId.take(8)} ya no disponible")
                storage.setPendienteRechazada(c.peerId)
                cambios++
                continue
            }
            val texto = Invitation.asPastableText(deLatin1(bytes))
            val parsed = try {
                Invitation.decode(texto)
            } catch (e: Invitation.InvalidInvitation) {
                Log.w(TAG, "Invitacion completa de ${c.peerId.take(8)} invalida: ${e.motivo}", e)
                storage.setPendienteRechazada(c.peerId)
                cambios++
                continue
            }
            // Lo que ancla todo: la identidad que llega tiene que ser la que
            // el QR comprometio. Sin esto, quien controlase el flujo podria
            // contestar con una identidad suya.
            if (!Invitation.cuadraConCompacta(parsed, compacta)) {
                Log.w(TAG, "La invitacion de ${c.peerId.take(8)} no cuadra con su QR: rechazada")
                storage.setPendienteRechazada(c.peerId)
                cambios++
                continue
            }
            // Otra pasada (el tick general y el propio escaneo corren a la vez)
            // ya lo completo mientras esta pedia: no queda nada que hacer.
            if (storage.listContacts().none { it.peerId == c.peerId && it.pendiente }) continue
            try {
                anadirCompleta(parsed, texto, c.displayName)
                listos++
            } catch (e: Invitation.InvalidInvitation) {
                if (e.motivo == Invitation.MotivoInvitacionInvalida.YA_EXISTE) {
                    // La otra pasada gano la carrera entre la comprobacion de
                    // arriba y esta: esta hecho, no es un fallo (2.24.1).
                    Log.i(TAG, "${c.peerId.take(8)} ya estaba completado por otra pasada")
                } else {
                    Log.w(TAG, "No se pudo completar a ${c.peerId.take(8)}: ${e.motivo}", e)
                }
            }
        }
        // Un rechazo tambien es un cambio que la pantalla tiene que ver: si no,
        // el contacto se queda en «obteniendo sus claves» hasta otro refresh.
        if (listos > 0 || cambios > 0) refresh()
        if (listos > 0) diferido.ejecutar { runCatching { processRetryTick() } }
        return listos
    }

    fun revokeInvitation(inviteId: String) {
        storage.revokeInvitation(inviteId)
        refresh()
    }

    fun deleteInvitation(inviteId: String) {
        storage.deleteInvitation(inviteId)
        refresh()
    }

    // ---------------- Contactos ----------------

    /**
     * Añade un contacto desde su invitación y deja la sesión lista: el X3DH
     * se ejecuta ahora, no al enviar el primer mensaje. Así, si la invitación
     * es falsa o está manipulada, falla aquí y no a mitad de una conversación.
     */
    fun addContactFromInvitation(text: String, name: String): String {
        // Un enlace de invitación pegado en el campo de texto vale igual que
        // la compacta que lleva dentro (docs/diseno-enlace-invitacion.md §3.2).
        val texto = Invitation.deEnlace(text) ?: text
        return when (val leida = Invitation.leer(texto)) {
            is Invitation.Leida.Completa -> anadirCompleta(leida.parsed, texto, name)
            is Invitation.Leida.Compacta -> anadirCompacta(leida.compacta, name)
        }
    }

    /** Lo que paso al añadir desde la pantalla ([anadirOReemparejar]). */
    sealed interface ResultadoAnadir {
        val peerId: String

        /** Un contacto nuevo, como [addContactFromInvitation]. */
        data class Nuevo(override val peerId: String) : ResultadoAnadir

        /** Ya era contacto, con la misma identidad: la sesion se rehizo con su invitacion nueva. */
        data class Rehecha(override val peerId: String) : ResultadoAnadir

        /** Ya era contacto (QR compacto): se le estan pidiendo las claves para rehacerla. */
        data class Rehaciendo(override val peerId: String) : ResultadoAnadir
    }

    /**
     * Añadir desde la pantalla (2.23.1, A, docs/analisis-atribucion-sobres.md):
     * como [addContactFromInvitation], salvo que la invitacion sea de alguien
     * que YA es contacto **con la misma identidad**. Entonces no se rechaza con
     * «ya existe»: se rehace la sesion contra el paquete de prekeys de esa
     * invitacion NUEVA. Es lo que recupera una conversacion rota cuando la
     * invitacion guardada ya no sirve (caducada a los 28 dias, o con una
     * generacion de prekeys que el otro ya retiro): un caso real del 26-10.
     *
     * Se conserva todo lo que [rehacerSesion] conserva: el historial, la
     * verificacion (la identidad es la misma), el nombre y la cola, que se
     * recifra con la sesion nueva (fallo 79). Vale en los dos sentidos: lo hace
     * quien escanea la invitacion nueva del otro, invitara o no al principio.
     *
     * Lo que NO cambia: una identidad distinta con el mismo peer_id es
     * imposible (el peer_id es su hash) y un contacto sin las tres claves
     * (pendiente, de 1.x) sigue dando «ya existe»; al otro lado el apreton pasa
     * por las candidatas (H1), el registro de apretones y H3/R4/R5 como
     * cualquier otro. Los caminos internos (presentaciones de grupo, Buzon)
     * siguen con [addContactFromInvitation], que no rehace nada.
     */
    fun anadirOReemparejar(text: String, name: String): ResultadoAnadir {
        val texto = Invitation.deEnlace(text) ?: text
        return when (val leida = Invitation.leer(texto)) {
            is Invitation.Leida.Completa -> {
                val parsed = leida.parsed
                val c = contactoParaReemparejar(parsed.peerId, parsed.bundle.identity.idHash)
                if (c == null) {
                    ResultadoAnadir.Nuevo(anadirCompleta(parsed, texto, name))
                } else {
                    reemparejarCon(c.peerId, parsed, texto)
                    ResultadoAnadir.Rehecha(c.peerId)
                }
            }
            is Invitation.Leida.Compacta -> {
                val compacta = leida.compacta
                val c = contactoParaReemparejar(compacta.peerId, compacta.idHash)
                if (c == null) {
                    ResultadoAnadir.Nuevo(anadirCompacta(compacta, name))
                } else {
                    storage.setSetting(PREFIJO_REEMPAREJO + c.peerId, "${ahoraMs() / 1000.0};$texto")
                    // Se pide ya (la pantalla llama desde IO); si su onion no
                    // contesta, el tick general lo vuelve a pedir.
                    if (completarReemparejos(c.peerId) > 0) {
                        ResultadoAnadir.Rehecha(c.peerId)
                    } else {
                        refresh()
                        ResultadoAnadir.Rehaciendo(c.peerId)
                    }
                }
            }
        }
    }

    /**
     * El contacto que una invitacion de [peerId] con [idHash] rehace, o null si
     * se añade como siempre: tiene que existir con sesion y con las tres claves,
     * que el hash de la invitacion sea el de SU identidad y que no este
     * bloqueado. Ni pendiente de sus claves ni de 1.x: eso sigue en «ya existe».
     */
    private fun contactoParaReemparejar(peerId: String, idHash: ByteArray): SecureStorage.StoredContact? {
        if (peerId == this.peerId) return null
        val c = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return null
        val suya = c.identidad ?: return null
        if (c.pendiente || c.bloqueado) return null
        if (!igualesTiempoConstante(suya.idHash, idHash)) return null
        val conSesion = bloqueado(sessionLock) { sessions.containsKey(peerId) || storage.loadRatchetStateJson(peerId) != null }
        return if (conSesion) c else null
    }

    /**
     * Rehace la sesion con [peerId] contra la invitacion nueva [parsed] y la
     * guarda como la suya (es la que servira para el siguiente rehacer). Con su
     * OTP, como un emparejamiento; sin ella si esta misma invitacion ya se uso
     * para rehacer (escanearla dos veces), porque esa OTP ya se gasto al otro
     * lado y el apreton no se podria derivar.
     */
    private fun reemparejarCon(peerId: String, parsed: Invitation.Parsed, texto: String) {
        val contacto = storage.listContacts().firstOrNull { it.peerId == peerId }
            ?: throw Invitation.InvalidInvitation(Invitation.MotivoInvitacionInvalida.YA_EXISTE, "Ese contacto ya no esta")
        if (parsed.peerId != peerId || parsed.bundle.identity != contacto.identidad) {
            // No puede pasar (el peer_id es el hash de la identidad), pero si
            // pasara no se toca nada: como hasta ahora.
            throw Invitation.InvalidInvitation(Invitation.MotivoInvitacionInvalida.YA_EXISTE, "Ese contacto ya existe")
        }
        val yaUsada = storage.peerInviteId(peerId) == parsed.inviteId
        val b = parsed.bundle
        val bundle = if (yaUsada || b.oneTimePrekeysPublic.isEmpty()) {
            PrekeyBundle(
                identity = b.identity,
                signedPrekeyPublic = b.signedPrekeyPublic,
                oneTimePrekeysPublic = emptyList(),
                kemPublic = b.kemPublic,
                firma = b.firma,
                capacidades = b.capacidades,
                caduca = b.caduca,
                firmaV3 = b.firmaV3,
            )
        } else {
            b
        }
        storage.setPeerBundle(peerId, texto.trim())
        storage.setPeerInviteId(peerId, parsed.inviteId)
        storage.borrarAjuste(PREFIJO_REEMPAREJO + peerId)
        Log.i(TAG, "Invitacion nueva de ${peerId.take(8)}, que ya era contacto: se rehace la sesion con ella")
        rehacerContra(peerId, parsed, bundle)
    }

    /**
     * Las invitaciones compactas de contactos que ya lo eran ([anadirOReemparejar]):
     * se pide el resto a su onion con v2, se comprueba contra lo que el QR anclo
     * y contra la identidad que ya tenemos, y se rehace. Un «no disponible»
     * (revocada, ya usada) se olvida: no se insiste. Bloquea (Tor).
     *
     * @return cuantas sesiones se rehicieron.
     */
    fun completarReemparejos(soloPeer: String? = null): Int {
        val transporte = transport as? TransporteInvitaciones ?: return 0
        var hechas = 0
        for (c in storage.listContacts()) {
            if (soloPeer != null && c.peerId != soloPeer) continue
            val clave = PREFIJO_REEMPAREJO + c.peerId
            val v = storage.getSetting(clave) ?: continue
            val creado = v.substringBefore(';').toDoubleOrNull()
            val texto = v.substringAfter(';', "")
            val compacta = (runCatching { Invitation.leer(texto) }.getOrNull() as? Invitation.Leida.Compacta)?.compacta
            if (creado == null || compacta == null || ahoraMs() / 1000.0 - creado > RetryPolicy.GIVE_UP_SECONDS) {
                storage.borrarAjuste(clave)
                continue
            }
            if (contactoParaReemparejar(c.peerId, compacta.idHash) == null) {
                storage.borrarAjuste(clave)
                continue
            }
            // Uno a la vez por contacto: la pantalla y el tick general podian
            // pedirla a la vez y rehacer dos veces (medido por Tor real el 27-10).
            val marca = "reemparejo:${c.peerId}"
            if (!enVuelo.add(marca)) continue
            try {
                if (completarReemparejo(transporte, c.peerId, clave, compacta)) hechas++
            } finally {
                enVuelo.remove(marca)
            }
        }
        return hechas
    }

    /** Uno de [completarReemparejos], con su marca de en vuelo puesta. */
    private fun completarReemparejo(
        transporte: TransporteInvitaciones,
        peer: String,
        clave: String,
        compacta: Invitation.Compacta,
    ): Boolean {
        val inviteId = compacta.inviteId
        val respuesta = transporte.invitationFetch(compacta.address, Invitation.encodePeticion(inviteId, Invitation.VERSION_PETICION_2))
            ?: return false
        val bytes = try {
            Invitation.decodeRespuesta(respuesta)
        } catch (e: Invitation.InvalidInvitation) {
            Log.w(TAG, "Respuesta de invitacion de ${peer.take(8)} ilegible", e)
            return false
        }
        if (bytes == null) {
            Log.i(TAG, "La invitacion nueva de ${peer.take(8)} ya no esta disponible: no se rehace")
            storage.borrarAjuste(clave)
            return false
        }
        val completa = Invitation.asPastableText(deLatin1(bytes))
        val parsed = try {
            Invitation.decode(completa)
        } catch (e: Invitation.InvalidInvitation) {
            Log.w(TAG, "Invitacion nueva de ${peer.take(8)} invalida: ${e.motivo}", e)
            storage.borrarAjuste(clave)
            return false
        }
        if (!Invitation.cuadraConCompacta(parsed, compacta)) {
            Log.w(TAG, "La invitacion nueva de ${peer.take(8)} no cuadra con su QR: no se rehace")
            storage.borrarAjuste(clave)
            return false
        }
        // Otra llamada la pudo completar mientras se pedia: entonces ya esta.
        if (storage.getSetting(clave) == null) return false
        return try {
            reemparejarCon(peer, parsed, completa)
            true
        } catch (e: Invitation.InvalidInvitation) {
            Log.w(TAG, "No se pudo rehacer con ${peer.take(8)}: ${e.motivo}", e)
            storage.borrarAjuste(clave)
            false
        }
    }

    /** Hay una invitacion nueva de [peerId] esperando sus claves para rehacer la sesion. */
    fun rehaciendoConInvitacion(peerId: String): Boolean = storage.getSetting(PREFIJO_REEMPAREJO + peerId) != null

    /**
     * Un QR compacto (2.0): se sabe el peer_id, la direccion y el hash de la
     * identidad; las claves se piden despues ([completarPendientes]). El
     * contacto existe desde ya, en estado «obteniendo sus claves», y su
     * huella ya se puede comparar porque sale del mismo hash.
     */
    private fun anadirCompacta(c: Invitation.Compacta, name: String): String {
        if (c.peerId == peerId) {
            throw Invitation.InvalidInvitation(Invitation.MotivoInvitacionInvalida.ES_LA_TUYA, "Esa invitación es la tuya")
        }
        bloqueado(sessionLock) {
            if (sessions.containsKey(c.peerId) || storage.loadRatchetStateJson(c.peerId) != null) {
                throw Invitation.InvalidInvitation(Invitation.MotivoInvitacionInvalida.YA_EXISTE, "Ese contacto ya existe")
            }
            val displayed = name.ifBlank { TextosMotor.marcaSinNombre(c.peerId) }
            storage.upsertContactPendiente(c.peerId, displayed, c.address, c.inviteId, c.idHash)
        }
        refresh()
        diferido.ejecutar { runCatching { completarPendientes() }.onFailure { Log.w(TAG, "Peticion de invitacion fallida", it) } }
        return c.peerId
    }

    private fun anadirCompleta(parsed: Invitation.Parsed, text: String, name: String): String {
        if (parsed.peerId == peerId) {
            throw Invitation.InvalidInvitation(
                Invitation.MotivoInvitacionInvalida.ES_LA_TUYA,
                "Esa invitación es la tuya",
            )
        }

        bloqueado(sessionLock) {
            if (sessions.containsKey(parsed.peerId) || storage.loadRatchetStateJson(parsed.peerId) != null) {
                throw Invitation.InvalidInvitation(
                    Invitation.MotivoInvitacionInvalida.YA_EXISTE,
                    "Ese contacto ya existe",
                )
            }

            val (secretos, initial) = X3DH.initiate(identity, parsed.bundle)
            // La primera clave DH del ratchet del receptor es su signed
            // prekey: es el único valor público suyo que ambos lados conocen
            // ya en este punto.
            val ratchet = RatchetState.initSender(secretos, parsed.bundle.signedPrekeyPublic)

            val displayed = name.ifBlank { parsed.suggestedName }.ifBlank { TextosMotor.marcaSinNombre(parsed.peerId) }
            storage.upsertContact(
                peerId = parsed.peerId,
                displayName = displayed,
                address = parsed.address,
                identidad = parsed.bundle.identity,
                verified = false,
            )
            storage.saveRatchetState(parsed.peerId, RatchetStateCodec.encode(ratchet))
            storage.setPeerInviteId(parsed.peerId, parsed.inviteId)
            // La invitacion, para poder REHACER la sesion sin volver a
            // emparejarse (1.25.0, docs/diseno-recuperacion-sesion.md). Lleva
            // el paquete de prekeys firmado del peer, que es lo unico que
            // falta para volver a hacer X3DH contra la MISMA identidad.
            storage.setPeerBundle(parsed.peerId, text.trim())
            // Con que se sella el primer sobre (2.2, §4): a la identidad como
            // siempre o, si su invitacion v5 dice que lo abre, hibrido con su
            // KEM de prekey. Solo hace falta mientras el handshake este pendiente.
            storage.setPeerKem(parsed.peerId, parsed.bundle.kemPublic)
            storage.setSobreV4(parsed.peerId, parsed.bundle.abreSobreHibrido())
            storage.setPendingHandshake(
                parsed.peerId,
                HandshakeBlock(
                    senderEd25519 = identity.publicBundle().ed25519Public,
                    senderMlDsa = identity.publicBundle().mlDsaPublic,
                    senderX25519 = identity.publicBundle().x25519Public,
                    ephemeralPublic = initial.senderEphemeralPublic,
                    usedOneTimePrekey = initial.usedOneTimePrekey,
                    // El encapsulado ML-KEM viaja con el handshake: sin el, el
                    // otro extremo no puede derivar la mitad post-cuantica y no
                    // llega al mismo secreto raiz.
                    kemCiphertext = initial.kemCiphertext,
                    senderAddress = address,
                    // Se devuelve tal cual: es como el otro extremo sabra que
                    // el que escribe es a quien le dio esta invitacion.
                    inviteId = parsed.inviteId,
                ).toBytes(),
            )
            sessions[parsed.peerId] = ratchet
        }
        refresh()
        return parsed.peerId
    }

    /**
     * Cambia el nombre con el que se ve a un contacto. Solo aqui: no viaja a
     * ninguna parte ni el otro extremo se entera.
     */
    fun renameContact(peerId: String, name: String) {
        // Tambien un contacto de 1.x o uno pendiente de sus claves: el nombre
        // es local y no depende de que haya identidad detras.
        val nuevo = name.trim().ifBlank { TextosMotor.marcaSinNombre(peerId) }
        storage.setDisplayName(peerId, nuevo)
        refresh()
    }

    fun setVerified(peerId: String, verified: Boolean) {
        storage.setVerified(peerId, verified)
        // Con «mi foto solo a verificados», verificar a alguien es el momento
        // en que le toca recibirla.
        if (verified) enviarMiFotoSiToca(peerId)
        refresh()
    }

    /** El código que otro tiene que escanear para verificarme a mí. */
    fun myVerificationCode(): String = Verification.encode(identity.publicBundle())

    /**
     * Resultado de escanear el código de verificación de un contacto.
     *
     * [EsOtroContacto] y [NoCoincide] son el mismo hecho técnico —las claves no
     * son las que esperábamos— pero no la misma noticia. Escanear a Bea estando
     * en el chat de Ana es un despiste; que el código no sea de nadie conocido,
     * teniendo una conversación abierta con esa persona, significa que las
     * claves con las que estás cifrando no son suyas. Mezclarlos enseñaría al
     * usuario a descartar la alarma que sí importa.
     */
    sealed interface VerificationResult {
        data object Coincide : VerificationResult
        data class EsOtroContacto(val nombre: String) : VerificationResult
        data object EsMiPropioCodigo : VerificationResult
        data object NoCoincide : VerificationResult
        /**
         * @param motivo detalle tecnico para el log, o null.
         *   El texto que ve el usuario lo pone la interfaz: esta capa no tiene
         *   Context y no puede consultar un recurso traducido.
         */
        data class CodigoInvalido(val motivo: String?) : VerificationResult
    }

    /**
     * Compara un código escaneado con la identidad que se está usando para
     * cifrar con [peerId] y, si coincide, marca el contacto como verificado.
     *
     * Nunca desmarca: que hoy escanees el código equivocado no es motivo para
     * tirar una verificación que hiciste bien en su día. Quitarla es una
     * decisión explícita del usuario.
     */
    fun verifyWithScannedCode(peerId: String, text: String): VerificationResult {
        val escaneado = try {
            Verification.decode(text)
        } catch (e: Verification.InvalidCode) {
            return VerificationResult.CodigoInvalido(null)
        }

        val contacto = storage.listContacts().firstOrNull { it.peerId == peerId }
            ?: return VerificationResult.CodigoInvalido(TextosMotor.texto(TextosMotor.Clave.VERIFICAR_YA_NO_EXISTE))

        // Un contacto pendiente de sus claves (QR compacto) se compara por el
        // hash que el QR anclo: es lo mismo que comparar las claves.
        val coincide = contacto.identidad?.let { Verification.coincide(it, escaneado) }
            ?: contacto.pendienteHash?.let { igualesTiempoConstante(it, escaneado) }
            ?: return VerificationResult.CodigoInvalido(TextosMotor.texto(TextosMotor.Clave.VERIFICAR_SIN_CLAVES))
        if (coincide) {
            setVerified(peerId, true)
            return VerificationResult.Coincide
        }

        // Apuntar la camara a la propia pantalla es el error mas facil de
        // cometer aqui, y no tiene nada que ver con un ataque. Tratarlo como
        // tal ensenaria al usuario a descartar la alarma de verdad.
        val escaneadoPeerId = PublicIdentity.peerIdDeHash(escaneado)
        if (escaneadoPeerId == this.peerId) return VerificationResult.EsMiPropioCodigo

        val otro = storage.listContacts().firstOrNull { it.peerId == escaneadoPeerId }
        return if (otro != null) {
            VerificationResult.EsOtroContacto(otro.displayName)
        } else {
            VerificationResult.NoCoincide
        }
    }

    /** null = retención indefinida; si no, segundos hasta el autoborrado tras el ack. */
    fun setEphemeralTtl(peerId: String, seconds: Int?) {
        storage.setEphemeralTtl(peerId, seconds)
        refresh()
    }

    fun deleteContact(peerId: String) {
        // Los ficheros de adjuntos primero: sus nombres salen de la base, y
        // tras el DELETE ya no habria forma de saber cuales eran. Sin esto,
        // borrar un contacto dejaba su ciphertext huerfano en disco.
        wipeAttachmentFiles(peerId, conReels = true)
        bloqueado(sessionLock) {
            sessions.remove(peerId)
            storage.deleteContact(peerId)
        }
        // Su borrador y el resto del estado del chat se van con el (2.22.1).
        runCatching { storage.borrarEstadoChat(peerId) }
        refresh()
        onEstadoChatCambia?.invoke()
    }

    /**
     * Lo llama el motor cuando borra por su cuenta el estado local de un chat
     * (su borrador al vaciarlo o al borrarlo, §4.125): quien guarda ese
     * estado en memoria ([EstadoChats]) lo relee.
     */
    var onEstadoChatCambia: (() -> Unit)? = null

    /**
     * Borra un mensaje SOLO en este dispositivo; el otro extremo conserva su
     * copia. Un "borrar para todos" exigiria un mensaje de control nuevo en
     * el protocolo y, sobre todo, confiar en que el receptor obedezca — una
     * promesa que ningun protocolo puede cumplir de verdad, asi que no se
     * hace ni se aparenta.
     */
    fun deleteMessage(messageId: String) {
        storage.deleteMessage(messageId)
        val file = Fichero(attachmentsDir, messageId)
        if (file.exists()) SecureDelete.wipe(file)
        refresh()
        // Podia tener un recordatorio o ser una entrada de la agenda.
        onAgendaCambia?.invoke()
    }

    /**
     * Vacia la conversacion de un peer. Contacto y sesion siguen intactos.
     *
     * [conservarAgenda] es de Mis notas: se van las notas y se quedan las que
     * tienen fecha (docs/diseno-calendario-notas.md §10.1).
     */
    fun clearConversation(peerId: String, conservarAgenda: Boolean = false) {
        val seQuedan = if (conservarAgenda) storage.adjuntosConAgenda(peerId) else emptySet()
        wipeAttachmentFiles(peerId, salvo = seQuedan)
        storage.clearConversation(peerId, conservarAgenda)
        // Vaciar el chat se lleva tambien lo que estaba a medio escribir (2.22.1).
        runCatching { storage.setEstadoChat(peerId) { it.copy(borrador = "") } }
        refresh()
        onAgendaCambia?.invoke()
        onEstadoChatCambia?.invoke()
    }

    private fun wipeAttachmentFiles(peerId: String, conReels: Boolean = false, salvo: Set<String> = emptySet()) {
        for (id in storage.attachmentIds(peerId, conReels)) {
            if (id in salvo) continue
            val file = Fichero(attachmentsDir, id)
            if (file.exists()) SecureDelete.wipe(file)
        }
    }

    // ---------------- Almacenamiento (Ajustes, 19-11-2026) ----------------

    /**
     * Los archivos guardados en este aparato, chat a chat (Ajustes →
     * Almacenamiento). Solo los que tienen fichero: un envío a medias o una
     * fila de fragmento no cuentan. Lee el disco: fuera del hilo que pinta.
     */
    fun usoDeArchivos(): UsoArchivos {
        val vistos = HashSet<String>()
        val archivos = storage.filasDeArchivos().mapNotNull { f ->
            if (!vistos.add(f.id)) return@mapNotNull null
            val fichero = Fichero(attachmentsDir, f.id)
            if (!fichero.exists()) return@mapNotNull null
            ArchivoChat(
                msgId = f.id,
                chatId = f.peerId,
                nombre = f.nombre,
                bytes = fichero.length(),
                fecha = f.creado,
                clase = ClaseArchivo.de(f.nombre, f.tipo),
                saliente = f.saliente,
                conAgenda = f.conAgenda,
            )
        }
        return UsoArchivos(archivos)
    }

    /**
     * Borra en este aparato los mensajes de [ids] con su fichero, como
     * [deleteMessage] pero con un solo refresco al final: vaciar los archivos
     * de un chat pueden ser cientos. El contacto conserva los suyos.
     */
    fun borrarArchivos(ids: Collection<String>) {
        if (ids.isEmpty()) return
        for (id in ids) {
            runCatching {
                storage.deleteMessage(id)
                val file = Fichero(attachmentsDir, id)
                if (file.exists()) SecureDelete.wipe(file)
            }.onFailure { Log.w(TAG, "No se pudo borrar el archivo ${id.take(8)}", it) }
        }
        refresh()
        onAgendaCambia?.invoke()
    }

    // ---------------- Envío ----------------

    /** Cifra una vez, encola y lanza un intento inmediato. */
    /**
     * @param replyTo id del mensaje al que responde, o null. Por el cable viaja
     *   **solo el identificador**, nunca el texto citado: ver [TextPayload].
     */
    fun sendText(
        peerId: String,
        text: String,
        replyTo: String? = null,
        enviarEn: Double? = null,
        /**
         * El id que la interfaz eligió al pulsar «Enviar» y con el que ya pintó
         * la burbuja provisional (fallo 114, [nuevoIdDeMensaje]). Si no es un id
         * bien formado o ya existe, el motor elige otro, como siempre.
         */
        msgId: String? = null,
    ) {
        if (text.isBlank()) return
        val id = msgId?.takeIf { esIdDeMensaje(it) && !storage.messageExists(it) }
        // Mis notas (1.17.0, docs/diseno-chat-propio.md): el chat con uno
        // mismo es solo local. Ni ratchet ni cola: una fila confirmada y ya.
        if (peerId == this.peerId) {
            guardarNota(text, replyTo, id)
            return
        }
        if (storage.isBloqueado(peerId)) throw Bloqueado(peerId)
        // Programado (1.14.0): se guarda SIN cifrar, como una copia de grupo
        // sin sesion, y se cifra cuando toca. Cifrarlo ahora gastaria una
        // clave del ratchet que saldria fuera de orden horas despues.
        if (enviarEn != null && enviarEn > ahoraMs() / 1000.0) {
            // Con fecha libre, tope de un año (docs/diseno-calendario-notas.md
            // §11.2): un texto sin cifrar por el ratchet no espera mas que eso.
            programarTexto(peerId, text, replyTo, minOf(enviarEn, ahoraMs() / 1000.0 + PROGRAMADO_MAX_S), id)
            pintarYa(peerId)
            refresh()
            return
        }
        encolarTexto(peerId, text, replyTo, msgId = id)
        // Fallo 111: esta conversacion, ya, con las consultas de una sola; la
        // lista de chats llega con el refresco completo de abajo.
        pintarYa(peerId)
        // Pintar ANTES de intentar entregar, y no es un detalle estetico:
        // `processRetryTick` abre un circuito de Tor y **bloquea**, hasta
        // decenas de segundos en un primer contacto. El unico refresh() estaba
        // detras de esa llamada, asi que el mensaje no aparecia en el chat del
        // que lo escribia hasta que el intento terminaba. Se veia como si la
        // app hubiera ignorado el envio.
        refresh()
        processRetryTick(peerId)
    }

    /** Mis notas: una fila de texto confirmada bajo mi propio id, sin cifrar nada. */
    private fun guardarNota(text: String, replyTo: String?, msgId: String? = null): String {
        val id = msgId ?: CryptoPrimitives.randomBytes(16).hex()
        storage.enqueueMessage(
            msgId = id, peerId = peerId, direction = "outgoing",
            ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = text, msgType = "text",
            replyTo = replyTo, initialState = "acked",
        )
        pintarYa(peerId)
        refresh()
        return id
    }

    /** Mis notas: el adjunto cifrado en disco como cualquier otro, y su fila confirmada. */
    private fun guardarNotaAdjunto(name: String, content: ByteArray, pie: String, msgId: String? = null) {
        val id = msgId ?: CryptoPrimitives.randomBytes(16).hex()
        writeAttachment(id, content)
        try {
            storage.enqueueMessage(
                msgId = id, peerId = peerId, direction = "outgoing", ciphertextBlob = ByteArray(0),
                bucketSize = "ATTACHMENT_FRAGMENT", body = name, msgType = "attachment",
                pie = pie.ifBlank { null }, initialState = "acked",
            )
        } catch (e: Throwable) {
            // Sin fila no hay burbuja que lo abra: la copia no se queda huérfana.
            runCatching { Fichero(attachmentsDir, id).let { if (it.exists()) SecureDelete.wipe(it) } }
            throw e
        }
        pintarYa(peerId)
        refresh()
    }

    /**
     * El id que la interfaz eligió al pintar la burbuja provisional de un
     * adjunto (2.24.0, la construcción del fallo 114 para todo lo que se
     * envía): se acepta si está bien formado y ningún mensaje ni fragmento lo
     * usa; si no, el motor elige otro, como siempre. Por el cable es
     * indistinguible: el `msg_id` siempre fueron 16 bytes aleatorios.
     */
    private fun idDeFuera(msgId: String?): String? =
        msgId?.takeIf { esIdDeMensaje(it) && storage.idDeMensajeLibre(it) }

    /**
     * Lo comun de sendText y del envio programado: cifrar y encolar. Devuelve
     * el id de la fila. [esPanico] solo lo pone [avisarPanico] (§3.7).
     */
    private fun encolarTexto(peerId: String, text: String, replyTo: String?, esPanico: Boolean = false, msgId: String? = null): String? {
        val ttl = storage.getEphemeralTtl(peerId)
        return bloqueado(sessionLock) {
            if (peerId in enCuarentena) {
                // Restaurado de una copia (§2.1): no se cifra con la sesion
                // vieja. La fila espera 'sin_sesion', como una copia de grupo
                // sin sesion, y se cifra en cuanto la sesion se rehaga.
                val id = msgId ?: Packet.newMessage(ByteArray(0)).msgId.hex()
                storage.enqueueMessage(
                    msgId = id, peerId = peerId, direction = "outgoing", ciphertextBlob = ByteArray(0),
                    bucketSize = "TEXT", body = text, msgType = "text", ephemeralTtl = ttl, replyTo = replyTo,
                    initialState = "sin_sesion", panico = esPanico,
                )
                return@bloqueado id
            }
            val ratchet = session(peerId) ?: throw SinSesion(peerId)
            val packet = Packet.newMessage(
                codificarTexto(text, replyTo, anunciaReels = anunciaReels, anunciaGrande = anunciaGrande, anunciaVoz = anunciaVoz, esPanico = esPanico, anunciaMonero = anunciaMonero, anunciaLlamadas = anunciaLlamadasA(peerId), anunciaPerfil2 = anunciaPerfil2),
            ).let { p -> if (msgId != null) p.copy(msgId = msgId.aBytes(16)) else p }
            val id = packet.msgId.hex()
            enqueueOutgoing(
                peerId, ratchet, packet, id, text, "text", ttl, replyTo, panico = esPanico,
            )
            id
        }
    }

    /**
     * Nota de voz Codec2 por la malla (docs/diseno-codec2-voip.md §2). Las
     * [tramas] ya vienen codificadas por el módulo nativo de la plataforma
     * (como Opus se codifica con MediaCodec/Concentus/AVFoundation); aquí solo
     * se arma el sobre `PCV2`, se cifra con el bucket [Buckets.EXACTO] (sin
     * relleno) y se encola como **«voz»**, que [enviarFila] manda SOLO por la
     * malla. Nunca por Tor: su tamaño exacto sería una fuga de P2.
     *
     * Devuelve el id del mensaje. El emisor ve su propia nota: se guarda el
     * `.c2` (el cuerpo PCV2, autodescriptivo) como adjunto local.
     */
    fun enviarVozMalla(peerId: String, modo: Int, duracionMs: Int, tramas: ByteArray): String {
        require(duracionMs in 0..VozMalla.MAX_MS) { "nota de voz de más de ${VozMalla.MAX_MS / 1000} s" }
        if (storage.isBloqueado(peerId)) throw Bloqueado(peerId)
        // Solo a quien ha enseñado que la entiende: a un cliente anterior a la
        // 2.20 no le llega nunca (no sabría descodificar Codec2). La interfaz
        // no debería ni ofrecerla en ese caso; esto es la red de seguridad.
        if (!soportaVoz(peerId)) throw SinSoporteVoz(peerId)
        val cuerpo = VozMalla.encode(modo, duracionMs, tramas)
        val ttl = storage.getEphemeralTtl(peerId)
        val id = bloqueado(sessionLock) {
            val ratchet = session(peerId) ?: throw SinSesion(peerId)
            val packet = Packet.voz(cuerpo)
            val sid = packet.msgId.hex()
            val nombre = VozMalla.nombre(sid.take(12))
            // Copia local para que el emisor vea su nota, como una Opus: el
            // fichero es el adjunto `.c2` (nombre + cuerpo PCV2).
            writeAttachment(sid, AttachmentPayload.encode(nombre, cuerpo))
            enqueueOutgoing(peerId, ratchet, packet, sid, nombre, "voz", ttl)
            sid
        }
        pintarYa(peerId)
        refresh()
        processRetryTick(peerId)
        return id
    }

    private fun programarTexto(peerId: String, text: String, replyTo: String?, enviarEn: Double, msgId: String? = null) {
        val id = msgId ?: CryptoPrimitives.randomBytes(16).hex()
        storage.enqueueMessage(
            msgId = id, peerId = peerId, direction = "outgoing", ciphertextBlob = ByteArray(0),
            bucketSize = "TEXT", body = text, msgType = "text", ephemeralTtl = storage.getEphemeralTtl(peerId),
            replyTo = replyTo, initialState = "programado",
        )
        storage.setProgramado(id, enviarEn)
    }

    /** «Enviar ahora» sobre un texto programado. */
    fun enviarProgramadoAhora(id: String) {
        storage.setProgramado(id, ahoraMs() / 1000.0 - 1)
        enviarProgramados()
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** «Cancelar envio» sobre un texto programado: no ha salido, se borra. */
    fun cancelarProgramado(id: String) {
        storage.deleteMessage(id)
        refresh()
    }

    /** Lo programado que ya toca pasa a la cola cifrada; sin sesion, espera. */
    private fun enviarProgramados() {
        for (m in storage.programadosVencidos(ahoraMs() / 1000.0)) {
            // 2.24.0 (C-4, §10.2): la fila `claves` nace programada con su hora
            // y entra en la cola al vencer; se cifra aqui, con la sesion de ahora.
            if (m.msgType == TIPO_CLAVES) {
                runCatching { activarClavesProgramadas(m) }.onFailure { Log.w(TAG, "Paquete de claves a ${m.peerId.take(8)} no activado", it) }
                continue
            }
            try {
                encolarTexto(m.peerId, m.body, m.replyTo)
                storage.deleteMessage(m.id)
            } catch (e: SinSesion) {
                // Se queda programado hasta que haya sesion.
            }
        }
    }

    // ---------------- Lote A (1.14.0): marcas locales ----------------

    fun setBloqueado(peerId: String, bloqueado: Boolean) {
        storage.setBloqueado(peerId, bloqueado)
        refresh()
    }

    fun setMensajeFijado(id: String, fijado: Boolean) {
        storage.setMensajeFijado(id, fijado)
        refresh()
    }

    fun setMensajePendiente(id: String, pendiente: Boolean) {
        storage.setMensajePendiente(id, pendiente)
        refresh()
    }

    /** [cuando] en epoch segundos; null lo quita. Avisa [onRecordatorio] al vencer. */
    fun setRecordatorio(id: String, cuando: Double?) {
        storage.setRecordatorio(id, cuando)
        refresh()
        onAgendaCambia?.invoke()
    }

    private fun dispararRecordatorios() = dispararAvisos(ahoraMs() / 1000.0)

    /**
     * Avisa de lo vencido a [ahora] (epoch s): los recordatorios del lote A y
     * las entradas de la agenda. El «ahora» entra por parametro para que las
     * pruebas recorran el calendario sin esperar; el tick pasa el reloj.
     */
    fun dispararAvisos(ahora: Double) {
        val zonaCambio = agenda.recalcularSiCambioLaZona(ahora)
        val avisos = ArrayList<es.secureaudit.privchat.agenda.AvisoVencido>()
        for (r in storage.recordatoriosVencidos(ahora)) {
            storage.setRecordatorio(r.id, null)
            avisos.add(es.secureaudit.privchat.agenda.AvisoVencido(r.id, r.chatId, r.texto, deAgenda = false, tocaba = ahora))
        }
        avisos.addAll(agenda.vencidos(ahora))
        if (avisos.isEmpty()) {
            if (zonaCambio) {
                refresh()
                onAgendaCambia?.invoke()
            }
            return
        }
        val juntos = onAvisos
        if (juntos != null) {
            juntos(avisos)
        } else {
            for (a in avisos) onRecordatorio?.invoke(a.chatId, a.texto)
        }
        refresh()
        onAgendaCambia?.invoke()
    }

    // ---------------- La agenda de Mis notas (docs/diseno-calendario-notas.md) ----------------

    /** Una nota nueva que nace con fecha: el texto, y lo que es de calendario. Devuelve su id. */
    fun guardarNotaConFecha(texto: String, datos: es.secureaudit.privchat.agenda.DatosEntrada): String? {
        if (texto.isBlank()) return null
        val id = guardarNota(texto.trim(), null)
        ponerFecha(id, datos)
        return id
    }

    /** Pone o cambia la fecha de una nota que ya existe. */
    fun ponerFecha(msgId: String, datos: es.secureaudit.privchat.agenda.DatosEntrada) {
        agenda.poner(msgId, datos, ahoraMs() / 1000.0)
        agendaCambio()
    }

    /** Le quita la fecha; la nota se queda. */
    fun quitarFecha(msgId: String) {
        agenda.quitar(msgId)
        agendaCambio()
    }

    fun marcarHecha(msgId: String, hecha: Boolean, ocurrencia: es.secureaudit.privchat.agenda.Fecha? = null) {
        agenda.marcarHecha(msgId, hecha, ocurrencia, ahoraMs() / 1000.0)
        agendaCambio()
    }

    fun saltarOcurrencia(msgId: String, ocurrencia: es.secureaudit.privchat.agenda.Fecha) {
        agenda.saltar(msgId, ocurrencia, ahoraMs() / 1000.0)
        agendaCambio()
    }

    fun posponerAviso(msgId: String, hasta: Double) {
        agenda.posponer(msgId, hasta, ahoraMs() / 1000.0)
        agendaCambio()
    }

    /** Marca o desmarca la casilla de la linea [linea] de una nota de texto (§4.4). Texto plano, solo local. */
    fun alternarCasilla(msgId: String, linea: Int) {
        val m = storage.storedMessage(msgId) ?: return
        if (m.peerId != peerId || m.msgType != "text") return
        val nuevo = es.secureaudit.privchat.agenda.Casillas.alternar(m.body, linea)
        if (nuevo == m.body) return
        storage.setCuerpoDeNota(msgId, nuevo)
        refresh()
    }

    /**
     * Los nombres que el usuario ha puesto a sus etiquetas de la agenda (§8.4);
     * cadena vacia en la que sigue con el nombre por defecto, que pone la
     * pantalla en su idioma. Van en la base: «salud» tambien es privado.
     */
    fun etiquetasAgenda(): List<String> =
        (1..es.secureaudit.privchat.agenda.Entrada.ETIQUETAS).map { storage.getSetting("agenda_etiqueta_$it").orEmpty() }

    fun setEtiquetaAgenda(etiqueta: Int, nombre: String) {
        if (etiqueta !in 1..es.secureaudit.privchat.agenda.Entrada.ETIQUETAS) return
        storage.setSetting("agenda_etiqueta_$etiqueta", nombre.trim().take(24))
        refresh()
    }

    /**
     * Lo que tiene hora y no es una entrada de Mis notas: los recordatorios
     * sobre mensajes de otros chats y los envios programados. La agenda los
     * enseña mezclados con lo suyo (§4.3, §11.2).
     */
    fun sueltosDeAgenda(): List<es.secureaudit.privchat.agenda.VistaAgenda.Suelto> {
        val sueltos = ArrayList<es.secureaudit.privchat.agenda.VistaAgenda.Suelto>()
        for ((chatId, mensajes) in state.value.conversations) {
            for (m in mensajes) {
                val recordatorio = m.recordatorio
                if (recordatorio != null && m.agenda == null) {
                    sueltos.add(
                        es.secureaudit.privchat.agenda.VistaAgenda.Suelto(
                            m.id, chatId, m.preview(), recordatorio, es.secureaudit.privchat.agenda.VistaAgenda.Clase.RECORDATORIO,
                        ),
                    )
                }
                val programado = m.programadoPara
                if (programado != null && m.state == MessageState.PROGRAMADO) {
                    sueltos.add(
                        es.secureaudit.privchat.agenda.VistaAgenda.Suelto(
                            m.id, chatId, m.preview(), programado, es.secureaudit.privchat.agenda.VistaAgenda.Clase.PROGRAMADO,
                        ),
                    )
                }
            }
        }
        return sueltos
    }

    /** Tras cambiar la zona o la hora del aparato, y al abrir el almacen. */
    fun recalcularAgenda() {
        agenda.limpiarHuerfanas()
        agenda.recalcular(ahoraMs() / 1000.0)
        agendaCambio()
    }

    private fun agendaCambio() {
        refresh()
        onAgendaCambia?.invoke()
    }

    /**
     * Reacciona a [msgId] con [emoji], o quita la mia si mando cadena vacia.
     *
     * Es un mensaje como cualquier otro: viaja por Tor, ocupa un bucket entero
     * y cuesta lo mismo. Lo unico distinto es el bit `FLAG_REACCION` del
     * payload, que le dice al otro extremo que no pinte una burbuja sino una
     * ficha bajo el mensaje señalado. Un cliente 1.9.0 o 1.10.0 no conoce ese
     * bit, lo ignora y enseña una respuesta citada con el emoji: exactamente
     * lo que significa (diseno-reacciones.md §3.1).
     *
     * Una reaccion por persona y mensaje: si ya habia una mia se sustituye, y
     * si es la misma se quita. Eso se resuelve aqui, no en la interfaz, para
     * que valga igual desde cualquier pantalla.
     */
    fun reaccionar(peerId: String, msgId: String, emoji: String) {
        if (storage.isBloqueado(peerId)) throw Bloqueado(peerId)
        val mias = storage.reaccionesDe(peerId).filter { it.objetivo == msgId && it.mia }
        val actual = mias.lastOrNull()?.emoji.orEmpty()
        // Tocar la que ya tienes la quita; cualquier otra la sustituye.
        val nueva = if (actual == emoji) "" else emoji
        if (actual.isEmpty() && nueva.isEmpty()) return
        // Mis notas: la reaccion es una marca local; misma fila que doblaria
        // reaccionesDe, sin cifrar ni salir.
        if (peerId == this.peerId) {
            storage.enqueueMessage(
                msgId = CryptoPrimitives.randomBytes(16).hex(), peerId = peerId, direction = "outgoing",
                ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = nueva, msgType = "reaccion",
                replyTo = msgId, initialState = "acked",
            )
            refresh()
            return
        }
        val ttl = storage.getEphemeralTtl(peerId)
        bloqueado(sessionLock) {
            val ratchet = session(peerId) ?: throw SinSesion(peerId)
            val packet = Packet.newMessage(codificarTexto(nueva, msgId, esReaccion = true, anunciaReels = anunciaReels, anunciaGrande = anunciaGrande, anunciaVoz = anunciaVoz, anunciaMonero = anunciaMonero, anunciaLlamadas = anunciaLlamadasA(peerId), anunciaPerfil2 = anunciaPerfil2))
            enqueueOutgoing(
                peerId, ratchet, packet, packet.msgId.hex(), nueva, "reaccion", ttl, msgId,
            )
        }
        refresh()
        processRetryTick(peerId)
    }

    /**
     * Encola un adjunto. Si la carga (nombre + contenido) cabe en un solo
     * paquete, va en **el bucket minimo que la contenga** —1 KB, 16 KB, 256 KB
     * o 1 MB—; si no, se corta en fragmentos del bucket de 1 MB, cada uno como
     * una fila independiente de la cola: si solo falla la entrega del
     * fragmento 2 de 3, solo ese se reintenta (§7.5 del documento).
     *
     * Hasta la 1.10.x todo adjunto viajaba en fragmentos de 1 MB pesara lo
     * que pesara: una nota de voz de 60 KB costaba 1 048 753 bytes en el
     * cable, el cuanto que solo emite el 1 % del relleno. Desde la 1.11.0 el
     * bucket es el minimo, por decision del usuario del 05-09-2026
     * (docs/diseno-videollamadas.md §13, pregunta 3, ampliada de los clips a
     * todos los adjuntos): en el cable, fotos y notas se reparten entre los
     * cuatro cuantos que el relleno ya emite con sus pesos, en vez de
     * concentrarse en el mas raro. El receptor reensambla por indice y total
     * y recupera el bucket de la cabecera cifrada del ratchet, asi que un
     * cliente 1.x lo acepta tal cual (verificado con un 1.10.0 sin tocar).
     */
    /**
     * @param unaVez foto de un solo uso (1.16.0, docs/diseno-foto-un-solo-uso.md):
     *   cola v2 del adjunto, sin copia local, y solo a quien ha enseñado que
     *   sabe abrirla; si no, [SinSoporteUnaVez] (la interfaz no lo ofrece).
     */
    fun sendAttachment(
        peerId: String,
        name: String,
        content: ByteArray,
        pie: String = "",
        unaVez: Boolean = false,
        /** El id de la burbuja provisional (2.24.0); ver [idDeFuera]. */
        msgId: String? = null,
    ) {
        val id = idDeFuera(msgId)
        if (peerId == this.peerId) {
            guardarNotaAdjunto(name, content, pie.trim(), id)
            return
        }
        if (storage.isBloqueado(peerId)) throw Bloqueado(peerId)
        if (unaVez && storage.listContacts().none { it.peerId == peerId && it.soportaUnaVez }) throw SinSoporteUnaVez(peerId)
        // El pie (1.12.1) va dentro del mismo objeto cifrado, como cola del
        // contenido: AttachmentPayload explica por que asi y solo en JPEG.
        val payload = AttachmentPayload.encode(name, content, pie.trim(), unaVez)
        val idBytes = id?.aBytes(16)
        val fragments = if (payload.size <= capacidadBucket("ATTACHMENT_FRAGMENT")) {
            listOf(singleFragmentAttachment(payload, idBytes))
        } else {
            fragmentAttachment(payload, idBytes)
        }
        encolarAdjunto(peerId, name, content, fragments, pie.trim(), unaVez)
    }

    /**
     * Un archivo grande en flujo (1.18.0, docs/diseno-archivos-grandes-y-presentacion.md
     * §1.1): se lee a trozos, se escribe la copia local cifrada por trozos y
     * cada fragmento de 1 MB se cifra y encola en cuanto se llena. Memoria
     * O(1 MB). El [tamano] tiene que ser exacto: de el sale el numero de
     * fragmentos que va en cada cabecera; si el fichero mide otra cosa se
     * aborta y se limpia. Devuelve el id del adjunto.
     */
    fun sendAttachmentStream(
        peerId: String,
        name: String,
        tamano: Long,
        origen: String,
        pie: String = "",
        /** El id de la burbuja provisional (2.24.0); ver [idDeFuera]. */
        msgId: String? = null,
    ): String {
        require(tamano >= 0) { "tamaño negativo" }
        val pieLimpio = pie.trim()
        val idElegido = idDeFuera(msgId)
        if (peerId == this.peerId) {
            return guardarNotaAdjuntoStream(name, tamano, { abrirOrigen(origen, 0) ?: throw OrigenPerdido(origen) }, pieLimpio, idElegido)
        }
        if (storage.isBloqueado(peerId)) throw Bloqueado(peerId)
        val cabecera = AttachmentPayload.cabecera(name)
        val cola = AttachmentPayload.cola(pieLimpio, unaVez = false)
        val trozo = capacidadBucket("ATTACHMENT_FRAGMENT")
        val bytesTotales = cabecera.size + tamano + cola.size
        val nFragmentos = maxOf(1L, (bytesTotales + trozo - 1) / trozo)
        // El techo de verdad: el contador de fragmentos del cable son dos
        // bytes. Subirlo seria cambiar el cable (§9 del diseño).
        if (nFragmentos > MAX_FRAGMENTOS) throw DemasiadoGrande(tamano, techoBytes())
        // Por encima del tope viejo hace falta que el otro sepa recibirlo: su
        // version anterior guardaria cada fragmento en su base y se caeria al
        // reensamblar, despues de horas subiendo (§5 del diseño).
        if (tamano > COPIA_LOCAL_MAX && !soportaArchivosGb(peerId)) throw SinSoporteGb(peerId, COPIA_LOCAL_MAX)
        bloqueado(sessionLock) { session(peerId) ?: throw SinSesion(peerId) }

        val msgIdHex = idElegido ?: CryptoPrimitives.randomBytes(16).hex()
        val ttl = storage.getEphemeralTtl(peerId)
        // Hasta el tope viejo se guarda copia local, como siempre. Por encima
        // no: una segunda copia de 10 GB no cabe en un telefono, y la burbuja
        // abre el documento original (§0 del diseño).
        val copiaLocal = tamano <= COPIA_LOCAL_MAX
        val fichero = Fichero(attachmentsDir, msgIdHex)
        if (copiaLocal) {
            attachmentsDir.mkdirs()
            try {
                var leidos = 0L
                puertaFicheros.escribiendo {
                    ContentVault.escribir(contentKey, fichero, tamano).use { copia ->
                        (abrirOrigen(origen, 0) ?: throw OrigenPerdido(origen)).use { entrada ->
                            val buf = ByteArray(64 * 1024)
                            while (true) {
                                val n = entrada.read(buf)
                                if (n < 0) break
                                if (leidos + n > tamano) throw IllegalStateException("El fichero es mas largo de lo anunciado ($tamano B)")
                                copia.write(buf, 0, n)
                                leidos += n
                            }
                        }
                    }
                }
                if (leidos != tamano) throw IllegalStateException("El fichero mide $leidos B y se anunciaron $tamano")
            } catch (e: Exception) {
                if (fichero.exists()) SecureDelete.wipe(fichero)
                throw e
            }
        }
        // La fila se inserta AHORA, no al final: con la ventana los fragmentos
        // se cifran poco a poco y la burbuja tiene que existir desde el
        // principio para pintar el avance (§2.3 del diseño).
        // La fila y la transferencia, las dos o ninguna (2.24.0, §7.7): una
        // fila sin transferencia es una burbuja que nunca avanza, y una
        // transferencia sin fila manda fragmentos que el emisor no ve.
        try {
            storage.enTransaccion {
                storage.enqueueMessage(
                    msgId = msgIdHex,
                    peerId = peerId,
                    direction = "outgoing",
                    ciphertextBlob = ByteArray(0),
                    bucketSize = "ATTACHMENT_FRAGMENT",
                    body = name,
                    msgType = "attachment",
                    totalFragments = nFragmentos.toInt(),
                    ephemeralTtl = ttl,
                    pie = pieLimpio.ifBlank { null },
                    cabeceraBytes = cabecera.size,
                    colaBytes = cola.size,
                )
                storage.crearTransferencia(
                    id = msgIdHex, peerId = peerId, direccion = "outgoing",
                    origen = if (copiaLocal) "$PREFIJO_VAULT$msgIdHex" else origen,
                    nombre = name, pie = pieLimpio.ifBlank { null }, ttl = ttl,
                    totalBytes = tamano, totalFrag = nFragmentos.toInt(), trozo = trozo,
                    cabeceraBytes = cabecera.size, colaBytes = cola.size, copiaLocal = copiaLocal,
                )
            }
        } catch (e: Throwable) {
            if (copiaLocal && fichero.exists()) runCatching { SecureDelete.wipe(fichero) }
            throw e
        }
        pintarYa(peerId)
        refresh()
        processRetryTick(peerId)
        return msgIdHex
    }

    /** true si ese contacto ha enseñado que sabe recibir varios GB (FLAG_GB). */
    fun soportaArchivosGb(peerId: String): Boolean =
        storage.listContacts().firstOrNull { it.peerId == peerId }?.soportaGb == true

    /** El techo del protocolo en bytes: 65 535 fragmentos del bucket de 1 MB. */
    fun techoBytes(): Long = MAX_FRAGMENTOS.toLong() * capacidadBucket("ATTACHMENT_FRAGMENT")

    /** El documento original ya no esta donde estaba (lo movieron o lo borraron). */
    class OrigenPerdido(val origen: String) : IllegalStateException("El documento ya no esta")

    /** Mis notas: el archivo grande, en flujo, a la copia local y ya. */
    private fun guardarNotaAdjuntoStream(name: String, tamano: Long, abrir: () -> FuenteBytes, pie: String, msgId: String? = null): String {
        val id = msgId ?: CryptoPrimitives.randomBytes(16).hex()
        attachmentsDir.mkdirs()
        puertaFicheros.escribiendo {
            ContentVault.escribir(contentKey, Fichero(attachmentsDir, id), tamano).use { salida ->
                abrir().use { it.copiarA(salida) }
            }
        }
        storage.enqueueMessage(
            msgId = id, peerId = peerId, direction = "outgoing", ciphertextBlob = ByteArray(0),
            bucketSize = "ATTACHMENT_FRAGMENT", body = name, msgType = "attachment",
            pie = pie.ifBlank { null }, initialState = "acked",
        )
        pintarYa(peerId)
        refresh()
        return id
    }

    /**
     * Reenvia un adjunto propio o ajeno a otro chat leyendo el fichero en
     * flujo: por el cable viaja como uno nuevo, sin decir de donde salio.
     */
    fun reenviarAdjunto(idOrigen: String, destino: String) {
        val m = storage.storedMessage(idOrigen) ?: return
        if (m.msgType != "attachment" || m.unaVez != 0) return
        val fichero = Fichero(attachmentsDir, idOrigen)
        if (!fichero.exists()) return
        sendAttachmentStream(
            destino, m.body,
            ContentVault.plaintextSize(fichero, m.cabeceraBytes, m.colaBytes),
            "$PREFIJO_VAULT$idOrigen", m.pie ?: "",
        )
    }

    /** Copia el adjunto en claro a [salida], trozo a trozo: para abrir fuera o guardar sin tenerlo entero en memoria. */
    fun copiarAdjuntoA(id: String, salida: SumideroBytes) {
        (abrirContenido(id) ?: throw OrigenPerdido(id)).use { it.copiarA(salida) }
    }

    /**
     * El contenido en claro de un adjunto: la copia local si la hay y, si no
     * (un archivo grande que se envio sin copiar), el documento original.
     * null si ya no esta en el telefono.
     */
    private fun abrirContenido(id: String): FuenteBytes? {
        val fichero = Fichero(attachmentsDir, id)
        if (fichero.exists()) {
            val m = storage.storedMessage(id)
            exigirRecibido(id, m)
            return ContentVault.leer(contentKey, fichero, m?.cabeceraBytes ?: 0, m?.colaBytes ?: 0)
        }
        val origen = storage.transferencia(id)?.origen ?: return null
        return abrirOrigen(origen, 0)
    }

    /** Abre un origen de transferencia: la boveda propia o un documento del sistema. */
    private fun abrirOrigen(origen: String, desde: Long): FuenteBytes? {
        if (origen.startsWith(PREFIJO_VAULT)) {
            val id = origen.removePrefix(PREFIJO_VAULT)
            val fichero = Fichero(attachmentsDir, id)
            if (!fichero.exists()) return null
            val m = storage.storedMessage(id)
            val entrada = ContentVault.leer(contentKey, fichero, m?.cabeceraBytes ?: 0, m?.colaBytes ?: 0)
            return entrada.also { saltar(it, desde) }
        }
        return abridorDocumento?.abrir(origen, desde)
    }

    private fun saltar(entrada: FuenteBytes, bytes: Long) {
        var quedan = bytes
        val basura = ByteArray(64 * 1024)
        while (quedan > 0) {
            val n = entrada.read(basura, 0, minOf(quedan, basura.size.toLong()).toInt())
            if (n < 0) throw FinDeDatos("El documento se acabo antes de lo esperado")
            quedan -= n
        }
    }

    /**
     * Lo comun a los dos caminos: cada fragmento a la cola, la copia local y la fila padre.
     *
     * **Todo o nada** (2.24.0, docs/diagnostico-fluidez-calculadora.md §7.7):
     * hasta ahora un fallo a mitad (disco lleno al escribir la copia, el
     * proceso que muere) dejaba fragmentos reales en la cola sin fila padre,
     * que `processRetryTick` enviaba sin que el emisor viera nada, y un
     * «Reintentar» con el mismo id habría chocado con ellos. Ahora:
     * 1. la copia local va PRIMERO, fuera de la transacción: si falla, no hay
     *    nada en la cola;
     * 2. los fragmentos (ratchet avanzado y persistido, filas) y la fila padre
     *    van en UNA transacción del almacén, que nadie más lee mientras dura;
     * 3. si la transacción se deshace, el ratchet en memoria —que avanzó con
     *    fragmentos que la base ya no tiene— se olvida y se vuelve a cargar
     *    de la base. Lo que se cifró con esos pasos no salió de aquí: no hay
     *    reutilización de claves que alguien pueda ver.
     */
    private fun encolarAdjunto(peerId: String, name: String, content: ByteArray, fragments: List<Packet>, pie: String = "", unaVez: Boolean = false) {
        val ttl = storage.getEphemeralTtl(peerId)
        val msgIdHex = fragments.first().msgId.hex()
        // Copia local para poder abrir lo que uno mismo ha enviado. La de
        // un solo uso no se guarda: lo que no esta no se filtra, y los
        // fragmentos cifrados de la cola bastan para reintentar.
        if (!unaVez) writeAttachment(msgIdHex, content)
        try {
            bloqueado(sessionLock) {
                val ratchet = session(peerId) ?: throw SinSesion(peerId)
                try {
                    storage.enTransaccion {
                        for (fragment in fragments) {
                            enqueueOutgoing(
                                peerId = peerId,
                                ratchet = ratchet,
                                packet = fragment,
                                storageId = "$msgIdHex-${fragment.fragmentIndex}",
                                body = null,
                                msgType = "fragment",
                                ttl = ttl,
                            )
                        }
                        storage.enqueueMessage(
                            msgId = msgIdHex,
                            peerId = peerId,
                            direction = "outgoing",
                            ciphertextBlob = ByteArray(0),
                            bucketSize = fragments.first().bucket,
                            body = name,
                            msgType = "attachment",
                            totalFragments = fragments.size,
                            ephemeralTtl = ttl,
                            pie = pie.ifBlank { null },
                            unaVez = if (unaVez) 1 else 0,
                        )
                        pruebaCorteEncolarAdjunto?.invoke()
                    }
                } catch (e: Throwable) {
                    sessions.remove(peerId)
                    runCatching { publicarClavesSobre(peerId, session(peerId)) }
                    throw e
                }
            }
        } catch (e: Throwable) {
            if (!unaVez) runCatching { Fichero(attachmentsDir, msgIdHex).let { if (it.exists()) SecureDelete.wipe(it) } }
            throw e
        }
        // Igual que en sendText: pintar antes de bloquear en el transporte. Un
        // adjunto tarda mas todavia, porque son varios fragmentos en cola.
        pintarYa(peerId)
        refresh()
        processRetryTick(peerId)
    }

    /** Cifra el paquete, avanza y persiste el ratchet, y lo deja en la cola. */
    private fun enqueueOutgoing(
        peerId: String,
        ratchet: RatchetState,
        packet: Packet,
        storageId: String,
        body: String?,
        msgType: String,
        ttl: Int?,
        replyTo: String? = null,
        panico: Boolean = false,
    ) {
        val sessionBytes = cifrar(ratchet, packet, peerId)
        val envelope = sellar(peerId, ratchet, sessionBytes, conHandshake = true)

        // Persistir el ratchet ANTES de encolar: si el proceso muere aquí, el
        // estado guardado ya refleja la clave consumida y no se reutiliza.
        guardarRatchet(peerId, ratchet)
        storage.enqueueMessage(
            msgId = storageId,
            peerId = peerId,
            direction = "outgoing",
            ciphertextBlob = envelope,
            bucketSize = packet.bucket,
            body = body,
            msgType = msgType,
            fragmentIndex = if (msgType == "fragment") packet.fragmentIndex else null,
            totalFragments = if (msgType == "fragment") packet.totalFragments else null,
            ephemeralTtl = ttl,
            replyTo = replyTo,
            panico = panico,
        )
    }

    /** Clave publica X25519 del destinatario, la que sella su cabecera. */
    private fun recipientKey(peerId: String): ByteArray =
        storage.identityX25519(peerId)
            ?: error("No se conoce la clave X25519 de $peerId")

    // ---------------- Paquetes y «En persona» (docs/diseno-sin-internet.md §6, §11) ----------------

    class PaqueteCreado(val id: String, val fichero: ByteArray, val nSobres: Int)
    class PaqueteImportado(val peerId: String, val nSobres: Int, val abiertos: Int)

    /**
     * El secreto del par v1 con un contacto (§6.1): de la X25519 de identidad
     * de los dos. No se guarda; se deriva cada vez. Null si el contacto aun
     * no tiene identidad conocida (pendiente de un QR compacto).
     */
    private fun claveCercaV1(peerId: String): ByteArray? {
        val suya = storage.identityX25519(peerId) ?: return null
        return Cerca.claveDelPar(identity.x25519.jcaPrivate, suya, this.peerId, peerId)
    }

    /**
     * Las claves del par con un contacto (§6.5): la renovada desde el
     * ratchet si ya la tenemos los dos, y la v1 mientras el otro no la
     * tenga. Null si el contacto aun no tiene identidad conocida.
     */
    fun clavesCercaCon(peerId: String): Cerca.ClavesDelPar? {
        val v1 = claveCercaV1(peerId) ?: return null
        return clavesPar.claves(peerId, v1)
    }

    /** Solo las claves del par renovadas con [peerId], para el Buzón (docs/diseno-buzon.md §3); null si aún no hay. */
    fun clavesCercaRenovadasCon(peerId: String): Cerca.ClavesDelPar? = clavesPar.clavesRenovadas(peerId)

    /**
     * Las claves del par para la malla LoRa (implementacion.md §4.111, fallo
     * 107): se sella con la renovada si la hay —la que se usa en «En
     * persona»—, y se **reconoce con todas** las del par, la de identidad
     * incluida, como al abrir un paquete. Antes se reconocía solo con las
     * renovadas «en uso»: si un lado se quedaba atrás en el cambio de semilla
     * (lo del otro no le llegaba), dejaba de reconocer sus trozos aunque le
     * llegaran, y como no le llegaba nada, no se ponía nunca al día. Reconocer
     * con más claves no enseña nada a nadie: solo sirve para saber de quién es
     * un trozo. Null si no hay sesión con [peerId] (no se sabe su identidad).
     */
    fun clavesMallaCon(peerId: String): Cerca.ClavesDelPar? {
        val v1 = claveCercaV1(peerId) ?: return null
        val actuales = clavesPar.claves(peerId, v1)
        return Cerca.ClavesDelPar(actuales.anuncio, clavesPar.clavesDePaquete(peerId, v1))
    }

    /** Con la que se anuncia ahora a [peerId]: la v2 si ya la hay, si no la v1. */
    fun claveCercaCon(peerId: String): ByteArray? = clavesCercaCon(peerId)?.anuncio

    /**
     * La clave de la cabecera del paquete para [peerId] (§11.2, §11.4). Con
     * un contacto que aun no ha contestado nunca (el handshake sigue
     * pendiente) el otro **no conoce mi identidad** y no podria derivar la
     * clave del par: se usa entonces la de su invitacion, que los dos
     * tienen —el, porque es suya; yo, porque la tecleé—. En cuanto conteste,
     * la del par.
     */
    private fun claveDePaqueteCon(peerId: String): ByteArray? {
        if (storage.getPendingHandshake(peerId) != null) {
            storage.peerInviteId(peerId)?.let { return Cerca.claveDePaquete(Cerca.claveDeInvitacion(it)) }
        }
        return claveCercaCon(peerId)?.let(Cerca::claveDePaquete)
    }

    /** Las claves con las que puede venir un paquete: la de cada contacto y la de cada invitacion mia viva. */
    private fun clavesDePaqueteQueAbro(): List<Pair<String?, ByteArray>> {
        val claves = mutableListOf<Pair<String?, ByteArray>>()
        for (c in storage.listContacts()) {
            val v1 = claveCercaV1(c.peerId) ?: continue
            for (k in clavesPar.clavesDePaquete(c.peerId, v1)) claves.add(c.peerId to Cerca.claveDePaquete(k))
        }
        for (inv in storage.listInvitations()) {
            if (inv.revoked) continue
            claves.add(null to Cerca.claveDePaquete(Cerca.claveDeInvitacion(inv.inviteId)))
        }
        return claves
    }

    /**
     * Crea el paquete con todo lo pendiente para [peerId] y lo congela para
     * Tor. Null si no hay nada que llevar o no se conoce al contacto.
     */
    fun crearPaquete(peerId: String): PaqueteCreado? {
        val clave = claveDePaqueteCon(peerId) ?: return null
        val sobres = storage.sobresParaPaquete(peerId)
        // Los ACK de lo que me llego por paquete y no pude confirmar: van
        // delante, para que el otro vea sus mensajes confirmados aunque el
        // resto del paquete tarde en abrirse.
        val acks = storage.sacarAcksPendientes(peerId)
        if (sobres.isEmpty() && acks.isEmpty()) return null
        val epoca = bloqueado(sessionLock) { session(peerId)?.epocaRecv ?: 0 }
        val fichero = Paquete.crear(clave, acks + sobres.map { it.blob }, epoca)
        val id = CryptoPrimitives.randomBytes(16).hex()
        storage.crearPaquete(id, peerId, epoca, fichero.size.toLong(), sobres.map { it.id })
        Log.i(TAG, "Paquete ${id.take(8)} para ${peerId.take(8)}: ${sobres.size} sobres y ${acks.size} ACK, ${fichero.size} B, epoca $epoca")
        refresh()
        return PaqueteCreado(id, fichero, sobres.size + acks.size)
    }

    /**
     * Importa un paquete: prueba la cabecera con la clave de cada contacto
     * (una comprobacion de 67 bytes por contacto) y entra cada sobre por el
     * mismo camino que si hubiera llegado por Tor. Null si no es un paquete
     * de ningun contacto.
     */
    fun importarPaquete(fichero: ByteArray): PaqueteImportado? {
        for ((peer, clave) in clavesDePaqueteQueAbro()) {
            val cabecera = Paquete.leerCabecera(clave, fichero) ?: continue
            val abierto = Paquete.abrir(cabecera, fichero)
            var abiertos = 0
            var remitente: String? = peer
            for (sobre in abierto.sobres) {
                if (procesarSobre(sobre, dePaquete = true)) {
                    abiertos++
                    // Un paquete de primer contacto (clave de invitacion): quien
                    // escribe se sabe al abrir el primer sobre que traiga handshake.
                    if (remitente == null) remitente = storage.ultimoRemitenteAbierto
                }
            }
            Log.i(TAG, "Paquete de ${remitente?.take(8) ?: "alguien nuevo"} importado: $abiertos de ${abierto.sobres.size} sobres abiertos")
            refresh()
            return PaqueteImportado(remitente ?: "", abierto.sobres.size, abiertos)
        }
        return null
    }

    fun paquetesDe(peerId: String): List<SecureStorage.PaqueteGuardado> = storage.paquetesDe(peerId)

    /** Un contacto recien escaneado de un QR compacto y aun sin claves: su `invite_id` y su direccion, para buscarlo cerca (§6.4). */
    fun invitacionPendienteDe(peerId: String): Pair<String, String>? {
        val c = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return null
        val inviteId = c.pendienteInviteId ?: return null
        val direccion = c.address ?: return null
        return inviteId to direccion
    }

    /** Lo que iria en un paquete ahora: cuantos sobres (ACK incluidos) y cuantos bytes. Null si no hay nada. */
    fun resumenPaquete(peerId: String): Pair<Int, Long>? {
        if (claveDePaqueteCon(peerId) == null) return null
        val sobres = storage.sobresParaPaquete(peerId)
        val acks = storage.acksPendientes(peerId)
        if (sobres.isEmpty() && acks == 0) return null
        return (sobres.size + acks) to sobres.sumOf { 4L + it.blob.size }
    }

    /** «Este paquete no llego»: lo suyo se recifra con la sesion de ahora y vuelve a la cola de Tor. */
    fun anularPaquete(paqueteId: String) {
        val p = storage.paquete(paqueteId) ?: return
        if (p.estado != "activo") return
        caducarPaquete(p, "anulado")
        retryNow(p.peerId)
    }

    private fun vigilarPaquetes(peerId: String?) {
        for (p in storage.paquetesActivos()) {
            if (peerId != null && p.peerId != peerId) continue
            if (storage.filasEnPaquete(p.id).isEmpty()) {
                // Todo lo suyo tiene ACK (llego el paquete, o llego por otro camino).
                storage.setEstadoPaquete(p.id, "entregado")
                refresh()
                continue
            }
            val epoca = bloqueado(sessionLock) { session(p.peerId)?.epocaRecv } ?: continue
            if (epoca - p.epoca >= EPOCAS_PAQUETE) {
                Log.i(TAG, "Paquete ${p.id.take(8)}: la conversacion avanzo ${epoca - p.epoca} epocas; se recifra y va por Tor")
                caducarPaquete(p, "caducado")
            }
        }
    }

    /**
     * Lo congelado de un paquete vuelve a la cola: recifrado con el ratchet
     * de ahora, porque el receptor ya no tendra las claves omitidas de
     * entonces (el mecanismo del fallo 79). Sin sesion no hay con que
     * recifrar y los sobres salen tal cual.
     */
    private fun caducarPaquete(p: SecureStorage.PaqueteGuardado, estado: String) {
        bloqueado(sessionLock) {
            val ratchet = session(p.peerId)
            val filas = storage.salientesEnCola(p.peerId).filter { it.paqueteId == p.id && it.state == "en_paquete" }
            if (ratchet == null) {
                storage.descongelarPaquete(p.id)
            } else {
                val fragmentosPorAdjunto = HashMap<String, List<Packet>?>()
                for (m in filas) {
                    val packet = runCatching { paqueteParaRecifrar(p.peerId, m, fragmentosPorAdjunto) }
                        .onFailure { Log.w(TAG, "No se puede reconstruir ${m.id.take(8)} (${m.msgType}) del paquete", it) }
                        .getOrNull()
                    if (packet != null) {
                        val sessionBytes = cifrar(ratchet, packet, p.peerId)
                        val envelope = sellar(p.peerId, ratchet, sessionBytes, conHandshake = true)
                        guardarRatchet(p.peerId, ratchet)
                        storage.reemplazarSobre(m.id, envelope)
                    } else {
                        darPorPerdido(m)
                    }
                }
            }
        }
        storage.descongelarPadresDePaquete(p.id)
        storage.setEstadoPaquete(p.id, estado)
        refresh()
    }

    // ---------------- Cola de reintentos ----------------

    /**
     * Reenvía los mensajes vencidos. Retransmite exactamente los bytes ya
     * cifrados, así que no toca el ratchet y no necesita el lock.
     */
    fun processRetryTick(peerId: String? = null) {
        // En el tick general (servicio cada 15 min, "reintentar todo") se
        // repasan tambien las presentaciones de grupo pendientes: las que
        // esperaban a que el onion propio estuviera publicado, o a que un
        // miembro nuevo apareciera en la lista.
        if (peerId == null) {
            runCatching {
                for (g in storage.listGroups()) {
                    if (g.estado == "activo" && !g.caducado) revisarPresentaciones(g.groupId)
                }
            }.onFailure { Log.w(TAG, "Mantenimiento de grupos fallido", it) }
        }
        // Lote A (1.14.0): lo programado que ya toca sale a la cola y los
        // recordatorios vencidos avisan. Local; nada de esto viaja.
        runCatching { enviarProgramados() }.onFailure { Log.w(TAG, "Programados fallidos", it) }
        runCatching { dispararRecordatorios() }.onFailure { Log.w(TAG, "Recordatorios fallidos", it) }
        // Archivos grandes (1.20.0): cifrar el siguiente tramo de la ventana y
        // limpiar lo que lleva un dia sin moverse. Va aqui a proposito: este
        // tick lo disparan el servicio en primer plano, el WorkManager cada
        // 15 min y cada envio, asi que una transferencia continua sola tras
        // un reinicio sin que nadie tenga que volver a tocarla.
        runCatching { avanzarTransferencias(peerId) }.onFailure { Log.w(TAG, "Transferencias fallidas", it) }
        // 1.21.0: el que llega tarde pide al admin la lista, los roles y los
        // permisos que le falten. Una vez por grupo y como mucho una al dia.
        if (peerId == null) runCatching { pedirEstadoGrupos() }.onFailure { Log.w(TAG, "Estado de grupos fallido", it) }
        // 2.0: los contactos escaneados de un QR compacto a los que aun no se
        // les han pedido las claves, o cuyo onion no respondio la ultima vez.
        if (peerId == null) {
            runCatching { prekeys.mantenimiento() }.onFailure { Log.w(TAG, "Mantenimiento de prekeys fallido", it) }
            // 2.24.0: tras una rotacion, el paquete C-4 a los contactos (§3.2);
            // y la revision de las curaciones en curso (§4.3).
            runCatching { anunciarClavesSiToca() }.onFailure { Log.w(TAG, "No se pudo anunciar el paquete de claves", it) }
            runCatching { revisarCuraciones() }.onFailure { Log.w(TAG, "Revision de curaciones fallida", it) }
            runCatching { mantenimientoCandidatas() }.onFailure { Log.w(TAG, "Mantenimiento de candidatas fallido", it) }
            runCatching { completarPendientes() }.onFailure { Log.w(TAG, "Peticion de invitacion fallida", it) }
            runCatching { completarReemparejos() }.onFailure { Log.w(TAG, "Peticion de invitacion nueva fallida", it) }
        }
        // Paquetes (docs/diseno-sin-internet.md §11.3): si la conversacion
        // avanzo varias epocas por otra via, lo que alguien lleva a mano ya
        // no se podra abrir; se recifra y sale por Tor.
        runCatching { vigilarPaquetes(peerId) }.onFailure { Log.w(TAG, "Vigilancia de paquetes fallida", it) }
        runCatching { reintentarApretones(peerId) }.onFailure { Log.w(TAG, "Reintento de apretones fallido", it) }
        runCatching { reintentarSondeos(peerId) }.onFailure { Log.w(TAG, "Reintento de sondeos fallido", it) }
        // O190: los ACK que no salieron tambien se reintentan a ciegas, con la espera de un mensaje y en su hilo.
        if (peerId == null) runCatching { reintentarAcks() }.onFailure { Log.w(TAG, "Reintento de ACK fallido", it) }
        storage.requeueExpiredUnconfirmed(peerId)
        var changed = false
        val ahora = ahoraMs() / 1000.0
        // Historias «solo con Wi-Fi» (2.9.0, docs/diseno-reels.md §3.4): si la
        // red de ahora es de pago, los clips esperan; todo lo demas sale.
        val clipsEsperan = reelsSoloWifi() && runCatching { redMedida() }.getOrDefault(false)
        // 2.15 (docs/diseno-grupos-200.md §4): las filas se reparten por peer
        // —una sola en vuelo hacia cada uno, para no abrir dos flujos al mismo
        // onion ni desordenar una sesion— y los peers se atienden en paralelo
        // por CARRILES_ENVIO hilos. Antes salian de una en una: con 199 copias
        // eran minutos, y un miembro apagado retenia tambien el 1:1 que
        // esperaba detras. El orden lo da la consulta: primero lo que no es
        // copia de grupo, despues las copias por antiguedad.
        val porPeer = LinkedHashMap<String, MutableList<SecureStorage.DueMessage>>()
        for (message in storage.dueForRetry(peerId)) {
            if (clipsEsperan && storage.esFragmentoDeReel(message.id)) continue
            // Se deja de sondear pasado el horizonte. No es abandonar el
            // mensaje: sigue en la cola y `retryNow` lo revive, tanto desde el
            // boton "Ahora" como solo, en cuanto ese peer nos escriba algo. Ver
            // RetryPolicy.GIVE_UP_SECONDS.
            //
            // 2.24.0 (docs/diseno-recuperacion-invisible.md §2.8, §10.3): el
            // horizonte se cuenta desde la ultima vez que una señal de vida
            // del contacto revivio el mensaje, o desde que una cura lo recifro,
            // no desde que se escribio: un texto a un contacto apagado dos
            // dias salia «failed» y no volvia a salir nunca (prueba 4 del
            // diseño). El tope absoluto de 7 dias lo pone `salientesParaRevivir`.
            val base = maxOf(message.createdAt, message.revividoEn ?: 0.0, message.curadoEn ?: 0.0)
            if (ahora - base > RetryPolicy.GIVE_UP_SECONDS) {
                storage.markState(message.id, "failed")
                // Una foto de perfil que no llego en 24 h vuelve a tocar en cuanto
                // ese contacto de señales de vida (regla 2 de §3.3 del diseño).
                if (storage.storedMessage(message.id)?.msgType == "perfil") storage.setPerfilEnviado(message.peerId, 0)
                changed = true
                continue
            }
            // Una copia de grupo hacia quien acaba de no contestar no gasta otro
            // plazo en el tick general (§4): su backoff sigue, y `retryNow` —ese
            // peer nos habla, o un relleno suyo nos llega— la adelanta como
            // siempre. Lo que el usuario escribe a una persona, y los controles
            // de grupo, se intentan siempre.
            if (peerId == null && message.msgType == "group_copy") {
                val fallo = ultimoFalloEnvio[message.peerId]
                if (fallo != null && ahoraMs() - fallo < evitaCopiaTrasFalloMs) continue
            }
            porPeer.getOrPut(message.peerId) { mutableListOf() }.add(message)
        }
        if (porPeer.isNotEmpty()) {
            val cola = ArrayDeque(porPeer.values)
            val cerrojoCola = Cerrojo()
            fun siguiente(): List<SecureStorage.DueMessage>? = bloqueado(cerrojoCola) { cola.removeFirstOrNull() }
            fun drenar() {
                while (true) {
                    val filas = siguiente() ?: return
                    for (f in filas) runCatching { enviarFila(f) }.onFailure { Log.w(TAG, "Envio de ${f.id.take(8)} fallido", it) }
                }
            }
            val carriles = minOf(CARRILES_ENVIO, porPeer.size)
            val pestillo = Pestillo(carriles - 1)
            for (i in 1 until carriles) {
                val aceptado = carrilesEnvio[i - 1].ejecutar {
                    try {
                        drenar()
                    } finally {
                        pestillo.abrir()
                    }
                }
                if (!aceptado) pestillo.abrir()
            }
            // Este hilo tambien trabaja, y espera a los demas: quien llama
            // sigue viendo el tick como algo que termina, igual que antes. El
            // tope es lo que tardan 199 copias con plazos de 45 s en cuatro
            // carriles si TODO va mal.
            drenar()
            pestillo.esperar(10 * 60_000L)
            changed = true
        }
        if (changed) refresh()
    }

    /** Un intento de envio de una fila de la cola (el cuerpo de siempre del tick, sacado para los carriles). */
    private fun enviarFila(message: SecureStorage.DueMessage) {
        // Otro hilo ya la esta escribiendo: no se escribe dos veces.
        if (!enVuelo.add(message.id)) return
        try {
            // Y si mientras esperabamos otro hilo la entrego o la confirmo,
            // tampoco: la fila ya no esta pendiente.
            if (storage.messageState(message.id) != "pending") return
            // Su PrivChat se borró (aviso de pánico, docs/diseno-panico-y-voz.md
            // §3.7): nada de lo que se le encole después —un texto, una copia
            // de grupo, mi foto— tiene a dónde ir; se da por fallido sin abrir
            // un circuito contra un onion muerto.
            if (panicoRecibidoDe(message.peerId)) {
                storage.markState(message.id, "failed")
                return
            }
            // En cuarentena (§2.1) la cola espera: lo que hay cifrado es de la
            // sesion de la copia y el otro no lo abriria; se recifra al rehacer.
            if (message.peerId in enCuarentena) return
            val peerAddress = storage.getOnionAddress(message.peerId)
            val backoff = RetryPolicy.nextBackoff(message.attemptCount)
            // El sobre se carga aqui y no en la consulta (1.18.0): con un
            // archivo grande pendiente son cientos de MB que no hace falta
            // tener juntos.
            val sobre = storage.blobOf(message.id) ?: return
            val comienzo = ahoraNanos()
            // La nota de voz Codec2 va SOLO por la malla, nunca por Tor ni
            // cerca (docs/diseno-codec2-voip.md §2): su sobre de tamaño exacto
            // sería una fuga de P2 por Tor. Esto garantiza el invariante en el
            // único sitio por el que sale un sobre: si no hay malla, no sale.
            var delivered = peerAddress != null && if (message.msgType == "voz") {
                transport.enviarSoloMalla(peerAddress, sobre)
            } else {
                transport.send(peerAddress, sobre)
            }
            anotarEnvio(message.peerId, delivered)
            // No contesta: si tiene Buzón con internet, allí (docs/diseno-buzon.md §6).
            // Pero la nota de voz NO: el Buzón se alcanza por Tor, y su sobre
            // de tamaño exacto no puede salir por Tor (fuga de P2). Si la malla
            // no la entrega, espera a que haya radio.
            var enSuBuzon = false
            if (message.msgType != "voz" && !delivered && dejarEnSuBuzon(message.peerId, sobre)) {
                delivered = true
                enSuBuzon = true
            }
            if (delivered) {
                // Cuanto tardo escribir el sobre en el flujo onion, con los
                // identificadores truncados como en el resto del registro.
                // Es la medida de la fase 0 de diseno-videollamadas.md:
                // decimas si el flujo con ese peer estaba caliente,
                // segundos si hubo que construir un rendezvous nuevo.
                Log.i(
                    TAG,
                    "Entregado ${message.id.take(8)} a ${message.peerId.take(8)}: " +
                        "${sobre.size} B en ${(ahoraNanos() - comienzo) / 1_000_000} ms",
                )
                storage.markAttempt(message.id, backoff)
                // Si lo recogió su Buzón y no el contacto, «en su Buzón» (docs/diseno-buzon.md §5, §6).
                if (enSuBuzon || (peerAddress != null && transport.esBuzon(peerAddress))) storage.marcarEnBuzon(message.id)
                // Si salió por la malla LoRa, «por radio» (docs/diseno-meshtastic.md §7).
                if (!enSuBuzon && peerAddress != null && transport.esPorRadio(peerAddress)) storage.marcarPorRadio(message.id)
            } else {
                storage.rescheduleAsPending(message.id, backoff)
            }
        } finally {
            enVuelo.remove(message.id)
        }
    }

    /**
     * Sobres que algun hilo esta escribiendo en el transporte ahora mismo.
     *
     * Un `send` por Tor bloquea segundos, y `processRetryTick` puede correr a
     * la vez desde varios sitios: el tick del servicio, el boton «Ahora», el
     * «me habla → retryNow» de la recepcion, la vuelta de la red. Mientras el
     * primero escribia, el segundo volvia a leer la misma fila como pendiente
     * —`markAttempt` va DESPUES del send— y la escribia otra vez. Visto el
     * 05-09-2026 midiendo la voz a pulsar: dos «Entregado» del mismo id con
     * un segundo de diferencia, desde dos hilos. El receptor descartaba el
     * duplicado y reenviaba el ACK, asi que no rompia nada, pero con un
     * fragmento de 1 MB eran 2 MB por 1. Marcar la fila en vuelo antes de
     * escribir cierra el hueco; comprobar que sigue pendiente al cogerla
     * cierra el que queda entre soltar la marca y la siguiente lectura.
     */
    private val enVuelo: MutableSet<String> = conjuntoSincronizado()

    /**
     * Adelanta a ahora mismo todo lo que estuviera esperando su turno.
     *
     * Existe porque el backoff, que es lo correcto mientras el otro extremo no
     * responde, se vuelve absurdo en cuanto **nosotros** volvemos a estar en
     * linea: un mensaje que ya agoto cuatro intentos espera media hora (S8.1)
     * aunque el destinatario sea alcanzable desde hace un segundo. Volver a
     * tener red es informacion nueva, y la cola tiene que enterarse.
     */
    fun retryEverythingNow() {
        // Restaurado de una copia (§2.2, §2.3): con red, rehacer donde hay
        // invitacion y tocar donde no. Va aparte: abre circuitos y tarda.
        if (enCuarentena.isNotEmpty() && Restauracion.fase(storage) != null) lanzarRehacerTrasRestaurar()
        for (contact in storage.listContacts()) retryNow(contact.peerId)
    }

    /**
     * @param todo tambien lo que ya salio y espera su ACK (`sent_unconfirmed`).
     *   Solo lo pide el boton «Ahora» del usuario. Los adelantos automaticos
     *   —el peer nos habla, vuelve la red, se sale de Doze, arranca el
     *   demonio— tocan solo lo que espera turno (`pending` y `failed`): un
     *   sobre escrito hace un segundo en un flujo vivo no necesita otra copia,
     *   y reescribirlo era la mitad grande del fallo 61: cada ACK de un
     *   fragmento devolvia a pendiente los fragmentos aun sin confirmar y los
     *   reenviaba (un adjunto de dos fragmentos salia como tres). Si un sobre
     *   se perdio de verdad, el backoff lo devuelve a pendiente solo
     *   (`requeueExpiredUnconfirmed`).
     */
    fun retryNow(peerId: String, todo: Boolean = false) {
        for (message in storage.pendingOutgoingIds(peerId, incluirEnviados = todo)) {
            storage.markState(message, "pending")
            storage.scheduleNow(message)
        }
        // El apreton de una sesion rehecha que aun no llego se adelanta igual
        // que un texto pendiente: la misma señal, la misma respuesta.
        adelantarApreton(peerId)
        runCatching { reenviarAcksPendientes(peerId, senalDeVida = true) }.onFailure { Log.w(TAG, "ACK pendientes fallidos", it) }
        processRetryTick(peerId)
    }

    /**
     * Tráfico de relleno (§6.2). No pasa por la cola de reintentos: si no se
     * entrega da igual, es relleno. Aun así consume un paso de la cadena del
     * ratchet, porque para ser indistinguible de un mensaje real tiene que
     * atravesar exactamente el mismo AEAD; el receptor lo descarta al
     * descifrarlo.
     */
    fun sendDummy(peerId: String): Boolean = sendDummy(peerId, porEnlace = false)

    /**
     * [porEnlace]: por el camino normal, enlace cercano incluido. Solo lo usa
     * el Buzón con su dueño (docs/diseno-buzon.md §4): un sobre que lleve la
     * cola del relleno para que su clave del par rote, y el apretón del
     * emparejamiento. El relleno de verdad nunca va por el enlace.
     */
    fun sendDummy(peerId: String, porEnlace: Boolean): Boolean {
        if (peerId in enCuarentena) return false
        val peerAddress = storage.getOnionAddress(peerId) ?: return false
        val envelope = sellarRelleno(peerId) ?: return false
        return entregarRelleno(peerId, peerAddress, envelope, porEnlace)
    }

    /** Un paquete de relleno cifrado y sellado para [peerId], o null si no hay sesion con la que cifrar. */
    private fun sellarRelleno(peerId: String): ByteArray? = bloqueado(sessionLock) {
        val ratchet = session(peerId) ?: return null
        if (ratchet.chainKeySend == null) return null
        val sessionBytes = cifrar(ratchet, Packet.newDummy(), peerId)
        guardarRatchet(peerId, ratchet)
        // Con el handshake pendiente, igual que un mensaje real. Sin él, el
        // relleno enviado a alguien que todavía no tiene sesión con
        // nosotros se descarta al otro lado por "sin sesión y sin
        // handshake": es decir, no rellena nada justo cuando más falta
        // hace, al principio de un contacto, y encima gasta un eslabón de
        // la cadena de envío. Un paquete de relleno tiene que ser
        // indistinguible de uno real, y eso incluye poder abrirlo.
        sellar(peerId, ratchet, sessionBytes, conHandshake = true)
    }

    /** Escribe un relleno ya sellado y hace lo de siempre si llega. */
    private fun entregarRelleno(peerId: String, peerAddress: String, envelope: ByteArray, porEnlace: Boolean): Boolean {
        // Nunca por el enlace cercano (docs/diseno-sin-internet.md §8.2): el
        // relleno tapa la cadencia ante quien mira Tor, no ante quien esta
        // en la misma habitacion.
        val delivered = if (porEnlace) transport.send(peerAddress, envelope) else transport.enviarRelleno(peerAddress, envelope)
        anotarEnvio(peerId, delivered)
        if (delivered) {
            _dummyTraffic.value = _dummyTraffic.value.copy(sent = _dummyTraffic.value.sent + 1)
            // Un relleno entregado prueba que ese peer es alcanzable AHORA:
            // la senal simetrica a la de recibir (ver onWire), y la cola debe
            // enterarse igual. Sin esto, una lista de grupo o un mensaje
            // atascados en el hueco largo del backoff esperaban minutos con
            // el peer ya en linea — y solo sanaba si el OTRO hablaba primero.
            // Se adelanta lo pendiente sin reiniciar la escalera ni revivir
            // los 'failed': la senal dice "se puede intentar ya", no "todo
            // vuelve a empezar".
            diferido.ejecutar {
                runCatching {
                    storage.adelantarPendientes(peerId)
                    adelantarApreton(peerId)
                    processRetryTick(peerId)
                }.onFailure { Log.w(TAG, "Adelanto tras relleno fallido", it) }
            }
        }
        return delivered
    }

    /**
     * Elige a quien va el relleno. Se evita a los contactos cuyo ultimo envio
     * fallo hace menos de [RELLENO_EVITA_MS]: un relleno que no sale gasta
     * igual un eslabon de la cadena de envio, y con el otro apagado unas
     * horas bastaba para abrir el hueco que mataba la conversacion
     * (auditoria 2026-09, C-1). Si no hay nadie alcanzable se envia igual al
     * que toque: la cadencia que ve la red no cambia. Y el azar es
     * criptografico, porque a quien va es una decision observable (B-4).
     */
    fun sendDummyToRandomContact(): Boolean {
        val contacts = storage.listContacts()
        if (contacts.isEmpty()) return false
        val ahora = ahoraMs()
        val alcanzables = contacts.filter { (ultimoFalloEnvio[it.peerId] ?: 0L) < ahora - RELLENO_EVITA_MS }
        // 2.24.0 (§4.8 regla 4): lejos de los mudos —sin señal de vida suya en
        // 24 h— salvo que no quede otro. Un telefono con el PIN puesto acepta
        // el flujo y no contesta nada: no debe monopolizar los 512 huecos de
        // su buzon retenido. La cadencia que ve la red no cambia.
        val vivos = if (compatibilidad2231) emptySet() else storage.conSenalDeVidaDesde(ahora / 1000.0 - MUDO_RELLENO_S)
        val conVida = alcanzables.filter { it.peerId in vivos }
        val candidatos = conVida.ifEmpty { alcanzables.ifEmpty { contacts } }
        return sendDummy(candidatos[CryptoPrimitives.randomInt(candidatos.size)].peerId)
    }


    /** Cuando fallo el ultimo envio a cada contacto (ms). Solo en memoria: al arrancar, todos alcanzables. */
    private val ultimoFalloEnvio = mapaConcurrente<String, Long>()

    private fun anotarEnvio(peerId: String, entregado: Boolean) {
        if (entregado) ultimoFalloEnvio.remove(peerId) else ultimoFalloEnvio[peerId] = ahoraMs()
    }

    /** Borra los mensajes efímeros vencidos. Devuelve cuántos. */
    fun purgeEphemeral(): Int {
        // El fichero del adjunto muere con la fila: el autoborrado que
        // prometen los efimeros incluye el contenido, no solo el registro.
        val purged = storage.purgeEphemeral { id ->
            val file = Fichero(attachmentsDir, id)
            if (file.exists()) SecureDelete.wipe(file)
        }
        // De paso, las huellas de sobres ya confirmados. Una semana cubre de
        // sobra el horizonte de reintentos (techo de 30 min en RetryPolicy):
        // pasado eso nadie va a retransmitir nada.
        storage.pruneReceivedEnvelopes(HUELLAS_MAX_EDAD_SEGUNDOS)
        // Historias (2.9.0): el clip vencido se va con su fichero, y sus copias
        // pendientes se retiran de la cola (docs/diseno-reels.md §6).
        val clips = storage.purgeReels(ahoraMs()) { id ->
            val file = Fichero(attachmentsDir, id)
            if (file.exists()) SecureDelete.wipe(file)
        }
        if (purged > 0 || clips > 0) refresh()
        return purged + clips
    }

    // ---------------- Recepción ----------------

    /**
     * Un sobre que llega del transporte. Publico desde la 1.25.0 porque el
     * **buzon** lo usa: los sobres que llegaron con el almacen cerrado entran
     * por aqui al desbloquear, por el mismo camino que uno recien llegado de
     * la red (docs/diseno-buzon-bloqueado.md §2.2).
     */
    fun onWire(bytes: ByteArray) {
        procesarSobre(bytes, dePaquete = false)
    }

    /**
     * Un sobre que llega por cualquier camino: Tor, el bus local, el enlace
     * cercano o un paquete importado (docs/diseno-sin-internet.md §11).
     *
     * @param dePaquete true si viene de un paquete llevado a mano: un sobre
     *   que no abre no cuenta entonces como fallo de sesion, porque lo mas
     *   probable es que el paquete llegue despues de que los dos hablaran
     *   por otra via (§11.3), y contarlo empujaria a rehacer una sesion sana.
     * @return true si el sobre se abrio (o ya se habia abierto antes).
     */
    fun procesarSobre(bytes: ByteArray, dePaquete: Boolean): Boolean {
        var abierto = false
        // Quien escribio, en cuanto el sobre abre: para contar un fallo de
        // sesion sin volver a abrir el sobre (N-2) y para confirmar una carga
        // ilegible (M-1).
        var remitente: String? = null
        // 2.22.2 (H2): si el sobre lo abrio la clave de sobre de SESION de ese
        // contacto, su remitente esta autenticado; si lo abrio la identidad,
        // el remitente es solo lo que dice la cabecera. Y el sobre en si, para
        // mirar si es un toque autenticado (C-1).
        var porSesion = false
        var sobreLeido: Envelope? = null
        val digest = sha256Hex(bytes)
        try {
            // Antes de tocar la criptografia: ¿es un sobre que ya procesamos?
            //
            // El reintento retransmite los mismos bytes cifrados, y las claves
            // de mensaje son de un solo uso, asi que un duplicado NO se puede
            // descifrar: revienta con AEADBadTagException y se descarta. La
            // deduplicacion por msg_id de receiveText nunca llegaba a ejecutarse
            // para un reintento, y el resultado era un bloqueo permanente: ACK
            // perdido -> el emisor reintenta para siempre -> el receptor tira
            // cada reintento -> el mensaje jamas se confirma.
            //
            // Reconocerlo por la huella del sobre permite volver a confirmarlo
            // sin descifrar nada.
            storage.receivedEnvelope(digest)?.let { ya ->
                // A un bloqueado no se le contesta ni esto: cada ACK le diria
                // que estas en linea y gastaria un eslabon de tu cadena hacia
                // el (auditoria 2026-09, B-2).
                if (storage.isBloqueado(ya.peerId)) return true
                // Un relleno con apreton (2.22.2, H1) se recuerda para no volver
                // a derivar nada, pero no se confirma: los rellenos no llevan ACK.
                if (ya.msgId == HUELLA_RELLENO) {
                    Log.i(TAG, "Relleno con apreton repetido de ${ya.peerId.take(8)}: se descarta")
                    return true
                }
                Log.i(TAG, "Sobre repetido de ${ya.peerId.take(8)}: se reenvia el ACK")
                // 2.24.0 (§4.5): mientras conservo su sesion anterior en lectura,
                // el sigue en ella; un ACK por la nueva no lo leeria.
                if (hayCandidatas(ya.peerId)) {
                    storage.candidatas(ya.peerId).firstOrNull { it.anterior }?.let { ackPorCandidata[ackClave(ya.peerId, ya.msgId.take(32))] = it.hash }
                }
                sendAck(ya.peerId, ya.msgId.take(32).unhex(), ya.fragmentIndex)
                return true
            }
            // Solo el destinatario puede saber de quien viene: la cabecera va
            // sellada contra su propia clave de identidad X25519.
            val envelope = try {
                abrirSobre(bytes).also { porSesion = it.contacto != null }.sobre
            } catch (e: Exception) {
                // No es para mí. Si soy un Buzón, es lo que un contacto deja para mi dueño.
                val ajeno = sobreAjeno
                if (ajeno != null && runCatching { ajeno(bytes) }.getOrDefault(false)) return false
                throw e
            }
            val sender = envelope.senderPeerId
            remitente = sender
            sobreLeido = envelope
            // Bloqueado (1.14.0): se descarta ANTES de descifrar, para no gastar
            // la clave de mensaje del ratchet; asi, si se le desbloquea, sus
            // reintentos (24 h) entran enteros. Mientras tanto no llega nada
            // suyo, tampoco lo que diga en un grupo compartido: viaja por la
            // misma sesion y no se puede distinguir sin descifrar.
            if (storage.isBloqueado(sender)) {
                Log.i(TAG, "Sobre de ${sender.take(8)} descartado: contacto bloqueado")
                return false
            }

            // Si el sobre confirma un handshake, hay un contacto nuevo (o
            // rehecho) que la interfaz debe ver aunque el paquete sea un
            // DUMMY, que no refresca por si mismo — es el caso del dummy de
            // cortesia que cierra un par presentado en un grupo.
            var contactoConfirmado = false
            // Lo que pasa con la sesion queda dicho aqui para despues del cerrojo.
            var adoptada: AdopcionPendiente? = null
            var candidataNueva: String? = null
            var reafirmada = false
            var demostradaAhora = false
            val packet = bloqueado(sessionLock) {
                val handshake = envelope.handshake
                val huellaApreton = handshake?.let { huellaDeApreton(it) }
                val known = session(sender)

                val aad = conversationAad(sender, peerId)
                val decrypted: Packet
                if (known == null) {
                    if (handshake == null) {
                        Log.w(TAG, "Sobre de ${sender.take(8)} sin sesión y sin handshake: descartado")
                        return false
                    }
                    // H1 (2.22.2): un apreton ya visto —adoptado o rechazado— no crea
                    // ni resucita nada. Antes de derivar: cuesta un hash, no cuatro X3DH.
                    storage.apretonVisto(huellaApreton!!)?.let { estado ->
                        Log.i(TAG, "Apreton ya visto ($estado) de ${sender.take(8)} sin sesion: repeticion, se descarta")
                        return false
                    }
                    // Una sesion por cada generacion de prekeys conservada (2.2,
                    // §5.2): la buena es la que descifra. El bloque de handshake
                    // no dice cual es, a proposito: lo tienen que leer los 2.1.
                    val candidatos = derivarSesionesDelHandshake(sender, handshake)
                    if (candidatos.isEmpty()) return false
                    val (r, d) = descifrarConAlguna(candidatos.map { it.second }, envelope.sessionBytes, aad)
                        ?: throw IllegalStateException("Ninguna generacion de prekeys descifra el handshake de ${sender.take(8)}")
                    // 2.23.1 (D): ya no hay «regla del msg_id». Un mensaje que ya
                    // teniamos no dice que el apreton sea viejo: tras rehacer, la
                    // cola se recifra CON LOS MISMOS ids (fallo 79), y el primero
                    // en llegar podia ser uno cuyo ACK se perdio (el «jajaja» de
                    // un caso real): la regla anotaba el apreton nuevo como adoptado sin
                    // adoptarlo y todo lo suyo se tiraba despues como repetido. Las
                    // repeticiones las para el registro de apretones (arriba) y,
                    // con sesion, las candidatas; el texto repetido no se pinta dos
                    // veces porque receiveText deduplica por id.
                    storage.anotarApreton(huellaApreton, sender, APRETON_ADOPTADO, spkDe(candidatos, r))
                    commitHandshake(sender, handshake, r)
                    contactoConfirmado = true
                    guardarRatchet(sender, r)
                    storage.setPendingHandshake(sender, null)
                    decrypted = d
                } else {
                    decrypted = try {
                        decryptPacket(
                            known, envelope.sessionBytes, aad,
                            alColaBuzon = { b -> if (colaCercaActiva) storage.setBuzonDeContacto(sender, b.direccion) },
                        ) { cola -> if (colaCercaActiva) clavesPar.colaRecibida(sender, cola) }
                            .also {
                                guardarRatchet(sender, known)
                                // La sesion vigente se reafirma si el otro dio un paso
                                // DH contra una clave nuestra generada despues de que
                                // apareciera la candidata: eso no lo hace una repeticion.
                                reafirmada = storage.candidatas(sender).any { c -> known.epocaRecv >= c.epoca0Vigente + 2 }
                                // 2.24.0 (§4.5, §10.8): si yo rehice, un paquete suyo por
                                // la nueva con epocaRecv >= 2 la demuestra por los dos.
                                if (known.epocaRecv >= 2) demostradaAhora = true
                                // 2.24.1: y cualquier paquete suyo por la vigente dice
                                // que la tiene; un sobre que se cruzo con mi apreton y
                                // llego por la anterior ya no pide un segundo apreton.
                                leidoPorVigente(sender)
                                // Que el peer nos escriba prueba que ya tiene sesión: deja de
                                // hacer falta readjuntar el handshake en cada sobre.
                                confirmarQueMeLee(sender)
                            }
                    } catch (e: PacketError) {
                        // El AEAD abrio: el ratchet ya avanzo en memoria y hay
                        // que guardarlo, o el disco se queda una clave por
                        // detras de la memoria (auditoria 2026-09, M-1/F2).
                        guardarRatchet(sender, known)
                        throw e
                    } catch (e: Exception) {
                        // 2.22.2 (H1, docs/revision-atribucion-sobres.md §2.1): la sesion
                        // guardada no descifra. Antes se adoptaba en el acto la sesion
                        // del apreton que trajera el sobre; repetir un apreton viejo
                        // (un reintento del propio contacto, una copia oida por la malla,
                        // un paquete reimportado) devolvia la conversacion al estado de
                        // entonces y la rompia en los dos sentidos. Ahora: primero las
                        // candidatas que ya hay; un apreton nuevo crea una candidata,
                        // que solo se adopta cuando el otro demuestra que la usa.
                        val porCandidata = descifrarConCandidatas(sender, envelope.sessionBytes, aad)
                        if (porCandidata != null) {
                            val (c, p) = porCandidata
                            // 2.24.0 (§4.5): la sesion ANTERIOR en lectura abre y
                            // confirma, pero nunca se adopta: nada cambia de sesion
                            // por «abrio». Que siga llegando por ella es la señal
                            // de que el otro no adopto la nueva (revision, §4.3).
                            if (c.first.anterior) leidoPorAnterior(sender)
                            if (!c.first.anterior && c.second.epocaRecv >= c.first.epoca0 + 2) adoptada = AdopcionPendiente(c.first, c.second)
                            if (esContenido(p)) ackPorCandidata[ackClave(sender, p.msgId.hex())] = c.first.hash
                            p
                        } else {
                            if (e is SobreAtrasado || handshake == null) throw e
                            val visto = storage.apretonVisto(huellaApreton!!)
                            // 2.24.0 (§4.4 con §10.1): el desempate del cruce. Si tengo
                            // mi propio apreton pendiente con el y soy el de peer_id
                            // MENOR (el que rehace), el suyo se rechaza y no crea
                            // candidata: el adoptara el mio por candidata, como hoy. Si
                            // soy el mayor, el suyo es una candidata como siempre y, al
                            // demostrarse, adoptarla borra mi apreton (adoptarCandidata).
                            if (visto == null && !compatibilidad2231 && this.peerId < sender && storage.getPendingHandshake(sender) != null) {
                                storage.anotarApreton(huellaApreton, sender, APRETON_RECHAZADO, null)
                                Log.i(TAG, "Apreton de ${sender.take(8)} rechazado: el mio esta pendiente y soy el que rehace (§4.4)")
                                throw SobreAtrasado("Apreton del otro con el mio pendiente")
                            }
                            if (visto != null) {
                                // Ya adoptado, rechazado o en prueba (y su candidata no lo
                                // abrio): es una repeticion. Nunca sustituye nada.
                                Log.i(TAG, "Apreton ya visto ($visto) de ${sender.take(8)}: repeticion, la sesion no se toca")
                                throw SobreAtrasado("Apreton repetido")
                            }
                            val nuevas = derivarSesionesDelHandshake(sender, handshake)
                            if (nuevas.isEmpty()) throw e
                            // Si esto también falla sale por el throw y **no** se
                            // guarda nada: la sesión buena de antes sigue intacta y un
                            // handshake inventado no rompe la conversación.
                            val (r, d) = descifrarConAlguna(nuevas.map { it.second }, envelope.sessionBytes, aad) ?: throw e
                            // 2.23.1 (D): sin la regla del msg_id. Un apreton viejo que
                            // no esta en el registro (adoptado antes de la 2.22.2) crea
                            // una candidata como cualquiera, y una candidata solo se
                            // adopta con la prueba de frescura: un paso DH contra una
                            // clave nuestra que solo existe en ella, que una repeticion
                            // no puede dar. Mientras, la vigente sigue; en cuanto el otro
                            // escribe por ella, la candidata se descarta (reafirmada).
                            candidataNueva = crearCandidata(sender, handshake, huellaApreton, r, spkDe(nuevas, r), known.epocaRecv)
                            if (esContenido(d)) ackPorCandidata[ackClave(sender, d.msgId.hex())] = huellaApreton
                            Log.i(TAG, "Apreton nuevo de ${sender.take(8)}: sesion candidata, se adopta cuando la demuestre")
                            d
                        }
                    }
                }
                adoptada?.let { a ->
                    adoptarCandidata(sender, a.candidata, a.ratchet)
                    contactoConfirmado = true
                }
                decrypted
            }
            // Fuera del cerrojo: lo que manda la red.
            candidataNueva?.let { h -> diferido.ejecutar { runCatching { enviarSondeoCandidata(sender, h) } } }
            if (reafirmada) runCatching { descartarCandidatas(sender, "la sesion vigente se demostro") }
            if (demostradaAhora) runCatching { intentoDemostrado(sender) }
            if (adoptada != null) diferido.ejecutar { runCatching { processRetryTick(sender) } }
            if (contactoConfirmado) refresh()
            abierto = true
            storage.ultimoRemitenteAbierto = sender

            // La sesion ya ha descifrado y el ratchet esta guardado: lo que
            // falle a partir de aqui es la CARGA, no la sesion. Se confirma
            // con ACK (para que el emisor deje de reintentar contra un
            // cliente que no lo entiende), se recuerda el sobre y no se
            // cuenta como fallo de sesion: contarlo empujaba al usuario a
            // rehacer una sesion sana, que rebaja el secreto hacia delante
            // del primer mensaje (auditoria 2026-09, M-1). Es lo que el camino
            // de grupo hacia ya.
            try {
            when (packet.msgType) {
                MsgType.MESSAGE -> {
                    receiveText(sender, packet)
                    // Solo lo que se confirma con un ACK necesita recordarse:
                    // es lo unico que el emisor va a retransmitir.
                    storage.rememberReceivedEnvelope(digest, sender, packet.msgId.hex(), null)
                }
                MsgType.ATTACHMENT_FRAGMENT -> {
                    receiveFragment(sender, packet)
                    storage.rememberReceivedEnvelope(
                        digest, sender, packet.msgId.hex(), packet.fragmentIndex,
                    )
                }
                MsgType.VOZ -> {
                    receiveVoz(sender, packet)
                    storage.rememberReceivedEnvelope(digest, sender, packet.msgId.hex(), null)
                }
                MsgType.ACK -> receiveAck(sender, packet)
                // El relleno se descarta en silencio: nunca se expone al
                // usuario, solo se cuenta.
                MsgType.DUMMY -> {
                    _dummyTraffic.value = _dummyTraffic.value.copy(received = _dummyTraffic.value.received + 1)
                    // El relleno con apreton (el de rehacer) deja huella (2.22.2, H1):
                    // su repeticion se reconoce sin derivar nada. Sin ACK.
                    if (envelope.handshake != null) storage.rememberReceivedEnvelope(digest, sender, HUELLA_RELLENO, null)
                }
                MsgType.PERFIL -> {
                    receivePerfil(sender, packet)
                    storage.rememberReceivedEnvelope(digest, sender, packet.msgId.hex(), null)
                }
                MsgType.BUZON -> {
                    // Se confirma primero: el otro deja de reintentarlo aunque el gancho falle.
                    sendAck(sender, packet.msgId, null)
                    storage.rememberReceivedEnvelope(digest, sender, packet.msgId.hex(), null)
                    runCatching { alControlBuzon?.invoke(sender, packet.payload) }
                        .onFailure { Log.w(TAG, "Control del Buzón fallido", it) }
                }
                MsgType.GRUPO -> {
                    receiveGrupo(sender, packet)
                    // Todo sobre de grupo se confirma (receiveGrupo lo hace),
                    // asi que su huella se recuerda igual que un mensaje: un
                    // reintento se re-confirma sin volver a descifrar nada.
                    storage.rememberReceivedEnvelope(digest, sender, packet.msgId.hex(), null)
                }
                MsgType.PAGO -> {
                    receivePago(sender, packet)
                    storage.rememberReceivedEnvelope(digest, sender, packet.msgId.hex(), null)
                }
                MsgType.LLAMADA -> {
                    receiveLlamada(sender, packet)
                    storage.rememberReceivedEnvelope(digest, sender, packet.msgId.hex(), null)
                }
                MsgType.CLAVES -> {
                    // 2.24.0 (C-4, §4.1). En modo 2.23.1 (pruebas de convivencia)
                    // se hace lo que hace una version que no lo conoce: confirmar y tirar.
                    if (compatibilidad2231) sendAck(sender, packet.msgId, null) else receiveClaves(sender, packet)
                    storage.rememberReceivedEnvelope(digest, sender, packet.msgId.hex(), null)
                }
            }
            } catch (e: Exception) {
                Log.w(TAG, "Carga de ${sender.take(8)} (${packet.msgType}) ilegible: se confirma y se descarta", e)
                val indice = packet.fragmentIndex.takeIf { packet.msgType == MsgType.ATTACHMENT_FRAGMENT }
                runCatching { sendAck(sender, packet.msgId, indice) }
                runCatching { storage.rememberReceivedEnvelope(digest, sender, packet.msgId.hex(), indice) }
            }

            // 2.24.0 (§4.8 regla 1): algo suyo AUTENTICADO acaba de abrir (un
            // texto, un ACK, un relleno, un sondeo, un paquete de claves): es
            // una señal de vida. DESPUES de despachar la carga, no antes: si es
            // un ACK, lo que confirma ya esta confirmado cuando se mira S1 (si
            // no, la señal y el ACK corrian y S1 saltaba con la sesion sana).
            senalDeVida(sender)
            // Y la banda T2 sabe que yo SI le leo (2.24.1).
            runCatching { leidoSuyo(sender) }

            // Acabamos de descifrar algo suyo: es la prueba mas fuerte que
            // existe de que ese peer esta vivo y alcanzable AHORA. Todo lo que
            // le tengamos encolado esperando su turno de backoff —que puede ser
            // media hora (RetryPolicy)— deja de tener sentido en este instante.
            //
            // Es el mismo argumento de retryEverythingNow() cuando vuelve la
            // red, con una senal mejor: no es que nosotros tengamos conexion,
            // es que ESTE peer nos acaba de hablar.
            //
            // Va a otro hilo a proposito: processRetryTick abre circuitos de
            // Tor y bloquea, y esto corre en el hilo de entrada de mensajes.
            // Hacerlo aqui mismo atascaria la recepcion de lo siguiente que
            // llegue.
            diferido.ejecutar {
                runCatching { retryNow(sender) }
                    .onFailure { Log.w(TAG, "Reintento tras recibir fallido", it) }
            }
            // Y algo suyo ha descifrado: la sesion esta viva, se olvida
            // cualquier sospecha anterior (1.25.0).
            runCatching { storage.resetFalloSesion(sender) }
        } catch (e: PacketError) {
            // El AEAD abrio y el ratchet avanzo: es la carga la que no se lee
            // (tipo desconocido, payload_len hostil). No es la sesion, asi
            // que no se cuenta (M-1); si se pudo leer el msg_id, se confirma
            // para que el emisor pare de reintentar 24 horas.
            Log.w(TAG, "Carga de ${remitente?.take(8)} ilegible: se descarta", e)
            val de = remitente
            val id = e.msgId
            if (de != null && id != null) {
                runCatching { sendAck(de, id, null) }
                // Y se recuerda el sobre: sus reintentos (mismos bytes) se
                // re-confirman sin tocar el ratchet, que ya gasto esa clave.
                runCatching { storage.rememberReceivedEnvelope(digest, de, id.hex(), null) }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Sobre descartado", e)
            // Un sobre que no descifra puede ser mala suerte —un byte roto en
            // transito— o la sesion rota de verdad: los dos extremos han
            // dejado de compartir el estado del ratchet y **ya no se pueden
            // leer**. Antes esto era silencio para siempre. Contarlos es lo
            // que permite decirlo (1.25.0).
            if (!dePaquete) runCatching { contarFalloDeSesion(digest, remitente, porSesion, sobreLeido, e) }
        }
        return abierto
    }

    /**
     * Suma un fallo al contacto del que venia el sobre, si se puede saber.
     *
     * Solo se cuenta cuando la cabecera SI abre: eso significa que el sobre
     * venia de verdad para nosotros y que lo que fallo es la capa de sesion.
     * Un sobre que ni siquiera abre la cabecera es basura de alguien que no
     * nos conoce, y no dice nada sobre ninguna conversacion.
     */
    /**
     * El paquete de prekeys **fresco** de un contacto, pedido a su onion con
     * la peticion autenticada C-3 (2.24.0, docs/diseno-recuperacion-invisible.md
     * §3.1). Hasta la 2.23.1 se pedia con el `invite_id` de siempre (`PCIF` v2)
     * y el otro contestaba «no disponible» a toda invitacion ya usada: a un
     * contacto emparejado nunca se le servia, y se rehacia siempre con la copia
     * guardada (§10.0). Null si no hay transporte, no responde (apagado, con el
     * PIN puesto o una version anterior: no se distinguen, §4.8 regla 6), o lo
     * que llega no es suyo. La copia que se guarda va **sin** la OTP: la OTP
     * se usa en el acto o se tira (§3.1). Bloquea (Tor): desde IO.
     */
    private fun pedirPaqueteFresco(peerId: String, contacto: SecureStorage.StoredContact): Invitation.Parsed? {
        if (compatibilidad2231) return null
        val transporte = transport as? TransporteInvitaciones ?: return null
        val direccion = contacto.address ?: return null
        val suya = contacto.identidad ?: return null
        val k3 = PeticionPaqueteV3.clave(identity.x25519.jcaPrivate, suya.x25519Public, this.peerId, peerId)
        val peticion = PeticionPaqueteV3.encode(k3, emisor = this.peerId, receptor = peerId, ahoraSegundos = ahoraMs() / 1000)
        val respuesta = runCatching { transporte.invitationFetch(direccion, peticion) }.getOrNull() ?: return null
        return try {
            val bytes = Invitation.decodeRespuesta(respuesta) ?: return null
            val parsed = Invitation.decode(Invitation.asPastableText(deLatin1(bytes)))
            if (parsed.peerId != peerId || parsed.bundle.identity != suya) return null
            storage.setPeerBundle(peerId, Invitation.encode(parsed.inviteId, parsed.address, parsed.suggestedName, sinOtp(parsed.bundle)))
            Log.i(TAG, "Paquete fresco de ${peerId.take(8)} por C-3")
            parsed
        } catch (e: Exception) {
            Log.w(TAG, "El paquete fresco de ${peerId.take(8)} no sirve", e)
            null
        }
    }

    /** PrekeyBundle no es data class: el mismo sin las one-time prekeys. */
    private fun sinOtp(b: PrekeyBundle): PrekeyBundle = PrekeyBundle(
        identity = b.identity,
        signedPrekeyPublic = b.signedPrekeyPublic,
        oneTimePrekeysPublic = emptyList(),
        kemPublic = b.kemPublic,
        firma = b.firma,
        capacidades = b.capacidades,
        caduca = b.caduca,
        firmaV3 = b.firmaV3,
    )

    /**
     * Con que paquete se rehace (2.24.0, §4.2), en este orden: el fresco por
     * C-3 si el contacto contesta ahora (con su OTP, usado en el acto); si
     * no, el que el mando por el ratchet (C-4) si le quedan al menos
     * [MARGEN_PAQUETE_DIAS] de validez; si no, la invitacion guardada con el
     * mismo margen; si no, **nada**: rehacer con una copia sin margen es
     * justo lo que dejo sordo al usuario (fallo 120), y no se hace nunca.
     * Devuelve la invitacion (por el `invite_id` y la direccion) y el paquete
     * con el que se hace el X3DH.
     */
    private fun elegirPaquete(peerId: String, contacto: SecureStorage.StoredContact): Pair<Invitation.Parsed, PrekeyBundle>? {
        val suya = contacto.identidad ?: return null
        pedirPaqueteFresco(peerId, contacto)?.let { return it to it.bundle }
        val hoy = PrekeyBundle.diaUnix()
        storage.clavesVigentes(peerId)?.let { cv ->
            if (cv.caduca - hoy >= MARGEN_PAQUETE_DIAS) {
                val b = PaqueteClaves.decode(cv.paquete, suya)
                if (b != null) {
                    Log.i(TAG, "Rehacer con ${peerId.take(8)}: con el paquete que mando por el ratchet (C-4)")
                    return Invitation.Parsed(PeticionPaqueteV3.INVITE_ID_CEROS, contacto.address ?: "", "", b, Invitation.VERSION_5.toInt()) to b
                }
            }
        }
        storage.peerBundle(peerId)?.let { texto ->
            val parsed = runCatching { Invitation.decode(texto) }.getOrNull() ?: return@let
            if (parsed.peerId != peerId || parsed.bundle.identity != suya) return@let
            if (parsed.bundle.caduca - hoy >= MARGEN_PAQUETE_DIAS) {
                Log.i(TAG, "Rehacer con ${peerId.take(8)}: con la invitacion guardada (${parsed.bundle.caduca - hoy} dias de margen)")
                return parsed to sinOtp(parsed.bundle)
            }
        }
        return null
    }

    /**
     * Se puede rehacer la sesión con este contacto desde **este** teléfono:
     * guardamos su invitación, o nos mandó su paquete por el ratchet (C-4,
     * 2.24.0). Quien no tiene ninguna copia depende de que el otro conteste
     * la petición fresca; la pantalla lo dice con esas palabras.
     */
    fun puedoRehacerSesion(peerId: String): Boolean = storage.peerBundle(peerId) != null || storage.clavesVigentes(peerId) != null

    /**
     * Rehace la sesión con un contacto: tira el ratchet actual y vuelve a
     * hacer X3DH contra **la misma identidad ya verificada**
     * (docs/diseno-recuperacion-sesion.md §3).
     *
     * Lo que esto NO toca, y es lo importante: la identidad del contacto, su
     * huella y el hecho de que lo hayas verificado. No es volver a
     * emparejarse, es rehacer la sesión que cuelga de un emparejamiento que
     * sigue siendo válido. Por eso no hay que comparar huellas otra vez.
     *
     * El otro extremo no tiene que hacer nada: el primer sobre que salga de
     * aquí lleva el handshake, y su motor ya sabe adoptarlo cuando su sesión
     * guardada no descifra — el camino que existe desde que alguien podía
     * reinstalar y volver a emparejarse.
     *
     * **Sin one-time prekey a propósito**: la de la invitación puede haberse
     * consumido ya en el emparejamiento original, y entonces el otro extremo
     * no podría responder. X3DH sin ella sigue autenticado por la signed
     * prekey firmada; lo que se pierde es secreto hacia delante de **ese
     * primer mensaje**, que es el intercambio conocido de esta variante.
     *
     * @return false si no hay invitación guardada o si no cuadra.
     */
    fun rehacerSesion(peerId: String): Boolean {
        val contacto = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return false
        if (contacto.identidad == null || contacto.bloqueado || contacto.pendiente) return false
        // 2.24.0 (§4.2): el mejor paquete que haya, y nunca uno sin margen.
        // Primero el fresco (C-3), despues el que mando por el ratchet (C-4),
        // despues la invitacion guardada. Si no hay nada con margen, no se
        // rehace: la curacion deja la peticion pendiente y vuelve a pedir.
        val elegido = elegirPaquete(peerId, contacto)
        if (elegido == null) {
            Log.i(TAG, "Rehacer con ${peerId.take(8)}: ningun paquete suyo con margen; no se rehace")
            return false
        }
        rehacerContra(peerId, elegido.first, elegido.second)
        return true
    }

    /**
     * El X3DH de rehacer contra [bundle] (de la invitacion [parsed]) y todo lo
     * que va detras: la sesion nueva, el apreton pendiente, la cola recifrada
     * (fallo 79) y el apreton que sale ya. Lo comparten [rehacerSesion] (con la
     * invitacion guardada, sin OTP) y [anadirOReemparejar] (con una invitacion
     * NUEVA de la misma identidad, con su OTP como un emparejamiento).
     */
    private fun rehacerContra(peerId: String, parsed: Invitation.Parsed, bundle: PrekeyBundle) {
        val b = parsed.bundle
        bloqueado(sessionLock) {
            val (secretos, initial) = X3DH.initiate(identity, bundle)
            val ratchet = RatchetState.initSender(secretos, bundle.signedPrekeyPublic)
            // 2.24.0 (§4.5): la sesion que se sustituye se queda EN LECTURA
            // siete dias o hasta que la nueva se demuestre: si el otro no
            // adopta la nueva (copia vieja), lo suyo se sigue leyendo y
            // confirmando por la anterior, y eso es la señal para el segundo
            // apreton con paquete fresco. Es lo que dejaba sordo al otro lado.
            if (!compatibilidad2231) conservarSesionAnterior(peerId)
            storage.setPeerKem(peerId, b.kemPublic)
            storage.setSobreV4(peerId, b.abreSobreHibrido())
            guardarRatchet(peerId, ratchet)
            storage.setPendingHandshake(
                peerId,
                HandshakeBlock(
                    senderEd25519 = identity.publicBundle().ed25519Public,
                    senderMlDsa = identity.publicBundle().mlDsaPublic,
                    senderX25519 = identity.publicBundle().x25519Public,
                    ephemeralPublic = initial.senderEphemeralPublic,
                    usedOneTimePrekey = initial.usedOneTimePrekey,
                    kemCiphertext = initial.kemCiphertext,
                    senderAddress = address,
                    inviteId = parsed.inviteId,
                ).toBytes(),
            )
            sessions[peerId] = ratchet
            // R8 (2.24.0, §10.11): los ACK guardados con la sesion vieja saldrian
            // tras rehacer y el otro los contaria como fallos. Fuera, como al adoptar.
            storage.borrarAcksPendientes(peerId)
            // Restaurado de una copia (docs/diseno-copia-periodica.md §2.2):
            // la cuarentena acaba aqui, antes de recifrar nada con la nueva.
            val estabaEnCuarentena = levantarCuarentena(peerId)
            // Fallo 79: lo que esperaba en la cola iba cifrado con la sesion
            // vieja y el otro extremo no lo abriria nunca. Con la nueva.
            recifrarSalientes(peerId, ratchet)
            if (estabaEnCuarentena) cifrarTextosDiferidos(peerId, ratchet)
        }
        storage.resetFalloSesion(peerId)
        // La cuenta del intento de curacion, si hay uno abierto (§4.3).
        anotarApretonDeIntento(peerId, conOtp = bundle.oneTimePrekeysPublic.isNotEmpty())
        Log.i(TAG, "Sesion rehecha con ${peerId.take(8)}")
        // Un dummy para que la reparacion salga YA, sin esperar a que el
        // usuario escriba: lleva el handshake y es lo que arregla el otro
        // extremo. Si no llega, se reintenta con los mismos bytes y el mismo
        // calendario que un texto (ver [enviarApretonDeRehacer]).
        runCatching { enviarApretonDeRehacer(peerId) }.onFailure { Log.w(TAG, "Apreton de ${peerId.take(8)} fallido", it) }
        // Y detras, lo recifrado: ya esta 'pending' con su hora vencida.
        diferido.ejecutar { runCatching { processRetryTick(peerId) } }
        refresh()
    }

    // ---------------- El apreton al rehacer una sesion (2.22.0, decision del 25-10-2026) ----------------

    /**
     * El relleno que lleva el handshake de [rehacerSesion] **se reintenta como
     * un texto que no llega**: los mismos bytes ya sellados, con el calendario
     * de [RetryPolicy] (30 s, 1 min, 5 min, 15 min y techo de 30 min) y
     * rindiendose a las 24 h. Hasta la 2.21 salia una vez y, si el otro no
     * estaba en ese instante, nadie lo repetia: medido el 25-10 por Tor real
     * (`RestauracionTorRealTest`, caso (c)), media hora hasta que el otro
     * escribiera algo. Visto desde el cable no hay nada nuevo: un sobre del
     * mismo tamaño, retransmitido con los mismos bytes en los mismos plazos que
     * cualquier texto pendiente, nunca con un calendario propio. Solo por Tor,
     * como el primer intento (es relleno: nunca por el enlace cercano, la
     * malla ni el Buzón).
     *
     * Se deja de insistir cuando llega (el transporte lo entrega), cuando el
     * otro ya contesto (el handshake pendiente se borra al leer algo suyo),
     * cuando se rehace otra vez (el apreton nuevo sustituye al viejo), cuando
     * el contacto ya no esta, y a las 24 h. Se guarda cifrado en los ajustes
     * (`apreton.<peer>`) para sobrevivir a que el sistema mate el proceso,
     * igual que la cola; la copia periodica no lo lleva (PurgaCopia).
     */
    private class ApretonPendiente(val sobre: ByteArray, val creado: Double, val intentos: Int, val siguiente: Double)

    private val apretones = mapaConcurrente<String, ApretonPendiente>()

    @kotlin.concurrent.Volatile
    private var apretonesCargados = false

    private fun claveApreton(peerId: String) = PREFIJO_APRETON + peerId

    private fun cargarApretones() {
        if (apretonesCargados) return
        apretonesCargados = true
        for (c in storage.listContacts()) {
            val v = storage.getSetting(claveApreton(c.peerId)) ?: continue
            val partes = v.split(';')
            val leido = runCatching {
                ApretonPendiente(partes[3].deHex(), partes[0].toDouble(), partes[1].toInt(), partes[2].toDouble())
            }.getOrNull()
            if (leido == null) storage.borrarAjuste(claveApreton(c.peerId)) else apretones.getOrPut(c.peerId) { leido }
        }
    }

    private fun guardarApreton(peerId: String, a: ApretonPendiente) {
        apretones[peerId] = a
        storage.setSetting(claveApreton(peerId), "${a.creado};${a.intentos};${a.siguiente};${a.sobre.aHex()}")
    }

    private fun olvidarApreton(peerId: String) {
        apretones.remove(peerId)
        storage.borrarAjuste(claveApreton(peerId))
    }

    /** El primer intento, desde [rehacerSesion]. */
    private fun enviarApretonDeRehacer(peerId: String) {
        cargarApretones()
        if (peerId in enCuarentena) return
        val peerAddress = storage.getOnionAddress(peerId) ?: return
        val sobre = sellarRelleno(peerId) ?: return
        val ahora = ahoraMs() / 1000.0
        if (entregarRelleno(peerId, peerAddress, sobre, porEnlace = false)) {
            olvidarApreton(peerId)
        } else {
            guardarApreton(peerId, ApretonPendiente(sobre, ahora, 1, ahora + RetryPolicy.nextBackoff(0)))
        }
    }

    /** Los apretones a los que ya les toca, desde el tick de la cola. */
    private fun reintentarApretones(soloPeer: String?) {
        cargarApretones()
        if (apretones.isEmpty()) return
        val ahora = ahoraMs() / 1000.0
        for (peerId in apretones.keys.toList()) {
            if (soloPeer != null && peerId != soloPeer) continue
            val a = apretones[peerId] ?: continue
            val peerAddress = storage.getOnionAddress(peerId)
            if (peerAddress == null || storage.getPendingHandshake(peerId) == null ||
                ahora - a.creado > RetryPolicy.GIVE_UP_SECONDS
            ) {
                olvidarApreton(peerId)
                continue
            }
            if (peerId in enCuarentena || ahora < a.siguiente) continue
            val marca = "apreton:$peerId"
            if (!enVuelo.add(marca)) continue
            try {
                val backoff = RetryPolicy.nextBackoff(a.intentos)
                if (entregarRelleno(peerId, peerAddress, a.sobre, porEnlace = false)) {
                    Log.i(TAG, "Apreton entregado a ${peerId.take(8)} al intento ${a.intentos + 1}")
                    if (apretones[peerId] === a) olvidarApreton(peerId)
                } else if (apretones[peerId] === a) {
                    guardarApreton(peerId, ApretonPendiente(a.sobre, a.creado, a.intentos + 1, ahoraMs() / 1000.0 + backoff))
                }
            } finally {
                enVuelo.remove(marca)
            }
        }
    }

    private fun adelantarApreton(peerId: String) {
        cargarApretones()
        val a = apretones[peerId] ?: return
        if (a.siguiente > 0.0) guardarApreton(peerId, ApretonPendiente(a.sobre, a.creado, a.intentos, 0.0))
    }

    /** Para las pruebas: intentos hechos y segundos que faltan para el siguiente, o null si no hay apreton pendiente. */
    internal fun apretonPendienteDe(peerId: String): Pair<Int, Double>? {
        cargarApretones()
        val a = apretones[peerId] ?: return null
        return a.intentos to (a.siguiente - ahoraMs() / 1000.0)
    }

    /** Para las pruebas: los bytes que se reintentan. */
    internal fun sobreDelApreton(peerId: String): ByteArray? = apretones[peerId]?.sobre?.copyOf()

    /**
     * Fallo 79 (18-09-2026): lo que estaba en la cola hacia [peerId] se cifro
     * con la sesion que acaba de sustituirse, y el otro extremo no lo va a
     * abrir nunca. Hasta ahora esos sobres se reintentaban tal cual —los
     * reintentos retransmiten bytes ya cifrados— y nunca se confirmaban, con
     * dos efectos que el usuario veia: la banda «sin confirmar» no se iba, y la
     * señal simetrica de la auditoria (C-1c: «me escribe y no confirma lo mio»)
     * volvia a encender «no puede leerme» en cuanto el contacto hablaba, aunque
     * la sesion ya estuviera bien.
     *
     * Aqui se vuelve a cifrar cada uno con [ratchet], **con el mismo id**, para
     * que el ACK que llegue lo confirme como siempre; la cuenta de intentos
     * vuelve a cero, que es lo que apaga la señal simetrica. Lo que no se puede
     * reconstruir (una foto de un solo uso no deja copia local; un control de
     * grupo no guarda su carga) pasa a 'perdido', que es terminal y no cuenta
     * para ninguna banda. Llamar con [sessionLock]; vale tanto para rehacerla
     * desde aqui como para adoptar el handshake que rehizo el otro.
     */
    private fun recifrarSalientes(peerId: String, ratchet: RatchetState) {
        // Una sesion que se rehace puede venir de que el otro restauro una
        // copia anterior a mi mapa de capacidades: se le vuelve a mandar en
        // cuanto enseñe el bit (§13.2 de las llamadas en grupo).
        runCatching { storage.setCapacidadesEnviadas(peerId, null) }
        val enCola = storage.salientesEnCola(peerId)
        if (enCola.isEmpty()) return
        var recifrados = 0
        var perdidos = 0
        var perfilCaido = false
        // Los fragmentos de un mismo adjunto se reconstruyen una sola vez.
        val fragmentosPorAdjunto = HashMap<String, List<Packet>?>()
        for (m in enCola) {
            if (m.msgType == "perfil") {
                // No es un mensaje: fuera la fila y que la regla 2 de §3.3 la
                // vuelva a mandar, como hace el horizonte de 24 h.
                storage.deleteMessageRow(m.id)
                storage.setPerfilEnviado(peerId, 0)
                perfilCaido = true
                continue
            }
            // La fila logica de la copia de una historia (2.9.0) no lleva
            // sobre: lo que se recifra es su fragmento, que viene detras.
            if (m.msgType == "reel_copia") continue
            if (m.msgType == TIPO_LLAMADA_AVISO && m.body.startsWith(CUERPO_CAPACIDADES)) {
                // Mi mapa de capacidades no es un mensaje: fuera la fila, y
                // sale otra vez con el proximo texto suyo (arriba).
                storage.deleteMessageRow(m.id)
                continue
            }
            val packet = try {
                paqueteParaRecifrar(peerId, m, fragmentosPorAdjunto)
            } catch (e: Exception) {
                Log.w(TAG, "No se puede reconstruir ${m.id.take(8)} (${m.msgType}) para recifrarlo", e)
                null
            }
            if (packet != null) {
                val sessionBytes = cifrar(ratchet, packet, peerId)
                val envelope = sellar(peerId, ratchet, sessionBytes, conHandshake = true)
                // El ratchet guardado antes que la fila, como en enqueueOutgoing.
                guardarRatchet(peerId, ratchet)
                storage.reemplazarSobre(m.id, envelope)
                recifrados++
            } else {
                darPorPerdido(m)
                perdidos++
            }
        }
        // Lo que iba en un paquete se acaba de recifrar con la sesion nueva:
        // el fichero que alguien lleva ya no vale, y quien lo creo lo ve.
        for (paqueteId in enCola.mapNotNull { it.paqueteId }.toSet()) storage.setEstadoPaquete(paqueteId, "caducado")
        Log.i(TAG, "Sesion rehecha con ${peerId.take(8)}: $recifrados en cola recifrados, $perdidos perdidos")
        if (perfilCaido) enviarMiFotoSiToca(peerId)
    }

    /** El paquete en claro de una fila en cola, o null si no se puede reconstruir. */
    private fun paqueteParaRecifrar(
        peerId: String,
        m: SecureStorage.SalienteEnCola,
        fragmentosPorAdjunto: MutableMap<String, List<Packet>?>,
    ): Packet? = when (m.msgType) {
        // Todo lo de TextPayload se guarda en claro: el cuerpo y a que responde.
        "text", "edicion", "borrado", "reaccion" -> {
            if (m.id.length != 32) null else {
                val payload = codificarTexto(
                    m.body, m.replyTo,
                    esReaccion = m.msgType == "reaccion",
                    esEdicion = m.msgType == "edicion",
                    esBorrado = m.msgType == "borrado",
                    anunciaMonero = anunciaMonero, anunciaLlamadas = anunciaLlamadasA(peerId),
                )
                Packet.newMessage(payload).copy(msgId = m.id.aBytes(16))
            }
        }
        "fragment" -> fragmentoParaRecifrar(m, fragmentosPorAdjunto)
        "group_copy" -> copiaDeGrupoParaRecifrar(peerId, m)
        // 2.24.0 (C-4, §10.10): se reconstruye con la generacion vigente, que
        // es la que interesa que tenga el otro.
        TIPO_CLAVES -> if (m.id.length != 32) null else Packet.newMessage(PaqueteClaves.encode(prekeys.vigente().bundle), MsgType.CLAVES).copy(msgId = m.id.aBytes(16))
        // El PAGO guarda su carga en hex en el cuerpo (§6.1).
        TIPO_PAGO, TIPO_PAGO_CONTROL -> {
            val carga = m.body?.let { PagoPayload.deHex(it) }
            if (m.id.length != 32 || carga == null) null else Packet.newMessage(carga, MsgType.PAGO).copy(msgId = m.id.aBytes(16))
        }
        TIPO_LLAMADA_AVISO -> if (m.body.startsWith(CUERPO_CAPACIDADES)) {
            if (m.id.length != 32) null else Packet.newMessage(
                LlamadaPayload.encodeCapacidades(CryptoPrimitives.randomBytes(LlamadaPayload.ID_BYTES), Capacidades.PROPIAS),
                MsgType.LLAMADA,
            ).copy(msgId = m.id.aBytes(16))
        } else {
            val partes = m.body?.split(":")
            val marca = partes?.getOrNull(1)?.toLongOrNull()
            if (m.id.length != 32 || partes == null || marca == null) null else Packet.newMessage(
                LlamadaPayload.encode(LlamadaPayload.Aviso(CryptoPrimitives.randomBytes(LlamadaPayload.ID_BYTES), partes[0] == "1", marca)),
                MsgType.LLAMADA,
            ).copy(msgId = m.id.aBytes(16))
        }
        else -> null
    }

    /**
     * Un fragmento de adjunto: si es de una transferencia (1.20.0) se vuelve a
     * leer del documento, como hace la ventana; si es de un adjunto pequeño,
     * de la copia local, partido igual que la primera vez. La foto de un solo
     * uso no tiene copia y se pierde, como dice su diseño.
     */
    private fun fragmentoParaRecifrar(
        m: SecureStorage.SalienteEnCola,
        fragmentosPorAdjunto: MutableMap<String, List<Packet>?>,
    ): Packet? {
        val dash = m.id.lastIndexOf('-')
        if (dash != 32) return null
        val parent = m.id.substring(0, dash)
        val indice = m.fragmentIndex ?: m.id.substring(dash + 1).toIntOrNull() ?: return null
        val t = storage.transferencia(parent)?.takeIf { it.direccion == "outgoing" }
        if (t != null) {
            val payload = leerPayloadFragmento(t, indice) ?: return null
            return Packet(MsgType.ATTACHMENT_FRAGMENT, parent.aBytes(16), indice, t.totalFrag, payload, "ATTACHMENT_FRAGMENT")
        }
        val fragmentos = fragmentosPorAdjunto.getOrPut(parent) {
            val padre = storage.storedMessage(parent)
            if (padre != null && padre.msgType == "reel_copia") {
                // Copia de una historia (2.9.0): el fichero es el del clip, y
                // la cola v3 se vuelve a poner tal cual salio la primera vez.
                fragmentoDeHistoriaParaRecifrar(parent)
            } else if (padre == null || padre.msgType != "attachment" || padre.unaVez != 0) {
                null
            } else if (ContentVault.esPorFragmentos(Fichero(attachmentsDir, parent))) {
                // Un flujo grande sin fila de transferencia: leerlo entero para
                // partirlo seria cargar cientos de MB. No se reconstruye.
                null
            } else {
                val payload = AttachmentPayload.encode(padre.body, readAttachment(parent), padre.pie ?: "", false)
                val id = parent.aBytes(16)
                if (payload.size <= capacidadBucket("ATTACHMENT_FRAGMENT")) {
                    listOf(singleFragmentAttachment(payload, id))
                } else {
                    fragmentAttachment(payload, id)
                }
            }
        }
        return fragmentos?.getOrNull(indice)
    }

    /**
     * Una copia de grupo se reconstruye desde su fila logica, como hace
     * cifrarCopiasDiferidas con las que esperaban sesion. Solo si sigue siendo
     * miembro activo: a quien ya no esta no se le manda nada.
     */
    private fun copiaDeGrupoParaRecifrar(peerId: String, m: SecureStorage.SalienteEnCola): Packet? {
        if (m.id.length != 32) return null
        val padre = storage.storedMessage(m.groupParent ?: return null) ?: return null
        val groupId = padre.peerId
        if (!storage.isActiveMember(groupId, peerId)) return null
        if (esNotaVozDeGrupo(padre)) {
            val g = storage.group(groupId) ?: return null
            return Packet.newMessage(payloadNotaVozPara(g, padre.id, padre.anteriorAutor, peerId), MsgType.GRUPO)
                .copy(msgId = m.id.aBytes(16))
        }
        val texto = when (padre.msgType) {
            "group_text" -> payloadTextoPara(peerId, padre.body, padre.replyTo, TextPayload.mencionesDeTexto(padre.menciones))
            "group_reaccion" -> codificarTexto(padre.body, padre.replyTo, esReaccion = true)
            "group_edicion" -> codificarTexto(padre.body, padre.replyTo, esEdicion = true)
            "group_borrado" -> codificarTexto("", padre.replyTo, esBorrado = true)
            else -> return null
        }
        val group = storage.group(groupId) ?: return null
        val payload = payloadMensajeGrupo(group, padre.id, padre.anteriorAutor, texto)
        return Packet.newMessage(payload, MsgType.GRUPO).copy(msgId = m.id.aBytes(16))
    }

    /** Terminal: ni se reintenta ni cuenta para las bandas. Un fragmento arrastra a su adjunto. */
    private fun darPorPerdido(m: SecureStorage.SalienteEnCola) {
        storage.markState(m.id, "perdido")
        if (m.msgType != "fragment") return
        val dash = m.id.lastIndexOf('-')
        if (dash <= 0) return
        val parent = m.id.substring(0, dash)
        if (storage.transferencia(parent)?.direccion == "outgoing") {
            rendirTransferencia(parent, "la sesion se rehizo y el documento ya no se puede leer")
        } else {
            storage.markState(parent, "perdido")
        }
    }

    /**
     * Suma un fallo al contacto del que venia el sobre, solo si eso esta
     * AUTENTICADO (2.22.2, H2): el sobre lo abrio la clave de sobre de sesion
     * de ese contacto, o es un toque con su MAC (C-1). Un sobre sellado a la
     * identidad lo fabrica cualquiera que tenga mi X25519 publica y el peer_id
     * del otro: antes ponia la banda en el chat que el eligiera. Y cada sobre
     * cuenta UNA vez: los reintentos de los mismos bytes no suman. Un sobre que
     * la sesion reconoce como viejo ([SobreAtrasado]) no cuenta nunca.
     */
    private fun contarFalloDeSesion(digest: String, remitente: String?, porSesion: Boolean, sobre: Envelope?, error: Exception) {
        if (error is SobreAtrasado) return
        val sender = remitente ?: return
        if (storage.listContacts().none { it.peerId == sender }) return
        val esToque = !porSesion && sobre != null && sobre.handshake == null && esToqueValido(sender, sobre.sessionBytes)
        val atribuido = porSesion || esToque
        if (!atribuido) {
            Log.i(TAG, "Sobre de ${sender.take(8)} que no descifra y no prueba quien lo manda: no cuenta")
            return
        }
        // 2.24.0 (§4.8 regla 1): un toque con MAC valido es algo suyo
        // autenticado, es decir, una señal de vida; y es la señal S2 (§3.3).
        if (esToque) {
            senalDeVida(sender)
            anotarToqueRecibido(sender)
        }
        if (!storage.primerFalloDeSobre(digest, sender)) return
        val n = storage.bumpFalloSesion(sender)
        if (n == FALLOS_SESION_ROTA) {
            Log.w(TAG, "Sesion rota con ${sender.take(8)}: $n sobres seguidos sin descifrar")
            // 2.24.0 (§4.3): S3 (tres sobres de sesion que no descifran) o S2
            // (el toque): la sesion se cura sola. Fuera de este hilo: abre Tor.
            diferido.ejecutar { runCatching { curar(sender) }.onFailure { Log.w(TAG, "Curar con ${sender.take(8)} fallo", it) } }
            refresh()
        }
    }

    private fun receiveText(sender: String, packet: Packet) {
        val storageId = packet.msgId.hex()
        val isNew = !storage.messageExists(storageId)
        val contenido = TextPayload.decode(packet.payload)
        val body = contenido.texto
        // Una reaccion no es una burbuja ni marca el chat sin leer: se guarda
        // con su tipo y las consultas de la conversacion y de no leidos ya la
        // dejan fuera solas (diseno-reacciones.md §4).
        val tipo = when {
            contenido.esEdicion -> "edicion"
            contenido.esBorrado -> "borrado"
            contenido.esReaccion -> "reaccion"
            else -> "text"
        }
        if (isNew) {
            storage.enqueueMessage(
                msgId = storageId,
                peerId = sender,
                direction = "incoming",
                // El payload YA EN CLARO: la clave de mensaje del ratchet es
                // de un solo uso, así que el ciphertext no se puede volver a
                // descifrar más tarde. En reposo lo protege SQLCipher.
                ciphertextBlob = packet.payload,
                bucketSize = packet.bucket,
                body = body,
                msgType = tipo,
                ephemeralTtl = storage.getEphemeralTtl(sender),
                replyTo = contenido.respuestaA,
                panico = contenido.esPanico,
            )
            // Aviso de pánico (docs/diseno-panico-y-voz.md §3.7): su PrivChat
            // se borró al mandarlo. Se marca al contacto (la banda), y lo que
            // esperaba en cola hacia él pasa a fallido en el acto: no hay a
            // quién sondear 24 h ni sesión que rehacer.
            if (contenido.esPanico) {
                storage.setPanicoRecibido(sender, ahoraMs() / 1000.0)
                val fallidos = storage.marcarFallidosHacia(sender)
                Log.i(TAG, "Aviso de pánico de ${sender.take(8)}: $fallidos en cola dados por fallidos")
            }
        }
        // El bit de «se recibir fotos de perfil» se aprende de cualquier
        // texto suyo, nuevo o repetido (docs/diseno-foto-perfil.md §3.2).
        // Un texto suyo es señal de vida: si le toca mi foto, sale ahora
        // (regla 2 de §3.3 del diseño de perfil). Los bits de capacidad de
        // 1.x ya no existen: todo 2.0 sabe recibirla.
        enviarMiFotoSiToca(sender)
        // 2.9.0: el bit FLAG_REELS se aprende de cualquier texto o reaccion
        // suyos; la primera vez le llega lo que tenga vivo (diseno-reels §5.1).
        if (contenido.anunciaReels) aprenderSoporteReels(sender)
        // 2.15: FLAG_GRANDE, igual; la primera vez le llega mi nombre visible.
        if (contenido.anunciaGrande) aprenderSoporteGrande(sender)
        if (contenido.anunciaVoz) aprenderSoporteVoz(sender)
        if (contenido.anunciaPerfil2) aprenderSoportePerfil2(sender)
        // FLAG_CAPACIDADES (§13.2 de las llamadas en grupo): a quien lo enseña
        // le sale mi mapa, una vez.
        if (contenido.anunciaCapacidades) enviarCapacidadesSiToca(sender)
        // Monedero (§6.1): no es pegajosa, cada texto 1:1 la vuelve a fijar.
        // Solo un texto nuevo: un reintento viejo no puede contradecir a uno
        // más reciente.
        if (isNew && !contenido.esReaccion && contenido.anunciaMonero != storage.soportaMonero(sender)) {
            storage.setSoportaMonero(sender, contenido.anunciaMonero)
            refresh()
        }
        // Llamadas (§15.2): igual que el monedero, no es pegajosa. Quien ya
        // manda avisos manda con ellos: un texto retrasado, escrito antes de
        // desactivarlas, no puede volver a dar por activadas las llamadas.
        if (isNew && !contenido.esReaccion && storage.llamadasAvisoMs(sender) == 0L &&
            contenido.anunciaLlamadas != storage.soportaLlamadas(sender)
        ) {
            storage.setSoportaLlamadas(sender, contenido.anunciaLlamadas)
            tocarLlamadas()
        }
        // Si ya existía, el ack anterior probablemente se perdió: se reenvía
        // el ack pero no se reprocesa ni se vuelve a mostrar (§8.2).
        sendAck(sender, packet.msgId, null)
        if (isNew) {
            // Lote B: una edicion o una peticion de borrado se aplican al
            // mensaje citado, si lo escribio quien envia; nunca se pintan.
            if (contenido.esEdicion || contenido.esBorrado) {
                aplicarEdicionOBorrado(sender, sender, contenido, esGrupo = false)
            }
            refresh()
            // Reaccionar no despierta el telefono: no es un mensaje, y una
            // notificacion por cada pulgar seria ruido.
            if (!contenido.esReaccion && !contenido.esEdicion && !contenido.esBorrado) onIncomingText?.invoke(sender, TextoAviso.deTexto(body))
            onMensajeEntrante?.invoke(sender, storageId)
        }
    }

    // ---------------- Archivos grandes: la ventana y la reanudacion ----------------

    /** Flujo abierto de una transferencia saliente, con el fragmento por el que va. */
    private class Cursor(val entrada: FuenteBytes, var indice: Int)

    private val cursores = mapaConcurrente<String, Cursor>()

    /**
     * O179. El flujo abierto de un documento no aguanta dos hilos: cada uno
     * lee trozos de 64 KB y avanza la posicion del otro. Con la copia local
     * (boveda) eso es un AEAD que no cuadra —«PIN incorrecto», y la subida se
     * daba por rendida— o, peor, megas que salen con el contenido cambiado
     * sin que nada falle. Leer un fragmento entero, y abrir o cerrar el flujo,
     * es de uno en uno.
     *
     * Hace falta ademas de la exclusion del avance ([avanzarTransferencias])
     * porque el recifrado de la cola ([fragmentoParaRecifrar]: al rehacer la
     * sesion, al caducar un paquete, al revivir salientes) lee por el mismo
     * cursor desde otro hilo y ya con [sessionLock] tomado.
     *
     * **Orden de cerrojos:** [sessionLock] -> este -> el de `SecureStorage`.
     * Es un cerrojo HOJA para el motor: con el tomado solo se toca el
     * almacen, la boveda y el documento; nunca se pide [sessionLock] (el
     * avance lee el fragmento, lo suelta y DESPUES toma [sessionLock] para
     * cifrar). Es reentrante: [cursorPara] cierra el cursor viejo desde
     * dentro. No es una operacion de claves ni para a ninguna: la pausa de
     * ficheros del cambio de PIN ([puertaFicheros]) espera a quien escribe, y
     * aqui solo se lee.
     */
    private val cerrojoCursores = Cerrojo()

    private fun cerrarCursor(id: String) {
        bloqueado(cerrojoCursores) {
            cursores.remove(id)?.let { runCatching { it.entrada.close() } }
        }
    }

    /**
     * O179. Quien avanza las transferencias, de uno en uno. No es un cerrojo
     * que se quede tomado durante el avance: [cerrojoAvance] solo guarda
     * estas tres variables y se suelta en el acto, asi que no entra en el
     * orden de cerrojos (no se llama a nada con el tomado).
     */
    private val cerrojoAvance = Cerrojo()
    private var avanceEnCurso = false
    private var avanceGeneralPendiente = false
    private val avancePendientePara = mutableSetOf<String>()

    /**
     * Cifra y encola los fragmentos que quepan en la ventana de cada
     * transferencia activa. Esto es lo que sustituye a cifrar el archivo
     * entero de golpe, y lo que hace que el tope de 512 MB ya no exista:
     * como mucho hay [VENTANA_FRAGMENTOS] fragmentos cifrados sin confirmar,
     * mida el archivo 1 MB o 40 GB (§1.2 y §2.2 del diseño).
     */
    private fun avanzarTransferencias(peerId: String? = null) {
        // O179. Aqui se llega desde muchos hilos: el de quien pulsa «enviar»
        // (cada envio acaba en un tick), el diferido (cada señal de vida del
        // contacto y cada ACK de fragmento), el tick del servicio y los del
        // boton del panico. Dos a la vez leian la misma lista, cifraban el
        // mismo fragmento dos veces (una clave del ratchet quemada por cada
        // repetido) y leian del mismo flujo.
        //
        // El segundo NO espera: quien escribe un texto durante una subida no
        // puede quedarse detras de una ventana entera de lecturas y cifrados
        // de otro hilo. Deja dicho que quiere otra pasada y sigue con su tick.
        // El que esta dentro, al salir, mira si alguien lo pidio —bajo el
        // mismo cerrojo con el que suelta el turno, asi que ningun aviso cae
        // entre medias— y encarga la pasada al hilo diferido.
        val entro = bloqueado(cerrojoAvance) {
            if (avanceEnCurso) {
                if (peerId == null) avanceGeneralPendiente = true else avancePendientePara.add(peerId)
                false
            } else {
                avanceEnCurso = true
                true
            }
        }
        if (!entro) return
        try {
            avanzarTransferenciasPorTurno(peerId)
        } finally {
            var general = false
            var paraQuien = emptyList<String>()
            bloqueado(cerrojoAvance) {
                avanceEnCurso = false
                general = avanceGeneralPendiente
                paraQuien = avancePendientePara.toList()
                avanceGeneralPendiente = false
                avancePendientePara.clear()
            }
            if (general || paraQuien.isNotEmpty()) {
                diferido.ejecutar { runCatching { repasarAvance(general, paraQuien) } }
            }
        }
    }

    /**
     * La pasada que alguien pidio mientras otro hilo avanzaba (O179). Va con
     * su tick: lo que esta pasada cifre tiene que salir, y quien la pidio ya
     * mando lo suyo antes de que existiera. Sin esto, si los ACK de toda la
     * ventana llegan mientras otro avanza, la subida se quedaria parada hasta
     * el siguiente tick del servicio.
     */
    private fun repasarAvance(general: Boolean, paraQuien: List<String>) {
        val peers = if (general) {
            (paraQuien + storage.transferenciasActivas("outgoing").map { it.peerId }).distinct()
        } else {
            paraQuien
        }
        // El tick general tambien limpia las entrantes abandonadas.
        if (general) avanzarTransferencias(null)
        for (peer in peers) processRetryTick(peer)
    }

    /** El avance en si. Solo desde [avanzarTransferencias], que da el turno. */
    private fun avanzarTransferenciasPorTurno(peerId: String?) {
        val ahora = ahoraMs() / 1000.0
        for (t in storage.transferenciasActivas("outgoing", peerId)) {
            if (t.confirmados >= t.totalFrag) {
                storage.setEstadoTransferencia(t.id, "hecha")
                cerrarCursor(t.id)
                continue
            }
            // El plazo cuenta desde el ULTIMO fragmento confirmado, no desde
            // que empezo: un archivo de 10 GB tarda horas y no puede darse
            // por perdido solo por durar.
            if (ahora - t.ultimoOk > RetryPolicy.GIVE_UP_SECONDS) {
                rendirTransferencia(t.id, "24 h sin confirmar ningun fragmento")
                continue
            }
            var siguiente = t.siguiente
            while (siguiente - t.confirmados < VENTANA_FRAGMENTOS && siguiente < t.totalFrag) {
                val payload = try {
                    leerPayloadFragmento(t, siguiente)
                } catch (e: Exception) {
                    Log.w(TAG, "Transferencia ${t.id.take(8)}: no se pudo leer el fragmento $siguiente", e)
                    rendirTransferencia(t.id, "el documento ya no se puede leer")
                    break
                } ?: run {
                    rendirTransferencia(t.id, "el documento ya no esta")
                    null
                } ?: break
                val encolado = bloqueado(sessionLock) {
                    val ratchet = session(t.peerId)
                    if (ratchet == null) {
                        false
                    } else {
                        val packet = Packet(
                            MsgType.ATTACHMENT_FRAGMENT, t.id.aBytes(16), siguiente, t.totalFrag,
                            payload, "ATTACHMENT_FRAGMENT",
                        )
                        enqueueOutgoing(t.peerId, ratchet, packet, "${t.id}-$siguiente", null, "fragment", t.ttl)
                        true
                    }
                }
                // Sin sesion no se cifra nada: se deja para otro tick, que es
                // exactamente lo que pasa cuando el contacto reinstala.
                if (!encolado) break
                siguiente++
                storage.avanzarTransferencia(t.id, siguiente)
            }
        }
        // Entrantes que se quedaron a medias y llevan un dia sin recibir nada:
        // el emisor ya se habra rendido tambien, y ocupan disco.
        for (t in storage.transferenciasActivas("incoming")) {
            if (ahora - t.ultimoOk > RetryPolicy.GIVE_UP_SECONDS) {
                Log.i(TAG, "Entrante ${t.id.take(8)} abandonada: 24 h sin fragmentos")
                val f = Fichero(attachmentsDir, t.id)
                if (f.exists()) SecureDelete.wipe(f)
                storage.borrarTransferencia(t.id)
            }
        }
    }

    private fun rendirTransferencia(id: String, motivo: String) {
        Log.w(TAG, "Transferencia ${id.take(8)} rendida: $motivo")
        storage.setEstadoTransferencia(id, "rendida")
        cerrarCursor(id)
        storage.markState(id, "failed")
        refresh()
    }

    /** Retoma a mano una transferencia rendida, sin perder por donde iba. */
    fun continuarTransferencia(id: String) {
        val t = storage.transferencia(id) ?: return
        if (t.estado != "rendida") return
        storage.reactivarTransferencia(id)
        storage.markState(id, "pending")
        refresh()
        diferido.ejecutar { runCatching { processRetryTick(t.peerId) } }
    }

    /**
     * El payload del fragmento [indice]: el nombre va al principio del
     * primero, el pie al final del ultimo y el contenido en medio, leido del
     * documento en orden. null si el documento ya no esta.
     */
    private fun leerPayloadFragmento(t: SecureStorage.Transferencia, indice: Int): ByteArray? =
        bloqueado(cerrojoCursores) { leerPayloadFragmentoPorTurno(t, indice) }

    /** Con [cerrojoCursores] tomado: el flujo es de este hilo hasta que el fragmento esta entero. */
    private fun leerPayloadFragmentoPorTurno(t: SecureStorage.Transferencia, indice: Int): ByteArray? {
        val bytesTotales = t.cabeceraBytes + t.totalBytes + t.colaBytes
        val desde = indice.toLong() * t.trozo
        val hasta = minOf(desde + t.trozo, bytesTotales)
        if (hasta <= desde) return ByteArray(0)
        val salida = SumideroEnMemoria((hasta - desde).toInt())

        // 1. El trozo del nombre que caiga en este fragmento.
        if (desde < t.cabeceraBytes) {
            val cabecera = AttachmentPayload.cabecera(t.nombre)
            val hastaCab = minOf(hasta, t.cabeceraBytes.toLong())
            salida.write(cabecera, desde.toInt(), (hastaCab - desde).toInt())
        }
        // 2. El contenido, del documento y en orden.
        val finContenido = t.cabeceraBytes + t.totalBytes
        val cDesde = maxOf(desde, t.cabeceraBytes.toLong()) - t.cabeceraBytes
        val cHasta = minOf(hasta, finContenido) - t.cabeceraBytes
        if (cHasta > cDesde) {
            val cursor = cursorPara(t, indice, cDesde) ?: return null
            val buf = ByteArray(64 * 1024)
            var quedan = cHasta - cDesde
            while (quedan > 0) {
                val n = cursor.entrada.read(buf, 0, minOf(quedan, buf.size.toLong()).toInt())
                if (n < 0) throw FinDeDatos("El documento mide menos de lo anunciado")
                salida.write(buf, 0, n)
                quedan -= n
            }
            cursor.indice = indice + 1
        }
        // 3. El trozo del pie.
        if (hasta > finContenido) {
            val cola = AttachmentPayload.cola(t.pie.orEmpty(), unaVez = false)
            val kDesde = maxOf(desde, finContenido) - finContenido
            salida.write(cola, kDesde.toInt(), (hasta - finContenido - kDesde).toInt())
        }
        return salida.toByteArray()
    }

    /**
     * El flujo del documento colocado donde toca. Se conserva abierto entre
     * ticks porque se lee en orden; si el proceso se reinicio (o hubo que
     * saltar atras), se reabre y se posiciona una sola vez.
     */
    private fun cursorPara(t: SecureStorage.Transferencia, indice: Int, contenidoDesde: Long): Cursor? {
        val actual = cursores[t.id]
        if (actual != null && actual.indice == indice) return actual
        cerrarCursor(t.id)
        val origen = t.origen ?: return null
        val entrada = abrirOrigen(origen, contenidoDesde) ?: return null
        return Cursor(entrada, indice).also { cursores[t.id] = it }
    }

    /**
     * Una nota de voz Codec2 llegada por la malla (docs/diseno-codec2-voip.md
     * §2). Viene entera en un paquete [MsgType.VOZ] con el cuerpo `PCV2`. Para
     * que la app la trate EXACTAMENTE como una nota de voz Opus (burbuja de
     * audio, galería, TTL, borrado, PIN), se guarda como un **adjunto de audio
     * `.c2`** reutilizando la maquinaria de siempre: se envuelve el cuerpo PCV2
     * en un `AttachmentPayload` de un solo fragmento y se mete por
     * [guardarFragmentoEntrante]. El `.c2` es autodescriptivo (lleva modo y
     * duración dentro), así que la reproducción solo necesita leerlo y
     * descodificar con Codec2 (eso lo hace cada plataforma, como con Opus).
     */
    private fun receiveVoz(sender: String, packet: Packet) {
        val msgIdHex = packet.msgId.hex()
        if (!storage.messageExists(msgIdHex)) {
            // Se valida que de verdad es una nota PCV2; si no, que salte al
            // catch de arriba (se confirma y se descarta, nunca se cae).
            VozMalla.decode(packet.payload)
                ?: throw PacketError("Nota de voz por la malla ilegible", packet.msgId)
            val nombre = VozMalla.nombre(msgIdHex.take(12))
            val adjunto = AttachmentPayload.encode(nombre, packet.payload)
            val frag = Packet(MsgType.ATTACHMENT_FRAGMENT, packet.msgId, 0, 1, adjunto, pickBucket(adjunto.size))
            runCatching { guardarFragmentoEntrante(sender, msgIdHex, frag) }
                .onFailure { Log.w(TAG, "Nota de voz ${msgIdHex.take(8)} no se pudo guardar", it) }
        }
        sendAck(sender, packet.msgId, null)
    }

    // ---------------- Recepcion: cada fragmento a su sitio ----------------

    /** Crear la transferencia de un adjunto entrante (su fichero y su fila): de uno en uno (O183). No cubre escribir los fragmentos. */
    private val cerrojoCrearEntrante = Cerrojo()

    private fun receiveFragment(sender: String, packet: Packet) {
        val msgIdHex = packet.msgId.hex()
        // Si el adjunto ya esta completo, esto es un reintento: se confirma y ya.
        if (!storage.messageExists(msgIdHex)) {
            runCatching { guardarFragmentoEntrante(sender, msgIdHex, packet) }
                .onFailure { Log.w(TAG, "Fragmento ${packet.fragmentIndex} de ${msgIdHex.take(8)} no se pudo guardar", it) }
        }
        sendAck(sender, packet.msgId, packet.fragmentIndex)
    }

    /**
     * Escribe el fragmento **en su posicion** dentro del fichero cifrado y
     * anota su bit. No pasa por la base: un archivo de 10 GB serian 10 GB de
     * filas mas otros 10 GB al reensamblar (§1.1 y §3 del diseño). Y como el
     * fichero se va llenando en su sitio, cuando llega el ultimo fragmento ya
     * esta entero: no hay pasada final.
     */
    private fun guardarFragmentoEntrante(sender: String, msgIdHex: String, packet: Packet) {
        val total = packet.totalFragments
        if (total <= 0 || packet.fragmentIndex !in 0 until total) return
        val trozo = capacidadBucket(packet.bucket)
        val fichero = Fichero(attachmentsDir, msgIdHex)
        var t = storage.transferencia(msgIdHex)
        // El espacio se mira contra lo que llega, no contra lo anunciado: el
        // fichero es disperso y un total inventado no ocupa nada, y un anuncio
        // grande rechazaba transferencias legitimas en moviles justos de
        // sitio (auditoria 2026-09, N-1).
        val libre = runCatching { attachmentsDir.usableSpace }.getOrDefault(0L)
        if (libre in 1 until trozo.toLong() + MARGEN_DISCO) {
            Log.w(TAG, "Adjunto ${msgIdHex.take(8)}: quedan $libre B; este fragmento espera")
            return
        }
        if (t == null || !fichero.exists()) {
            // Crearla es cosa de UNO (O183). Por Tor todo entra por un hilo, pero «En persona», la malla, el Buzón y
            // un paquete importado entran cada uno por el suyo: si los dos primeros fragmentos llegaban a la vez por
            // dos vías, los dos la veían sin crear, y el segundo en crearla truncaba el fichero y ponía a cero lo
            // recibido. El fragmento del primero —ya confirmado a quien envía, que no lo repite— se perdía, y el
            // adjunto no llegaba nunca. Bajo el cerrojo se vuelve a mirar: solo la crea quien de verdad llega antes.
            t = bloqueado(cerrojoCrearEntrante) {
                val ya = storage.transferencia(msgIdHex)
                if (ya != null && fichero.exists()) return@bloqueado ya
                attachmentsDir.mkdirs()
                puertaFicheros.escribiendo { ContentVault.crearV3(contentKey, fichero, trozo, total) }
                storage.crearTransferencia(
                    id = msgIdHex, peerId = sender, direccion = "incoming", origen = null,
                    nombre = "", pie = null, ttl = storage.getEphemeralTtl(sender),
                    totalBytes = 0, totalFrag = total, trozo = trozo,
                    cabeceraBytes = 0, colaBytes = 0, copiaLocal = false,
                )
                // Una transferencia que venia a medias de una version anterior
                // (fragmentos en filas) se pasa al fichero y sigue donde estaba,
                // en vez de perderse al actualizar.
                migrarFragmentosEnFilas(sender, msgIdHex, fichero, total)
                storage.transferencia(msgIdHex)
            } ?: return
        }
        if (t.totalFrag != total || t.trozo != trozo) {
            Log.w(TAG, "Adjunto ${msgIdHex.take(8)} con fragmentos que no cuadran: se ignora")
            return
        }
        if (storage.fragmentoRecibido(msgIdHex, packet.fragmentIndex)) return
        // El mapa de la base dice que no lo tenemos, pero el registro del
        // fichero ya lleva algo: el proceso murio entre escribir y anotar. NO
        // se reescribe. El nonce de un fragmento es base+indice, asi que
        // escribirlo otra vez con otro contenido repetiria (clave, nonce) en
        // ChaCha20-Poly1305 — la duda 7 de la auditoria 2026-09. Se anota lo
        // que ya esta y se sigue; si lo de disco fuera basura, la etiqueta
        // fallara al leerlo y el adjunto se pide de nuevo, que es un mal
        // mucho menor.
        if (ContentVault.fragmentoEscritoV3(fichero, packet.fragmentIndex)) {
            Log.w(TAG, "Fragmento ${packet.fragmentIndex} de ${msgIdHex.take(8)} ya estaba escrito: no se reescribe")
            val yaHabia = storage.marcarFragmentoRecibido(msgIdHex, packet.fragmentIndex, total)
            if (yaHabia >= total) completarEntrante(sender, msgIdHex, fichero, total, packet.bucket) else refrescarParcial()
            return
        }
        puertaFicheros.escribiendo { ContentVault.escribirFragmentoV3(contentKey, fichero, packet.fragmentIndex, packet.payload) }
        val recibidos = storage.marcarFragmentoRecibido(msgIdHex, packet.fragmentIndex, total)
        if (recibidos >= total) completarEntrante(sender, msgIdHex, fichero, total, packet.bucket) else refrescarParcial()
    }

    private fun migrarFragmentosEnFilas(sender: String, msgIdHex: String, fichero: Fichero, total: Int) {
        val tamanos = storage.incomingFragmentSizes(sender, msgIdHex)
        if (tamanos.isEmpty()) return
        Log.i(TAG, "Adjunto ${msgIdHex.take(8)}: ${tamanos.size} fragmentos de la version anterior pasan al fichero")
        for (i in tamanos.keys.sorted()) {
            val bytes = storage.incomingFragment(sender, msgIdHex, i) ?: continue
            runCatching { puertaFicheros.escribiendo { ContentVault.escribirFragmentoV3(contentKey, fichero, i, bytes) } }
                .onSuccess { storage.marcarFragmentoRecibido(msgIdHex, i, total) }
                .onFailure { Log.w(TAG, "Fragmento $i de ${msgIdHex.take(8)} no migrado", it) }
        }
        storage.deleteFragments(sender, msgIdHex)
    }

    /** Ya estan todos: se leen el nombre y el pie del propio fichero y nace la burbuja. */
    private fun completarEntrante(sender: String, msgIdHex: String, fichero: Fichero, total: Int, bucket: String) {
        val primero = ContentVault.leerFragmentoV3(contentKey, fichero, 0)
        val cabecera = primero?.let { AttachmentPayload.leerCabecera(it) }
        if (cabecera == null) {
            Log.w(TAG, "Adjunto ${msgIdHex.take(8)} de ${sender.take(8)} con cabecera ilegible: descartado")
            if (fichero.exists()) SecureDelete.wipe(fichero)
            storage.borrarTransferencia(msgIdHex)
            return
        }
        val ultimo = if (total == 1) primero else ContentVault.leerFragmentoV3(contentKey, fichero, total - 1) ?: return
        val penultimo = if (total >= 2) ContentVault.leerFragmentoV3(contentKey, fichero, total - 2) else null
        val ventana = AttachmentPayload.VENTANA_COLA
        val colaBytes = (penultimo?.let { it.copyOfRange(maxOf(0, it.size - ventana), it.size) } ?: ByteArray(0)) + ultimo
        val cola = AttachmentPayload.leerCola(colaBytes)
        val contenido = ContentVault.tamanoV3(fichero, cabecera.bytes, cola.bytes)
        if (contenido < 0) {
            Log.w(TAG, "Adjunto ${msgIdHex.take(8)} de ${sender.take(8)} no cuadra: descartado")
            if (fichero.exists()) SecureDelete.wipe(fichero)
            storage.borrarTransferencia(msgIdHex)
            return
        }
        if (cola.reel != null) {
            completarHistoriaEntrante(sender, msgIdHex, fichero, total, bucket, cabecera, cola)
            return
        }
        Log.i(TAG, "Adjunto ${msgIdHex.take(8)} de ${sender.take(8)} completo: $contenido B en $total fragmento(s)")
        storage.enqueueMessage(
            msgId = msgIdHex,
            peerId = sender,
            direction = "incoming",
            ciphertextBlob = ByteArray(0),
            bucketSize = bucket,
            body = cabecera.name,
            msgType = "attachment",
            totalFragments = total,
            ephemeralTtl = storage.getEphemeralTtl(sender),
            pie = cola.pie.ifBlank { null },
            unaVez = if (cola.unaVez) 1 else 0,
            cabeceraBytes = cabecera.bytes,
            colaBytes = cola.bytes,
        )
        storage.borrarTransferencia(msgIdHex)
        refresh()
        onIncomingText?.invoke(sender, TextoAviso.deAdjunto(cabecera.name, cola.pie, cola.unaVez))
        onMensajeEntrante?.invoke(sender, msgIdHex)
    }

    /** Ultimo refresco por un fragmento a medias: como mucho uno cada 1,5 s. */
    @kotlin.concurrent.Volatile private var ultimoRefrescoParcial = 0L

    private fun refrescarParcial() {
        val ahora = ahoraMs()
        if (ahora - ultimoRefrescoParcial >= 1500) {
            ultimoRefrescoParcial = ahora
            refresh()
        }
    }

    private fun receiveAck(sender: String, packet: Packet) {
        val ackedId = Packet.parseAckPayload(packet.payload)
        // H4 (2.22.2): solo se confirma lo que fue hacia quien confirma.
        if (!storage.esSalienteHacia(ackedId, sender)) {
            Log.w(TAG, "ACK de ${sender.take(8)} de algo que no le mande: se ignora")
            return
        }
        if (storage.messageState(ackedId) == "acked") return
        storage.markAcked(ackedId)
        // Cierra la ida y vuelta que abrio el «Entregado» del mismo id.
        Log.i(TAG, "Confirmado ${ackedId.take(8)}")
        // Una foto de perfil confirmada ya no se retransmite: fuera su sobre
        // de 16 KB, que solo engordaria la base.
        if (storage.storedMessage(ackedId)?.msgType == "perfil") storage.clearBlob(ackedId)
        // Un control del Buzón confirmado ya no sirve para nada: fuera la fila.
        if (storage.storedMessage(ackedId)?.msgType == "buzon") storage.deleteMessageRow(ackedId)
        // Lo mismo un PAGO de control (pedir dirección, dirección, no disponible).
        if (storage.storedMessage(ackedId)?.msgType == TIPO_PAGO_CONTROL) storage.deleteMessageRow(ackedId)
        // Y la señalización de una llamada (§15.2).
        if (storage.storedMessage(ackedId)?.msgType.let { it == TIPO_LLAMADA_CONTROL || it == TIPO_LLAMADA_AVISO }) storage.deleteMessageRow(ackedId)
        // Un paquete de claves (C-4) confirmado: fuera su sobre de 16 KB, como la foto.
        if (storage.storedMessage(ackedId)?.msgType == TIPO_CLAVES) storage.clearBlob(ackedId)
        // Si era un fragmento, el adjunto entero pasa a confirmado cuando lo
        // están todos sus fragmentos.
        val dash = ackedId.lastIndexOf('-')
        if (dash > 0) {
            val parent = ackedId.substring(0, dash)
            // Un fragmento confirmado ya no se retransmite: fuera su sobre de
            // 1 MB (1.18.0), que con un archivo grande son cientos.
            storage.clearBlob(ackedId)
            val transferencia = storage.transferencia(parent)?.takeIf { it.direccion == "outgoing" }
            if (transferencia != null) {
                // Mueve la ventana y reinicia el reloj del «se rinde» (1.20.0).
                storage.confirmarFragmentoTransferencia(parent)
                diferido.ejecutar { runCatching { avanzarTransferencias(transferencia.peerId) } }
            }
            if (storage.allFragmentsAcked(parent, transferencia?.totalFrag ?: 0)) {
                storage.markAcked(parent)
                if (transferencia != null) {
                    storage.setEstadoTransferencia(parent, "hecha")
                    cerrarCursor(parent)
                }
                onEntregado?.invoke(parent)
            }
        } else {
            onEntregado?.invoke(ackedId)
        }
        // Si era una copia de grupo: el sobre confirmado ya no se retransmite
        // (fuera el blob, que solo engorda la base) y la fila logica pasa a
        // confirmada cuando lo estan todas sus copias.
        storage.groupParentOf(ackedId)?.let { parent ->
            storage.clearBlob(ackedId)
            // 2.15 (§6): la copia confirmada suma en su padre y desaparece; con
            // 199 por mensaje, guardarla vacia solo engordaba la base. Un
            // control de grupo no es copia y se queda como estaba.
            storage.confirmarCopiaGrupo(ackedId, parent)
            if (storage.allGroupCopiesAcked(parent)) storage.markAcked(parent)
        }
        refresh()
    }

    /**
     * Deriva la sesión que propone un handshake **sin tocar nada**.
     *
     * Separado de [commitHandshake] a propósito. Cualquiera puede construir un
     * handshake con las claves públicas de otro —están en su invitación— y
     * sellarlo contra mi identidad. Si guardásemos el contacto y la sesión
     * antes de comprobar que el sobre se descifra, bastaría un handshake
     * inventado para reescribir la dirección onion de un contacto y mandar sus
     * mensajes a otro sitio, o para dejar la conversación rota para siempre.
     * Aquí solo se calcula; se guarda cuando el descifrado lo confirma.
     */
    private fun derivarSesionesDelHandshake(sender: String, handshake: HandshakeBlock): List<Pair<String, RatchetState>> {
        val senderIdentity = PublicIdentity(handshake.senderEd25519, handshake.senderMlDsa, handshake.senderX25519)
        if (senderIdentity.peerId != sender) {
            // El peer_id es un hash de la clave pública: si no cuadran, el
            // sobre miente sobre quién lo envía.
            Log.w(TAG, "Handshake con peer_id que no corresponde a su clave pública: descartado")
            return emptyList()
        }
        // La OTP, si el iniciador uso una: tiene que ser una que servimos
        // nosotros y nadie ha consumido. Se borra al confirmar el handshake.
        val otp = handshake.usedOneTimePrekey?.let { pub ->
            val priv = prekeys.otpPrivada(pub)
            if (priv == null) {
                Log.w(TAG, "Handshake de ${sender.take(8)} con una OTP que no tenemos (consumida o caducada): descartado")
                return emptyList()
            }
            mapOf(pub.hex() to priv)
        } ?: emptyMap()
        val inicial = X3DHInitialMessage(
            senderIdentity = senderIdentity,
            senderEphemeralPublic = handshake.ephemeralPublic,
            usedOneTimePrekey = handshake.usedOneTimePrekey,
            kemCiphertext = handshake.kemCiphertext,
        )
        val ratchets = prekeys.generaciones().map { g ->
            val secretos = X3DH.respond(
                mySignedPrekeyPrivate = g.signedPrekeyPrivateJca,
                myOneTimePrekeysPrivate = otp,
                myIdentity = identity,
                initialMessage = inicial,
                myKemPrivate = g.kemPrivate,
            )
            sha256Hex(g.bundle.signedPrekeyPublic) to RatchetState.initReceiver(
                secrets = secretos,
                ownDhPublic = g.bundle.signedPrekeyPublic,
                ownDhPrivate = g.signedPrekeyPrivateJca,
            )
        }

        val invitation = storage.invitation(handshake.inviteId)
        // H3 (2.22.2): un invite_id que no es de ninguna invitacion mia no crea
        // un contacto. Solo vale para rehacer la sesion de un contacto que YA
        // existe con esta misma identidad (su invitacion se pudo borrar despues).
        // Antes no se miraba nada: cualquiera con alguna invitacion mia entraba
        // inventando el id, aunque se hubiera revocado.
        if (invitation == null) {
            val existente = storage.listContacts().firstOrNull { it.peerId == sender }
            if (existente == null || existente.identidad != senderIdentity) {
                Log.w(TAG, "Handshake de ${sender.take(8)} con una invitacion que no existe: descartado")
                return emptyList()
            }
        }
        // R5: la invitacion de una presentacion es para UN miembro; la estafeta
        // que la relaya no puede gastarla.
        if (invitation?.paraPeer != null && invitation.paraPeer != sender) {
            Log.w(TAG, "Handshake de ${sender.take(8)} con una invitacion de presentacion que no es para el: descartado")
            return emptyList()
        }
        if (invitation != null && invitation.revoked) {
            // Revocar una invitacion tiene que servir para algo: si no, seria
            // un adorno y quien la tuviese podria seguir entrando.
            Log.w(TAG, "Handshake con una invitacion revocada: descartado")
            return emptyList()
        }
        // **Un solo uso.** Una invitacion se crea para una persona —eso ya lo
        // dice createInvitation— y en cuanto esa persona la ha usado, dejarla
        // abierta solo sirve para que entre alguien mas: quien fotografio el QR
        // de tu pantalla, o quien encontro el texto en el historial del chat
        // por el que se lo mandaste.
        //
        // La direccion .onion que va dentro no se puede ocultar, porque es
        // justo lo que la invitacion existe para comunicar. Lo que si se puede
        // es que el codigo deje de valer para colarse en cuanto cumple.
        //
        // Se compara con `usedBy` y no se revoca sin mas: el mismo contacto
        // tiene que poder volver a proponer sesion con esta invitacion. Ese es
        // el camino de "sesion rehecha" de onWire, el que arregla un peer que
        // reinstalo o una sesion que se desincronizo. Cerrarlo dejaria
        // conversaciones muertas sin forma de recuperarlas.
        if (invitation != null && invitation.useCount > 0 && invitation.usedBy != sender &&
            !invitacionMultiuso(invitation.inviteId)
        ) {
            Log.w(TAG, "Handshake de ${sender.take(8)} con una invitacion ya usada por otro: descartado")
            return emptyList()
        }

        return ratchets
    }

    /** Prueba a descifrar con cada candidato, en orden; el primero que abre, con su paquete. */
    private fun descifrarConAlguna(candidatos: List<RatchetState>, sessionBytes: ByteArray, aad: ByteArray): Pair<RatchetState, Packet>? {
        for (r in candidatos) {
            val paquete = try {
                decryptPacket(r, sessionBytes, aad)
            } catch (e: Exception) {
                continue
            }
            return r to paquete
        }
        return null
    }

    // ---------------- 2.22.2: candidatas y prueba de frescura (H1) ----------------

    /** Una candidata que se acaba de demostrar, para adoptarla con el ratchet que la demostro. */
    private class AdopcionPendiente(val candidata: SecureStorage.Candidata, val ratchet: RatchetState)

    /** Contactos con alguna candidata: para no consultar la base en cada sobre. */
    private val conCandidatas: MutableSet<String> = conjuntoSincronizado()

    @kotlin.concurrent.Volatile
    private var conCandidatasCargado = false

    private fun hayCandidatas(peerId: String): Boolean {
        if (!conCandidatasCargado) {
            conCandidatas.addAll(storage.peersConCandidatas())
            conCandidatasCargado = true
        }
        return peerId in conCandidatas
    }

    /** Los ACK de lo que abrio una candidata salen por ella (si no, quien la usa no los lee). */
    private val ackPorCandidata = mapaConcurrente<String, String>()

    private fun ackClave(peerId: String, msgIdHex: String) = "$peerId/$msgIdHex"

    /** La huella de un apreton: su efimera y su encapsulado, lo que lo hace unico. */
    private fun huellaDeApreton(h: HandshakeBlock): String = sha256Hex(h.ephemeralPublic + h.kemCiphertext)

    private fun spkDe(lista: List<Pair<String, RatchetState>>, r: RatchetState): String? =
        lista.firstOrNull { it.second === r }?.first

    /** Un paquete cuyo msg_id se guarda como recibido y se confirma con un ACK. */
    private fun esContenido(p: Packet): Boolean =
        p.msgType == MsgType.MESSAGE || p.msgType == MsgType.ATTACHMENT_FRAGMENT || p.msgType == MsgType.VOZ ||
            p.msgType == MsgType.PERFIL || p.msgType == MsgType.GRUPO || p.msgType == MsgType.CLAVES ||
            p.msgType == MsgType.PAGO || p.msgType == MsgType.LLAMADA

    /**
     * Prueba lo que la sesion vigente no abrio con cada candidata de [sender].
     * El estado de la que lo abre se guarda (ha avanzado). Con [sessionLock].
     */
    private fun descifrarConCandidatas(
        sender: String,
        sessionBytes: ByteArray,
        aad: ByteArray,
    ): Pair<Pair<SecureStorage.Candidata, RatchetState>, Packet>? {
        if (!hayCandidatas(sender)) return null
        for (c in storage.candidatas(sender)) {
            val estado = runCatching { RatchetStateCodec.decode(c.ratchetJson) }.getOrNull() ?: continue
            val paquete = try {
                decryptPacket(estado, sessionBytes, aad)
            } catch (e: PacketError) {
                storage.actualizarRatchetCandidata(c.hash, RatchetStateCodec.encode(estado))
                throw e
            } catch (e: Exception) {
                continue
            }
            storage.actualizarRatchetCandidata(c.hash, RatchetStateCodec.encode(estado))
            refrescarClavesSobre(sender)
            return (c to estado) to paquete
        }
        return null
    }

    /**
     * Una candidata nueva con la sesion que deriva un apreton nuevo de un
     * contacto que ya tiene sesion. No toca la vigente, ni la direccion, ni la
     * cuarentena, ni la cola: todo eso, al demostrarse. Con [sessionLock].
     */
    private fun crearCandidata(
        sender: String,
        handshake: HandshakeBlock,
        huella: String,
        ratchet: RatchetState,
        spk: String?,
        epocaVigente: Int,
    ): String {
        // La sesion anterior en lectura (§4.5) no es una candidata: no cuenta para el tope.
        val existentes = storage.candidatas(sender).filter { !it.anterior }
        // Como mucho dos: la mas vieja deja sitio (y queda rechazada para siempre).
        for (vieja in existentes.take(maxOf(0, existentes.size - MAX_CANDIDATAS + 1))) {
            storage.anotarApreton(vieja.hash, sender, APRETON_RECHAZADO, null)
            storage.borrarCandidata(vieja.hash)
        }
        storage.guardarCandidata(
            SecureStorage.Candidata(
                hash = huella, peerId = sender, ratchetJson = RatchetStateCodec.encode(ratchet),
                handshake = handshake.toBytes(), epoca0 = 0, epoca0Vigente = epocaVigente, creada = ahoraMs() / 1000.0,
            ),
        )
        storage.anotarApreton(huella, sender, APRETON_TENTATIVA, spk)
        hayCandidatas(sender)
        conCandidatas.add(sender)
        refrescarClavesSobre(sender)
        return huella
    }

    /**
     * La candidata se demostro (el otro dio un paso DH contra una clave
     * nuestra que solo existe en ella): pasa a ser LA sesion. Ahora si, lo que
     * antes se hacia en el acto: el contacto con la direccion del apreton, la
     * cuarentena levantada, la cola recifrada (fallo 79) y los ACK guardados
     * con la sesion vieja tirados (R8). Con [sessionLock].
     */
    private fun adoptarCandidata(sender: String, candidata: SecureStorage.Candidata, ratchet: RatchetState) {
        val handshake = HandshakeBlock.fromBytes(candidata.handshake)
        commitHandshake(sender, handshake, ratchet)
        guardarRatchet(sender, ratchet)
        storage.anotarApreton(candidata.hash, sender, APRETON_ADOPTADO, null)
        for (otra in storage.candidatas(sender)) {
            if (otra.hash != candidata.hash) storage.anotarApreton(otra.hash, sender, APRETON_RECHAZADO, null)
            storage.borrarCandidata(otra.hash)
        }
        conCandidatas.remove(sender)
        publicarClavesSobre(sender, ratchet)
        storage.setPendingHandshake(sender, null)
        storage.borrarAcksPendientes(sender)
        val estabaEnCuarentena = levantarCuarentena(sender)
        recifrarSalientes(sender, ratchet)
        if (estabaEnCuarentena) cifrarTextosDiferidos(sender, ratchet)
        storage.resetFalloSesion(sender)
        Log.i(TAG, "Sesión rehecha con ${sender.take(8)}: la candidata se demostro")
        // 2.24.0 (§10.9): el intento de curacion, si lo habia, se cierra con
        // exito tambien cuando es el OTRO quien rehizo y yo adopte lo suyo.
        // Y T1 sale aqui aunque yo no tuviera intento (§6: «en los dos
        // aparatos»); visto por Tor real el 29-10: solo salia en el que rehizo.
        cerrarIntento(sender, exito = true, avisarSinIntento = true)
    }

    /** La vigente se demostro, o las candidatas caducaron: fuera todas, rechazadas para siempre. */
    private fun descartarCandidatas(sender: String, motivo: String) {
        bloqueado(sessionLock) {
            val todas = storage.candidatas(sender)
            for (c in todas) {
                storage.anotarApreton(c.hash, sender, APRETON_RECHAZADO, null)
                storage.borrarCandidata(c.hash)
            }
            conCandidatas.remove(sender)
            if (todas.isNotEmpty()) {
                refrescarClavesSobre(sender)
                Log.i(TAG, "Candidatas de ${sender.take(8)} descartadas: $motivo")
            }
        }
    }

    /**
     * Un relleno normal por la candidata: si el otro de verdad la usa, lo lee y
     * su siguiente paquete da el paso DH que la demuestra. Cero bytes nuevos en
     * el cable. Nunca contenido real: una candidata sin demostrar podria ser de
     * quien falsifico el apreton.
     *
     * 2.23.1 (E): si no llega, **se reintenta como el apreton**: los mismos
     * bytes, con el calendario de [RetryPolicy] y rindiendose a las 24 h. Hasta
     * la 2.23.0 salia una vez, y si el otro no estaba en ese instante la
     * candidata se quedaba sin demostrar hasta que el otro escribiera algo nuevo
     * (y lo que el mandaba mientras iba por la vigente, que el otro ya no lee).
     * Se deja de insistir cuando llega, cuando la candidata ya no esta
     * (adoptada, rechazada, caducada) y cuando el contacto ya no esta.
     */
    private fun enviarSondeoCandidata(sender: String, huella: String) {
        val direccion = storage.getOnionAddress(sender) ?: return
        val sobre = bloqueado(sessionLock) {
            val c = storage.candidatas(sender).firstOrNull { it.hash == huella } ?: return
            val estado = RatchetStateCodec.decode(c.ratchetJson)
            if (estado.chainKeySend == null) return
            val bytes = encryptPacket(estado, Packet.newDummy(), conversationAad(this.peerId, sender), cola = null)
            storage.actualizarRatchetCandidata(huella, RatchetStateCodec.encode(estado))
            sellar(sender, estado, bytes, conHandshake = false)
        }
        val ok = runCatching { transport.send(direccion, sobre) }.getOrDefault(false)
        Log.i(TAG, "Sondeo a la candidata de ${sender.take(8)}: ${if (ok) "entregado" else "sin entregar"}")
        val ahora = ahoraMs() / 1000.0
        if (ok) {
            olvidarSondeo(sender)
        } else {
            guardarSondeo(sender, SondeoPendiente(huella, sobre, ahora, 1, ahora + RetryPolicy.nextBackoff(0)))
        }
    }

    /** El sondeo que espera a salir hacia un contacto (uno: el de su ultima candidata). */
    private class SondeoPendiente(val huella: String, val sobre: ByteArray, val creado: Double, val intentos: Int, val siguiente: Double)

    /** La respuesta al sondeo que espera a salir (el relleno de [confirmarQueMeLee]). */
    private class RespuestaPendiente(val creado: Double, val intentos: Int, val siguiente: Double)

    private val sondeos = mapaConcurrente<String, SondeoPendiente>()
    private val respuestas = mapaConcurrente<String, RespuestaPendiente>()

    @kotlin.concurrent.Volatile
    private var sondeosCargados = false

    private fun cargarSondeos() {
        if (sondeosCargados) return
        sondeosCargados = true
        for (c in storage.listContacts()) {
            storage.getSetting(PREFIJO_SONDEO + c.peerId)?.let { v ->
                val p = v.split(';')
                val s = runCatching { SondeoPendiente(p[0], p[4].deHex(), p[1].toDouble(), p[2].toInt(), p[3].toDouble()) }.getOrNull()
                if (s == null) storage.borrarAjuste(PREFIJO_SONDEO + c.peerId) else sondeos.getOrPut(c.peerId) { s }
            }
            storage.getSetting(PREFIJO_RESPUESTA_SONDEO + c.peerId)?.let { v ->
                val p = v.split(';')
                val r = runCatching { RespuestaPendiente(p[0].toDouble(), p[1].toInt(), p[2].toDouble()) }.getOrNull()
                if (r == null) storage.borrarAjuste(PREFIJO_RESPUESTA_SONDEO + c.peerId) else respuestas.getOrPut(c.peerId) { r }
            }
        }
    }

    private fun guardarSondeo(peerId: String, s: SondeoPendiente) {
        cargarSondeos()
        sondeos[peerId] = s
        storage.setSetting(PREFIJO_SONDEO + peerId, "${s.huella};${s.creado};${s.intentos};${s.siguiente};${s.sobre.aHex()}")
    }

    private fun olvidarSondeo(peerId: String) {
        sondeos.remove(peerId)
        storage.borrarAjuste(PREFIJO_SONDEO + peerId)
    }

    private fun guardarRespuesta(peerId: String, r: RespuestaPendiente) {
        cargarSondeos()
        respuestas[peerId] = r
        storage.setSetting(PREFIJO_RESPUESTA_SONDEO + peerId, "${r.creado};${r.intentos};${r.siguiente}")
    }

    private fun olvidarRespuesta(peerId: String) {
        respuestas.remove(peerId)
        storage.borrarAjuste(PREFIJO_RESPUESTA_SONDEO + peerId)
    }

    /** Los sondeos y las respuestas a los que ya les toca, desde el tick de la cola. */
    private fun reintentarSondeos(soloPeer: String?) {
        cargarSondeos()
        if (sondeos.isEmpty() && respuestas.isEmpty()) return
        val ahora = ahoraMs() / 1000.0
        for (peerId in sondeos.keys.toList()) {
            if (soloPeer != null && peerId != soloPeer) continue
            val s = sondeos[peerId] ?: continue
            val direccion = storage.getOnionAddress(peerId)
            if (direccion == null || ahora - s.creado > RetryPolicy.GIVE_UP_SECONDS ||
                storage.candidatas(peerId).none { it.hash == s.huella }
            ) {
                olvidarSondeo(peerId)
                continue
            }
            if (ahora < s.siguiente) continue
            val marca = "sondeo:$peerId"
            if (!enVuelo.add(marca)) continue
            try {
                val backoff = RetryPolicy.nextBackoff(s.intentos)
                if (runCatching { transport.send(direccion, s.sobre) }.getOrDefault(false)) {
                    Log.i(TAG, "Sondeo a la candidata de ${peerId.take(8)} entregado al intento ${s.intentos + 1}")
                    if (sondeos[peerId] === s) olvidarSondeo(peerId)
                } else if (sondeos[peerId] === s) {
                    guardarSondeo(peerId, SondeoPendiente(s.huella, s.sobre, s.creado, s.intentos + 1, ahoraMs() / 1000.0 + backoff))
                }
            } finally {
                enVuelo.remove(marca)
            }
        }
        for (peerId in respuestas.keys.toList()) {
            if (soloPeer != null && peerId != soloPeer) continue
            val r = respuestas[peerId] ?: continue
            if (storage.listContacts().none { it.peerId == peerId } || ahora - r.creado > RetryPolicy.GIVE_UP_SECONDS) {
                olvidarRespuesta(peerId)
                continue
            }
            if (ahora < r.siguiente) continue
            val marca = "respuesta:$peerId"
            if (!enVuelo.add(marca)) continue
            try {
                val backoff = RetryPolicy.nextBackoff(r.intentos)
                if (runCatching { sendDummy(peerId) }.getOrDefault(false)) {
                    Log.i(TAG, "Respuesta al sondeo de ${peerId.take(8)} entregada al intento ${r.intentos + 1}")
                    if (respuestas[peerId] === r) olvidarRespuesta(peerId)
                } else if (respuestas[peerId] === r) {
                    guardarRespuesta(peerId, RespuestaPendiente(r.creado, r.intentos + 1, ahoraMs() / 1000.0 + backoff))
                }
            } finally {
                enVuelo.remove(marca)
            }
        }
    }

    /** Para las pruebas: intentos del sondeo pendiente hacia [peerId], o null si no hay. */
    internal fun sondeoPendienteDe(peerId: String): Int? {
        cargarSondeos()
        return sondeos[peerId]?.intentos
    }

    /**
     * Lo que manda el que rehizo (o el que inicio) cuando el otro le escribe por
     * fin en la sesion nueva: deja de adjuntar el apreton y le contesta con un
     * relleno, que da el paso DH con el que el otro demuestra la candidata.
     * 2.23.1 (E): si ese relleno no sale, se reintenta como el sondeo.
     */
    private fun confirmarQueMeLee(sender: String) {
        if (storage.getPendingHandshake(sender) == null) return
        storage.setPendingHandshake(sender, null)
        diferido.ejecutar {
            val ok = runCatching { sendDummy(sender) }.getOrDefault(false)
            if (!ok) {
                val ahora = ahoraMs() / 1000.0
                runCatching { guardarRespuesta(sender, RespuestaPendiente(ahora, 1, ahora + RetryPolicy.nextBackoff(0))) }
            }
        }
    }

    /** En el tick general: candidatas de mas de 7 dias sin demostrar, y la poda del registro. */
    private fun mantenimientoCandidatas() {
        val ahora = ahoraMs() / 1000.0
        for (peer in storage.peersConCandidatas()) {
            val todasViejas = storage.candidatas(peer).filter { ahora - it.creada > CANDIDATA_CADUCA_S }
            // 2.24.0 (§4.5): la sesion anterior en lectura caduca a los 7 dias
            // sin decir nada: no es una candidata que nadie propusiera.
            val anteriores = todasViejas.filter { it.anterior }
            if (anteriores.isNotEmpty()) {
                bloqueado(sessionLock) {
                    for (a in anteriores) storage.borrarCandidata(a.hash)
                    if (storage.candidatas(peer).isEmpty()) conCandidatas.remove(peer)
                    refrescarClavesSobre(peer)
                }
                Log.i(TAG, "Sesion anterior con ${peer.take(8)} olvidada a los 7 dias")
            }
            val viejas = todasViejas.filter { !it.anterior }
            if (viejas.isEmpty()) continue
            // 2.23.1 (D): si la vigente ha dado pasos desde que aparecio la
            // candidata, la vigente funciona y la candidata era una repeticion
            // (sin la regla del msg_id, un apreton de antes del registro la
            // crea): se tira sin decir nada. Solo se avisa si desde entonces
            // no ha llegado nada por la vigente.
            val vigenteViva = bloqueado(sessionLock) {
                val epoca = session(peer)?.epocaRecv ?: return@bloqueado false
                viejas.all { epoca > it.epoca0Vigente }
            }
            bloqueado(sessionLock) {
                for (c in viejas) {
                    storage.anotarApreton(c.hash, peer, APRETON_RECHAZADO, null)
                    storage.borrarCandidata(c.hash)
                }
                if (storage.candidatas(peer).isEmpty()) conCandidatas.remove(peer)
                refrescarClavesSobre(peer)
            }
            if (vigenteViva) {
                Log.i(TAG, "Candidata de ${peer.take(8)} sin demostrar en 7 dias y la vigente viva: era una repeticion")
                continue
            }
            // Se queda la vigente y se dice: alguien propuso una sesion que no se demostro.
            repeat(FALLOS_SESION_ROTA) { storage.bumpFalloSesion(peer) }
            Log.w(TAG, "Candidata de ${peer.take(8)} sin demostrar en 7 dias: se queda la vigente")
        }
        storage.podarApretones(prekeys.generaciones().map { sha256Hex(it.bundle.signedPrekeyPublic) }.toSet())
        storage.podarFallosYToques()
    }

    // ---------------- 2.24.0: la recuperacion invisible (docs/diseno-recuperacion-invisible.md) ----------------

    /**
     * Para las pruebas de convivencia (§4.7): este motor se comporta como una
     * 2.23.1. No sirve C-3, no manda ni lee C-4 (lo confirma y lo tira), no se
     * cura solo, no desempata, no conserva la sesion anterior ni cuenta
     * señales de vida. Nunca en produccion.
     */
    internal var compatibilidad2231: Boolean = false

    /**
     * Solo para la prueba de control de O225 (`PresentacionGrupoO212JvmTest`):
     * este motor presenta como antes del arreglo (el saludo sale una vez, y la
     * presentacion que llega antes que su lista se tira). Nunca en produccion.
     */
    internal var pruebaComoAntesDeO225: Boolean = false

    /** Retardo maximo del paquete C-4 tras rotar (0-24 h, §3.2); las pruebas lo acortan. */
    internal var retardoClavesMaxS: Double = RETARDO_CLAVES_MAX_S

    /**
     * Las pruebas que ejercitan el camino MANUAL de siempre («Rehacer la
     * sesion», la restauracion de una copia, la cola recifrada) lo apagan para
     * que la cura automatica no se les adelante. En produccion, siempre true.
     */
    internal var curacionAutomatica: Boolean = true

    /** Lo que espera el que no rehace tras tocar (§4.3); las pruebas lo acortan. */
    internal var esperaToqueS: Double = ESPERA_TOQUE_S

    /** T1 (§6): la sesion con este contacto se acaba de restablecer. La interfaz pinta la linea y, si quiere, avisa. */
    var onConversacionRestablecida: ((peerId: String) -> Unit)? = null

    // ---- Lo retenido con el almacen cerrado (§4.8 regla 5) ----

    /**
     * Los sobres que la recepcion bloqueada guardo sin abrir, en orden de
     * llegada, antes del mantenimiento de prekeys. Y a cada remitente que
     * escribio mientras el almacen estaba cerrado se le manda un relleno con
     * un retardo corto: es la **señal de vida** que su cola necesita para
     * volver a mandar lo que el buzon lleno descarto mientras el lo veia
     * «entregado» (§4.8 reglas 2 y 3; prueba 6 del diseño). Es un sobre por
     * remitente, repartido en segundos, no una rafaga.
     */
    private fun procesarRetenidos(retenidos: List<ByteArray>) {
        var abiertos = 0
        val remitentes = LinkedHashSet<String>()
        for (sobre in retenidos) {
            storage.ultimoRemitenteAbierto = null
            val ok = runCatching { procesarSobre(sobre, dePaquete = false) }.getOrDefault(false)
            if (ok) {
                abiertos++
                storage.ultimoRemitenteAbierto?.let { remitentes.add(it) }
            }
        }
        Log.i(TAG, "Sobres retenidos: ${retenidos.size}, $abiertos abiertos, de ${remitentes.size} contactos; antes del mantenimiento de prekeys")
        if (remitentes.isEmpty() || compatibilidad2231) return
        diferido.ejecutar {
            for (peer in remitentes) {
                Pestillo(1).esperar(1_000L + CryptoPrimitives.randomInt(9_000).toLong())
                runCatching { sendDummy(peer) }.onFailure { Log.w(TAG, "Relleno tras desbloquear a ${peer.take(8)} fallido", it) }
            }
        }
    }

    // ---- Señales de vida y lo que reviven (§4.8 reglas 1-3, §2.8, §10.3, §10.4) ----

    /**
     * Algo SUYO y autenticado acaba de llegar: la señal que dice que el
     * contacto esta vivo (una entrega al onion no lo es: un telefono con el
     * PIN puesto acepta el flujo y no contesta nada). Con ella: lo que se le
     * mando y espera se revive (una vez por hora; recifrado si el llevaba
     * mas de una hora callado), se mira S1 y, si hay una curacion esperando
     * paquete, se vuelve a pedir. Todo en otro hilo: abre Tor.
     */
    private fun senalDeVida(peerId: String) {
        if (compatibilidad2231) return
        val ahora = ahoraMs() / 1000.0
        val anterior = runCatching { storage.anotarSenalDeVida(peerId, ahora) }.getOrNull()
        // Sin señal anterior apuntada (recien emparejado, o la primera tras
        // actualizar a la 2.24.0) no hay silencio que medir: los mismos bytes
        // salen una vez por señal, que para eso estan.
        val silencio = anterior != null && ahora - anterior >= SILENCIO_RECIFRAR_S
        diferido.ejecutar {
            runCatching { revivirSalientes(peerId, recifrar = silencio) }.onFailure { Log.w(TAG, "Revivir hacia ${peerId.take(8)} fallo", it) }
            runCatching {
                if (storage.meEscribeSinLeerme(peerId, INTENTOS_SIN_ACK)) curar(peerId)
                curacionDe(peerId)?.let { c -> if (c.fase == FASE_ESPERANDO_PAQUETE) ejecutarPasoDeCuracion(peerId, c) }
            }.onFailure { Log.w(TAG, "Curacion con ${peerId.take(8)} tras su señal fallo", it) }
        }
    }

    /**
     * Lo entregado sin confirmar y lo rendido hacia [peerId] vuelve a la
     * cola al primer signo de vida suyo (§4.8 regla 3 con §10.4): lo
     * `failed` se recifra con la sesion vigente y el **mismo id** (el
     * receptor que ya lo tenia lo reconoce y solo confirma); lo entregado
     * sin confirmar se recifra solo si [recifrar] (≥ 1 h de silencio: con
     * miles de rellenos por medio los mismos bytes caerian fuera de la
     * ventana de claves omitidas del otro y contarian como fallo); si no,
     * los mismos bytes saldran una vez por señal (`requeueExpiredUnconfirmed`).
     * Lo que no se puede reconstruir sale tal cual. Como mucho una vez por
     * hora y dentro del tope de 7 dias (`salientesParaRevivir`).
     */
    private fun revivirSalientes(peerId: String, recifrar: Boolean) {
        val ahora = ahoraMs() / 1000.0
        val filas = storage.salientesParaRevivir(peerId, horaMinima = ahora - SILENCIO_RECIFRAR_S, topeDesde = ahora - TOPE_REVIVIR_S)
        if (filas.isEmpty() || peerId in enCuarentena) return
        var recifrados = 0
        var revividos = 0
        bloqueado(sessionLock) {
            val ratchet = session(peerId)
            val enCola = storage.salientesEnCola(peerId).associateBy { it.id }
            val fragmentos = HashMap<String, List<Packet>?>()
            for (f in filas) {
                val m = enCola[f.id]
                val hayQueRecifrar = m != null && ratchet != null && (f.state == "failed" || (f.state == "sent_unconfirmed" && recifrar))
                val packet = if (hayQueRecifrar) runCatching { paqueteParaRecifrar(peerId, m!!, fragmentos) }.getOrNull() else null
                if (packet != null && ratchet != null) {
                    val sessionBytes = cifrar(ratchet, packet, peerId)
                    val envelope = sellar(peerId, ratchet, sessionBytes, conHandshake = true)
                    guardarRatchet(peerId, ratchet)
                    storage.reemplazarSobreRevivido(f.id, envelope, ahora)
                    recifrados++
                } else {
                    storage.marcarRevivido(f.id, ahora)
                    revividos++
                }
            }
        }
        Log.i(TAG, "Señal de vida de ${peerId.take(8)}: $recifrados en cola recifrados, $revividos revividos")
    }

    // ---- C-4: el paquete de prekeys por el ratchet (§3.2, §4.1, §10.2, §10.10) ----

    /**
     * Si la generacion vigente todavia no se le ha mandado a los contactos,
     * se encola a cada uno con sesion una fila `claves` **programada** con un
     * retardo aleatorio de 0 a [retardoClavesMaxS]: nace fuera del alcance de
     * `adelantarPendientes`, `scheduleNow` y `retryNow` (§10.2), y entra en la
     * cola al vencer (`enviarProgramados`). Sin el retardo, una rafaga de N
     * sobres grandes cada semana revelaria cuantos contactos hay. Una vez al
     * actualizar a la 2.24.0, tras cada rotacion y tras `rotarAhora`.
     */
    private fun anunciarClavesSiToca() {
        if (compatibilidad2231) return
        val vigente = prekeys.vigente().bundle
        if (vigente.firmaV3 == null) return
        val marca = sha256Hex(vigente.signedPrekeyPublic)
        if (storage.getSetting(AJUSTE_CLAVES_ANUNCIADAS) == marca) return
        val paquete = PaqueteClaves.encode(vigente)
        val ahora = ahoraMs() / 1000.0
        var n = 0
        for (c in storage.listContacts()) {
            if (c.peerId == peerId || c.bloqueado || c.pendiente || c.identidad == null || c.panicoRecibido != null) continue
            val conSesion = bloqueado(sessionLock) { sessions.containsKey(c.peerId) || storage.loadRatchetStateJson(c.peerId) != null }
            if (!conSesion) continue
            val id = nuevoIdDeMensaje()
            val retardo = CryptoPrimitives.randomInt(maxOf(1, (retardoClavesMaxS * 1000).toInt())) / 1000.0
            storage.enqueueMessage(
                msgId = id, peerId = c.peerId, direction = "outgoing", ciphertextBlob = paquete,
                bucketSize = "TEXT_LARGE", body = null, msgType = TIPO_CLAVES, initialState = "programado",
            )
            storage.setProgramado(id, ahora + retardo)
            n++
        }
        storage.setSetting(AJUSTE_CLAVES_ANUNCIADAS, marca)
        Log.i(TAG, "Paquete de claves (C-4) programado para $n contactos en las proximas ${(retardoClavesMaxS / 3600).toInt()} h")
    }

    /** Una fila `claves` vencida: se cifra con la sesion de AHORA y pasa a la cola. En cuarentena espera (§10.10). */
    private fun activarClavesProgramadas(m: SecureStorage.StoredMessage) {
        bloqueado(sessionLock) {
            if (m.peerId in enCuarentena) return
            val ratchet = session(m.peerId)
            if (ratchet == null) {
                storage.deleteMessage(m.id)
                return
            }
            val packet = Packet.newMessage(PaqueteClaves.encode(prekeys.vigente().bundle), MsgType.CLAVES).copy(msgId = m.id.aBytes(16))
            val sessionBytes = cifrar(ratchet, packet, m.peerId)
            val envelope = sellar(m.peerId, ratchet, sessionBytes, conHandshake = true)
            guardarRatchet(m.peerId, ratchet)
            storage.activarDiferido(m.id, envelope, packet.bucket)
        }
        Log.i(TAG, "Paquete de claves (C-4) a ${m.peerId.take(8)}: en la cola")
    }

    /** El paquete C-4 de [sender]: se verifica con SU identidad guardada, se guarda si es mas nuevo y se confirma. Nunca se pinta. */
    private fun receiveClaves(sender: String, packet: Packet) {
        val contacto = storage.listContacts().firstOrNull { it.peerId == sender }
        val suya = contacto?.identidad
        val bundle = if (suya != null) PaqueteClaves.decode(packet.payload, suya) else null
        if (bundle == null) {
            Log.w(TAG, "Paquete de claves de ${sender.take(8)} que no verifica con su identidad: se confirma y se tira")
        } else {
            val actual = storage.clavesVigentes(sender)
            // No se rechaza por nuestro reloj (§2.7): se guarda y se decide al usarlo con margen (§4.2).
            if (actual == null || bundle.caduca > actual.caduca) {
                storage.setClavesVigentes(sender, packet.payload, bundle.caduca, ahoraMs() / 1000.0)
                Log.i(TAG, "Paquete de claves (C-4) de ${sender.take(8)} guardado: caduca el dia ${bundle.caduca}")
            }
        }
        sendAck(sender, packet.msgId, null)
    }

    // ---- C-3: la peticion autenticada del paquete, atendida (§3.1, §10.5) ----

    /** Un punto X25519 valido y fijo (u = 9): el mismo trabajo cuando el que pide no es contacto. */
    private val puntoFijo = ByteArray(32).also { it[0] = 9 }

    /**
     * Sirve mi paquete vigente, con una OTP nueva atada a ese contacto, a
     * quien demuestre con el MAC que es un contacto mio. **En tiempo
     * constante tambien para «no es contacto»** (§10.5): sin su identidad no
     * se puede verificar el MAC, asi que se calcula siempre X25519 + HMAC
     * (contra un punto fijo si no hay contacto), se genera y se tira la OTP,
     * y se contesta «no disponible» del mismo tamaño. Si no, el tiempo seria
     * un oraculo de «este contacto existe» (H10). Nonce 72 h en la base, hora
     * ±24 h, freno de tres servidas por contacto y dia.
     */
    private fun atenderPeticionDeContacto(request: ByteArray): ByteArray? {
        val pedida = PeticionPaqueteV3.decode(request) ?: return Invitation.encodeRespuesta(null)
        val ahora = ahoraMs() / 1000
        val contacto = storage.listContacts().firstOrNull { it.peerId == pedida.emisorPeerId }
        val suya = if (contacto != null && !contacto.bloqueado && !contacto.pendiente) contacto.identidad else null
        val clave = PeticionPaqueteV3.clave(identity.x25519.jcaPrivate, suya?.x25519Public ?: puntoFijo, this.peerId, pedida.emisorPeerId)
        val macValido = PeticionPaqueteV3.verificar(clave, receptor = this.peerId, pedida = pedida, ahoraSegundos = ahora)
        val valida = macValido && suya != null
        // El nonce y el freno solo se apuntan cuando el MAC es suyo (si no, un
        // tercero llenaria la base); el que no lo es paga una lectura igual.
        val nonceNuevo = if (valida) storage.toqueNuevo("pcif:" + pedida.nonce.aHex(), pedida.emisorPeerId) else { storage.getSetting("pcif.nada"); false }
        val dentroDelFreno = if (valida && nonceNuevo) dentroDelFrenoPcif(pedida.emisorPeerId, ahora) else { storage.getSetting(PREFIJO_PCIF_LOTE + pedida.emisorPeerId); false }
        // El id de la OTP agrupa las de cada contacto para el tope de
        // `PrekeyStore`. Hexadecimal, porque `prekeys.bin` lo guarda en binario
        // (con «peer:» la escritura fallaba y envenenaba todas las siguientes:
        // visto el 29-10 por Tor real). «c3» + peer_id son 34 caracteres: no
        // puede coincidir con un invite_id, que son 32.
        val otp = prekeys.nuevaOtp(ID_OTP_C3 + pedida.emisorPeerId)
        if (!valida || !nonceNuevo || !dentroDelFreno) {
            prekeys.consumirOtp(otp)
            if (valida) Log.i(TAG, "Peticion C-3 de ${pedida.emisorPeerId.take(8)} no servida: ${if (!nonceNuevo) "nonce repetido" else "freno de tres"}")
            return Invitation.encodeRespuesta(null)
        }
        val b = prekeys.vigente().bundle
        val bundle = PrekeyBundle(b.identity, b.signedPrekeyPublic, listOf(otp), b.kemPublic, b.firma, b.capacidades, b.caduca, b.firmaV3)
        val inviteId = storage.myInviteId(pedida.emisorPeerId) ?: PeticionPaqueteV3.INVITE_ID_CEROS
        Log.i(TAG, "Peticion C-3 de ${pedida.emisorPeerId.take(8)}: se sirve el paquete vigente con una OTP")
        return Invitation.encodeRespuesta(Invitation.encodeBytes(inviteId, address, displayName, bundle, Invitation.VERSION_5))
    }

    /** Como el freno del toque: «inicio;cuantas» en los ajustes, [FRENO_PCIF] por contacto cada 24 h. */
    private fun dentroDelFrenoPcif(peerId: String, ahora: Long): Boolean {
        val clave = PREFIJO_PCIF_LOTE + peerId
        val partes = storage.getSetting(clave)?.split(';')
        val inicio = partes?.getOrNull(0)?.toLongOrNull()
        val cuantas = partes?.getOrNull(1)?.toIntOrNull() ?: 0
        return when {
            inicio == null || ahora - inicio > FRENO_TOQUE_S -> { storage.setSetting(clave, "$ahora;1"); true }
            cuantas < FRENO_PCIF -> { storage.setSetting(clave, "$inicio;${cuantas + 1}"); true }
            else -> false
        }
    }

    // ---- La sesion anterior en lectura (§4.5) ----

    /**
     * La sesion vigente, antes de sustituirla, se guarda como «anterior»
     * (misma tabla que las candidatas, con la marca): sus claves de sobre
     * siguen abriendo lo que el otro selle con ella, y lo que descifre se lee
     * y se confirma por ella. Si ya hay una anterior (un segundo apreton del
     * mismo intento), se conserva ESA: la nueva sin demostrar no sustituye a
     * la que si funcionaba (§10.6). Con [sessionLock].
     */
    private fun conservarSesionAnterior(peerId: String) {
        val existentes = storage.candidatas(peerId)
        if (existentes.any { it.anterior }) return
        val vigente = session(peerId) ?: return
        if (vigente.chainKeyRecv == null && vigente.epocaRecv == 0) return
        storage.guardarCandidata(
            SecureStorage.Candidata(
                hash = "anterior:$peerId", peerId = peerId, ratchetJson = RatchetStateCodec.encode(vigente),
                handshake = ByteArray(0), epoca0 = 0, epoca0Vigente = 0, creada = ahoraMs() / 1000.0, anterior = true,
            ),
        )
        hayCandidatas(peerId)
        conCandidatas.add(peerId)
        Log.i(TAG, "Sesion anterior con ${peerId.take(8)} conservada en lectura")
    }

    /** Fuera la anterior: la nueva se demostro (o el otro rehizo y se adopto lo suyo). */
    private fun olvidarSesionAnterior(peerId: String) {
        val anteriores = storage.candidatas(peerId).filter { it.anterior }
        if (anteriores.isEmpty()) return
        for (a in anteriores) storage.borrarCandidata(a.hash)
        if (storage.candidatas(peerId).isEmpty()) conCandidatas.remove(peerId)
        refrescarClavesSobre(peerId)
    }

    // ---- La curacion (§4.3, §4.4, §10.1, §10.6, §10.8, §10.9) ----

    /** El estado de un intento de curacion con un contacto. Vive en `curacion.<peer>` para sobrevivir al proceso. */
    private class Curacion(
        var inicio: Double,
        var fase: String,
        var apretones: Int = 0,
        var toqueEn: Double = 0.0,
        var apretonEn: Double = 0.0,
        var apretonOtp: Boolean = false,
        var leidoPorAnteriorEn: Double = 0.0,
        var manualEn: Double = 0.0,
        var toqueRecibidoEn: Double = 0.0,
        var rehice: Boolean = false,
        var peticiones: Int = 0,
        var ultimaPeticionEn: Double = 0.0,
        /** 2.24.1: algo suyo abrio con una sesion (vigente, candidata o anterior) durante el intento. */
        var leidoEn: Double = 0.0,
        /** 2.24.1: algo suyo abrio con la sesion VIGENTE (la nueva, si rehice): ya la tiene. */
        var leidoPorVigenteEn: Double = 0.0,
    ) {
        fun serializar(): String =
            "$inicio;$fase;$apretones;$toqueEn;$apretonEn;${if (apretonOtp) 1 else 0};$leidoPorAnteriorEn;$manualEn;$toqueRecibidoEn;${if (rehice) 1 else 0};$peticiones;$ultimaPeticionEn;$leidoEn;$leidoPorVigenteEn"

        companion object {
            fun leer(v: String): Curacion? = runCatching {
                val p = v.split(';')
                Curacion(
                    p[0].toDouble(), p[1], p[2].toInt(), p[3].toDouble(), p[4].toDouble(), p[5] == "1",
                    p[6].toDouble(), p[7].toDouble(), p[8].toDouble(), p[9] == "1", p[10].toInt(), p[11].toDouble(),
                    // Los intentos guardados por la 2.24.0 no traen estos campos.
                    p.getOrNull(12)?.toDoubleOrNull() ?: 0.0,
                    p.getOrNull(13)?.toDoubleOrNull() ?: 0.0,
                )
            }.getOrNull()
        }
    }

    private val curaciones = mapaConcurrente<String, Curacion>()

    @kotlin.concurrent.Volatile
    private var curacionesCargadas = false

    private fun cargarCuraciones() {
        if (curacionesCargadas) return
        curacionesCargadas = true
        for ((clave, valor) in storage.ajustesConPrefijo(PREFIJO_CURACION)) {
            val peer = clave.removePrefix(PREFIJO_CURACION)
            val c = Curacion.leer(valor)
            if (c == null) storage.borrarAjuste(clave) else curaciones.getOrPut(peer) { c }
        }
    }

    private fun curacionDe(peerId: String): Curacion? {
        cargarCuraciones()
        return curaciones[peerId]
    }

    private fun guardarCuracion(peerId: String, c: Curacion) {
        cargarCuraciones()
        curaciones[peerId] = c
        storage.setSetting(PREFIJO_CURACION + peerId, c.serializar())
    }

    /** El de `peer_id` menor rehace; el otro toca y espera (§4.3). Fijo para la pareja, sin reloj y sin quien invito. */
    private fun soyElQueRehace(peerId: String): Boolean = this.peerId < peerId

    /**
     * Abre (o continua) un intento de curacion con [peerId] (§4.3). Lo
     * disparan S1 (me escribe y no me lee), S2 (su toque) y S3 (tres sobres
     * de sesion que no descifran); lo manual, «Arreglar la conversacion»
     * (T5), salta el freno una vez por hora. Nunca con bloqueados, con
     * panico recibido, pendientes de claves, de 1.x o en cuarentena (§10.9).
     * Un intento automatico por contacto cada 24 h; dentro, como mucho dos
     * apretones. Bloquea (Tor, por C-3): desde el hilo diferido.
     *
     * @return true si se abrio o empujo un intento.
     */
    fun curar(peerId: String, manual: Boolean = false): Boolean {
        if (compatibilidad2231 || peerId == this.peerId) return false
        if (!manual && !curacionAutomatica) return false
        val contacto = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return false
        if (contacto.identidad == null || contacto.bloqueado || contacto.pendiente || contacto.panicoRecibido != null || contacto.caducado) return false
        if (peerId in enCuarentena) return false
        val ahora = ahoraMs() / 1000.0
        val actual = curacionDe(peerId)
        // Ya hay un apreton mio en vuelo hacia el (lo acabo de rehacer, a mano
        // o por un emparejamiento nuevo) y aun no ha contestado: la señal que
        // dispara esto es justo la que ese apreton va a resolver. No se rehace
        // otra vez encima; el intento se abre como «rehaciendo» y la revision
        // hace lo de siempre (demostrada, segundo apreton con paquete fresco).
        if (!manual && actual == null && storage.getPendingHandshake(peerId) != null) {
            val c = Curacion(inicio = ahora, fase = FASE_REHACIENDO, apretones = 1, apretonEn = ahora, rehice = true)
            guardarCuracion(peerId, c)
            Log.i(TAG, "Curacion con ${peerId.take(8)}: intento abierto sobre el apreton que ya esta en vuelo")
            return true
        }
        val c: Curacion
        if (actual != null && ahora - actual.inicio < FRENO_CURAR_S) {
            if (manual) {
                if (ahora - actual.manualEn < FRENO_MANUAL_S) return false
                actual.manualEn = ahora
                actual.apretones = 0
                actual.fase = if (actual.rehice) FASE_REHACIENDO else FASE_ESPERANDO_PAQUETE
                c = actual
            } else {
                // Un intento en curso: lo lleva la revision, no se abre otro.
                return false
            }
        } else {
            c = Curacion(inicio = ahora, fase = FASE_ESPERANDO_PAQUETE, manualEn = if (manual) ahora else 0.0, toqueRecibidoEn = actual?.toqueRecibidoEn ?: 0.0)
            Log.i(TAG, "Curacion con ${peerId.take(8)}: intento ${if (manual) "manual" else "automatico"} abierto")
        }
        guardarCuracion(peerId, c)
        ejecutarPasoDeCuracion(peerId, c)
        return true
    }

    /** Para la interfaz (T5, «Arreglar la conversacion»): lo mismo que lo automatico saltando el freno una vez por hora. */
    fun arreglarConversacion(peerId: String): Boolean = curar(peerId, manual = true)

    /**
     * Un paso del intento: si soy el que rehace (o toque y el otro no rehizo
     * en [esperaToqueS]), rehago con el mejor paquete; si no, le toco y
     * espero. Sin paquete con margen: «esperando paquete», que se vuelve a
     * pedir con el calendario de la cola y a la primera señal de vida suya.
     */
    private fun ejecutarPasoDeCuracion(peerId: String, c: Curacion) {
        val contacto = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return
        val ahora = ahoraMs() / 1000.0
        val otroRehizo = storage.candidatas(peerId).any { !it.anterior }
        val rehagoYo = soyElQueRehace(peerId) || (c.toqueEn > 0 && ahora - c.toqueEn >= esperaToqueS && !otroRehizo)
        if (!rehagoYo) {
            if (c.toqueEn == 0.0) {
                val n = runCatching { enviarToqueDeSesion(peerId) }.getOrDefault(0)
                c.toqueEn = ahora
                c.fase = FASE_ESPERANDO_TOQUE
                Log.i(TAG, "Curacion con ${peerId.take(8)}: toque ($n sobres); espero ${esperaToqueS.toInt()} s a que rehaga el")
            }
            guardarCuracion(peerId, c)
            return
        }
        if (c.apretones >= MAX_APRETONES_INTENTO) {
            guardarCuracion(peerId, c)
            return
        }
        // La peticion C-3 con el calendario de la cola, no en cada tick.
        if (c.fase == FASE_ESPERANDO_PAQUETE && c.peticiones > 0 && ahora - c.ultimaPeticionEn < RetryPolicy.nextBackoff(c.peticiones - 1)) return
        c.peticiones++
        c.ultimaPeticionEn = ahora
        val elegido = elegirPaquete(peerId, contacto)
        if (elegido == null) {
            c.fase = FASE_ESPERANDO_PAQUETE
            guardarCuracion(peerId, c)
            Log.i(TAG, "Curacion con ${peerId.take(8)}: sin paquete con margen; se vuelve a pedir")
            return
        }
        c.fase = FASE_REHACIENDO
        guardarCuracion(peerId, c)
        rehacerContra(peerId, elegido.first, elegido.second)
    }

    /** Desde `rehacerContra`: cuenta el apreton en el intento abierto, si lo hay. */
    private fun anotarApretonDeIntento(peerId: String, conOtp: Boolean) {
        val c = curacionDe(peerId) ?: return
        c.apretones++
        c.apretonEn = ahoraMs() / 1000.0
        c.apretonOtp = conOtp
        c.rehice = true
        c.fase = FASE_REHACIENDO
        guardarCuracion(peerId, c)
    }

    private fun anotarToqueRecibido(peerId: String) {
        val c = curacionDe(peerId) ?: return
        c.toqueRecibidoEn = ahoraMs() / 1000.0
        guardarCuracion(peerId, c)
    }

    /**
     * Algo suyo abrio con una sesion durante el intento (2.24.1): yo SI le
     * leo. Si aun asi no se cura, quien no puede leer es el, y la banda T2
     * tiene que decirlo asi ([CuracionUi.noMeLee]).
     */
    private fun leidoSuyo(peerId: String) {
        val c = curacionDe(peerId) ?: return
        c.leidoEn = ahoraMs() / 1000.0
        guardarCuracion(peerId, c)
    }

    /** Algo suyo abrio con la sesion VIGENTE: si rehice, el otro ya adopto la nueva. */
    private fun leidoPorVigente(peerId: String) {
        val c = curacionDe(peerId) ?: return
        c.leidoPorVigenteEn = ahoraMs() / 1000.0
        guardarCuracion(peerId, c)
    }

    /** Algo suyo abrio con la sesion ANTERIOR: el otro no adopto la nueva (todavia). */
    private fun leidoPorAnterior(peerId: String) {
        val c = curacionDe(peerId) ?: return
        c.leidoPorAnteriorEn = ahoraMs() / 1000.0
        guardarCuracion(peerId, c)
    }

    /** Un paquete suyo por la nueva con epocaRecv >= 2 (§10.8): si yo rehice, la nueva esta demostrada por los dos. */
    private fun intentoDemostrado(peerId: String) {
        val c = curacionDe(peerId)
        if (c != null && c.rehice) {
            cerrarIntento(peerId, exito = true)
            refresh()
        } else if (storage.candidatas(peerId).any { it.anterior }) {
            bloqueado(sessionLock) { olvidarSesionAnterior(peerId) }
        }
    }

    /**
     * Cierra el intento. Con exito: la anterior se olvida, queda apuntado
     * cuando se restablecio (T1, y la cuenta de T4), una fila local marca el
     * momento en la conversacion y se avisa a la interfaz.
     */
    private fun cerrarIntento(peerId: String, exito: Boolean, avisarSinIntento: Boolean = false) {
        cargarCuraciones()
        val habia = curaciones.remove(peerId) != null
        storage.borrarAjuste(PREFIJO_CURACION + peerId)
        if (!exito) return
        val ahora = ahoraMs() / 1000.0
        bloqueado(sessionLock) { olvidarSesionAnterior(peerId) }
        if (!habia && !avisarSinIntento) return
        val clave = PREFIJO_RESTABLECIDA + peerId
        val previas = storage.getSetting(clave)?.split(',')?.mapNotNull { it.toDoubleOrNull() }.orEmpty()
        val vivas = (previas.filter { ahora - it < 7 * 86400.0 } + ahora).takeLast(10)
        storage.setSetting(clave, vivas.joinToString(","))
        runCatching {
            storage.enqueueMessage(
                msgId = nuevoIdDeMensaje(), peerId = peerId, direction = "incoming", ciphertextBlob = ByteArray(0),
                bucketSize = "TEXT", body = "restablecida", msgType = TIPO_AVISO_SESION,
            )
        }
        Log.i(TAG, "Conversacion con ${peerId.take(8)} restablecida (${vivas.size} veces en 7 dias)")
        diferido.ejecutar { runCatching { onConversacionRestablecida?.invoke(peerId) } }
    }

    /**
     * La revision de los intentos abiertos (§4.3), en el tick general: la
     * nueva se demostro → T1; a los 15 min sin apreton del otro → rehago yo;
     * sigo leyendo por la anterior tras el apreton → segundo apreton con
     * paquete fresco; apreton con OTP de mas de 5 dias sin entregar → se
     * olvida y se vuelve a pedir (§10.6); a las 24 h sin exito → «sin cura»
     * (la banda T2, si el contacto dio señales de vida en ese tiempo).
     */
    private fun revisarCuraciones() {
        cargarCuraciones()
        if (curaciones.isEmpty()) return
        val ahora = ahoraMs() / 1000.0
        for ((peer, c) in curaciones.toMap()) {
            if (c.rehice && (bloqueado(sessionLock) { session(peer)?.epocaRecv ?: 0 }) >= 2) {
                cerrarIntento(peer, exito = true)
                refresh()
                continue
            }
            // §10.6: el apreton con OTP que envejece. Antes que nada: aunque el
            // intento este cerrado por las 24 h, un apreton muerto no puede
            // seguir adjunto a cada sobre que salga hacia el (§2.14).
            if (c.apretonOtp && c.apretonEn > 0 && ahora - c.apretonEn >= APRETON_OTP_CADUCA_S && storage.getPendingHandshake(peer) != null) {
                olvidarApreton(peer)
                storage.setPendingHandshake(peer, null)
                c.apretonOtp = false
                c.apretonEn = 0.0
                c.apretones = maxOf(0, c.apretones - 1)
                c.fase = FASE_ESPERANDO_PAQUETE
                guardarCuracion(peer, c)
                Log.i(TAG, "Curacion con ${peer.take(8)}: el apreton con OTP lleva 5 dias sin entregarse; se olvida y se vuelve a pedir paquete")
            }
            if (ahora - c.inicio > RetryPolicy.GIVE_UP_SECONDS) {
                val vivo = (storage.ultimaSenalDeVida(peer) ?: 0.0) > c.inicio
                if (c.fase != FASE_SIN_CURA && vivo) {
                    c.fase = FASE_SIN_CURA
                    guardarCuracion(peer, c)
                    Log.w(TAG, "Curacion con ${peer.take(8)}: 24 h sin exito con el contacto vivo")
                    refresh()
                }
                continue
            }
            when (c.fase) {
                FASE_ESPERANDO_TOQUE, FASE_ESPERANDO_PAQUETE -> ejecutarPasoDeCuracion(peer, c)
                FASE_REHACIENDO -> {
                    // El apreton salio (o se rindio), el otro sigue en la anterior
                    // y no ha llegado nada por la nueva: segundo apreton, solo fresco.
                    // 2.24.1: «nada por la nueva» se comprueba de verdad. Un sobre
                    // suyo que se cruzo con mi apreton llega por la anterior aunque
                    // el ya haya adoptado; si despues hablo por la nueva, la tiene,
                    // y un segundo apreton solo le haria rehacer otra vez.
                    val apretonFuera = apretonPendienteDe(peer) == null
                    val laTiene = c.leidoPorVigenteEn > c.apretonEn
                    if (apretonFuera && !laTiene && c.apretones < MAX_APRETONES_INTENTO && c.leidoPorAnteriorEn > c.apretonEn && ahora - c.apretonEn >= esperaToqueS) {
                        val contacto = storage.listContacts().firstOrNull { it.peerId == peer } ?: continue
                        val fresco = pedirPaqueteFresco(peer, contacto)
                        if (fresco != null) {
                            Log.i(TAG, "Curacion con ${peer.take(8)}: sigue en la anterior; segundo apreton con paquete fresco")
                            rehacerContra(peer, fresco, fresco.bundle)
                        } else {
                            c.fase = FASE_ESPERANDO_PAQUETE
                            c.peticiones++
                            c.ultimaPeticionEn = ahora
                            guardarCuracion(peer, c)
                        }
                    }
                }
            }
        }
    }

    /** Lo que ve la interfaz de la curacion con [peerId] (§6), o null si no hay nada que contar. */
    private fun curacionUi(peerId: String, restablecidas: String?): CuracionUi? {
        val ahora = ahoraMs() / 1000.0
        val veces = restablecidas?.split(',')?.mapNotNull { it.toDoubleOrNull() }?.filter { ahora - it < 7 * 86400.0 }.orEmpty()
        val ultima = veces.maxOrNull()
        val c = curacionDe(peerId)
        if (c == null && ultima == null) return null
        return CuracionUi(
            estado = when {
                c == null -> CuracionUi.ESTADO_RESTABLECIENDO
                c.fase == FASE_SIN_CURA -> CuracionUi.ESTADO_SIN_CURA
                c.fase == FASE_ESPERANDO_PAQUETE -> CuracionUi.ESTADO_ESPERANDO_PAQUETE
                else -> CuracionUi.ESTADO_RESTABLECIENDO
            },
            desde = c?.inicio ?: (ultima ?: ahora),
            apretones = c?.apretones ?: 0,
            restablecidaEn = ultima,
            vecesEstaSemana = veces.size,
            sinPaquete = c?.fase == FASE_ESPERANDO_PAQUETE,
            noMeLee = c != null && (c.leidoEn > c.inicio || c.leidoPorAnteriorEn > c.inicio),
        )
    }

    // ---------------- 2.22.2: el toque autenticado (C-1) ----------------

    /** La clave del toque con [peerId], o null si no tenemos su identidad. */
    private fun claveToque(peerId: String): ByteArray? {
        val suya = runCatching { recipientKey(peerId) }.getOrNull() ?: return null
        return ToqueSesion.clave(identity.x25519.jcaPrivate, suya, this.peerId, peerId)
    }

    /**
     * true si [interior] es un toque valido de [sender], nuevo (su nonce no se
     * habia visto) y dentro del freno de 24 h por contacto.
     */
    private fun esToqueValido(sender: String, interior: ByteArray): Boolean {
        val clave = claveToque(sender) ?: return false
        val ahora = ahoraMs() / 1000
        val nonce = ToqueSesion.verificar(clave, emisor = sender, receptor = this.peerId, interior = interior, ahoraSegundos = ahora)
            ?: return false
        if (!storage.toqueNuevo(nonce.aHex(), sender)) {
            Log.i(TAG, "Toque repetido de ${sender.take(8)}: no cuenta")
            return false
        }
        // El freno: como mucho un lote (los tres sobres de un toque) por
        // contacto cada 24 h. Se guarda «inicio;cuantos» en los ajustes.
        val claveLote = PREFIJO_TOQUE_LOTE + sender
        val partes = storage.getSetting(claveLote)?.split(';')
        val inicio = partes?.getOrNull(0)?.toLongOrNull()
        val cuantos = partes?.getOrNull(1)?.toIntOrNull() ?: 0
        return when {
            inicio == null || ahora - inicio > FRENO_TOQUE_S -> {
                storage.setSetting(claveLote, "$ahora;1")
                true
            }
            cuantos < FALLOS_SESION_ROTA -> {
                storage.setSetting(claveLote, "$inicio;${cuantos + 1}")
                true
            }
            else -> {
                Log.i(TAG, "Toque de ${sender.take(8)} dentro del freno de 24 h: no cuenta")
                false
            }
        }
    }

    // ---------------- 2.2: sellar y abrir sobres ----------------

    /**
     * Con que se sella un sobre para [peerId] (docs/diseno-cierre-criptografia.md §3.5, §4):
     *
     * - Mientras el handshake este pendiente, va con el, a la identidad del
     *   otro o —si su invitacion v5 dijo que lo abre— hibrido con su KEM de
     *   prekey (sobre v4).
     * - Con sesion, si el otro ha dicho en su remolque que abre sobres de
     *   sesion y ya tengo clave de sobre de esta epoca, con ella.
     * - Si no, a la identidad, como siempre. No hay ningun camino por version
     *   del otro: solo «¿me ha dicho que abre?» y «¿tengo clave?».
     */
    private fun sellar(peerId: String, ratchet: RatchetState, sessionBytes: ByteArray, conHandshake: Boolean): ByteArray {
        val handshake = if (conHandshake) storage.getPendingHandshake(peerId)?.let { HandshakeBlock.fromBytes(it) } else null
        if (handshake != null) {
            val kem = if (storage.sobreV4(peerId)) storage.peerKem(peerId) else null
            return if (kem != null) {
                Envelope.sealHibrido(recipientKey(peerId), kem, this.peerId, handshake, sessionBytes)
            } else {
                Envelope.seal(recipientKey(peerId), this.peerId, handshake, sessionBytes)
            }
        }
        val clave = if (ratchet.pq.suAbreSobres) ratchet.claveDeSobreParaSellar() else null
        return if (clave != null) {
            // Una linea la primera vez, para que un registro diga cuando una
            // conversacion paso a sobres de sesion. Sin claves, sin sal.
            if (sobresDeSesionSellados.add(peerId)) Log.i(TAG, "Primer sobre de sesion sellado a ${peerId.take(8)}")
            Envelope.sealConClaveDeSesion(clave, this.peerId, sessionBytes)
        } else {
            Envelope.seal(recipientKey(peerId), this.peerId, null, sessionBytes)
        }
    }

    private val sobresDeSesionSellados = mutableSetOf<String>()
    private val sobresDeSesionAbiertos = mutableSetOf<String>()

    /**
     * Las claves de sobre con las que se prueba a abrir lo que llega, por
     * contacto y del mas reciente al mas antiguo. Se cargan de la columna
     * `claves_sobre` una vez y se actualizan cada vez que se guarda un
     * ratchet: abrir un sobre no carga ningun ratchet.
     */
    private val clavesSobre = LinkedHashMap<String, List<ByteArray>>()
    private val cerrojoClavesSobre = Cerrojo()
    private var clavesSobreCargadas = false

    /**
     * Contactos con QR compacto a los que ya se pidio con v2 sin respuesta dos
     * veces, y cuando: durante [PEDIR_V1_MS] se les pide con v1; despues se
     * vuelve a v2. Pegajoso para siempre, un corte de red que durase dos
     * peticiones dejaba ese proceso pidiendo v1 hasta reiniciar (auditoria
     * 2026-09, M-4).
     */
    private val pendientesEnV1 = HashMap<String, Long>()

    /** Cuando fallo por primera vez la peticion v2 a cada contacto (ms): un tropiezo solo no es una 2.1 (fallo 66). */
    private val primerFalloV2 = HashMap<String, Long>()

    /** Lo que tiene que separar dos v2 sin respuesta para bajar a v1; las pruebas lo acortan. */
    internal var segundoFalloV2Ms = 30_000L

    /**
     * Anota una peticion v2 sin respuesta. Solo la segunda, al menos
     * [segundoFalloV2Ms] despues de la primera, pasa al contacto a v1: el
     * tick y el propio escaneo pueden pedir casi a la vez, y dos fallos en
     * el mismo segundo son el mismo tropiezo. Todo en memoria: tras un
     * reinicio se vuelve a empezar por v2, que es el lado seguro.
     */
    private fun anotarFalloV2(peerId: String) {
        val ahora = ahoraMs()
        val primero = primerFalloV2[peerId]
        if (primero == null) {
            primerFalloV2[peerId] = ahora
            Log.i(TAG, "Sin respuesta v2 de ${peerId.take(8)}: se vuelve a pedir con v2 antes de bajar a v1")
        } else if (ahora - primero >= segundoFalloV2Ms) {
            primerFalloV2.remove(peerId)
            pendientesEnV1[peerId] = ahora
            Log.i(TAG, "Sin respuesta v2 de ${peerId.take(8)} dos veces: durante una hora se pide con v1")
        }
    }

    private fun candidatosDeSobre(): List<Pair<String, List<ByteArray>>> = bloqueado(cerrojoClavesSobre) {
        if (!clavesSobreCargadas) {
            for ((peer, blob) in storage.clavesSobreDeTodos()) {
                clavesSobre[peer] = (0 until blob.size / 32).map { blob.copyOfRange(it * 32, it * 32 + 32) }
            }
            clavesSobreCargadas = true
        }
        clavesSobre.entries.reversed().map { it.key to it.value }
    }

    /** Guarda el ratchet y deja al dia las claves de sobre con las que se abre lo que llegue de ese contacto. */
    private fun guardarRatchet(peerId: String, ratchet: RatchetState) {
        storage.saveRatchetState(peerId, RatchetStateCodec.encode(ratchet))
        publicarClavesSobre(peerId, ratchet)
    }

    /**
     * Las claves de sobre de [peerId]: las de la sesion vigente y, si hay
     * sesiones candidatas (2.22.2, H1), tambien las suyas; si no, lo que el
     * otro sella con la sesion nueva ni siquiera abre por fuera y la candidata
     * no se puede demostrar nunca.
     */
    private fun publicarClavesSobre(peerId: String, vigente: RatchetState?) {
        val claves = ArrayList<ByteArray>()
        fun anadir(k: ByteArray) { if (claves.none { it.contentEquals(k) }) claves.add(k) }
        vigente?.clavesDeSobreParaAbrir()?.forEach(::anadir)
        if (hayCandidatas(peerId)) {
            for (c in storage.candidatas(peerId)) {
                runCatching { RatchetStateCodec.decode(c.ratchetJson) }.getOrNull()?.clavesDeSobreParaAbrir()?.forEach(::anadir)
            }
        }
        bloqueado(cerrojoClavesSobre) {
            if (!clavesSobreCargadas) candidatosDeSobre()
            // Al final del mapa: el que acaba de hablar es el que mas
            // probablemente vuelve a hablar, y se prueba el primero.
            clavesSobre.remove(peerId)
            if (claves.isNotEmpty()) clavesSobre[peerId] = claves
        }
        storage.setClavesSobre(peerId, if (claves.isEmpty()) null else claves.reduce { a, b -> a + b })
    }

    /** Tras tocar una candidata: las claves de sobre otra vez, con la vigente tal como esta. */
    private fun refrescarClavesSobre(peerId: String) = publicarClavesSobre(peerId, session(peerId))

    /** Abre un sobre venga como venga: sesion, identidad o hibrido (Envelope.abrir). */
    private fun abrirSobre(bytes: ByteArray): Envelope.Abierto {
        val abierto = Envelope.abrir(bytes, candidatosDeSobre(), identity.x25519.jcaPrivate, prekeys.generaciones().map { it.kemPrivate })
        val de = abierto.contacto
        if (de != null && sobresDeSesionAbiertos.add(de)) Log.i(TAG, "Primer sobre de sesion abierto de ${de.take(8)}")
        if (bytes.isNotEmpty() && bytes[0] == Envelope.VERSION_HIBRIDO) Log.i(TAG, "Primer sobre hibrido abierto de ${abierto.sobre.senderPeerId.take(8)} (${bytes.size} B)")
        return abierto
    }

    /**
     * Guarda el contacto y la sesión de un handshake **ya comprobado**: solo se
     * llama cuando el sobre que lo traía se ha descifrado con esa sesión.
     */
    private fun commitHandshake(sender: String, handshake: HandshakeBlock, ratchet: RatchetState) {
        val existing = storage.listContacts().firstOrNull { it.peerId == sender }
        val invitation = storage.invitation(handshake.inviteId)

        val name = existing?.displayName
            // Las de Mi perfil no dicen a quién se invitó (§19.1): nombre
            // automático, y se pinta el visible que él elija con «~».
            ?: invitation?.label?.let { if (esMarcaDePerfil(it)) TextosMotor.marcaSinNombre(sender) else it }
            // Nadie a quien le hayamos dado una invitacion viva: puede ser una
            // invitacion antigua ya borrada, o alguien a quien se la pasaron.
            ?: "Desconocido ${sender.take(8)}"

        storage.upsertContact(
            peerId = sender,
            displayName = name,
            address = handshake.senderAddress,
            identidad = PublicIdentity(handshake.senderEd25519, handshake.senderMlDsa, handshake.senderX25519),
            verified = existing?.verified ?: false,
        )
        if (invitation != null) {
            storage.markInvitationUsed(invitation.inviteId, sender)
            storage.setMyInviteId(sender, invitation.inviteId)
            // Una invitacion nacida de una presentacion de grupo marca la
            // procedencia real del contacto: nadie repartio nada, los
            // presento el admin del grupo.
            invitation.groupId?.let { storage.setViaGroup(sender, it) }
        }
        sessions[sender] = ratchet
        // La OTP que uso, si uso una, se borra: es lo que la hace de un solo uso.
        handshake.usedOneTimePrekey?.let { prekeys.consumirOtp(it) }
        // Solo un contacto que no existia: rehacer sesion no es conocer a nadie.
        if (existing == null) onContactoNuevo?.invoke(sender, invitation?.inviteId)
        // Si habia copias de grupo esperando a que existiera esta sesion
        // (miembro presentado por el admin), ahora ya se pueden cifrar. El
        // envio real lo dispara el retryNow del final de onWire.
        cifrarCopiasDiferidas(sender)
    }

    private fun sendAck(peerId: String, originalMsgId: ByteArray, fragmentIndex: Int?) {
        val peerAddress = storage.getOnionAddress(peerId) ?: return
        // 2.22.2 (H1): lo que abrio una candidata se confirma POR ella; con la
        // vigente quien la usa no lo leeria. La candidata no viene de la copia,
        // asi que la cuarentena no la para.
        val porCandidata = ackPorCandidata.remove(ackClave(peerId, originalMsgId.aHex()))
        if (porCandidata != null) {
            val sobre = bloqueado(sessionLock) {
                val c = storage.candidatas(peerId).firstOrNull { it.hash == porCandidata }
                val estado = c?.let { runCatching { RatchetStateCodec.decode(it.ratchetJson) }.getOrNull() }
                // La sesion anterior en lectura (§4.5) confirma por si misma,
                // salvo en cuarentena: la regla de la copia manda y no cifra nada.
                if (c == null || estado == null || estado.chainKeySend == null || (c.anterior && peerId in enCuarentena)) {
                    null
                } else {
                    val bytes = encryptPacket(estado, Packet.newAck(originalMsgId, fragmentIndex), conversationAad(this.peerId, peerId), cola = null)
                    storage.actualizarRatchetCandidata(c.hash, RatchetStateCodec.encode(estado))
                    sellar(peerId, estado, bytes, conHandshake = false)
                }
            }
            if (sobre != null) {
                if (!transport.send(peerAddress, sobre)) {
                    // 2.24.0: como el de la vigente, se guarda para el primer
                    // reintento hacia el (la sesion anterior en lectura confirma
                    // por si misma, §4.5, tambien cuando su onion no contesta).
                    Log.w(TAG, "No se pudo enviar el ACK por la candidata a ${peerId.take(8)}: se guarda")
                    runCatching { storage.guardarAckPendiente(peerId, sobre) }
                    empiezaLaEsperaDeAcks(peerId)
                }
                return
            }
            // La candidata ya no esta (se adopto en este mismo sobre): por la vigente.
        }
        // En cuarentena se lee, no se confirma (§2.1): el ACK iria con la sesion vieja.
        if (peerId in enCuarentena) return
        val envelope = bloqueado(sessionLock) {
            val ratchet = session(peerId) ?: return
            val ack = Packet.newAck(originalMsgId, fragmentIndex)
            val sessionBytes = cifrar(ratchet, ack, peerId)
            guardarRatchet(peerId, ratchet)
            sellar(peerId, ratchet, sessionBytes, conHandshake = false)
        }
        // Si el ACK no sale, se dice. Antes se ignoraba el resultado, y una
        // conversacion entera podia quedarse sin confirmar ni un solo mensaje
        // sin que apareciera nada en ningun log.
        if (!transport.send(peerAddress, envelope) && !dejarEnSuBuzon(peerId, envelope)) {
            Log.w(TAG, "No se pudo enviar el ACK a ${peerId.take(8)}: se guarda para el paquete de vuelta")
            // Sin transporte (sin internet y sin enlace) el ACK iria al vacio y
            // el que escribio no sabria nunca que llego: se guarda, ya cifrado,
            // para el paquete de vuelta o el primer reintento hacia el
            // (docs/diseno-sin-internet.md §11.2).
            runCatching { storage.guardarAckPendiente(peerId, envelope) }
            empiezaLaEsperaDeAcks(peerId)
        }
    }

    // ---------------- Los ACK que no salieron (O190) ----------------
    //
    // Un ACK que no sale se guarda ya cifrado. Antes solo volvia a salir con una señal de vida del contacto, al volver
    // la red o con «Ahora» ([retryNow]); y quien escribio no repite un sobre entregado hasta ver una señal de vida de
    // quien lo recibio. Si ninguno de los dos mandaba nada mas, el mensaje se quedaba «sin confirmar» para siempre
    // (O190, confirmado el 29-11-2026). Ahora el tick general los reintenta tambien a ciegas:
    //
    //  - con **la misma espera que un mensaje** ([RetryPolicy]: 30 s, 1, 5, 15 y 30 min), ni un intento mas, y como un
    //    mensaje deja de insistir a ciegas a las 24 h ([RetryPolicy.GIVE_UP_SECONDS]), contadas desde el ACK mas
    //    NUEVO que espera hacia ese contacto (uno viejo atascado no deja sin reintento al recien fallado). Los ACK NO se tiran: siguen
    //    guardados y salen con la primera señal de vida, como siempre;
    //  - **un intento de conexion por contacto y por hueco**, no uno por ACK: al primero que falla, los demas se quedan
    //    como estaban, en su orden, sin intentarlos (tambien en el camino de [retryNow]: es este mismo codigo);
    //  - la espera vuelve a cero cuando un ACK sale o cuando el contacto da señal de vida;
    //  - fuera del tick, en su hilo, y **uno en vuelo por contacto**;
    //  - la cuenta vive en memoria: tras reiniciar, el primer tick lo intenta una vez y vuelve a empezar la escalera.
    //
    // No cambia el cable ni la base, ni lo que se confirma: en cuarentena el tick no reintenta nada.

    /** Cuantas veces seguidas ha fallado el envio de los ACK guardados hacia un contacto, y cuando toca el siguiente (segundos). */
    private class EsperaAcks(val intentos: Int, val siguiente: Double)

    private val esperaAcks = mapaConcurrente<String, EsperaAcks>()

    /** Contactos cuya señal de vida llego con un intento ya en vuelo: al acabar ese, se intenta otra vez. */
    private val acksOtraVez: MutableSet<String> = conjuntoSincronizado()

    /** El hilo de los reintentos a ciegas: bloquean en el transporte y no deben retener ni el tick ni el hilo diferido. */
    private val hiloAcks = HiloUnico("privchat-acks")

    /** La espera tras el fallo numero [intentos] (segundos) y el horizonte del reintento a ciegas. Las pruebas ponen los suyos. */
    internal var esperaDeAcks: (Int) -> Double = { RetryPolicy.nextBackoff(it) }
    internal var horizonteDeAcks: Double = RetryPolicy.GIVE_UP_SECONDS

    /** Un ACK acaba de guardarse porque no salio: su primer reintento a ciegas espera lo que el de un mensaje. */
    private fun empiezaLaEsperaDeAcks(peerId: String) {
        if (esperaAcks[peerId] == null) esperaAcks[peerId] = EsperaAcks(1, ahoraMs() / 1000.0 + esperaDeAcks(0))
    }

    /** En el tick general: encarga a su hilo el reintento de los ACK guardados de cada contacto al que ya le toca. */
    private fun reintentarAcks() {
        val ahora = ahoraMs() / 1000.0
        for ((peerId, desde) in storage.contactosConAcksPendientes()) {
            if (peerId in enCuarentena || ahora - desde > horizonteDeAcks) continue
            val espera = esperaAcks[peerId]
            if (espera != null && ahora < espera.siguiente) continue
            // Uno en vuelo y uno en cola por contacto: un tick que se repite no amontona intentos.
            if ("acks:$peerId" in enVuelo || !enVuelo.add("acks-cola:$peerId")) continue
            val encolado = hiloAcks.ejecutar {
                enVuelo.remove("acks-cola:$peerId")
                runCatching { reenviarAcksPendientes(peerId, senalDeVida = false) }.onFailure { Log.w(TAG, "ACK pendientes fallidos", it) }
            }
            if (!encolado) enVuelo.remove("acks-cola:$peerId")
        }
    }

    /**
     * Los ACK que se quedaron sin salir hacia [peerId]: se intentan ahora, en orden; cada uno se borra cuando sale y
     * **al primero que falla se para** (el resto no se intenta: seria otra espera contra el mismo onion caido).
     * [senalDeVida]: lo pide [retryNow] (el contacto ha hablado, ha vuelto la red, «Ahora»): la espera se pone a cero
     * y, si ya habia un intento en vuelo, se repite al acabar. Sin ella es el reintento a ciegas del tick.
     */
    private fun reenviarAcksPendientes(peerId: String, senalDeVida: Boolean) {
        val marca = "acks:$peerId"
        if (!enVuelo.add(marca)) {
            if (senalDeVida) acksOtraVez.add(peerId)
            return
        }
        try {
            var conSenal = senalDeVida
            do {
                if (conSenal) esperaAcks.remove(peerId)
                sacarAcksGuardados(peerId)
                conSenal = true
            } while (acksOtraVez.remove(peerId))
        } finally {
            enVuelo.remove(marca)
        }
        // La señal que llego justo entre la ultima vuelta y soltar la marca.
        if (acksOtraVez.remove(peerId)) reenviarAcksPendientes(peerId, senalDeVida = true)
    }

    private fun sacarAcksGuardados(peerId: String) {
        val pendientes = storage.acksPendientesConFila(peerId)
        if (pendientes.isEmpty()) {
            esperaAcks.remove(peerId)
            return
        }
        val peerAddress = storage.getOnionAddress(peerId) ?: return
        var salio = false
        for ((fila, sobre) in pendientes) {
            if (!transport.send(peerAddress, sobre)) {
                // Si alguno salio, la cuenta empieza de nuevo; si no, un escalon mas.
                val intentos = if (salio) 0 else esperaAcks[peerId]?.intentos ?: 0
                esperaAcks[peerId] = EsperaAcks(intentos + 1, ahoraMs() / 1000.0 + esperaDeAcks(intentos))
                return
            }
            storage.borrarAckPendiente(fila)
            salio = true
        }
        esperaAcks.remove(peerId)
    }

    /**
     * Los adjuntos van cifrados en disco **siempre**, haya PIN o no. Sin esto,
     * el texto de los mensajes quedaria protegido y los ficheros adjuntos —que
     * suelen ser lo mas sensible— se leerian con un explorador de archivos.
     *
     * Con PIN la clave necesita las dos mitades, el PIN y el secreto de
     * dispositivo; sin PIN basta el secreto de dispositivo, que vive sellado en
     * el Keystore. Es la misma proteccion que tiene la base de datos en cada
     * uno de los dos modos, y esa simetria es a proposito.
     */
    private fun writeAttachment(name: String, content: ByteArray) {
        attachmentsDir.mkdirs()
        puertaFicheros.escribiendo { Fichero(attachmentsDir, name).escribirBytes(ContentVault.wrap(contentKey, content)) }
    }

    /**
     * La foto de un solo uso ya se vio (1.16.0): fuera el fichero, con
     * borrado seguro, y la fila queda como «vista». No hay vuelta atras, y
     * por eso lo llama la interfaz al CERRAR el visor, no al abrirlo.
     */
    fun marcarUnaVezVista(id: String) {
        val m = storage.storedMessage(id) ?: return
        if (m.msgType != "attachment" || m.unaVez != 1) return
        val file = Fichero(attachmentsDir, id)
        if (file.exists()) SecureDelete.wipe(file)
        storage.setUnaVez(id, 2)
        refresh()
    }

    /**
     * Devuelve el adjunto en claro, listo para abrir en otra app. Solo para
     * lo que la app abre por dentro (≤ 32 MB): un archivo grande se copia en
     * flujo con [copiarAdjuntoA], que no lo tiene entero en memoria.
     */
    fun readAttachment(id: String): ByteArray {
        val file = Fichero(attachmentsDir, id)
        if (ContentVault.esPorFragmentos(file)) {
            val m = storage.storedMessage(id)
            exigirRecibido(id, m)
            return ContentVault.leerV3(contentKey, file, m?.cabeceraBytes ?: 0, m?.colaBytes ?: 0).use { it.leerTodo() }
        }
        return ContentVault.unwrap(contentKey, file.leerBytes())
    }

    /**
     * Un adjunto que aun se esta recibiendo no tiene fila definitiva: su
     * fichero lleva todavia la cabecera de `AttachmentPayload` (nombre y pie)
     * delante del contenido y lo leido saldria con esos bytes de mas. Se
     * niega en vez de devolver un contenido que no es (2.24.1).
     */
    private fun exigirRecibido(id: String, m: SecureStorage.StoredMessage?) {
        if (m == null && storage.transferencia(id)?.direccion == "incoming") {
            throw IllegalStateException("El adjunto ${id.take(8)} aun se esta recibiendo")
        }
    }

    /** Recifra la base local con otra passphrase (cambio de PIN). */
    fun rekeyStorage(passphrase: CharArray) = storage.changePassphrase(passphrase)

    // ---------------- Historias del perfil (2.9.0, docs/diseno-reels.md) ----------------
    //
    // Un clip es el adjunto de siempre en UN fragmento de 1 MB con la cola v3;
    // viaja por la sesion 1:1 de cada contacto de la audiencia (empujar, §3),
    // como la foto de perfil y como el abanico de grupos. Por el cable no hay
    // ni un byte nuevo, y no existe ningun mensaje que signifique «lo he
    // visto» (§7): lo unico que el autor recibe es el ACK de entrega de
    // siempre y lo que cada contacto decida mandarle (reaccion, respuesta).

    fun reelsSoloVerificados(): Boolean = storage.getSetting(AJUSTE_REELS_SOLO_VERIFICADOS) == "1"

    fun setReelsSoloVerificados(solo: Boolean) {
        storage.setSetting(AJUSTE_REELS_SOLO_VERIFICADOS, if (solo) "1" else "0")
        refresh()
    }

    fun reelsSoloWifi(): Boolean = storage.getSetting(AJUSTE_REELS_SOLO_WIFI) == "1"

    fun setReelsSoloWifi(solo: Boolean) {
        storage.setSetting(AJUSTE_REELS_SOLO_WIFI, if (solo) "1" else "0")
        // Al apagarlo, lo que esperaba a la Wi-Fi sale ya.
        if (!solo) diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** La fila del carrusel se enseña a quien ha publicado alguna vez o lo pide en Ajustes (§11). */
    fun reelsFilaVisible(): Boolean = storage.getSetting(AJUSTE_REELS_FILA) == "1"

    fun setReelsFilaVisible(visible: Boolean) {
        storage.setSetting(AJUSTE_REELS_FILA, if (visible) "1" else "0")
        refresh()
    }

    /** Dejar a un contacto fuera de mi audiencia (local; el no lo sabe). Lo ya recibido se lo queda. */
    fun setReelsExcluido(peerId: String, excluido: Boolean) {
        storage.setReelsExcluido(peerId, excluido)
        refresh()
    }

    /** No ver las suyas (local; se siguen recibiendo y caducando). */
    fun setReelsOcultos(peerId: String, ocultos: Boolean) {
        storage.setReelsOcultos(peerId, ocultos)
        refresh()
    }

    // ---------------- Contactos de pánico (docs/diseno-panico-y-voz.md §3) ----------------

    /**
     * Marca o desmarca a [peerId] como contacto de pánico: al teclear el PIN de
     * pánico con la app viva, [avisarPanico] le manda el texto antes de que todo
     * se triture. Solo contactos con sesión y sin bloquear; como mucho
     * [MAX_CONTACTOS_PANICO] (lanza [TopePanico] con el quinto). Ni marcar ni
     * desmarcar pide el PIN (B1): quitar un aviso no desarma el borrado.
     */
    fun setAvisoPanico(peerId: String, avisar: Boolean) {
        if (avisar) {
            if (storage.isBloqueado(peerId)) throw Bloqueado(peerId)
            if (!tieneSesion(peerId)) throw SinSesion(peerId)
            val marcados = storage.contactosDePanico()
            if (marcados.none { it.peerId == peerId } && marcados.size >= MAX_CONTACTOS_PANICO) throw TopePanico()
        }
        storage.setAvisoPanico(peerId, avisar)
        parchearContacto(peerId) { it.copy(avisoPanico = avisar) }
        refresh()
    }

    /** El texto del aviso guardado (vacío = el de fábrica del idioma de la app, que pone la pantalla). */
    fun textoPanico(): String = storage.getSetting(AJUSTE_TEXTO_PANICO).orEmpty()

    /** Guarda el texto del aviso, recortado a [MAX_TEXTO_PANICO]; vacío = el de fábrica. */
    fun setTextoPanico(texto: String) {
        storage.setSetting(AJUSTE_TEXTO_PANICO, texto.trim().take(MAX_TEXTO_PANICO))
    }

    /** Lo que dijo [avisarPanico], para el registro de depuración (§11): nunca se enseña. */
    class ResumenPanico(val sobres: Int, val entregados: Int, val enBuzon: Int, val porRadio: Int, val ms: Long)

    /**
     * El aviso de pánico (§3.2): se llama con el PIN de pánico ya reconocido y
     * **antes** de `factoryReset`, y vuelve como muy tarde a los [topeMs].
     *
     * 1. Lee los contactos marcados (≤ 4) y el texto ([textoFabrica] si no hay).
     * 2. Encola un texto normal a cada uno con el bit FLAG_PANICO (cifrado con
     *    su ratchet, que se persiste antes de encolar, como siempre).
     * 3. Si ninguno tiene una vía viva ([Transport.hayViaViva]) vuelve ya: el
     *    tope efectivo es 0 y un aviso que no puede salir no cuesta diez
     *    segundos.
     * 4. Lanza un intento de entrega por contacto, cada uno en su propio hilo
     *    (los cuatro sobres salen a la vez), y espera a que todos terminen o a
     *    que venza el tope, lo que antes.
     *
     * Reglas que lo hacen seguro frente a la decisión 26: el tope es **del que
     * llama**, no del transporte (un `send` por Tor tiene plazos de 45 s que
     * aquí no mandan); **cualquier excepción se traga** y se devuelve igual;
     * y no toca `factoryReset`, `isPanicPin` ni el material de clave. Que un
     * hilo siga escribiendo cuando el motor se cierra es el caso ya cubierto
     * por la frontera nativa (2.5.0). Lo que ve la persona durante la ventana
     * es la pantalla del PIN en estado «comprobando», como en cualquier
     * desbloqueo.
     *
     * @return el resumen para el registro, o null si no había nadie marcado o
     *   algo falló antes de encolar. **Nunca lanza.**
     */
    fun avisarPanico(topeMs: Long = TOPE_PANICO_MS, textoFabrica: String = ""): ResumenPanico? {
        val comienzo = ahoraNanos()
        return try {
            val marcados = storage.contactosDePanico().take(MAX_CONTACTOS_PANICO)
            if (marcados.isEmpty()) return null
            val texto = textoPanico().ifBlank { textoFabrica }.ifBlank { TEXTO_PANICO_RESERVA }
            val ids = ArrayList<Pair<String, String>>()
            for (c in marcados) {
                runCatching {
                    val id = encolarTexto(c.peerId, texto, replyTo = null, esPanico = true)
                    if (id != null) ids.add(c.peerId to id)
                }.onFailure { Log.w(TAG, "Pánico: no se pudo encolar el aviso a ${c.peerId.take(8)}", it) }
            }
            if (ids.isEmpty()) return ResumenPanico(0, 0, 0, 0, 0)
            // Sin ninguna vía viva, el tope efectivo es 0: los sobres se quedan
            // en una cola que va a triturarse un instante después.
            val conVia = ids.filter { (peer, _) ->
                val direccion = storage.getOnionAddress(peer)
                direccion != null && runCatching { transport.hayViaViva(direccion) }.getOrDefault(false)
            }
            if (conVia.isEmpty() || topeMs <= 0) {
                return ResumenPanico(ids.size, 0, 0, 0, (ahoraNanos() - comienzo) / 1_000_000)
            }
            // Un hilo por contacto, fuera de los carriles de la cola (que
            // podrían estar ocupados con otra cosa): todos los sobres a la vez.
            val pestillo = Pestillo(conVia.size)
            val hilos = conVia.mapIndexed { i, (peer, _) ->
                HiloUnico("privchat-panico-${i + 1}").also { hilo ->
                    val aceptado = hilo.ejecutar {
                        try {
                            runCatching { processRetryTick(peer) }
                                .onFailure { Log.w(TAG, "Pánico: envío a ${peer.take(8)} fallido", it) }
                        } finally {
                            pestillo.abrir()
                        }
                    }
                    if (!aceptado) pestillo.abrir()
                }
            }
            pestillo.esperar(topeMs)
            // Los hilos que sigan escribiendo terminan solos; no se espera a nadie.
            hilos.forEach { runCatching { it.apagar() } }
            var entregados = 0
            var enBuzon = 0
            var porRadio = 0
            for ((_, id) in ids) {
                runCatching {
                    val estado = storage.messageState(id)
                    if (estado == "sent_unconfirmed" || estado == "acked") {
                        when {
                            storage.estaEnBuzon(id) -> enBuzon++
                            storage.estaPorRadio(id) -> porRadio++
                            else -> entregados++
                        }
                    }
                }
            }
            ResumenPanico(ids.size, entregados, enBuzon, porRadio, (ahoraNanos() - comienzo) / 1_000_000).also {
                Log.i(TAG, "Pánico: ${it.sobres} sobres, ${it.entregados} entregados, ${it.enBuzon} en su Buzón, ${it.porRadio} por radio, ${it.ms} ms")
            }
        } catch (e: Throwable) {
            // Pase lo que pase, se vuelve: la trituración no espera a nadie.
            runCatching { Log.w(TAG, "Pánico: el aviso falló; se sigue al borrado", e) }
            null
        }
    }

    /** Quita la banda «usó su PIN de pánico» a mano (§3.7, «Ocultar»). */
    fun ocultarPanicoRecibido(peerId: String) {
        storage.setPanicoRecibido(peerId, null)
        refresh()
    }

    // ---------------- Voz distorsionada (docs/diseno-panico-y-voz.md §4) ----------------

    /**
     * Mis notas de voz hacia [peerId] salen con el tono y el timbre cambiados
     * (el filtro lo aplica la plataforma entre el micro y el códec: `ChatEngine`
     * no toca audio). Solo local; nada viaja.
     */
    fun setVozDistorsionada(peerId: String, activa: Boolean) {
        if (storage.group(peerId) != null) {
            // El interruptor por grupo (docs/diseno-llamadas-grupo-y-directos.md
            // §5.5 y §8.3): local, como el de un contacto.
            storage.setSetting(AJUSTE_VOZ_DISTORSIONADA_GRUPO + peerId, if (activa) "1" else "")
            refresh()
            return
        }
        storage.setVozDistorsionada(peerId, activa)
        // El interruptor, en el acto (fallo 111); el refresco completo detras.
        parchearContacto(peerId) { it.copy(vozDistorsionada = activa) }
        refresh()
    }

    /** Si las notas de voz nuevas a [peerId] van distorsionadas (lo mira la plataforma al empezar a grabar). */
    fun vozDistorsionada(peerId: String): Boolean =
        storage.getSetting(AJUSTE_VOZ_DISTORSIONADA_GRUPO + peerId) == "1" ||
            storage.listContacts().firstOrNull { it.peerId == peerId }?.vozDistorsionada == true

    /**
     * La audiencia de ahora mismo (§5.2): contactos con sesion que han
     * enseñado FLAG_REELS, no excluidos, no bloqueados, y verificados si asi
     * se pidio. Se calcula al publicar cada clip.
     */
    fun audienciaReels(): List<SecureStorage.StoredContact> = storage.listContacts().filter { elegibleReels(it) }

    private fun elegibleReels(c: SecureStorage.StoredContact): Boolean =
        c.soportaReels && !c.reelsExcluido && !c.bloqueado && !c.caducado &&
            (!reelsSoloVerificados() || c.verified) && tieneSesion(c.peerId)

    /** Lo que costaria publicar [clips] clips ahora: (contactos, bytes en el cable). Para decirlo antes. */
    fun costeReel(clips: Int = 1): Pair<Int, Long> {
        val n = audienciaReels().size
        return n to n.toLong() * clips * Reels.BYTES_EN_CABLE
    }

    /** Mis clips vivos ahora, en orden de cadena. */
    private fun misClipsVivos(): List<SecureStorage.ReelGuardado> =
        storage.reelsVivos(ahoraMs()).filter { it.outgoing && it.peerId == peerId }.sortedBy { it.indice }

    class DemasiadosClips(val maximo: Int) : IllegalStateException("La historia ya tiene $maximo clips")

    /**
     * Publica un clip (§4-5). Si ya hay una cadena viva se añade a ella con
     * el siguiente indice; si no, nace una. El clip tiene que caber en UN
     * fragmento: la grabadora lo garantiza con sus limites ([Reels]) y aqui
     * se comprueba. Sale una copia por contacto de la audiencia, y una sola
     * por (clip, contacto). Devuelve el id del clip.
     *
     * @param vidaMs cuanto vive; las pruebas lo acortan para ver la caducidad.
     * @param clipId el id que la interfaz ya pinto en su clip provisional
     *   (2.24.1, como `sendText` y los adjuntos): si esta bien formado y no
     *   existe, es el del clip; si no, el motor elige uno. No viaja en el
     *   cable: cada copia lleva su propio id de fragmento.
     */
    fun publicarReel(name: String, content: ByteArray, pie: String = "", vidaMs: Long = Reels.VIDA_MS, clipId: String? = null): String {
        val vivos = misClipsVivos()
        if (vivos.size >= Reels.MAX_CLIPS) throw DemasiadosClips(Reels.MAX_CLIPS)
        val ahora = ahoraMs()
        val reelId = vivos.firstOrNull()?.reelId ?: CryptoPrimitives.randomBytes(16).hex()
        val indice = (vivos.maxOfOrNull { it.indice } ?: -1) + 1
        val bloque = ReelBloque(reelId, indice, ahora, ahora + vidaMs)
        val pieLimpio = pie.trim()
        val payload = AttachmentPayload.encode(name, content, pieLimpio, false, bloque)
        val techo = capacidadBucket("ATTACHMENT_FRAGMENT")
        if (payload.size > techo) throw DemasiadoGrande(payload.size.toLong(), techo.toLong())
        val clipId = clipId?.takeIf { esIdDeMensaje(it) && !storage.messageExists(it) } ?: CryptoPrimitives.randomBytes(16).hex()
        writeAttachment(clipId, content)
        storage.enqueueMessage(
            msgId = clipId, peerId = peerId, direction = "outgoing",
            ciphertextBlob = ByteArray(0), bucketSize = "ATTACHMENT_FRAGMENT", body = name,
            msgType = "reel", initialState = "acked", pie = pieLimpio.ifBlank { null },
            reelId = reelId, reelIndice = indice, reelPublicado = ahora, reelCaduca = ahora + vidaMs,
        )
        storage.setSetting(AJUSTE_REELS_FILA, "1")
        // El clip ya existe: que se vea antes de cifrar una copia por contacto
        // (con muchos contactos eso es lo que tardaba). 2.24.1.
        refresh()
        val audiencia = audienciaReels()
        for (c in audiencia) encolarCopiaReel(c.peerId, clipId, name, payload, bloque)
        Log.i(TAG, "Historia ${clipId.take(8)} (clip $indice) publicada a ${audiencia.size} contacto(s): ${payload.size} B")
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
        return clipId
    }

    /**
     * Una copia hacia un contacto: un fragmento con id propio y la fila
     * logica 'reel_copia' colgando del clip por `group_parent`, como las
     * copias de grupo. El contacto recibe el fragmento como cualquier
     * adjunto; el ACK confirma el fragmento y con el la copia. Una sola por
     * (clip, contacto): la clave esta aqui, no en la interfaz.
     */
    private fun encolarCopiaReel(destino: String, clipId: String, name: String, payload: ByteArray, bloque: ReelBloque) {
        bloqueado(sessionLock) {
            if (storage.copiasDeReel(clipId).any { it.peerId == destino }) return
            val ratchet = session(destino) ?: return
            val fragmento = singleFragmentAttachment(payload)
            val copiaId = fragmento.msgId.hex()
            enqueueOutgoing(
                peerId = destino, ratchet = ratchet, packet = fragmento,
                storageId = "$copiaId-0", body = null, msgType = "fragment", ttl = null,
            )
            storage.enqueueMessage(
                msgId = copiaId, peerId = destino, direction = "outgoing",
                ciphertextBlob = ByteArray(0), bucketSize = fragmento.bucket, body = name,
                msgType = "reel_copia", totalFragments = 1, groupParent = clipId,
                reelId = bloque.reelId, reelIndice = bloque.indice,
                reelPublicado = bloque.publicadoEn, reelCaduca = bloque.caducaEn,
            )
        }
    }

    /**
     * 2.15 (docs/diseno-grupos-200.md §3.1 y §7): al aprender que un contacto
     * lee el regimen grande, le llega mi nombre visible si tengo uno (el
     * perfil anterior salio sin el, porque un 2.14 no lo leeria).
     */
    /**
     * 2.30 (docs/diseno-apariencia.md §19.4): al aprender que un contacto lee la
     * frase de estado y la portada; si tengo alguna, le vuelve a salir el perfil.
     */
    private fun aprenderSoportePerfil2(peerId: String) {
        val c = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return
        if (c.soportaPerfil2) return
        storage.setSoportaPerfil2(peerId)
        Log.i(TAG, "${peerId.take(8)} lee la frase de estado y la portada")
        if (miEstado() != null || miPortada() != null) {
            storage.setPerfilEnviado(peerId, 0)
            enviarMiFotoSiToca(peerId)
        }
        refresh()
    }

    /** 2.20: al aprender que un contacto entiende la nota de voz por la malla. */
    private fun aprenderSoporteVoz(peerId: String) {
        val c = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return
        if (c.soportaVoz) return
        storage.setSoportaVoz(peerId)
        Log.i(TAG, "${peerId.take(8)} entiende la nota de voz por la malla")
        refresh()
    }

    // ---------------- Monedero de Monero: PAGO (docs/diseno-monedero-monero.md §6.1) ----------------

    /** Si el último texto 1:1 de [peerId] decía que tiene el monedero encendido (FLAG_MONERO). */
    fun soportaMonero(peerId: String): Boolean = storage.soportaMonero(peerId)

    /**
     * Encola un [PagoPayload] para [peerId] dentro del ratchet, en el bucket
     * TEXT. El aviso de enviado es una burbuja (`pago`) que respeta los
     * mensajes temporales; el resto es control (`pago_control`): no se pinta y
     * su fila se borra al confirmarse. Pedir una dirección solo se puede a
     * quien anunció el monedero; contestar y avisar, siempre (quien pidió lo
     * tenía encendido, y un pago hecho se avisa aunque el otro lo apague).
     *
     * @return el id del mensaje.
     * @throws SinSesion si no hay sesión con [peerId].
     * @throws IllegalStateException si se pide una dirección a quien no anunció el monedero.
     */
    fun enviarPago(peerId: String, pago: PagoPayload.Pago): String {
        if (pago is PagoPayload.Pedir) check(soportaMonero(peerId)) { "${peerId.take(8)} no tiene el monedero encendido" }
        val carga = PagoPayload.encode(pago)
        val esBurbuja = pago is PagoPayload.Enviado
        val id = bloqueado(sessionLock) {
            val ratchet = session(peerId) ?: throw SinSesion(peerId)
            val packet = Packet.newMessage(carga, MsgType.PAGO)
            val id = packet.msgId.hex()
            enqueueOutgoing(
                peerId = peerId, ratchet = ratchet, packet = packet, storageId = id,
                body = PagoPayload.hex(carga), msgType = if (esBurbuja) TIPO_PAGO else TIPO_PAGO_CONTROL,
                ttl = if (esBurbuja) storage.getEphemeralTtl(peerId) else null,
            )
            id
        }
        if (esBurbuja) refresh()
        diferido.ejecutar { runCatching { processRetryTick(peerId) } }
        return id
    }

    /**
     * Un PAGO de [sender]. El aviso de enviado se guarda como burbuja (`pago`,
     * con la carga en hex: el monedero la comprueba con la clave de la
     * transacción); lo demás va a [alPago]. Siempre se confirma. Uno que no se
     * entiende se confirma y se tira.
     */
    private fun receivePago(sender: String, packet: Packet) {
        val pago = PagoPayload.decode(packet.payload)
        val storageId = packet.msgId.hex()
        when {
            pago == null -> Log.w(TAG, "PAGO de ${sender.take(8)} ilegible: se confirma y se tira")
            pago is PagoPayload.Enviado -> if (!storage.messageExists(storageId)) {
                storage.enqueueMessage(
                    msgId = storageId, peerId = sender, direction = "incoming",
                    ciphertextBlob = packet.payload, bucketSize = packet.bucket,
                    body = PagoPayload.hex(packet.payload), msgType = TIPO_PAGO,
                    ephemeralTtl = storage.getEphemeralTtl(sender),
                )
                refresh()
                // Avisa como un mensaje (19-11-2026): antes un pago llegaba en silencio.
                onIncomingText?.invoke(sender, TextoAviso.dePagoRecibido(pago.importe))
                onMensajeEntrante?.invoke(sender, storageId)
                runCatching { alPago?.invoke(sender, pago) }.onFailure { Log.w(TAG, "Aviso de pago no atendido", it) }
            }
            // Un reintento del mismo sobre no llega aquí: onWire lo reconoce por
            // su huella y solo lo vuelve a confirmar.
            else -> runCatching { alPago?.invoke(sender, pago) }.onFailure { Log.w(TAG, "PAGO no atendido", it) }
        }
        sendAck(sender, packet.msgId, null)
    }

    // ---------------- Llamadas: LLAMADA (docs/diseno-videollamadas.md §15.2) ----------------

    /** Si [peerId] ha dicho que acepta llamadas mías (por aviso o FLAG_LLAMADAS). */
    fun soportaLlamadas(peerId: String): Boolean = storage.soportaLlamadas(peerId)

    /** Con las llamadas de este aparato encendidas y activadas con [peerId]. */
    fun aceptoLlamadasDe(peerId: String): Boolean = anunciaLlamadas && storage.llamadasActivas(peerId)

    private fun anunciaLlamadasA(peerId: String): Boolean =
        anunciaLlamadas && runCatching { storage.llamadasActivas(peerId) }.getOrDefault(false)

    /** Cómo están las llamadas con [peerId], para que las pantallas no repitan la regla. */
    fun disponibilidadLlamada(peerId: String): DisponibilidadLlamada {
        if (!anunciaLlamadas) return DisponibilidadLlamada.APAGADAS
        val mias = storage.llamadasActivas(peerId)
        val suyas = storage.soportaLlamadas(peerId)
        return when {
            mias && suyas -> DisponibilidadLlamada.LISTA
            mias -> DisponibilidadLlamada.ESPERANDO
            suyas && !storage.invitacionLlamadasOculta(peerId) -> DisponibilidadLlamada.INVITA
            else -> DisponibilidadLlamada.SIN_ACTIVAR
        }
    }

    /** Activa o desactiva las llamadas con [peerId] y se lo dice al momento. */
    fun activarLlamadas(peerId: String, si: Boolean) {
        storage.setLlamadasActivas(peerId, si)
        if (anunciaLlamadas) runCatching { enviarAvisoLlamadas(peerId, si) }.onFailure { Log.w(TAG, "Aviso de llamadas sin enviar", it) }
        tocarLlamadas()
    }

    /** Cierra la invitación de [peerId] sin activar nada. */
    fun ocultarInvitacionLlamadas(peerId: String) {
        storage.setInvitacionLlamadasOculta(peerId, true)
        tocarLlamadas()
    }

    /**
     * El ajuste general. Al cambiar, avisa a los contactos que las tenían
     * activadas: para ellos es como si se desactivaran o volvieran. Lo que
     * tarda va en otro hilo: esto se llama desde la interfaz.
     */
    fun ponerLlamadasGeneral(si: Boolean) {
        val cambia = anunciaLlamadas != si
        anunciaLlamadas = si
        if (!cambia) return
        diferido.ejecutar {
            for (peer in runCatching { storage.contactosConLlamadasActivas() }.getOrDefault(emptyList())) {
                runCatching { enviarAvisoLlamadas(peer, si) }
            }
            tocarLlamadas()
        }
    }

    /** Ver [SecureStorage.migrarLlamadasPorChat]. */
    fun migrarLlamadasPorChat(teniaEncendido: Boolean) = storage.migrarLlamadasPorChat(teniaEncendido)

    private fun tocarLlamadas() {
        _versionLlamadas.value = _versionLlamadas.value + 1
        refresh()
    }

    private fun enviarAvisoLlamadas(peerId: String, activa: Boolean) {
        enviarLlamada(peerId, LlamadaPayload.Aviso(CryptoPrimitives.randomBytes(LlamadaPayload.ID_BYTES), activa, ahoraMs()))
    }

    /**
     * Un aviso del otro. Si pasa a tenerlas activadas y yo también, se lo digo
     * una vez: tras restaurar una copia él puede tener un dato viejo de mí, y
     * sin esto los dos se quedarían esperándose. Solo cuando cambia, así que
     * no hay peloteo.
     */
    private fun aplicarAvisoLlamadas(sender: String, a: LlamadaPayload.Aviso) {
        val antes = storage.soportaLlamadas(sender)
        if (!storage.aplicarAvisoLlamadas(sender, a.activa, a.marcaMs)) return
        if (a.activa && !antes && aceptoLlamadasDe(sender)) runCatching { enviarAvisoLlamadas(sender, true) }
        tocarLlamadas()
    }

    /**
     * Encola un [LlamadaPayload] para [peerId] dentro del ratchet, en el bucket
     * TEXT, y lo empuja ya: una oferta que tarda en salir no sirve. La fila es
     * control (`llamada_control`): no se pinta, su cuerpo es solo el subtipo
     * (el secreto va en el sobre cifrado) y se borra al confirmarse. Ofrecer
     * una llamada solo se puede a quien la acepta; contestar, colgar y lo
     * demás, siempre.
     *
     * @return el id del mensaje.
     * @throws SinSesion si no hay sesión con [peerId].
     * @throws IllegalStateException si se ofrece a quien no acepta llamadas.
     */
    fun enviarLlamada(peerId: String, mensaje: LlamadaPayload.Mensaje): String {
        if (mensaje is LlamadaPayload.Oferta) check(soportaLlamadas(peerId)) { "${peerId.take(8)} no acepta llamadas" }
        runCatching { storage.borrarSenalizacionCaducada() }
        val carga = LlamadaPayload.encode(mensaje)
        val subtipo = when (mensaje) {
            is LlamadaPayload.Aviso -> "${if (mensaje.activa) 1 else 0}:${mensaje.marcaMs}"
            is LlamadaPayload.Oferta -> "oferta"
            is LlamadaPayload.Timbre -> "timbre"
            is LlamadaPayload.Respuesta -> "respuesta"
            is LlamadaPayload.Rechazo -> "rechazo"
            is LlamadaPayload.Ocupado -> "ocupado"
            is LlamadaPayload.Colgar -> "colgar"
            is LlamadaPayload.Camara -> "camara"
        }
        val id = bloqueado(sessionLock) {
            val ratchet = session(peerId) ?: throw SinSesion(peerId)
            val packet = Packet.newMessage(carga, MsgType.LLAMADA)
            val id = packet.msgId.hex()
            enqueueOutgoing(
                peerId = peerId, ratchet = ratchet, packet = packet, storageId = id,
                body = subtipo, msgType = if (mensaje is LlamadaPayload.Aviso) TIPO_LLAMADA_AVISO else TIPO_LLAMADA_CONTROL, ttl = null,
            )
            id
        }
        diferido.ejecutar { runCatching { processRetryTick(peerId) } }
        return id
    }

    /**
     * Un LLAMADA de [sender]: va a [alLlamada]. Siempre se confirma; uno que no
     * se entiende se confirma y se tira. Un reintento del mismo sobre no llega
     * aquí: onWire lo reconoce por su huella y solo lo vuelve a confirmar.
     */
    private fun receiveLlamada(sender: String, packet: Packet) {
        // El mapa de capacidades viaja como LLAMADA pero no es de ninguna
        // llamada: no llega a `alLlamada`.
        val mapa = if (anunciaCapacidades) LlamadaPayload.decodeCapacidades(packet.payload) else null
        if (mapa != null) {
            runCatching { aplicarCapacidades(sender, mapa) }.onFailure { Log.w(TAG, "Capacidades no aplicadas", it) }
            sendAck(sender, packet.msgId, null)
            return
        }
        // Los SALA_* (subtipos 9–14) tampoco son de una llamada 1:1: van al
        // gestor de salas. Un motor que hace de 2.31 en las pruebas los tira,
        // como hace la 2.31 de verdad.
        val sala = if (anunciaCapacidades) SalaPayload.decode(packet.payload) else null
        if (sala != null) {
            runCatching {
                if (sala is SalaPayload.Timbre) tarjetaPorTimbre(sender, sala)
                if (sala is SalaPayload.DirectoAviso) recibirAvisoDirecto(sender, sala)
                alSala?.invoke(sender, sala)
            }.onFailure { Log.w(TAG, "SALA no atendida", it) }
            sendAck(sender, packet.msgId, null)
            return
        }
        val m = LlamadaPayload.decode(packet.payload)
        if (m == null) {
            Log.w(TAG, "LLAMADA de ${sender.take(8)} ilegible: se confirma y se tira")
        } else {
            if (m is LlamadaPayload.Aviso) runCatching { aplicarAvisoLlamadas(sender, m) }.onFailure { Log.w(TAG, "Aviso de llamadas no aplicado", it) }
            runCatching { alLlamada?.invoke(sender, m) }.onFailure { Log.w(TAG, "LLAMADA no atendida", it) }
        }
        sendAck(sender, packet.msgId, null)
    }

    /**
     * Apunta una llamada en el historial del chat con [peerId] (§15.5): una
     * fila local que no viaja, como el aviso de sesión restablecida.
     * [resultado]: `hecha`, `perdida`, `rechazada`, `sin_respuesta`, `ocupado`,
     * `fallida`.
     */
    fun anotarLlamada(peerId: String, saliente: Boolean, resultado: String, segundos: Long, conVideo: Boolean) {
        runCatching {
            storage.enqueueMessage(
                msgId = nuevoIdDeMensaje(), peerId = peerId, direction = "incoming",
                ciphertextBlob = ByteArray(0), bucketSize = "TEXT",
                body = "${if (saliente) "saliente" else "entrante"};$resultado;$segundos;${if (conVideo) 1 else 0}",
                msgType = TIPO_LLAMADA,
            )
            refresh()
            // Una llamada perdida avisa como un mensaje (19-11-2026): el aviso
            // de «te llaman» se va al colgar y no quedaba nada que lo dijera.
            if (!saliente && resultado == "perdida") onIncomingText?.invoke(peerId, TextoAviso.deLlamadaPerdida(conVideo))
        }.onFailure { Log.w(TAG, "No se pudo anotar la llamada", it) }
    }

    /** Si [peerId] entiende la nota de voz Codec2 por la malla (ha enseñado FLAG_VOZ). */
    fun soportaVoz(peerId: String): Boolean =
        storage.listContacts().firstOrNull { it.peerId == peerId }?.soportaVoz == true

    /**
     * Si una nota de voz nueva a [peerId] debe grabarse **en Codec2 para la
     * malla** en vez de Opus (docs/diseno-codec2-voip.md §2): cuando el contacto
     * lo entiende y ahora mismo se le está llegando **por radio** (el último
     * envío salió por la malla). Automático, decidido por la plataforma al
     * empezar a grabar. Si no, la nota es Opus como siempre y el motor la
     * encamina como pueda (Tor, cerca, o la malla a su coste).
     */
    fun notaDeVozPorMalla(peerId: String): Boolean {
        if (!soportaVoz(peerId)) return false
        val addr = storage.getOnionAddress(peerId) ?: return false
        return transport.esPorRadio(addr)
    }

    // ---------------- Salas: llamadas de grupo (docs/diseno-llamadas-grupo-y-directos.md §5–§6) ----------------

    /** Un `SALA_*` de un contacto (§5.2 b): al gestor de salas. */
    @kotlin.concurrent.Volatile
    var alSala: ((peerId: String, mensaje: SalaPayload.Mensaje) -> Unit)? = null

    /**
     * Si estoy en esa sala con alguien al otro lado (lo dice el gestor). Con
     * eso, un TERMINA que llegue no cierra la tarjeta: es de alguien que se
     * quedo sin red y creyo ser el ultimo.
     */
    @kotlin.concurrent.Volatile
    var salaConGente: ((idSala: String) -> Boolean)? = null

    /**
     * En una llamada de grupo, lo que tarda en repetirse una presentacion que
     * no ha dado sesion (O167). En produccion, minuto y medio; las pruebas lo
     * acortan.
     */
    @kotlin.concurrent.Volatile
    var repetirPresentacionSalaS: Double = REPETIR_PRESENTACION_SALA_S

    /** Tengo las llamadas activadas en [groupId] y encendidas en Ajustes (§6.3). */
    fun llamadasGrupoActivas(groupId: String): Boolean =
        anunciaLlamadas && storage.getSetting(AJUSTE_LLAMADAS_GRUPO + groupId) == "1"

    /**
     * «Llamadas en este grupo»: local, cada miembro en el suyo. La pantalla enseña antes el aviso de §14.1.
     *
     * Al activarlas, mi mapa de capacidades sale **una vez** a cada miembro
     * con el que tengo sesion, haya enseñado FLAG_CAPACIDADES o no (O173,
     * decision del usuario del 26-11-2026). Sin esto, quien solo lee no
     * enseña nunca el bit, nadie sabe que entiende las salas y a nadie se le
     * ofrece timbrarle. Es la unica vez que el mapa sale sin haber visto el
     * bit: cuesta un sobre de 1 KB por miembro, una sola vez (lo apunta
     * `capacidadesEnviadas`), y a un cliente anterior no le hace nada: la
     * 2.27–2.31 confirma y tira un LLAMADA que no entiende, y una mas vieja
     * confirma y tira el tipo de paquete que no conoce.
     */
    fun activarLlamadasGrupo(groupId: String, si: Boolean) {
        storage.setSetting(AJUSTE_LLAMADAS_GRUPO + groupId, if (si) "1" else "")
        tocarLlamadas()
        if (si && anunciaCapacidades) {
            val miembros = runCatching { miembrosActivosDe(groupId) }.getOrDefault(emptyList())
            // Fuera del hilo de quien pulsa: en un grupo grande son muchos sobres.
            if (miembros.isNotEmpty()) diferido.ejecutar { for (p in miembros) enviarCapacidadesSiToca(p) }
        }
    }

    /** Los miembros activos de [groupId], sin mi. */
    fun miembrosActivosDe(groupId: String): List<String> =
        storage.groupMembers(groupId).filter { it.estado == "activo" && it.peerId != peerId }.map { it.peerId }

    /** Si [quien] puede hablar en una llamada de [groupId]: miembro activo de un grupo activo y no en solo lectura. */
    fun puedeHablarEnGrupo(groupId: String, quien: String): Boolean {
        val group = storage.group(groupId) ?: return false
        if (group.estado != "activo" || group.caducado) return false
        if (quien != peerId && !storage.isActiveMember(groupId, quien)) return false
        return storage.memberRol(groupId, quien) != Grupo.ROL_SOLO_LECTURA
    }

    /** Si sigo siendo miembro de [groupId] (aunque sea en solo lectura). */
    fun sigoEnGrupo(groupId: String): Boolean = storage.group(groupId)?.let { it.estado == "activo" && !it.caducado } == true

    /** Admin o moderador: puede quitar a alguien de la llamada (§6.4). */
    fun puedeModerarGrupo(groupId: String, quien: String): Boolean = esPrivilegiado(groupId, quien)

    /** Si puedo empezar una llamada en [groupId] (§6.1): puedo escribir y el permiso no esta cerrado para mi. */
    fun puedeEmpezarLlamadaGrupo(groupId: String): Boolean =
        puedeHablarEnGrupo(groupId, peerId) &&
            !permisoCerradoPara(groupId, peerId, Grupo.PERMISO_ESCRIBIR) &&
            !permisoCerradoPara(groupId, peerId, Grupo.PERMISO_LLAMADAS)

    /** El grupo, entre los mios, de la huella de un `SALA_ENTRO` o un `SALA_TIMBRE`. */
    fun grupoDeHuellaSala(huella: ByteArray): String? =
        storage.listGroups().firstOrNull { it.estado == "activo" && SalaPayload.huellaGrupo(it.groupId).contentEquals(huella) }?.groupId

    /** Si hay sesion 1:1 con [peer] por la que negociar un enlace (§6.5). */
    fun haySesionCon(peer: String): Boolean = peer !in enCuarentena && tieneSesion(peer)

    /** Si [peerId] ha dicho que entiende las salas: a los demas no se les manda el timbre (§13.1). */
    fun entiendeSalas(peerId: String): Boolean = Capacidades.tiene(storage.capacidadesDe(peerId), Capacidades.SALAS)

    /** El interruptor «Voz distorsionada» de una sala (§5.5): el del grupo, o el de cualquiera de los presentes. */
    fun distorsionEnSala(groupId: String, presentes: Collection<String>): Boolean {
        if (storage.getSetting(AJUSTE_VOZ_DISTORSIONADA_GRUPO + groupId) == "1") return true
        val marcados = storage.listContacts().filter { it.vozDistorsionada }.map { it.peerId }.toSet()
        return presentes.any { it in marcados }
    }

    /**
     * Encola un [SalaPayload] para [peerId] dentro de su ratchet, en el cuanto
     * de 1 KB, y lo empuja ya. Como la señalizacion de una llamada 1:1: fila
     * de control que no se pinta, se borra al confirmarse y caduca sola.
     *
     * @return false si no hay sesion con [peerId] (§6.5: sin sesion no hay enlace).
     */
    fun enviarSala(peerId: String, mensaje: SalaPayload.Mensaje): Boolean {
        runCatching { storage.borrarSenalizacionCaducada() }
        val carga = SalaPayload.encode(mensaje)
        val nombre = when (mensaje) {
            is SalaPayload.Entro -> "sala_entro"
            is SalaPayload.Vale -> "sala_vale"
            is SalaPayload.No -> "sala_no"
            is SalaPayload.Salgo -> "sala_salgo"
            is SalaPayload.Fuera -> "sala_fuera"
            is SalaPayload.Timbre -> "sala_timbre"
            is SalaPayload.DirectoAviso -> "directo_aviso"
        }
        bloqueado(sessionLock) {
            val ratchet = sesionParaEnviar(peerId) ?: return false
            val packet = Packet.newMessage(carga, MsgType.LLAMADA)
            enqueueOutgoing(
                peerId = peerId, ratchet = ratchet, packet = packet, storageId = packet.msgId.hex(),
                body = nombre, msgType = TIPO_LLAMADA_CONTROL, ttl = null,
            )
        }
        diferido.ejecutar { runCatching { processRetryTick(peerId) } }
        return true
    }

    /**
     * El anuncio de una sala al grupo (§5.2 a): un sobre de grupo por miembro,
     * en el cuanto de 1 KB, **sin sonar**. Al empezar deja ademas la tarjeta
     * en mi chat del grupo; al terminar, la cierra.
     *
     * @throws SoloLectura, SinPermiso al empezar, como un texto y con el permiso de llamadas (§6.1).
     */
    fun anunciarSala(groupId: String, idSala: ByteArray, accion: Int, marcas: Int) {
        val group = storage.group(groupId) ?: return
        if (group.estado != "activo") return
        val id = idSala.hex()
        val ahora = ahoraMs()
        if (accion == Grupo.SALA_EMPIEZA) {
            comprobarPermiso(groupId, Grupo.PERMISO_ESCRIBIR)
            if (permisoCerradoPara(groupId, peerId, Grupo.PERMISO_LLAMADAS)) throw SinPermiso(groupId)
            if (!storage.messageExists(id)) {
                storage.enqueueMessage(
                    msgId = id, peerId = groupId, direction = "outgoing",
                    ciphertextBlob = ByteArray(0), bucketSize = "TEXT",
                    body = SalaUi.cuerpo(id, null, ahora, 0, marcas), msgType = TIPO_SALA,
                    ephemeralTtl = group.ephemeralTtl, initialState = "acked",
                )
            }
        } else {
            cerrarTarjetaSala(id, ahora)
        }
        val cuerpo = Grupo.encodeAnuncioSala(Grupo.AnuncioSala(id, accion, marcas, ahora))
        for (m in destinatariosDe(groupId).shuffled()) {
            runCatching { sendGrupoCtrl(m.peerId, groupId, Grupo.Subtipo.LLAMADA, cuerpo) }
                .onFailure { Log.w(TAG, "Anuncio de llamada a ${m.peerId.take(8)} imposible", it) }
        }
        pintarYa(groupId)
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** La tarjeta de [id] pasa a «terminada», con lo que duro en mi reloj. Nada si no existe o ya lo estaba. */
    private fun cerrarTarjetaSala(id: String, finMs: Long) {
        val fila = storage.storedMessage(id)?.takeIf { it.msgType == TIPO_SALA } ?: return
        val sala = SalaUi.de(fila.body.orEmpty()) ?: return
        if (sala.terminada) return
        val marcas = (if (sala.conVideo) Grupo.SALA_MARCA_VIDEO else 0) or (if (sala.directo) Grupo.SALA_MARCA_DIRECTO else 0)
        storage.setCuerpoSala(id, SalaUi.cuerpo(sala.idSala, sala.autor, sala.empezadaMs, maxOf(finMs, sala.empezadaMs + 1), marcas))
    }

    /**
     * Al gestor de salas le consta que la sala [idSala] esta vacia (O213:
     * todos los que podian estar le han dicho que ya no estan): su tarjeta se
     * cierra **aqui**, sin mandar nada a nadie. Nada si no existe o ya lo
     * estaba.
     */
    fun cerrarSalaVacia(groupId: String, idSala: ByteArray) {
        cerrarTarjetaSala(idSala.hex(), ahoraMs())
        pintarYa(groupId)
        refresh()
    }

    /** Si la tarjeta de la sala [idSala] ya esta cerrada: su fin ya me llego (o ya lo anuncie yo). */
    fun salaYaCerrada(idSala: ByteArray): Boolean =
        storage.storedMessage(idSala.hex())?.takeIf { it.msgType == TIPO_SALA }?.let { SalaUi.de(it.body.orEmpty()) }?.terminada == true

    /** Crea la tarjeta de una sala ajena si no estaba. True si es nueva. */
    private fun asegurarTarjetaSala(groupId: String, id: String, autor: String, empezadaMs: Long, marcas: Int): Boolean {
        if (storage.messageExists(id)) return false
        storage.enqueueMessage(
            msgId = id, peerId = groupId, direction = "incoming",
            ciphertextBlob = ByteArray(0), bucketSize = "TEXT",
            body = SalaUi.cuerpo(id, autor, empezadaMs, 0, marcas), msgType = TIPO_SALA,
            ephemeralTtl = storage.getGroupEphemeralTtl(groupId), remitente = autor,
        )
        return true
    }

    /**
     * El anuncio de una sala de [sender] (§5.2 a, §6.2). Las mismas puertas
     * que un mensaje del grupo, mas el permiso de llamadas para empezarla. No
     * suena: avisa como un mensaje, sin contenido. Un anuncio que no cuadra o
     * de quien no puede se confirma y se ignora.
     */
    private fun recibirAnuncioSala(sender: String, frame: Grupo.Frame) {
        val a = Grupo.decodeAnuncioSala(frame.cuerpo) ?: run {
            Log.w(TAG, "Anuncio de llamada ilegible de ${sender.take(8)}: confirmado e ignorado")
            return
        }
        val group = storage.group(frame.groupId) ?: return
        if (group.estado != "activo" || !storage.isActiveMember(frame.groupId, sender)) return
        val ahora = ahoraMs()
        if (a.accion == Grupo.SALA_TERMINA) {
            // Un directo lo termina quien lo emite, y nadie mas (§10): su
            // TERMINA cierra la tarjeta aunque yo siga enlazado con alguien a
            // quien dio la palabra, y el de cualquier otro no la toca.
            val tarjeta = storage.storedMessage(a.idSala)?.takeIf { it.msgType == TIPO_SALA }?.let { SalaUi.de(it.body.orEmpty()) }
            if (tarjeta?.directo == true) {
                if (tarjeta.autor != sender) return
            } else if (runCatching { salaConGente?.invoke(a.idSala) }.getOrNull() == true) {
                return
            }
            cerrarTarjetaSala(a.idSala, ahora)
            refresh()
            return
        }
        if (storage.memberRol(frame.groupId, sender) == Grupo.ROL_SOLO_LECTURA ||
            permisoCerradoPara(frame.groupId, sender, Grupo.PERMISO_ESCRIBIR) ||
            permisoCerradoPara(frame.groupId, sender, Grupo.PERMISO_LLAMADAS)
        ) {
            Log.i(TAG, "Anuncio de llamada de ${sender.take(8)} sin permiso: ignorado")
            return
        }
        // Un anuncio que llega con horas de retraso (el aparato estaba
        // apagado) ya no es una llamada a la que unirse.
        if (ahora - a.marcaMs > Grupo.SALA_CADUCA_MS) return
        if (!asegurarTarjetaSala(frame.groupId, a.idSala, sender, a.marcaMs.coerceIn(ahora - Grupo.SALA_CADUCA_MS, ahora), a.marcas)) return
        refresh()
        onIncomingText?.invoke(
            frame.groupId,
            if (a.marcas and Grupo.SALA_MARCA_DIRECTO != 0) TextoAviso.deDirecto() else TextoAviso.deSala(a.marcas and Grupo.SALA_MARCA_VIDEO != 0),
        )
    }

    /** El timbre de una sala puede adelantarse a su anuncio: que la tarjeta este en el chat cuando suene. */
    private fun tarjetaPorTimbre(sender: String, t: SalaPayload.Timbre) {
        val groupId = grupoDeHuellaSala(t.grupo) ?: return
        if (!storage.isActiveMember(groupId, sender)) return
        // Si es un directo o una videollamada lo dice el propio timbre: la tarjeta no espera al anuncio para pintarse bien.
        val marcas = (if (t.marcas and SalaPayload.MARCA_DIRECTO != 0) Grupo.SALA_MARCA_DIRECTO else 0) or
            (if (t.marcas and SalaPayload.MARCA_MANDO_VIDEO != 0) Grupo.SALA_MARCA_VIDEO else 0)
        if (asegurarTarjetaSala(groupId, t.idSala.hex(), sender, ahoraMs(), marcas)) refresh()
    }

    // ---------------- Directo para contactos (docs/diseno-llamadas-grupo-y-directos.md §10) ----------------

    /** Si [quien] es miembro activo de [groupId], pueda hablar o no: en solo lectura se puede escuchar (§6.1). */
    fun esMiembroActivo(groupId: String, quien: String): Boolean {
        val group = storage.group(groupId) ?: return false
        if (group.estado != "activo" || group.caducado) return false
        return quien == peerId || storage.isActiveMember(groupId, quien)
    }

    /**
     * Si a [peer] se le puede avisar de un directo mio, y si puedo entrar en
     * uno suyo: las llamadas, activadas en los dos lados de ese chat (el
     * consentimiento de la 2.28.0, sin cambios), y que haya dicho que
     * entiende las salas. A quien no lo ha dicho no se le manda nada.
     */
    fun llamadasCon(peer: String): Boolean =
        disponibilidadLlamada(peer) == DisponibilidadLlamada.LISTA && entiendeSalas(peer) && !storage.isBloqueado(peer)

    /** Los contactos a los que puedo avisar de un directo ([llamadasCon]). */
    fun contactosParaDirecto(): List<String> =
        storage.contactosConLlamadasActivas().filter { runCatching { llamadasCon(it) }.getOrDefault(false) }

    /**
     * Antes de elegir a quien avisar de un directo: a los contactos con las
     * llamadas activadas en los dos lados de los que aun no se sabe si
     * entienden las salas les sale mi mapa de capacidades, una vez. Quien
     * tenga la version nueva contesta con el suyo y pasa a poder elegirse;
     * a quien no, no le hace nada (confirma y tira un LLAMADA que no
     * entiende). Es la misma excepcion de O173, entre contactos que ya se
     * aceptan las llamadas.
     */
    fun prepararDirectos() {
        if (!anunciaCapacidades || !anunciaLlamadas) return
        diferido.ejecutar {
            for (p in runCatching { storage.contactosConLlamadasActivas() }.getOrDefault(emptyList())) {
                if (storage.capacidadesDe(p) == null && storage.soportaLlamadas(p)) enviarCapacidadesSiToca(p)
            }
        }
    }

    /** El interruptor «Voz distorsionada» en un directo para contactos: el de cualquiera de los presentes (§5.5). */
    fun distorsionEnDirecto(presentes: Collection<String>): Boolean {
        val marcados = storage.listContacts().filter { it.vozDistorsionada }.map { it.peerId }.toSet()
        return presentes.any { it in marcados }
    }

    /**
     * La fila de la tarjeta de un directo para contactos en el chat con
     * [peer]. Quien emite tiene una por contacto avisado, asi que no puede
     * ser el id de la sala (que si lo es en un grupo).
     */
    private fun idTarjetaDirecto(idSala: String, peer: String): String =
        sha256((idSala + peer).encodeToByteArray()).copyOf(16).hex()

    /**
     * El anuncio de un directo mio a [peer] (`DIRECTO_AVISO`, §10): por su
     * ratchet, en el cuanto de 1 KB, **sin sonar**, y con su tarjeta en mi
     * chat con el. Al terminar, la cierra. **No lleva a nadie mas**: ni
     * cuantos son ni quienes.
     *
     * @return false si no se le puede avisar (sin sesion, o sin las llamadas activadas en los dos lados).
     */
    fun avisarDirecto(peer: String, idSala: ByteArray, accion: Int, marcas: Int): Boolean {
        val id = idSala.hex()
        val fila = idTarjetaDirecto(id, peer)
        val ahora = ahoraMs()
        if (accion == Grupo.SALA_EMPIEZA) {
            if (!llamadasCon(peer)) return false
            if (!enviarSala(peer, SalaPayload.DirectoAviso(idSala, accion, marcas, ahora))) return false
            if (!storage.messageExists(fila)) {
                storage.enqueueMessage(
                    msgId = fila, peerId = peer, direction = "outgoing",
                    ciphertextBlob = ByteArray(0), bucketSize = "TEXT",
                    body = SalaUi.cuerpo(id, null, ahora, 0, marcas or Grupo.SALA_MARCA_DIRECTO), msgType = TIPO_SALA,
                    initialState = "acked",
                )
            }
        } else {
            cerrarTarjetaSala(fila, ahora)
            runCatching { enviarSala(peer, SalaPayload.DirectoAviso(idSala, accion, marcas, ahora)) }
        }
        pintarYa(peer)
        refresh()
        return true
    }

    /**
     * El anuncio de un directo de [sender]: su tarjeta en mi chat con el,
     * **sin timbre** (avisa como un mensaje, sin contenido). Solo de quien
     * tiene las llamadas activadas conmigo y yo con el; de cualquier otro se
     * confirma y se ignora.
     */
    private fun recibirAvisoDirecto(sender: String, a: SalaPayload.DirectoAviso) {
        if (storage.listContacts().none { it.peerId == sender }) return
        val id = a.idSala.hex()
        val fila = idTarjetaDirecto(id, sender)
        val ahora = ahoraMs()
        if (a.accion == Grupo.SALA_TERMINA) {
            cerrarTarjetaSala(fila, ahora)
            refresh()
            return
        }
        if (disponibilidadLlamada(sender) != DisponibilidadLlamada.LISTA || storage.isBloqueado(sender)) {
            Log.i(TAG, "Aviso de directo de ${sender.take(8)} sin las llamadas activadas: ignorado")
            return
        }
        // Un aviso que llega con horas de retraso ya no es un directo al que entrar.
        if (ahora - a.marcaMs > Grupo.SALA_CADUCA_MS) return
        if (storage.messageExists(fila)) return
        storage.enqueueMessage(
            msgId = fila, peerId = sender, direction = "incoming",
            ciphertextBlob = ByteArray(0), bucketSize = "TEXT",
            body = SalaUi.cuerpo(id, sender, a.marcaMs.coerceIn(ahora - Grupo.SALA_CADUCA_MS, ahora), 0, a.marcas or Grupo.SALA_MARCA_DIRECTO),
            msgType = TIPO_SALA,
        )
        refresh()
        onIncomingText?.invoke(sender, TextoAviso.deDirecto())
    }

    /**
     * En una llamada de grupo hay alguien con quien no tengo sesion (§6.5):
     * que la presentacion de ese par salga **ahora**, por [estafeta] si es un
     * miembro con el que tengo sesion (quien me dijo que el otro esta dentro
     * conoce a los dos). Y si ya salio y no cuajo, se repite al minuto y
     * medio en vez de a las 48 h (O167).
     */
    fun adelantarPresentacionSala(groupId: String, peer: String, estafeta: String?) {
        val m = storage.groupMembers(groupId).firstOrNull { it.peerId == peer && it.estado == "activo" } ?: return
        val ahora = ahoraMs() / 1000.0
        val cuando = m.presentadoEn
        if (m.presentado && (cuando == null || ahora - cuando > repetirPresentacionSalaS)) {
            storage.resetMemberPresentado(groupId, peer)
        }
        revisarPresentaciones(groupId, soloCon = peer, estafetaPreferida = estafeta)
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    // ---------------- Capacidades (docs/diseno-llamadas-grupo-y-directos.md §13.2) ----------------

    /** El mapa de [Capacidades] que mando [peerId], o null si no ha mandado ninguno: se le trata como antiguo. */
    fun capacidadesDe(peerId: String): Long? = storage.capacidadesDe(peerId)

    /** Si [peerId] ha dicho que oye la nota de voz de grupo. */
    fun oyeNotaVozGrupo(peerId: String): Boolean =
        Capacidades.tiene(storage.capacidadesDe(peerId), Capacidades.NOTA_VOZ_GRUPO)

    /**
     * Manda mi mapa a [peerId] si no lo tiene (o tiene uno viejo). Se llama
     * cuando enseña FLAG_CAPACIDADES en un texto o una reaccion, en 1:1 o en
     * un grupo, y cuando llega el suyo: en los dos casos es un cliente que lo
     * entiende. **Nunca a ciegas**, con una sola excepcion: al activar las
     * llamadas de un grupo sale a sus miembros ([activarLlamadasGrupo], O173).
     * Es un sobre del cuanto de 1 KB dentro del ratchet, y se anota
     * como enviado al encolarlo: la cola lo reintenta hasta que llegue, y si
     * la sesion se rehace antes, [recifrarSalientes] lo deja para repetir.
     */
    private fun enviarCapacidadesSiToca(peerId: String) {
        if (!anunciaCapacidades) return
        runCatching {
            if (storage.capacidadesEnviadas(peerId) == Capacidades.PROPIAS) return
            if (storage.isBloqueado(peerId)) return
            bloqueado(sessionLock) {
                // En cuarentena (sesion de una copia restaurada) no se cifra
                // nada: saldra cuando la sesion se rehaga y vuelva a escribir.
                val ratchet = sesionParaEnviar(peerId) ?: return
                val packet = Packet.newMessage(
                    LlamadaPayload.encodeCapacidades(CryptoPrimitives.randomBytes(LlamadaPayload.ID_BYTES), Capacidades.PROPIAS),
                    MsgType.LLAMADA,
                )
                enqueueOutgoing(
                    peerId = peerId, ratchet = ratchet, packet = packet, storageId = packet.msgId.hex(),
                    body = "$CUERPO_CAPACIDADES${Capacidades.PROPIAS}", msgType = TIPO_LLAMADA_AVISO, ttl = null,
                )
                storage.setCapacidadesEnviadas(peerId, Capacidades.PROPIAS)
            }
            Log.i(TAG, "Capacidades enviadas a ${peerId.take(8)}")
            diferido.ejecutar { runCatching { processRetryTick(peerId) } }
        }.onFailure { Log.w(TAG, "Capacidades sin enviar a ${peerId.take(8)}", it) }
    }

    /**
     * El mapa de [sender]. Se guarda tal cual —un bit que no conozco se
     * ignora al leerlo, no al guardarlo— y, como quien manda su mapa entiende
     * el mio, le sale el mio si no lo tiene. No hay peloteo: el mio sale una
     * sola vez por contacto.
     */
    private fun aplicarCapacidades(sender: String, mapa: Long) {
        if (storage.listContacts().none { it.peerId == sender }) return
        if (storage.capacidadesDe(sender) != mapa) {
            storage.setCapacidades(sender, mapa)
            Log.i(TAG, "${sender.take(8)} anuncia capacidades ${mapa.toString(16)}")
            refresh()
        }
        enviarCapacidadesSiToca(sender)
    }

    private fun aprenderSoporteGrande(peerId: String) {
        val c = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return
        if (c.soportaGrande) return
        storage.setSoportaGrande(peerId)
        Log.i(TAG, "${peerId.take(8)} lee los grupos grandes")
        if (miNombre() != null) {
            storage.setPerfilEnviado(peerId, 0)
            enviarMiFotoSiToca(peerId)
        }
        refresh()
    }

    /** Regla de §5.1: al aprender que un contacto sabe recibir historias, le llega lo que tenga vivo y le toque. */
    private fun aprenderSoporteReels(peerId: String) {
        val c = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return
        if (c.soportaReels) return
        storage.setSoportaReels(peerId)
        Log.i(TAG, "${peerId.take(8)} sabe recibir historias")
        if (!elegibleReels(c.copy(soportaReels = true))) {
            refresh()
            return
        }
        var alguna = false
        for (clip in misClipsVivos()) {
            val bloque = ReelBloque(clip.reelId, clip.indice, clip.publicadoEn, clip.caducaEn)
            val payload = runCatching {
                AttachmentPayload.encode(clip.nombre, readAttachment(clip.id), clip.pie ?: "", false, bloque)
            }.getOrNull() ?: continue
            encolarCopiaReel(peerId, clip.id, clip.nombre, payload, bloque)
            alguna = true
        }
        refresh()
        if (alguna) diferido.ejecutar { runCatching { processRetryTick(peerId) } }
    }

    /** El fragmento de la copia de una historia, para recifrarlo tras rehacer la sesion (fallo 79). */
    private fun fragmentoDeHistoriaParaRecifrar(copiaId: String): List<Packet>? {
        val clipId = storage.reelDeCopia(copiaId) ?: return null
        val clip = storage.storedMessage(clipId) ?: return null
        val reelId = clip.reelId ?: return null
        if (!Fichero(attachmentsDir, clipId).exists()) return null
        val bloque = ReelBloque(reelId, clip.reelIndice, clip.reelPublicado, clip.reelCaduca)
        val payload = AttachmentPayload.encode(clip.body, readAttachment(clipId), clip.pie ?: "", false, bloque)
        return listOf(singleFragmentAttachment(payload, copiaId.aBytes(16)))
    }

    /**
     * Un clip de historia que acaba de llegar entero (§4.3 y §6.1). Uno ya
     * caducado o con un indice imposible se confirma (el ACK ya salio con el
     * fragmento) y no se guarda. La caducidad local es la del autor, y como
     * mucho 24 h desde ahora: un reloj adelantado alli no la alarga aqui.
     */
    private fun completarHistoriaEntrante(
        sender: String,
        msgIdHex: String,
        fichero: Fichero,
        total: Int,
        bucket: String,
        cabecera: AttachmentPayload.Cabecera,
        cola: AttachmentPayload.Cola,
    ) {
        val reel = cola.reel ?: return
        val ahora = ahoraMs()
        val motivo = when {
            reel.caducaEn <= ahora -> "ya caducada"
            reel.indice > Reels.INDICE_MAX -> "indice ${reel.indice} fuera de rango"
            else -> null
        }
        if (motivo != null) {
            Log.i(TAG, "Historia ${msgIdHex.take(8)} de ${sender.take(8)} descartada: $motivo")
            if (fichero.exists()) SecureDelete.wipe(fichero)
            storage.borrarTransferencia(msgIdHex)
            return
        }
        val caducaLocal = minOf(reel.caducaEn, ahora + Reels.VIDA_MS)
        storage.enqueueMessage(
            msgId = msgIdHex, peerId = sender, direction = "incoming",
            ciphertextBlob = ByteArray(0), bucketSize = bucket, body = cabecera.name,
            msgType = "reel", totalFragments = total, pie = cola.pie.ifBlank { null },
            cabeceraBytes = cabecera.bytes, colaBytes = cola.bytes,
            reelId = reel.reelId, reelIndice = reel.indice, reelPublicado = reel.publicadoEn, reelCaduca = caducaLocal,
        )
        storage.borrarTransferencia(msgIdHex)
        Log.i(TAG, "Historia ${msgIdHex.take(8)} de ${sender.take(8)} (clip ${reel.indice}) recibida")
        // Sin aviso ni «sin leer» (§11): una historia no es urgente. Solo el
        // anillo del carrusel al abrir la app.
        refresh()
    }

    /** Local: lo he abierto. Nada viaja. */
    fun marcarReelVisto(id: String) {
        storage.setReelVisto(id)
        refresh()
    }

    /**
     * «Quitar» un clip propio antes de tiempo (§6.4): a quien ya lo tiene le
     * llega la peticion de borrado de siempre (FLAG_BORRADO sobre su copia,
     * 1 KB), lo que aun no salio se retira de la cola, y el clip se va con
     * su fichero. Es una peticion que cumple un PrivChat sin modificar.
     */
    fun quitarReel(clipId: String) {
        val clip = storage.storedMessage(clipId) ?: return
        if (clip.msgType != "reel" || !clip.outgoing) return
        val copias = storage.copiasDeReel(clipId)
        bloqueado(sessionLock) {
            for (copia in copias) {
                if (copia.state != "acked") continue
                val ratchet = session(copia.peerId) ?: continue
                val packet = Packet.newMessage(codificarTexto("", copia.id, esBorrado = true))
                enqueueOutgoing(copia.peerId, ratchet, packet, packet.msgId.hex(), "", "borrado", null, copia.id)
            }
        }
        borrarClipLocal(clipId)
        Log.i(TAG, "Historia ${clipId.take(8)} retirada; peticion a ${copias.count { it.state == "acked" }} contacto(s)")
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** Fuera el clip (propio o ajeno), sus copias y su fichero, con borrado seguro. */
    private fun borrarClipLocal(clipId: String) {
        storage.deleteReel(clipId)
        val file = Fichero(attachmentsDir, clipId)
        if (file.exists()) SecureDelete.wipe(file)
    }

    // ---------------- Fondo del chat ----------------
    //
    // Un identificador de fondo por conversacion (contacto o grupo), en la
    // tabla settings de la base cifrada: es un gusto del usuario sobre una
    // conversacion concreta y no tiene por que verse en claro. Los fondos son
    // de la propia app (tintes), nunca una imagen del usuario: una imagen
    // habria que cifrarla, purgarla y excluirla de capturas — todo un frente
    // nuevo para un adorno.

    fun setChatBackground(id: String, fondo: String?) {
        storage.setSetting("fondo_$id", fondo.orEmpty())
        refresh()
    }

    private fun fondoDe(id: String): String? = storage.getSetting("fondo_$id")?.ifBlank { null }

    /** Cierra la base y deja de escuchar en el transporte. */
    /**
     * Trabajo que nace al recibir pero no puede correr en el hilo de entrada
     * porque bloquea en el transporte. Un solo hilo: no interesa que varios
     * reintentos compitan por los mismos circuitos.
     */
    /** hex -> bytes, para reconstruir el msgId de una transferencia guardada. */
    private fun String.aBytes(n: Int): ByteArray =
        ByteArray(n) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private val diferido = HiloUnico("privchat-diferido")

    /** 2.15 (§4): los hilos de mas de la cola de envio; el que llama al tick es el primero. */
    private val carrilesEnvio = List(CARRILES_ENVIO - 1) { HiloUnico("privchat-envio-${it + 1}") }

    fun close() {
        diferido.apagarYa()
        hiloAcks.apagarYa()
        hiloRestauracion?.apagarYa()
        carrilesEnvio.forEach { it.apagarYa() }
        // Los flujos de las transferencias en curso: si no se cierran, el
        // documento queda abierto (en Windows ni siquiera se puede borrar) y
        // al volver el proceso se reabren igual por donde iban.
        for (id in cursores.keys.toList()) cerrarCursor(id)
        (transport as? RoutingTransport)?.stop()
        (transport as? LoopbackTransport)?.stop()
        storage.close()
        // Lo ultimo: cero sobre el material de clave que este motor tenia en
        // memoria (lote de endurecimiento, punto 5). Las sesiones ya estan en
        // disco (se guardan en cada paso), asi que borrarlas aqui no pierde
        // nada; la identidad y las prekeys se recargan del almacen al abrir.
        // La clave de contenido es la misma instancia que tiene quien monto el
        // motor (PrivChatServices, ServiciosEscritorio, ServiciosBot): se
        // borra aqui, una vez, y para todos.
        bloqueado(sessionLock) {
            sessions.values.forEach { it.borrar() }
            sessions.clear()
        }
        prekeys.olvidarClaves()
        identity.borrar()
        contentKey.fill(0)
    }


    // ---------------- Restauracion desde una copia (docs/diseno-copia-periodica.md §2, §5) ----------------

    /** Hacia este contacto no se cifra nada: su sesion viene de una copia y el otro extremo siguio (§2.1). */
    class SesionEnCuarentena(val peerId: String) :
        Exception("La sesión con ${peerId.take(8)} viene de una copia y está en cuarentena: no cifra hasta rehacerse")

    /** El interior de un toque: lo que mide un paquete de texto cifrado (cabecera del ratchet + bucket TEXT con su AEAD). */
    private val TAMANO_SESION_TEXTO = ENCRYPTED_HEADER_SIZE + 12 + Buckets.TEXT + 16

    fun estaEnCuarentena(peerId: String): Boolean = peerId in enCuarentena

    /** La sesion con la que se puede ENVIAR a [peerId]: ninguna si esta en cuarentena. Llamar con [sessionLock]. */
    private fun sesionParaEnviar(peerId: String): RatchetState? = if (peerId in enCuarentena) null else session(peerId)

    private var hiloRestauracion: HiloUnico? = null

    @kotlin.concurrent.Volatile
    private var restaurandoRed = false

    /**
     * La parte local del modo restaurado (§5.1.6), al arrancar con la marca
     * que dejo quien coloco los ficheros: toda sesion a cuarentena, toda
     * invitacion abierta revocada, prekeys rotadas, paquetes y transferencias
     * de antes de la copia dados por caducados. Nada de esto toca la red.
     */
    private fun aplicarRestauracionLocal() {
        val total = storage.ponerEnCuarentenaConSesion(excepto = peerId)
        enCuarentena.addAll(storage.enCuarentena())
        val revocadas = storage.revocarInvitacionesSinUsar()
        runCatching { prekeys.rotarAhora() }.onFailure { Log.w(TAG, "Rotacion de prekeys tras restaurar fallida", it) }
        for (p in storage.paquetesActivos()) runCatching { storage.setEstadoPaquete(p.id, "caducado") }
        for (t in storage.transferenciasActivas("outgoing") + storage.transferenciasActivas("incoming")) {
            runCatching { rendirTransferencia(t.id, "restaurado de una copia") }
        }
        storage.setSetting(Restauracion.TOTAL, total.toString())
        storage.setSetting(Restauracion.REHECHAS, "0")
        storage.setSetting(Restauracion.TOQUES, "0")
        storage.setSetting(Restauracion.REVOCADAS, revocadas.toString())
        storage.setSetting(Restauracion.PENDIENTE, Restauracion.FASE_LOCAL)
        Log.i(TAG, "Restaurado de una copia: $total sesiones en cuarentena, $revocadas invitaciones revocadas, prekeys rotadas")
    }

    private fun sumarAjuste(clave: String) {
        storage.setSetting(clave, ((storage.getSetting(clave)?.toIntOrNull() ?: 0) + 1).toString())
    }

    /** Con red: rehacer donde tenemos su invitacion y tocar donde no, en serie y aparte. */
    private fun lanzarRehacerTrasRestaurar() {
        if (restaurandoRed) return
        val hilo = hiloRestauracion ?: HiloUnico("privchat-restauracion").also { hiloRestauracion = it }
        restaurandoRed = true
        val lanzado = hilo.ejecutar {
            try {
                rehacerTrasRestaurar()
            } catch (e: Throwable) {
                Log.w(TAG, "La restauracion por red se interrumpio", e)
            } finally {
                restaurandoRed = false
                runCatching { refresh() }
            }
        }
        if (!lanzado) restaurandoRed = false
    }

    /**
     * Contacto por contacto, los de conversacion mas reciente primero, con un
     * hueco de [Restauracion.HUECO_ENTRE_CONTACTOS_MS] (§2.2): con 200
     * contactos son unos minutos y la tarjeta lo cuenta.
     */
    private fun rehacerTrasRestaurar() {
        val actividad = storage.ultimaActividadPorContacto()
        val orden = enCuarentena.toList().sortedByDescending { actividad[it] ?: 0.0 }
        var primero = true
        for (peer in orden) {
            if (peer !in enCuarentena) continue
            if (!primero) Pestillo(1).esperar(Restauracion.HUECO_ENTRE_CONTACTOS_MS)
            primero = false
            // 2.24.0: con la invitacion guardada o con el paquete que el otro
            // mando por el ratchet (C-4), y siempre con margen (§4.2).
            val rehecha = if (puedoRehacerSesion(peer)) {
                runCatching { rehacerSesion(peer) }.onFailure { Log.w(TAG, "Rehacer con ${peer.take(8)} fallo", it) }.getOrDefault(false)
            } else {
                false
            }
            if (rehecha) {
                sumarAjuste(Restauracion.REHECHAS)
            } else if (tocarSiToca(peer)) {
                sumarAjuste(Restauracion.TOQUES)
            }
            refresh()
        }
        storage.setSetting(Restauracion.PENDIENTE, Restauracion.FASE_RED)
    }

    private fun tocarSiToca(peer: String): Boolean {
        val ultima = storage.getSetting(Restauracion.TOQUE_A + peer)?.toLongOrNull() ?: 0L
        if (ahoraMs() / 1000 - ultima < Restauracion.REPETIR_TOQUE_SEGUNDOS) return false
        val n = enviarToqueDeSesion(peer)
        if (n > 0) storage.setSetting(Restauracion.TOQUE_A + peer, (ahoraMs() / 1000).toString())
        return n >= FALLOS_SESION_ROTA
    }

    /**
     * El **toque de sesion** (§2.3): a un contacto cuya invitacion no tengo
     * —el me añadio a mi— le mando [FALLOS_SESION_ROTA] sobres sellados a su
     * clave de identidad cuyo interior es ruido. Su cabecera abre (sabe que
     * soy yo), el interior no descifra, y su contador llega a 3: ve «no se
     * puede leer lo que te manda» y el boton «Rehacer la sesion», que en su
     * caso funciona porque tiene mi invitacion. Cero bytes nuevos en el
     * cable: es el camino que `diseno-recuperacion-sesion.md` §2 describe
     * como «lo que un atacante puede conseguir», un cartel, solo que ahora
     * le llega a quien puede arreglarlo. Devuelve cuantos entrego el
     * transporte. No pasa por la cola: no es un mensaje.
     */
    fun enviarToqueDeSesion(peerId: String): Int {
        val direccion = storage.getOnionAddress(peerId) ?: return 0
        val clave = runCatching { recipientKey(peerId) }.getOrNull() ?: return 0
        val claveMac = claveToque(peerId) ?: return 0
        var entregados = 0
        repeat(FALLOS_SESION_ROTA) {
            // C-1 (2.22.2): el mismo tamaño y desde fuera el mismo ruido, pero
            // con el MAC que solo podemos calcular el otro y yo.
            val interior = ToqueSesion.fabricar(claveMac, emisor = this.peerId, receptor = peerId, tamano = TAMANO_SESION_TEXTO, ahoraSegundos = ahoraMs() / 1000)
            val sobre = Envelope.seal(clave, this.peerId, null, interior)
            if (runCatching { transport.send(direccion, sobre) }.getOrDefault(false)) entregados++
        }
        Log.i(TAG, "Toque de sesion a ${peerId.take(8)}: $entregados de $FALLOS_SESION_ROTA sobres")
        return entregados
    }

    /**
     * La cuarentena acaba: hay sesion nueva con [peerId]. true si estaba en
     * cuarentena. Se llama ANTES de cifrar nada con la sesion nueva (la
     * guardia de [cifrar] mira este conjunto). Con [sessionLock].
     */
    private fun levantarCuarentena(peerId: String): Boolean {
        if (!enCuarentena.remove(peerId)) return false
        storage.setCuarentena(peerId, false)
        Log.i(TAG, "Cuarentena levantada con ${peerId.take(8)}")
        return true
    }

    /** Lo que se escribio esperando en cuarentena se cifra con la sesion nueva [ratchet]. Con [sessionLock]. */
    private fun cifrarTextosDiferidos(peerId: String, ratchet: RatchetState) {
        val diferidos = storage.textosDiferidos(peerId)
        if (diferidos.isEmpty()) return
        var cifrados = 0
        for (d in diferidos) {
            try {
                val payload = codificarTexto(d.body, d.replyTo, anunciaReels = anunciaReels, anunciaGrande = anunciaGrande, anunciaVoz = anunciaVoz, anunciaMonero = anunciaMonero, anunciaLlamadas = anunciaLlamadasA(peerId), anunciaPerfil2 = anunciaPerfil2)
                val packet = Packet.newMessage(payload).copy(msgId = d.id.aBytes(16))
                val sessionBytes = cifrar(ratchet, packet, peerId)
                val envelope = sellar(peerId, ratchet, sessionBytes, conHandshake = true)
                guardarRatchet(peerId, ratchet)
                storage.activarDiferido(d.id, envelope, packet.bucket)
                cifrados++
            } catch (e: Exception) {
                Log.w(TAG, "Texto diferido ${d.id.take(8)} a ${peerId.take(8)} no cifrado", e)
            }
        }
        Log.i(TAG, "Cuarentena con ${peerId.take(8)}: $cifrados textos diferidos cifrados con la sesion nueva")
        diferido.ejecutar { runCatching { processRetryTick(peerId) } }
    }

    /** La tarjeta de restauracion (§5.1.7), o null si no hay nada que contar o ya se cerro. */
    private fun resumenRestauracion(nombres: Map<String, String>): RestauracionUi? {
        if (!Restauracion.activa(storage)) return null
        val g = { k: String -> storage.getSetting(k) }
        val esperando = mutableListOf<String>()
        var mias = 0
        for (peer in enCuarentena.toList()) {
            if (storage.peerBundle(peer) != null) mias++ else esperando.add(nombres[peer] ?: TextosMotor.texto(TextosMotor.Clave.MIEMBRO, peer.take(8)))
        }
        return RestauracionUi(
            fechaCopiaSegundos = g(Restauracion.FECHA)?.toLongOrNull() ?: 0L,
            generacion = g(Restauracion.GENERACION)?.toLongOrNull() ?: 0L,
            enCurso = restaurandoRed,
            redHecha = g(Restauracion.PENDIENTE) == Restauracion.FASE_RED,
            total = g(Restauracion.TOTAL)?.toIntOrNull() ?: 0,
            rehechas = (g(Restauracion.TOTAL)?.toIntOrNull() ?: 0) - enCuarentena.size,
            esperando = esperando,
            pendientesMias = mias,
            canalesCortados = g(Restauracion.CANALES)?.toIntOrNull() ?: 0,
            invitacionesRevocadas = g(Restauracion.REVOCADAS)?.toIntOrNull() ?: 0,
            adjuntosExcluidos = g(Restauracion.EXCLUIDOS)?.toIntOrNull() ?: 0,
            bytesExcluidos = g(Restauracion.EXCLUIDOS_BYTES)?.toLongOrNull() ?: 0L,
        )
    }

    /** El usuario cierra la tarjeta: no vuelve a salir (las cuarentenas que queden siguen en cada chat). */
    fun cerrarTarjetaRestauracion() {
        storage.setSetting(Restauracion.VISTA, "1")
        refresh()
    }

    /** Solo pruebas: la cuenta de la tarjeta sin esperar al refresco. */
    internal fun cuarentenas(): Set<String> = enCuarentena.toSet()

    // ---------------- Grupos (docs/diseno-grupos.md) ----------------
    //
    // Un grupo es abanico sobre las sesiones 1:1: cada mensaje son N-1 sobres
    // normales, uno por miembro, cada uno por su ratchet. En el cable no
    // existe el grupo — el identificador viaja dentro del AEAD — y no hay
    // criptografia nueva: la autoria la autentica la sesion por la que llega
    // cada copia. La pertenencia la decide la lista firmada por el admin.

    /**
     * Crea un grupo del que este dispositivo es administrador, e invita a
     * los miembros elegidos (contactos con sesion). La lista v1 me contiene
     * solo a mi: no se firma una pertenencia que nadie ha aceptado todavia —
     * cada invitado entra en la lista cuando su ACEPTO llega.
     */
    fun createGroup(nombre: String, miembrosPeerIds: List<String>): String {
        val limpio = nombre.trim()
        require(limpio.isNotEmpty()) { "El grupo necesita un nombre" }
        require(limpio.encodeToByteArray().size <= Grupo.MAX_NOMBRE_BYTES) { "Nombre demasiado largo" }
        require(miembrosPeerIds.isNotEmpty()) { "Un grupo sin invitados no es un grupo" }
        require(miembrosPeerIds.size <= Grupo.MAX_MIEMBROS_PRODUCTO - 1) {
            "Como mucho ${Grupo.MAX_MIEMBROS_PRODUCTO - 1} miembros ademas de ti"
        }

        val contactos = storage.listContacts().associateBy { it.peerId }
        val groupId = CryptoPrimitives.randomBytes(Grupo.GROUP_ID_BYTES).hex()
        // 2.15 (§3.1): nace grande si ya de entrada pasa de 16, y entonces todos
        // los invitados tienen que leer el regimen grande.
        val grande = miembrosPeerIds.size + 1 > Grupo.UMBRAL_GRANDE
        if (grande) {
            val sinCapacidad = sinCapacidadGrande(miembrosPeerIds)
            if (sinCapacidad.isNotEmpty()) throw SinCapacidadGrande(groupId, sinCapacidad)
        }
        val listaV1 = if (grande) {
            Grupo.firmarLista3(identity, groupId, 1, limpio, listOf(miPropioMiembro()))
        } else {
            Grupo.firmarLista(identity, groupId, 1, limpio, listOf(miPropioMiembro()))
        }
        val bytes = if (grande) Grupo.encodeLista3(listaV1) else Grupo.encodeLista(listaV1)
        storage.createGroup(
            groupId = groupId, nombre = limpio, adminPeerId = peerId,
            adminIdentidad = identity.publicBundle(),
            soyAdmin = true, estado = "activo", listaVersion = 1, listaFirmada = bytes,
        )
        if (grande) storage.setGroupFormato(groupId, 3)
        storage.upsertGroupMember(groupId, peerId, address, "activo")
        for (pid in miembrosPeerIds) {
            val c = contactos[pid] ?: continue
            storage.upsertGroupMember(groupId, pid, c.address, "invitado")
            sendGrupoCtrl(pid, groupId, if (grande) Grupo.Subtipo.INVITACION3 else Grupo.Subtipo.INVITACION, bytes)
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
        return groupId
    }

    /** Aceptar una invitacion: ACEPTO al admin. Se podra escribir cuando la
     * lista firmada del admin nos incluya (llega tras su ACEPTO). */
    fun acceptGroupInvitation(groupId: String) {
        val group = storage.group(groupId) ?: return
        if (group.estado != "invitado") return
        storage.setGroupEstado(groupId, "activo")
        val tengoSesion = bloqueado(sessionLock) { session(group.adminPeerId) != null }
        if (tengoSesion) {
            sendGrupoCtrl(group.adminPeerId, groupId, Grupo.Subtipo.ACEPTO)
        } else {
            // Me invito un moderador y con el admin no tengo sesion (1.21.0):
            // mi aceptacion es una invitacion 1:1 para el admin, entregada
            // por el mismo estafeta que me trajo la invitacion.
            aceptarViaEstafeta(group)
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick(group.adminPeerId) } }
    }

    /** La aceptacion de quien todavia no conoce al admin: una invitacion 1:1 para el, por el estafeta. */
    private fun aceptarViaEstafeta(group: SecureStorage.StoredGroup) {
        val estafeta = storage.groupMembers(group.groupId).firstOrNull { it.peerId == peerId }?.presentador
        if (estafeta == null) {
            Log.w(TAG, "Sin sesion con el admin y sin estafeta: la aceptacion no puede salir")
            return
        }
        if (!direccionPresentable(address)) {
            Log.i(TAG, "Aceptacion aplazada: la direccion onion todavia no esta publicada")
            return
        }
        val inviteId = CryptoPrimitives.randomBytes(Invitation.INVITE_ID_BYTES).hex()
        storage.createInvitation(inviteId, TextosMotor.marcaMiembro(group.adminPeerId), group.groupId, paraPeer = group.adminPeerId)
        // v4 a proposito: la presentacion viaja a un miembro que puede ser
        // 2.1, y el primer sobre con el sera a la identidad. El texto y la
        // peticion por Tor si van en v5.
        val bytes = Invitation.encodeBytes(inviteId, address, displayName, bundleParaInvitacion(null), 4)
        sendGrupoCtrl(
            estafeta, group.groupId, Grupo.Subtipo.PRESENTACION,
            Grupo.encodePresentacion(group.adminPeerId, bytes),
        )
        diferido.ejecutar { runCatching { processRetryTick(estafeta) } }
    }

    /** Rechazar es local: se borra el grupo y no viaja nada. El admin vera la
     * invitacion sin aceptar, que es la verdad. */
    fun declineGroupInvitation(groupId: String) {
        val group = storage.group(groupId) ?: return
        if (group.estado != "invitado") return
        storage.deleteGroup(groupId)
        refresh()
    }

    /** Salir del grupo: SALGO al admin y estado local 'salido'. La
     * conversacion se conserva (borrarla es otro gesto, deleteGroupLocal). */
    fun leaveGroup(groupId: String) {
        val group = storage.group(groupId) ?: return
        if (group.estado == "salido") return
        if (!group.soyAdmin) sendGrupoCtrl(group.adminPeerId, groupId, Grupo.Subtipo.SALGO)
        storage.setGroupEstado(groupId, "salido")
        for (m in storage.groupMembers(groupId)) {
            storage.deleteGroupCopiesForPeer(groupId, m.peerId)
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick(group.adminPeerId) } }
    }

    /** Borra el grupo entero en ESTE dispositivo. Para un grupo activo el
     * camino es salir primero; la interfaz lo aplica. */
    fun deleteGroupLocal(groupId: String) {
        // Las notas de voz del grupo (§8 de las llamadas en grupo) tienen
        // fichero: fuera antes que sus filas, o se quedarian en disco.
        wipeAttachmentFiles(groupId)
        runCatching { storage.setSetting(AJUSTE_VOZ_DISTORSIONADA_GRUPO + groupId, "") }
        runCatching { storage.setSetting(AJUSTE_LLAMADAS_GRUPO + groupId, "") }
        storage.deleteGroup(groupId)
        runCatching { storage.borrarEstadoChat(groupId) }
        refresh()
        onEstadoChatCambia?.invoke()
    }

    /** Renombrado local del grupo: no viaja, como el de un contacto. */
    fun renameGroupLocal(groupId: String, nombre: String) {
        storage.setGroupNombreLocal(groupId, nombre.trim().ifBlank { null })
        refresh()
    }

    /** Retencion local de los mensajes del grupo, como la de un contacto. */
    fun setGroupEphemeralTtl(groupId: String, seconds: Int?) {
        storage.setGroupEphemeralTtl(groupId, seconds)
        refresh()
    }

    /** El admin expulsa a un miembro (o retira a un invitado que no acepto). */
    fun expelMember(groupId: String, target: String) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo" || target == peerId) return
        val member = storage.groupMembers(groupId).firstOrNull { it.peerId == target } ?: return
        for (parent in storage.deleteGroupCopiesForPeer(groupId, target)) {
            if (storage.allGroupCopiesAcked(parent)) storage.markAcked(parent)
        }
        if (member.estado == "invitado") {
            // Nunca estuvo en una lista firmada: no hay nada que publicar.
            storage.deleteGroupMember(groupId, target)
        } else {
            storage.setMemberEstado(groupId, target, "salido")
            publicarLista(groupId)
            // Y al expulsado, la lista en la que ya no esta: su app tiene que
            // saberlo, no descubrirlo por el silencio.
            storage.group(groupId)?.let { g ->
                g.listaFirmada?.let { sendGrupoCtrl(target, groupId, subtipoLista(g), it) }
            }
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** El admin invita a mas miembros a un grupo ya en marcha. */
    fun addMembersToGroup(groupId: String, nuevos: List<String>) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo") return
        val actuales = storage.groupMembers(groupId).count { it.estado != "salido" }
        require(actuales + nuevos.size <= Grupo.MAX_MIEMBROS_PRODUCTO) {
            "El grupo no puede pasar de ${Grupo.MAX_MIEMBROS_PRODUCTO} miembros"
        }
        val contactos = storage.listContacts().associateBy { it.peerId }
        val entran = nuevos.filter { pid ->
            contactos[pid] != null && storage.groupMembers(groupId).none { it.peerId == pid && it.estado != "salido" }
        }
        if (entran.isEmpty()) return
        // 2.15 (§3.1): si con estos se cruza de 16, todos tienen que leer el
        // regimen grande; el grupo sube de formato y republica antes de invitar.
        val vigente = asegurarRegimen(groupId, entran)
        val lista = vigente.listaFirmada ?: return
        for (pid in entran) {
            val c = contactos[pid] ?: continue
            storage.upsertGroupMember(groupId, pid, c.address, "invitado")
            sendGrupoCtrl(pid, groupId, subtipoInvitacion(vigente), lista)
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /**
     * Abanico: una fila logica que pinta la interfaz y una copia cifrada por
     * miembro en la cola de reintentos, cada una con su ciclo de acks — el
     * mismo patron que los fragmentos de un adjunto. Para un miembro sin
     * sesion todavia (presentacion en curso) queda una copia diferida, que
     * se cifra en cuanto la sesion exista.
     *
     * Las copias se encolan en orden aleatorio y salen por [CARRILES_ENVIO]
     * carriles a la vez (cuatro), cada miembro siempre por el mismo
     * (docs/diseno-grupos-200.md §4); dentro de un carril van una detras de
     * otra, y cada send por Tor tarda 0,5-2 s. Fueron secuenciales hasta la
     * 2.15: con 199 copias, el ultimo miembro esperaba minutos.
     */
    fun sendGroupText(
        groupId: String,
        text: String,
        replyTo: String? = null,
        menciones: List<TextPayload.Mencion> = emptyList(),
        /** El id con el que la interfaz ya pintó la burbuja provisional (fallo 114). */
        msgId: String? = null,
    ) {
        if (text.isBlank()) return
        comprobarPermiso(groupId, Grupo.PERMISO_ESCRIBIR)
        val group = storage.group(groupId) ?: return
        if (group.estado != "activo") return
        val destinatarios = storage.groupMembers(groupId)
            .filter { it.estado == "activo" && it.peerId != peerId }
        // Menciones (1.19.0): solo a miembros activos y dentro del texto. El
        // payload es v2 para quien ha enseñado que las lee y v1 para el
        // resto; sin menciones, uno solo como siempre.
        val validas = mencionesValidas(groupId, text, menciones).filter { it.peerId != peerId }
        val grupoMsgId = msgId?.takeIf { esIdDeMensaje(it) && !storage.messageExists(it) }
            ?: CryptoPrimitives.randomBytes(Grupo.MSG_ID_BYTES).hex()
        bloqueado(sessionLock) {
            // 2.15 (§3.4): el eslabon anterior de mi cadena viaja en el regimen
            // grande y se guarda en la fila logica, para que las copias
            // diferidas y el reenvio manual lleven el mismo.
            val anterior = encadenarPropio(group, grupoMsgId)
            storage.enqueueMessage(
                msgId = grupoMsgId, peerId = groupId, direction = "outgoing",
                ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = text,
                msgType = "group_text", ephemeralTtl = group.ephemeralTtl, replyTo = replyTo,
                menciones = TextPayload.mencionesATexto(validas), anteriorAutor = anterior,
            )
            // Un solo payload para todos (2.0): las menciones van dentro y
            // todo 2.0 las lee; ya no hay version v1/v2 por miembro.
            val payload = payloadMensajeGrupo(group, grupoMsgId, anterior, codificarTexto(text, replyTo, menciones = validas))
            for (m in destinatarios.shuffled()) {
                val ratchet = sesionParaEnviar(m.peerId)
                if (ratchet != null) {
                    // runCatching: si el contacto de un miembro se borro (su
                    // clave X25519 ya no esta), esa copia falla sola sin
                    // tirar el abanico entero ni el envio del usuario.
                    runCatching {
                        encolarGrupoBajoLock(
                            m.peerId, ratchet, payload, "group_copy", grupoMsgId,
                            group.ephemeralTtl, grupoCoste = groupId,
                        )
                    }.onFailure { Log.w(TAG, "Copia de grupo a ${m.peerId.take(8)} imposible", it) }
                } else {
                    storage.enqueueMessage(
                        msgId = "$grupoMsgId-d${m.peerId.take(12)}", peerId = m.peerId,
                        direction = "outgoing", ciphertextBlob = ByteArray(0), bucketSize = "TEXT",
                        msgType = "group_copy", ephemeralTtl = group.ephemeralTtl,
                        groupParent = grupoMsgId, initialState = "sin_sesion",
                    )
                }
            }
        }
        // Pintar antes de bloquear en el transporte, como en sendText.
        pintarYa(groupId)
        refresh()
        processRetryTick()
    }

    // ---------------- Grupos: nota de voz (docs/diseno-llamadas-grupo-y-directos.md §8) ----------------

    /**
     * Cuanto puede durar (ms) una nota de voz nueva en [groupId]: dos minutos
     * en los grupos de hasta 16 miembros, ocho segundos en los mayores (§8.1).
     * La pantalla corta la grabacion ahi.
     */
    fun topeNotaVozGrupoMs(groupId: String): Int = Grupo.vozTopeMs(destinatariosDe(groupId).size + 1)

    /**
     * Lo que costaria mandar ahora una nota de [audioBytes] a [groupId]: una
     * copia por miembro, en el cuanto minimo que la contenga; a quien no ha
     * dicho que la oye le sale el texto de aviso, en el cuanto de 1 KB.
     */
    fun costeNotaVozGrupo(groupId: String, audioBytes: Int): CosteNotaVoz {
        val destinatarios = destinatariosDe(groupId)
        val mapas = storage.capacidadesDeTodos()
        val carga = 2 + Grupo.GROUP_ID_BYTES + Grupo.VOZ_CABECERA_BYTES + audioBytes
        val conAudio = Buckets.SIZES.getValue(runCatching { pickBucket(carga) }.getOrDefault("ATTACHMENT_FRAGMENT")) + SOBRECARGA_SOBRE_BYTES
        val conAviso = Buckets.TEXT + SOBRECARGA_SOBRE_BYTES
        val bytes = destinatarios.sumOf { m ->
            (if (Capacidades.tiene(mapas[m.peerId], Capacidades.NOTA_VOZ_GRUPO)) conAudio else conAviso).toLong()
        }
        return CosteNotaVoz(destinatarios.size, bytes)
    }

    private fun destinatariosDe(groupId: String): List<SecureStorage.StoredGroupMember> =
        storage.groupMembers(groupId).filter { it.estado == "activo" && it.peerId != peerId }

    /**
     * La nota de voz de grupo, que es tambien la voz a pulsar (§8). Va por el
     * **abanico de siempre**: una fila logica que pinta la interfaz —un
     * adjunto, con su fichero cifrado en disco como cualquier nota de voz— y
     * una copia cifrada por miembro en la cola, cada una con su ciclo de acks.
     * Un solo sobre por copia, sin fragmentos, en el cuanto minimo que la
     * contenga.
     *
     * **Cada copia es el audio o el aviso** (§8.3): el audio (`Grupo.Subtipo.VOZ`)
     * solo a quien ha dicho en su mapa de capacidades que lo oye; a los demas,
     * un mensaje de texto normal con el aviso, con el mismo id, que un cliente
     * de cualquier version pinta. Un cliente anterior confirmaria la VOZ sin
     * enseñar nada, y nadie se enteraria.
     *
     * P1, cifrado y autoria no cambian: cada copia es un sobre del ratchet de
     * su par. [audio] es el fichero que grabo la plataforma (Opus en Ogg) y
     * [duracionMs] lo que dura; el motor no toca audio.
     *
     * @return el id del mensaje.
     * @throws NotaVozDemasiadoLarga si pasa del tope del grupo.
     * @throws SoloLectura, SinPermiso como un texto.
     */
    fun enviarNotaVozGrupo(groupId: String, nombre: String, audio: ByteArray, duracionMs: Int, msgId: String? = null): String {
        require(audio.isNotEmpty() && duracionMs > 0) { "nota de voz vacia" }
        comprobarPermiso(groupId, Grupo.PERMISO_ESCRIBIR)
        val group = storage.group(groupId) ?: throw IllegalStateException("Grupo desconocido: ${groupId.take(8)}")
        check(group.estado == "activo") { "El grupo ${groupId.take(8)} no esta activo" }
        val destinatarios = destinatariosDe(groupId)
        val miembros = destinatarios.size + 1
        val tope = Grupo.vozTopeMs(miembros)
        if (duracionMs > tope + MARGEN_TOPE_VOZ_MS || audio.size > Grupo.vozAudioMaximo(Grupo.vozBucketMaximo(miembros))) {
            throw NotaVozDemasiadoLarga(groupId, tope)
        }
        val duracion = minOf(duracionMs, tope)
        val id = idDeFuera(msgId) ?: CryptoPrimitives.randomBytes(Grupo.MSG_ID_BYTES).hex()
        // La copia local va primero, como en un adjunto 1:1: si falla, no hay
        // nada en la cola.
        writeAttachment(id, audio)
        try {
            val mapas = storage.capacidadesDeTodos()
            bloqueado(sessionLock) {
                // La nota ocupa su eslabon en mi cadena (§3.4 de los grupos
                // grandes): el texto de aviso viaja como MENSAJE2 y lo lleva.
                val anterior = encadenarPropio(group, id)
                storage.enqueueMessage(
                    msgId = id, peerId = groupId, direction = "outgoing",
                    ciphertextBlob = ByteArray(0),
                    bucketSize = pickBucket(2 + Grupo.GROUP_ID_BYTES + Grupo.VOZ_CABECERA_BYTES + audio.size),
                    body = nombre, msgType = "attachment", totalFragments = 1,
                    ephemeralTtl = group.ephemeralTtl, anteriorAutor = anterior,
                )
                storage.setDuracionVoz(id, duracion)
                for (m in destinatarios.shuffled()) {
                    val ratchet = sesionParaEnviar(m.peerId)
                    if (ratchet != null) {
                        runCatching {
                            encolarGrupoBajoLock(
                                m.peerId, ratchet,
                                payloadNotaVozPara(group, id, anterior, m.peerId, audio, duracion, mapas[m.peerId]),
                                "group_copy", id, group.ephemeralTtl, grupoCoste = groupId,
                            )
                        }.onFailure { Log.w(TAG, "Copia de nota de voz a ${m.peerId.take(8)} imposible", it) }
                    } else {
                        // Sin sesion todavia: espera a que nazca, como el texto.
                        storage.enqueueMessage(
                            msgId = "$id-d${m.peerId.take(12)}", peerId = m.peerId,
                            direction = "outgoing", ciphertextBlob = ByteArray(0), bucketSize = "TEXT",
                            msgType = "group_copy", ephemeralTtl = group.ephemeralTtl,
                            groupParent = id, initialState = "sin_sesion",
                        )
                    }
                }
            }
        } catch (e: Throwable) {
            // Sin fila no hay burbuja que lo abra: ni copia local ni copias en cola.
            runCatching { storage.deleteMessage(id) }
            runCatching { Fichero(attachmentsDir, id).let { if (it.exists()) SecureDelete.wipe(it) } }
            throw e
        }
        pintarYa(groupId)
        refresh()
        processRetryTick()
        return id
    }

    /**
     * La copia de una nota de voz de grupo para [destino]: el audio si su
     * mapa dice que lo oye; si no, el texto de aviso (§8.3). Sin [audio] ni
     * [duracionMs] se leen de la fila logica y de su fichero, que es lo que
     * hace una copia que se cifra mas tarde (miembro sin sesion, sesion
     * rehecha, reenvio a mano). El aviso sale en el idioma de quien lo manda:
     * es un texto que viaja.
     */
    private fun payloadNotaVozPara(
        group: SecureStorage.StoredGroup,
        id: String,
        anterior: String?,
        destino: String,
        audio: ByteArray? = null,
        duracionMs: Int? = null,
        mapa: Long? = storage.capacidadesDe(destino),
    ): ByteArray {
        if (Capacidades.tiene(mapa, Capacidades.NOTA_VOZ_GRUPO)) {
            val duracion = duracionMs ?: storage.duracionVoz(id) ?: throw IllegalStateException("Nota de voz ${id.take(8)} sin duracion")
            return Grupo.encode(Grupo.Subtipo.VOZ, group.groupId, Grupo.encodeVoz(id, duracion, audio ?: readAttachment(id)))
        }
        return payloadMensajeGrupo(group, id, anterior, codificarTexto(TextosMotor.texto(TextosMotor.Clave.AVISO_NOTA_VOZ_GRUPO)))
    }

    /** Si [m] es la fila logica de una nota de voz de grupo. */
    private fun esNotaVozDeGrupo(m: SecureStorage.StoredMessage): Boolean =
        m.msgType == "attachment" && storage.duracionVoz(m.id) != null

    /**
     * Una nota de voz de grupo de [sender]. Las mismas puertas que un mensaje
     * de texto: quien se fue no guarda nada; sin lista que respalde al autor,
     * huerfana a la espera; en solo lectura o con el permiso de escribir
     * cerrado, se confirma y se ignora. Se guarda como un adjunto de audio de
     * la conversacion del grupo, con su fichero cifrado, y a partir de ahi es
     * una nota de voz como cualquier otra (burbuja, galeria, efimeros, PIN).
     */
    private fun recibirVozGrupo(sender: String, frame: Grupo.Frame) {
        val v = Grupo.decodeVoz(frame.cuerpo) ?: run {
            Log.w(TAG, "Nota de voz de grupo ilegible de ${sender.take(8)}: confirmada e ignorada")
            return
        }
        val group = storage.group(frame.groupId)
        if (group?.estado == "salido") return
        if (storage.messageExists(v.grupoMsgId)) return
        if (group == null || group.estado == "invitado" || !storage.isActiveMember(frame.groupId, sender)) {
            // Como un texto: la clave del sobre ya se consumio, asi que se
            // guarda el marco entero hasta que la LISTA legitime a su autor.
            val marco = Grupo.encode(Grupo.Subtipo.VOZ, frame.groupId, frame.cuerpo)
            if (!storage.insertGroupOrphan(v.grupoMsgId, frame.groupId, sender, marco)) {
                Log.w(TAG, "Huerfanos de grupo al tope para ${frame.groupId.take(8)}: descartado")
            }
            return
        }
        if (storage.memberRol(frame.groupId, sender) == Grupo.ROL_SOLO_LECTURA) {
            Log.i(TAG, "Nota de voz de grupo de ${sender.take(8)} en solo lectura: ignorada")
            return
        }
        if (permisoCerradoPara(frame.groupId, sender, Grupo.PERMISO_ESCRIBIR)) {
            Log.i(TAG, "Nota de voz de grupo de ${sender.take(8)} sin permiso: ignorada")
            return
        }
        enviarMiFotoSiToca(sender)
        val nombre = nombreNotaVozGrupo(v.grupoMsgId)
        writeAttachment(v.grupoMsgId, v.audio)
        try {
            storage.enqueueMessage(
                msgId = v.grupoMsgId, peerId = frame.groupId, direction = "incoming",
                ciphertextBlob = ByteArray(0), bucketSize = pickBucket(frame.cuerpo.size + 2 + Grupo.GROUP_ID_BYTES),
                body = nombre, msgType = "attachment", totalFragments = 1,
                ephemeralTtl = group.ephemeralTtl, remitente = sender,
            )
            storage.setDuracionVoz(v.grupoMsgId, v.duracionMs)
        } catch (e: Throwable) {
            runCatching { Fichero(attachmentsDir, v.grupoMsgId).let { if (it.exists()) SecureDelete.wipe(it) } }
            throw e
        }
        // La nota es un eslabon de la cadena de su autor (§3.4): el texto que
        // la siga la declara como anterior y tiene que encontrarla.
        if (group.grande) storage.setMemberUltimoVisto(frame.groupId, sender, v.grupoMsgId)
        storage.cerrarHueco(v.grupoMsgId)
        refresh()
        onIncomingText?.invoke(frame.groupId, TextoAviso.deAdjunto(nombre, "", false))
        runCatching { alNotaVozGrupo?.invoke(frame.groupId, sender, v.grupoMsgId) }
            .onFailure { Log.w(TAG, "Nota de voz de grupo no atendida", it) }
    }

    /** El nombre con el que se guarda una nota de voz de grupo recibida: por el cable no viaja ninguno. */
    private fun nombreNotaVozGrupo(id: String): String = "nota-voz-${id.take(12)}.opus"

    /**
     * Reacciona a un mensaje de grupo. Mismo abanico que un mensaje de texto:
     * una copia cifrada por miembro, y por tanto **el mismo coste**. Se midio
     * antes de incluirlo (`ReaccionesGrupoJvmTest`) y es exactamente el de un
     * mensaje, ni mas ni menos: los buckets son de tamaño fijo.
     *
     * Una por miembro y mensaje: reaccionar otra vez sustituye **la tuya**, y
     * la misma otra vez la quita. Las de los demas ni se tocan, se suman.
     */
    fun reaccionarEnGrupo(groupId: String, msgId: String, emoji: String) {
        val group = storage.group(groupId) ?: return
        if (group.estado != "activo") return
        comprobarPermiso(groupId, Grupo.PERMISO_REACCIONAR)
        val mias = storage.reaccionesDe(groupId).filter { it.objetivo == msgId && it.mia }
        val actual = mias.lastOrNull()?.emoji.orEmpty()
        val nueva = if (actual == emoji) "" else emoji
        if (actual.isEmpty() && nueva.isEmpty()) return
        val destinatarios = storage.groupMembers(groupId)
            .filter { it.estado == "activo" && it.peerId != peerId }
        val grupoMsgId = CryptoPrimitives.randomBytes(Grupo.MSG_ID_BYTES).hex()
        bloqueado(sessionLock) {
            val anterior = encadenarPropio(group, grupoMsgId)
            storage.enqueueMessage(
                msgId = grupoMsgId, peerId = groupId, direction = "outgoing",
                ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = nueva,
                msgType = "group_reaccion", ephemeralTtl = group.ephemeralTtl, replyTo = msgId,
                anteriorAutor = anterior,
            )
            val payload = payloadMensajeGrupo(group, grupoMsgId, anterior, codificarTexto(nueva, msgId, esReaccion = true))
            for (m in destinatarios.shuffled()) {
                val ratchet = sesionParaEnviar(m.peerId) ?: continue
                runCatching {
                    encolarGrupoBajoLock(
                        m.peerId, ratchet, payload, "group_copy", grupoMsgId,
                        group.ephemeralTtl, grupoCoste = groupId,
                    )
                }.onFailure { Log.w(TAG, "Copia de reaccion a ${m.peerId.take(8)} imposible", it) }
            }
        }
        refresh()
        processRetryTick()
    }

    /**
     * Reenvio manual a UN miembro (diseno §6): su sesion se rehizo —
     * reinstalo— y las copias cifradas contra la sesion muerta no
     * descifraran jamas. Re-cifrar solo aqui, por gesto explicito, nunca en
     * el reintento automatico: eso es exactamente lo que §4.4 prohibe.
     */
    fun resendGroupCopy(parentId: String, destino: String) {
        val parent = storage.storedMessage(parentId) ?: return
        val esVoz = esNotaVozDeGrupo(parent)
        if ((parent.msgType != "group_text" && !esVoz) || !parent.outgoing) return
        val groupId = parent.peerId
        if (!storage.isActiveMember(groupId, destino)) return
        val group = storage.group(groupId) ?: return
        bloqueado(sessionLock) {
            val ratchet = session(destino) ?: return
            storage.groupCopyFor(parentId, destino)?.let { storage.deleteMessageRow(it) }
            val payload = if (esVoz) {
                payloadNotaVozPara(group, parentId, parent.anteriorAutor, destino)
            } else {
                payloadMensajeGrupo(
                    group, parentId, parent.anteriorAutor,
                    payloadTextoPara(destino, parent.body, parent.replyTo, TextPayload.mencionesDeTexto(parent.menciones)),
                )
            }
            encolarGrupoBajoLock(
                destino, ratchet, payload, "group_copy", parentId,
                storage.getGroupEphemeralTtl(groupId), grupoCoste = groupId,
            )
        }
        refresh()
        processRetryTick(destino)
    }

    /** (entregadas, total) de un mensaje de grupo propio, para "n de m". */
    fun groupDelivery(parentId: String): Pair<Int, Int> = storage.groupCopyProgress(parentId)

    // ---------------- Grupos: recepcion ----------------

    private fun receiveGrupo(sender: String, packet: Packet) {
        try {
            val frame = Grupo.decode(packet.payload)
            when (frame.subtipo) {
                // Subtipo futuro (o gversion futura): se confirma y se ignora.
                // Dejarlo sin ack condenaria al emisor a reintentar 24 h
                // contra un cliente que jamas lo entendera.
                null -> Log.i(TAG, "Grupo: subtipo desconocido de ${sender.take(8)}: confirmado e ignorado")
                Grupo.Subtipo.MENSAJE -> recibirMensajeGrupo(sender, frame, Grupo.decodeMensaje(frame.cuerpo))
                Grupo.Subtipo.LISTA -> recibirLista(sender, frame, v3 = false)
                Grupo.Subtipo.INVITACION -> recibirInvitacionGrupo(sender, frame, v3 = false)
                Grupo.Subtipo.ACEPTO -> recibirAcepto(sender, frame)
                Grupo.Subtipo.SALGO -> recibirSalgo(sender, frame)
                Grupo.Subtipo.PRESENTACION -> recibirPresentacion(sender, frame)
                Grupo.Subtipo.PRESENTACION_ENTREGADA -> recibirPresentacionEntregada(sender, frame)
                Grupo.Subtipo.FOTO -> recibirFotoGrupo(sender, frame)
                // La nota de voz (§8 de las llamadas en grupo). Un motor que
                // hace de 2.31 en las pruebas la trata como subtipo desconocido.
                Grupo.Subtipo.VOZ -> if (anunciaCapacidades) {
                    recibirVozGrupo(sender, frame)
                } else {
                    Log.i(TAG, "Grupo: subtipo desconocido de ${sender.take(8)}: confirmado e ignorado")
                }
                Grupo.Subtipo.ENCUESTA -> recibirEncuesta(sender, frame)
                Grupo.Subtipo.VOTO -> recibirVoto(sender, frame)
                Grupo.Subtipo.ROLES -> recibirRoles(sender, frame, v3 = false)
                Grupo.Subtipo.PERMISOS -> recibirPermisos(sender, frame, v3 = false)
                Grupo.Subtipo.PETICION -> recibirPeticion(sender, frame)
                Grupo.Subtipo.SOLICITO -> recibirSolicito(sender, frame)
                Grupo.Subtipo.INVITACION_DE -> recibirInvitacionDe(sender, frame, v3 = false)
                // Regimen grande (2.15, docs/diseno-grupos-200.md §3): los
                // mismos caminos con los codecs v3 y la cadena por autor.
                Grupo.Subtipo.LISTA3 -> recibirLista(sender, frame, v3 = true)
                Grupo.Subtipo.ROLES3 -> recibirRoles(sender, frame, v3 = true)
                Grupo.Subtipo.PERMISOS3 -> recibirPermisos(sender, frame, v3 = true)
                Grupo.Subtipo.INVITACION3 -> recibirInvitacionGrupo(sender, frame, v3 = true)
                Grupo.Subtipo.INVITACION_DE3 -> recibirInvitacionDe(sender, frame, v3 = true)
                Grupo.Subtipo.MENSAJE2 -> recibirMensajeGrupo(sender, frame, Grupo.decodeMensaje2(frame.cuerpo))
                // El anuncio de una sala (§5.2 de las llamadas en grupo). Un
                // motor que hace de 2.31 en las pruebas lo trata como desconocido.
                Grupo.Subtipo.LLAMADA -> if (anunciaCapacidades) {
                    recibirAnuncioSala(sender, frame)
                } else {
                    Log.i(TAG, "Grupo: subtipo desconocido de ${sender.take(8)}: confirmado e ignorado")
                }
            }
        } catch (e: Exception) {
            // Cuerpo malformado de un miembro autenticado: reintentarlo no lo
            // va a arreglar, asi que se registra y se confirma igual.
            Log.w(TAG, "Sobre de grupo ilegible de ${sender.take(8)}", e)
        }
        sendAck(sender, packet.msgId, null)
    }

    private fun recibirMensajeGrupo(sender: String, frame: Grupo.Frame, m: Grupo.Mensaje) {
        val group = storage.group(frame.groupId)
        // Me fui: no guardo nada, pero confirmo (el emisor con lista vieja
        // dejara de enviarme en cuanto le llegue la nueva).
        if (group?.estado == "salido") return
        if (storage.messageExists(m.grupoMsgId)) return

        if (group == null || group.estado == "invitado" || !storage.isActiveMember(frame.groupId, sender)) {
            // Valido criptograficamente pero sin lista que lo respalde (el
            // orden no esta garantizado). Descartarlo seria perderlo para
            // siempre: la clave de mensaje ya se consumio y el reintento no
            // descifra. Huerfano con caducidad; la LISTA lo legitimara.
            // Se guarda el marco entero (2.15): al reprocesarlo hay que saber
            // si era MENSAJE o MENSAJE2.
            val marco = Grupo.encode(frame.subtipo ?: Grupo.Subtipo.MENSAJE, frame.groupId, frame.cuerpo)
            if (!storage.insertGroupOrphan(m.grupoMsgId, frame.groupId, sender, marco)) {
                Log.w(TAG, "Huerfanos de grupo al tope para ${frame.groupId.take(8)}: descartado")
            }
            return
        }

        // Solo lectura (lote B): lo suyo se confirma y se ignora.
        if (storage.memberRol(frame.groupId, sender) == Grupo.ROL_SOLO_LECTURA) {
            Log.i(TAG, "Mensaje de grupo de ${sender.take(8)} en solo lectura: ignorado")
            return
        }
        val contenido = TextPayload.decode(m.textoPayload)
        // Un texto suyo es señal de vida: si le toca mi foto, sale ahora
        // (regla 2 de §3.3 del diseño de perfil). Los bits de capacidad de
        // 1.x ya no existen: todo 2.0 sabe recibirla.
        enviarMiFotoSiToca(sender)
        // 2.15: FLAG_GRANDE se aprende tambien de lo que escribe en un grupo.
        if (contenido.anunciaGrande) aprenderSoporteGrande(sender)
        if (contenido.anunciaVoz) aprenderSoporteVoz(sender)
        if (contenido.anunciaPerfil2) aprenderSoportePerfil2(sender)
        // FLAG_CAPACIDADES (§13.2 de las llamadas en grupo): a quien lo enseña
        // le sale mi mapa, una vez.
        if (contenido.anunciaCapacidades) enviarCapacidadesSiToca(sender)
        // Permisos granulares (1.19.0): lo que el admin cerro a «solo admin y
        // moderadores» se confirma y se ignora si viene de otro. La edicion
        // y el borrado se juzgan en aplicarEdicionOBorrado, que sabe de
        // quien es el mensaje citado.
        val cerrado = when {
            contenido.esReaccion -> permisoCerradoPara(frame.groupId, sender, Grupo.PERMISO_REACCIONAR)
            contenido.esEdicion || contenido.esBorrado -> false
            else -> permisoCerradoPara(frame.groupId, sender, Grupo.PERMISO_ESCRIBIR)
        }
        if (cerrado) {
            Log.i(TAG, "Mensaje de grupo de ${sender.take(8)} sin permiso: ignorado")
            return
        }
        val menciones = mencionesValidas(frame.groupId, contenido.texto, contenido.menciones)
        val meMenciona = !contenido.esReaccion && !contenido.esBorrado &&
            menciones.any { it.peerId == peerId || it.peerId == Grupo.MENCION_TODOS }
        // 2.15 (§3.4): la cadena por autor. Si el anterior que declara no
        // esta, falta algo suyo: se marca el hueco y se le manda un relleno de
        // cortesia, que en su `onWire` dispara `retryNow` hacia nosotros y la
        // copia que faltaba sale de su cola. Cero protocolo nuevo.
        val hueco = anotarCadena(frame.groupId, sender, m)
        // El remitente se guarda SIEMPRE: en una reaccion es lo que permite
        // que la de un miembro se sume a la de otro en vez de pisarla.
        storage.enqueueMessage(
            msgId = m.grupoMsgId, peerId = frame.groupId, direction = "incoming",
            ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = contenido.texto,
            msgType = when {
                contenido.esEdicion -> "group_edicion"
                contenido.esBorrado -> "group_borrado"
                contenido.esReaccion -> "group_reaccion"
                else -> "group_text"
            },
            ephemeralTtl = group.ephemeralTtl,
            replyTo = contenido.respuestaA, remitente = sender,
            menciones = TextPayload.mencionesATexto(menciones), meMenciona = if (meMenciona) 1 else 0,
            anteriorAutor = m.anteriorDelAutor, hueco = hueco,
        )
        storage.cerrarHueco(m.grupoMsgId)
        if (hueco) {
            Log.i(TAG, "Grupo ${frame.groupId.take(8)}: falta el anterior de ${sender.take(8)}; relleno de cortesia")
            diferido.ejecutar { runCatching { sendDummy(sender) } }
        }
        if (contenido.esEdicion || contenido.esBorrado) {
            aplicarEdicionOBorrado(sender, frame.groupId, contenido, esGrupo = true)
        }
        refresh()
        if (!contenido.esReaccion && !contenido.esEdicion && !contenido.esBorrado) {
            // Me mencionan: el aviso lo dice, si la app tiene gancho para ello.
            val aviso = onMencion.takeIf { meMenciona } ?: onIncomingText
            aviso?.invoke(frame.groupId, TextoAviso.deTexto(contenido.texto))
        }
    }

    private fun recibirInvitacionGrupo(sender: String, frame: Grupo.Frame, v3: Boolean) {
        val contacto = storage.listContacts().firstOrNull { it.peerId == sender } ?: return
        val identidadContacto = contacto.identidad ?: return
        val lista = Grupo.decodeListaDe(frame.cuerpo, v3)
        // La firma se comprueba contra la identidad que YA le conocemos al
        // contacto, no contra nada que venga en el mensaje: quien invita es
        // quien firma, o no hay grupo.
        if (!Grupo.verificarListaDe(lista, identidadContacto, frame.groupId)) {
            Log.w(TAG, "Invitacion de grupo con firma invalida de ${sender.take(8)}: descartada")
            return
        }
        if (!lista.contiene(sender)) {
            Log.w(TAG, "Invitacion de grupo cuyo admin no esta en su propia lista: descartada")
            return
        }

        val existente = storage.group(frame.groupId)
        if (existente != null) {
            if (existente.adminPeerId != sender) return
            if (lista.version < existente.listaVersion) return
            if (existente.estado == "activo") {
                // Ya soy miembro: es una lista, se aplica como tal.
                if (lista.version > existente.listaVersion) {
                    if (v3) storage.setGroupFormato(frame.groupId, 3)
                    aplicarListaValidada(existente, lista, frame.cuerpo)
                }
                return
            }
            // Re-invitacion tras salir (o invitacion repetida): a 'invitado'.
            storage.saveGroupLista(frame.groupId, lista.version, lista.nombre, frame.cuerpo)
            storage.setGroupEstado(frame.groupId, "invitado")
        } else {
            storage.createGroup(
                groupId = frame.groupId, nombre = lista.nombre, adminPeerId = sender,
                adminIdentidad = identidadContacto, soyAdmin = false,
                estado = "invitado", listaVersion = lista.version, listaFirmada = frame.cuerpo,
            )
        }
        if (v3) storage.setGroupFormato(frame.groupId, 3)
        storage.replaceGroupMembers(frame.groupId, lista.miembros.map { it.aFila() })
        refresh()
    }

    private fun recibirLista(sender: String, frame: Grupo.Frame, v3: Boolean) {
        val group = storage.group(frame.groupId) ?: return
        if (sender != group.adminPeerId) return
        val lista = Grupo.decodeListaDe(frame.cuerpo, v3)
        // Monotona: una lista vieja retransmitida no resucita a un expulsado.
        if (lista.version <= group.listaVersion) return
        if (!Grupo.verificarListaDe(lista, group.adminIdentidad ?: return, frame.groupId)) {
            Log.w(TAG, "Lista de grupo con firma invalida: descartada")
            return
        }
        // 2.15 (§3.1): la primera LISTA3 sube el grupo al regimen grande.
        if (v3 && !group.grande) {
            storage.setGroupFormato(frame.groupId, 3)
            Log.i(TAG, "Grupo ${frame.groupId.take(8)}: el admin lo pasa al regimen grande")
        }
        aplicarListaValidada(group, lista, frame.cuerpo)
    }

    /** Aplica una lista YA verificada y mas nueva que la conocida. */
    private fun aplicarListaValidada(
        group: SecureStorage.StoredGroup,
        lista: Grupo.Lista,
        bytes: ByteArray,
    ) {
        val previos = storage.groupMembers(group.groupId)
            .filter { it.estado == "activo" }.map { it.peerId }.toSet()
        storage.saveGroupLista(group.groupId, lista.version, lista.nombre, bytes)
        storage.clearPeticiones(group.groupId)

        if (!lista.contiene(peerId)) {
            // Si no estas en la lista nueva, has salido — y la pantalla lo dice.
            storage.setGroupEstado(group.groupId, "salido")
            for (pid in previos) storage.deleteGroupCopiesForPeer(group.groupId, pid)
            refresh()
            return
        }

        storage.replaceGroupMembers(group.groupId, lista.miembros.map { it.aFila() })
        if (group.estado != "activo") storage.setGroupEstado(group.groupId, "activo")

        // Copias pendientes hacia quien ya no esta: cancelarlas, y recalcular
        // el estado agregado de sus padres.
        val ahora = lista.miembros.map { it.peerId }.toSet()
        for (pid in previos - ahora) {
            for (parent in storage.deleteGroupCopiesForPeer(group.groupId, pid)) {
                if (storage.allGroupCopiesAcked(parent)) storage.markAcked(parent)
            }
        }

        reprocesarHuerfanos(group.groupId)
        // O225: y las presentaciones que llegaron antes que esta lista.
        reprocesarPresentacionesAdelantadas(group.groupId)
        revisarPresentaciones(group.groupId)
        refresh()
    }

    private fun Grupo.Miembro.aFila() = SecureStorage.StoredGroupMember(
        peerId = peerId, onion = onion.ifBlank { null },
        estado = "activo", presentado = false,
    )

    private fun recibirAcepto(sender: String, frame: Grupo.Frame) {
        val group = storage.group(frame.groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo") return
        val member = storage.groupMembers(frame.groupId).firstOrNull { it.peerId == sender } ?: return
        if (member.estado == "activo") {
            // Repetido (mi lista pudo perderse): se reenvia la vigente.
            group.listaFirmada?.let { sendGrupoCtrl(sender, frame.groupId, subtipoLista(group), it) }
            enviarFotoGrupoA(frame.groupId, sender)
            enviarRolesA(frame.groupId, sender)
            enviarPermisosA(frame.groupId, sender)
        } else {
            storage.setMemberEstado(frame.groupId, sender, "activo")
            publicarLista(frame.groupId)
            // Y detras de la lista, la foto del grupo si la hay (§11.1), y los roles.
            enviarFotoGrupoA(frame.groupId, sender)
            enviarRolesA(frame.groupId, sender)
            enviarPermisosA(frame.groupId, sender)
            refresh()
        }
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    private fun recibirSalgo(sender: String, frame: Grupo.Frame) {
        val group = storage.group(frame.groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo") return
        val member = storage.groupMembers(frame.groupId).firstOrNull { it.peerId == sender } ?: return
        if (member.estado == "salido") return
        for (parent in storage.deleteGroupCopiesForPeer(frame.groupId, sender)) {
            if (storage.allGroupCopiesAcked(parent)) storage.markAcked(parent)
        }
        if (member.estado == "invitado") {
            storage.deleteGroupMember(frame.groupId, sender)
        } else {
            storage.setMemberEstado(frame.groupId, sender, "salido")
            publicarLista(frame.groupId)
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    private fun recibirPresentacion(sender: String, frame: Grupo.Frame) {
        val group = storage.group(frame.groupId) ?: return
        if (group.estado != "activo") return
        // Desde la 1.21.0 el relevo no es solo del admin: lo hace cualquier
        // miembro activo que conozca a los dos extremos, que es lo que
        // permite a un moderador presentar al admin a alguien nuevo. Quien
        // relaya no abre la invitacion: es una estafeta, no un inspector.
        if (!group.soyAdmin && !storage.isActiveMember(frame.groupId, peerId)) return
        val p = Grupo.decodePresentacion(frame.cuerpo)
        if (p.peerId == sender || p.peerId == peerId) return
        // El emisor: un miembro activo, o el candidato que YO propuse — que
        // todavia no esta en ninguna lista firmada, y por eso se reconoce por
        // la peticion que yo mismo mande.
        val emisorOk = storage.isActiveMember(frame.groupId, sender) ||
            storage.peticiones(frame.groupId)[sender] == Grupo.PETICION_ANADIR
        if (!emisorOk) return
        if (!storage.isActiveMember(frame.groupId, p.peerId)) return
        sendGrupoCtrl(
            p.peerId, frame.groupId, Grupo.Subtipo.PRESENTACION_ENTREGADA,
            Grupo.encodePresentacion(sender, p.invitacion),
        )
        diferido.ejecutar { runCatching { processRetryTick(p.peerId) } }
    }

    private fun recibirPresentacionEntregada(sender: String, frame: Grupo.Frame) {
        val group = storage.group(frame.groupId) ?: return
        if (group.estado != "activo") return
        // La entrega la puede hacer cualquier miembro activo (1.21.0), no
        // solo el admin: es lo que permite que un moderador presente al
        // admin a alguien que el admin no conocia.
        if (!storage.isActiveMember(frame.groupId, sender)) return
        val p = Grupo.decodePresentacion(frame.cuerpo)
        val emisor = p.peerId
        // El candidato que un moderador propuso todavia figura como
        // invitado: su invitacion es justo su forma de aceptar.
        val esCandidato = group.soyAdmin && storage.groupMembers(frame.groupId).any {
            it.peerId == emisor && it.estado == "invitado"
        }
        if (!esCandidato && !storage.isActiveMember(frame.groupId, emisor)) {
            // O225: la lista que trae a quien se presenta aun no me ha llegado
            // (el orden no esta garantizado). Tirarla era dejar el par sin nada
            // en los dos lados: quien se presenta la da por hecha y no la repite
            // hasta 48 h despues. Se guarda hasta que llegue esa lista.
            guardarPresentacionAdelantada(sender, frame, emisor)
            return
        }
        // Consume la invitacion el iniciador del par (peer_id menor); si no
        // lo soy, esto no era para mi. Con un candidato no aplica: la
        // invitacion la genero el para MI, y solo yo puedo consumirla.
        if (!esCandidato && !Grupo.iniciaElPar(peerId, emisor)) return
        val yaTiene = bloqueado(sessionLock) { session(emisor) != null }
        if (yaTiene) return

        val texto = deLatin1(p.invitacion)
        val parsed = try {
            Invitation.decode(texto)
        } catch (e: Invitation.InvalidInvitation) {
            Log.w(TAG, "Presentacion con invitacion invalida: descartada", e)
            return
        }
        if (parsed.peerId != emisor) {
            // La invitacion no es de quien el admin dice: alguien miente.
            Log.w(TAG, "Presentacion cuyo emisor no coincide con su invitacion: descartada")
            return
        }
        // H9 (2.22.2): la direccion onion de la invitacion no la firma nadie; la
        // de la lista del grupo, si (el admin). Si no cuadran, quien relayo la
        // presentacion la cambio para desviar el trafico con el presentado.
        val onionFirmado = storage.groupMembers(frame.groupId).firstOrNull { it.peerId == emisor }?.onion
        if (!onionFirmado.isNullOrBlank() && onionFirmado != parsed.address) {
            Log.w(TAG, "Presentacion de ${emisor.take(8)} con una direccion que no es la de la lista firmada: descartada")
            return
        }
        val nombreExistente = storage.listContacts().firstOrNull { it.peerId == emisor }?.displayName
        try {
            addContactFromInvitation(texto, nombreExistente ?: TextosMotor.marcaMiembro(emisor))
            // La procedencia real: este contacto no salio de un intercambio
            // de invitaciones, lo presento el admin del grupo.
            storage.setViaGroup(emisor, frame.groupId)
        } catch (e: Invitation.InvalidInvitation) {
            if (e.motivo != Invitation.MotivoInvitacionInvalida.YA_EXISTE) {
                Log.w(TAG, "No se pudo anadir al miembro presentado", e)
                return
            }
        }
        // Era el candidato que propuso un moderador: su invitacion ERA su
        // aceptacion, y ya tengo sesion con el. A partir de aqui es lo mismo
        // que un ACEPTO de toda la vida (1.21.0).
        if (esCandidato) {
            storage.setMemberEstado(frame.groupId, emisor, "activo")
            storage.setMemberPresentador(frame.groupId, emisor, null)
            storage.clearPeticiones(frame.groupId)
            publicarLista(frame.groupId)
            enviarFotoGrupoA(frame.groupId, emisor)
            enviarRolesA(frame.groupId, emisor)
            enviarPermisosA(frame.groupId, emisor)
            Log.i(TAG, "Grupo ${frame.groupId.take(8)}: ${emisor.take(8)} entra por la propuesta de un moderador")
            refresh()
        }
        cifrarCopiasDiferidas(emisor)
        diferido.ejecutar {
            runCatching { retryNow(emisor) }
            // Un paquete de relleno cierra el par aunque no haya nada que
            // decirle todavia: lleva el handshake pendiente (sendDummy ya lo
            // adjunta), el otro extremo deriva su sesion al abrirlo, y sus
            // copias diferidas hacia nosotros se desbloquean. Sin esto, el
            // par quedaria a medias hasta que alguien hablara o hasta el
            // primer dummy del planificador.
            //
            // O225: y si ese relleno no entra, tampoco se quedaba nada que lo
            // repitiera (un relleno no pasa por la cola). Ahora sale como el
            // apreton de una sesion rehecha: si no se entrega, los mismos
            // bytes se reintentan con el calendario de siempre ([RetryPolicy])
            // hasta que entren, el otro conteste o pasen 24 h. Al otro lado un
            // apreton repetido se reconoce y se descarta (2.22.2, H1): no crea
            // otra sesion ni toca la que haya.
            if (pruebaComoAntesDeO225) runCatching { sendDummy(emisor) } else runCatching { enviarApretonDeRehacer(emisor) }
        }
    }

    // ---- O225: la presentacion que llega antes que su lista ----

    private class PresentacionAdelantada(val estafeta: String, val marco: Grupo.Frame, val cuandoMs: Long)

    /** Por «grupo|quien se presenta». Solo en memoria. */
    private val presentacionesAdelantadas = mapaConcurrente<String, PresentacionAdelantada>()

    private fun guardarPresentacionAdelantada(estafeta: String, frame: Grupo.Frame, emisor: String) {
        if (pruebaComoAntesDeO225) return
        // Solo lo que yo consumiria al llegar la lista: soy quien inicia ese par y aun no tengo sesion con el.
        if (emisor == peerId || !Grupo.iniciaElPar(peerId, emisor)) return
        if (bloqueado(sessionLock) { session(emisor) != null }) return
        val ahora = ahoraMs()
        if (presentacionesAdelantadas.size >= MAX_PRESENTACIONES_ADELANTADAS) {
            for (k in presentacionesAdelantadas.keys.toList()) {
                if (ahora - (presentacionesAdelantadas[k]?.cuandoMs ?: 0L) > PRESENTACION_ADELANTADA_MS) presentacionesAdelantadas.remove(k)
            }
            if (presentacionesAdelantadas.size >= MAX_PRESENTACIONES_ADELANTADAS) {
                Log.w(TAG, "Presentaciones adelantadas al tope: descartada la de ${emisor.take(8)}")
                return
            }
        }
        presentacionesAdelantadas["${frame.groupId}|$emisor"] = PresentacionAdelantada(estafeta, frame, ahora)
        Log.i(TAG, "Presentacion de ${emisor.take(8)} antes que la lista que lo trae: guardada hasta que llegue")
    }

    /** Tras una lista nueva de [groupId]: las presentaciones que la estaban esperando, por el camino de siempre (con todas sus comprobaciones). */
    private fun reprocesarPresentacionesAdelantadas(groupId: String) {
        if (presentacionesAdelantadas.isEmpty()) return
        val ahora = ahoraMs()
        val prefijo = "$groupId|"
        for (k in presentacionesAdelantadas.keys.toList()) {
            if (!k.startsWith(prefijo)) continue
            val p = presentacionesAdelantadas[k] ?: continue
            if (ahora - p.cuandoMs > PRESENTACION_ADELANTADA_MS) {
                presentacionesAdelantadas.remove(k)
                continue
            }
            if (!storage.isActiveMember(groupId, k.removePrefix(prefijo))) continue
            presentacionesAdelantadas.remove(k)
            runCatching { recibirPresentacionEntregada(p.estafeta, p.marco) }
                .onFailure { Log.w(TAG, "Presentacion adelantada que no se pudo consumir", it) }
        }
    }

    // ---------------- Grupos: piezas internas ----------------

    private fun miPropioMiembro(): Grupo.Miembro = Grupo.Miembro(peerId = peerId, onion = address)

    // ---- Regimen grande (2.15, docs/diseno-grupos-200.md §3) ----

    private fun subtipoLista(g: SecureStorage.StoredGroup) = if (g.grande) Grupo.Subtipo.LISTA3 else Grupo.Subtipo.LISTA
    private fun subtipoInvitacion(g: SecureStorage.StoredGroup) = if (g.grande) Grupo.Subtipo.INVITACION3 else Grupo.Subtipo.INVITACION
    private fun subtipoInvitacionDe(g: SecureStorage.StoredGroup) = if (g.grande) Grupo.Subtipo.INVITACION_DE3 else Grupo.Subtipo.INVITACION_DE
    private fun subtipoRoles(g: SecureStorage.StoredGroup) = if (g.grande) Grupo.Subtipo.ROLES3 else Grupo.Subtipo.ROLES
    private fun subtipoPermisos(g: SecureStorage.StoredGroup) = if (g.grande) Grupo.Subtipo.PERMISOS3 else Grupo.Subtipo.PERMISOS

    /** Quienes de estos no han enseñado FLAG_GRANDE (un desconocido cuenta como que no). */
    private fun sinCapacidadGrande(peerIds: Collection<String>): List<String> {
        val contactos = storage.listContacts().associateBy { it.peerId }
        return peerIds.distinct().filter { it != peerId && contactos[it]?.soportaGrande != true }
    }

    /**
     * §3.1: si con [nuevos] el grupo pasa de 16, todos los implicados tienen
     * que leer el regimen grande; si ya es grande, los nuevos. Cuando se cruza,
     * el grupo sube de formato y se republican la lista (y los roles y
     * permisos que hubiera) en v3 ANTES de invitar a nadie, para que todos
     * cambien de formato con la lista vigente. [comprobarNuevos] a false
     * cuando los nuevos no son contactos mios (la propuesta de un moderador):
     * ahi la capacidad del candidato no se puede saber, y si no la tiene se
     * vera —la INVITACION_DE3 se la confirma e ignora y nunca acepta—.
     * Devuelve el grupo tal como queda.
     */
    private fun asegurarRegimen(groupId: String, nuevos: List<String>, comprobarNuevos: Boolean = true): SecureStorage.StoredGroup {
        var group = storage.group(groupId) ?: throw IllegalStateException("grupo desconocido")
        val actuales = storage.groupMembers(groupId).filter { it.estado != "salido" }.map { it.peerId }
        val total = (actuales + nuevos).toSet().size
        // Un grupo ya grande cuya lista guardada no es v3 (el formato subio sin
        // republicar) la republica antes de usarla: una INVITACION3 con una
        // lista v2 dentro no la leeria nadie.
        val listaEsV3 = group.listaFirmada?.let { runCatching { Grupo.decodeLista3(it) }.isSuccess } == true
        if (group.grande && !listaEsV3) {
            publicarLista(groupId)
            group = storage.group(groupId) ?: group
        }
        if (!group.grande && total <= Grupo.UMBRAL_GRANDE) return group
        val implicados = (if (group.grande) emptyList() else actuales) + (if (comprobarNuevos) nuevos else emptyList())
        val sinCapacidad = sinCapacidadGrande(implicados)
        if (sinCapacidad.isNotEmpty()) throw SinCapacidadGrande(groupId, sinCapacidad)
        if (!group.grande) {
            storage.setGroupFormato(groupId, 3)
            Log.i(TAG, "Grupo ${groupId.take(8)}: pasa al regimen grande (${total} miembros)")
            publicarLista(groupId)
            if (group.rolesVersion > 0) publicarRoles(groupId)
            if (group.permisosVersion > 0) publicarPermisos(groupId)
            group = storage.group(groupId) ?: group
        }
        return group
    }

    /**
     * El cuerpo de un mensaje de grupo en el formato del grupo (§3.4): MENSAJE2
     * con la cadena por autor en el regimen grande; MENSAJE en el pequeño,
     * byte a byte lo de siempre, que un 2.14 lee.
     */
    private fun payloadMensajeGrupo(group: SecureStorage.StoredGroup, grupoMsgId: String, anterior: String?, texto: ByteArray): ByteArray =
        if (group.grande) {
            Grupo.encode(Grupo.Subtipo.MENSAJE2, group.groupId, Grupo.encodeMensaje2(grupoMsgId, anterior ?: Grupo.CADENA_INICIO, texto))
        } else {
            Grupo.encode(Grupo.Subtipo.MENSAJE, group.groupId, Grupo.encodeMensaje(grupoMsgId, texto))
        }

    /** El eslabon anterior de MI cadena en el grupo; el mensaje nuevo pasa a ser el ultimo. */
    private fun encadenarPropio(group: SecureStorage.StoredGroup, grupoMsgId: String): String {
        val anterior = group.ultimoPropio ?: Grupo.CADENA_INICIO
        storage.setGroupUltimoPropio(group.groupId, grupoMsgId)
        return anterior
    }

    /**
     * §3.4: la cadena por autor al recibir. true si al mensaje le falta su
     * anterior. El «ultimo visto» del autor avanza cuando el mensaje enlaza
     * (con el ultimo visto, o con algo que ya tengo): asi un mensaje tras
     * dias de silencio, con su anterior ya purgado por efimero, no es un hueco.
     */
    private fun anotarCadena(groupId: String, autor: String, m: Grupo.Mensaje): Boolean {
        val anterior = m.anteriorDelAutor ?: return false
        val ultimoVisto = storage.memberUltimoVisto(groupId, autor)
        val enlaza = anterior == Grupo.CADENA_INICIO || anterior == ultimoVisto || storage.messageExists(anterior)
        if (enlaza) {
            // Si este mensaje cierra un hueco, los que ya tenia detras de el
            // (el 48 que llego antes que el 47) vuelven a estar en la cadena:
            // el ultimo visto avanza hasta la cabeza que ya tengo.
            var cabeza = m.grupoMsgId
            var pasos = 0
            while (pasos++ < 1000) {
                cabeza = storage.siguienteEnCadena(groupId, autor, cabeza) ?: break
            }
            storage.setMemberUltimoVisto(groupId, autor, cabeza)
        }
        return !enlaza
    }

    /** Un huerfano guardado como marco entero (2.15) o, de antes, como cuerpo suelto. */
    private fun decodificarHuerfano(groupId: String, bytes: ByteArray): Grupo.Mensaje {
        val frame = runCatching { Grupo.decode(bytes) }.getOrNull()
        if (frame != null && frame.groupId == groupId) {
            when (frame.subtipo) {
                Grupo.Subtipo.MENSAJE -> return Grupo.decodeMensaje(frame.cuerpo)
                Grupo.Subtipo.MENSAJE2 -> return Grupo.decodeMensaje2(frame.cuerpo)
                else -> {}
            }
        }
        return Grupo.decodeMensaje(bytes)
    }

    /**
     * El admin publica la lista vigente: version +1, miembros activos,
     * firmada, y una copia por miembro en la cola. Los bytes guardados son
     * los que viajan — a quien vuelva tras semanas se le reenvian tal cual.
     */
    private fun publicarLista(groupId: String) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin) return
        // Mi propia fila al dia: la direccion onion pudo no existir al crear.
        storage.upsertGroupMember(groupId, peerId, address, "activo")
        val activos = storage.groupMembers(groupId).filter { it.estado == "activo" }
        val miembros = activos.map { Grupo.Miembro(it.peerId, it.onion.orEmpty()) }
        val version = group.listaVersion + 1
        // En el formato del grupo (2.15, §3.2): v3 sin direcciones en el
        // regimen grande; v2 byte a byte en el pequeño.
        val lista = try {
            if (group.grande) {
                Grupo.firmarLista3(identity, groupId, version, group.nombre, miembros)
            } else {
                Grupo.firmarLista(identity, groupId, version, group.nombre, miembros)
            }
        } catch (e: Grupo.ListaInvalida) {
            Log.w(TAG, "No se pudo firmar la lista del grupo ${groupId.take(8)}", e)
            return
        }
        val bytes = if (lista.v3) Grupo.encodeLista3(lista) else Grupo.encodeLista(lista)
        storage.saveGroupLista(groupId, version, group.nombre, bytes)
        for (m in activos) {
            if (m.peerId == peerId) continue
            // Un miembro cuyo contacto se borro no puede tumbar el reparto a
            // los demas: su copia falla sola y queda en el log.
            runCatching { sendGrupoCtrl(m.peerId, groupId, subtipoLista(group), bytes) }
                .onFailure { Log.w(TAG, "Lista de grupo a ${m.peerId.take(8)} imposible", it) }
        }
    }

    /**
     * Por cada companero de grupo sin sesion: si me toca iniciar (peer_id
     * menor) espero su invitacion via admin; si me toca poner la invitacion
     * (mayor), genero una para ese par y se la mando al admin. Una sola vez
     * por par — el flag `presentado` — y solo con el onion propio publicado,
     * porque una invitacion con direccion de loopback no sirve fuera del
     * dispositivo.
     */
    private fun revisarPresentaciones(groupId: String, soloCon: String? = null, estafetaPreferida: String? = null) {
        val group = storage.group(groupId) ?: return
        if (group.estado != "activo" || group.caducado) return
        val ahora = ahoraMs() / 1000.0
        val miembros = storage.groupMembers(groupId)
        // La estafeta (2.15, §5): el admin, como siempre; y si con el no hay
        // sesion, un moderador con el que si la haya — desde la 1.21 cualquier
        // miembro que conozca a los dos extremos releva. Sin estafeta no se
        // crea la invitacion: quedaria huerfana y al siguiente tick se crearia
        // otra (la fuga de "Miembro xxxx" sin usar de la 2.0.1).
        val estafeta = bloqueado(sessionLock) {
            // En una llamada de grupo (§6.5 de su diseño): quien esta en ella
            // y me ha dicho que el otro esta dentro conoce a los dos.
            if (estafetaPreferida != null && estafetaPreferida != peerId &&
                miembros.any { it.peerId == estafetaPreferida && it.estado == "activo" } && session(estafetaPreferida) != null
            ) {
                estafetaPreferida
            } else if (session(group.adminPeerId) != null) {
                group.adminPeerId
            } else {
                miembros.firstOrNull { it.estado == "activo" && it.moderador && it.peerId != peerId && session(it.peerId) != null }?.peerId
            }
        }
        for (m in miembros) {
            if (m.peerId == peerId || m.estado != "activo") continue
            if (soloCon != null && m.peerId != soloCon) continue
            val tieneSesion = bloqueado(sessionLock) { session(m.peerId) != null }
            if (tieneSesion) {
                cifrarCopiasDiferidas(m.peerId)
                continue
            }
            if (Grupo.iniciaElPar(peerId, m.peerId)) continue
            if (m.presentado) {
                // 2.15 (§5): una presentacion que a las 48 h no ha dado sesion
                // se repite — el otro pudo reinstalar, y una invitacion ya
                // consumida no vale—. Las de antes de la 2.15 no tienen fecha
                // y cuentan como viejas: una vez, y despues cada 48 h.
                val cuando = m.presentadoEn
                if (cuando != null && ahora - cuando < REPETIR_PRESENTACION_S) continue
                storage.resetMemberPresentado(groupId, m.peerId)
                Log.i(TAG, "Grupo ${groupId.take(8)}: la presentacion a ${m.peerId.take(8)} no cuajo; se repite")
            }
            if (!direccionPresentable(address)) continue
            if (estafeta == null) continue
            val inviteId = CryptoPrimitives.randomBytes(Invitation.INVITE_ID_BYTES).hex()
            // La etiqueta acaba siendo el NOMBRE del contacto en quien la
            // consume (commitHandshake usa invitation.label): con el nombre
            // del grupo dentro salia "Grupo X · ab12cd34" en las burbujas.
            // "Miembro ab12cd34" es lo que el diseño dice (§3) y lo mismo que
            // ve el otro lado del par; cada cual lo renombra en local. El
            // group_id deja apuntada la procedencia real: cuando el otro la
            // use, su contacto quedara marcado "via grupo" y la pantalla dira
            // la verdad ("os conocisteis por el grupo X") en vez de fingir un
            // intercambio de invitaciones que nadie hizo.
            storage.createInvitation(inviteId, TextosMotor.marcaMiembro(m.peerId), groupId, paraPeer = m.peerId)
            val bytes = Invitation.encodeBytes(inviteId, address, displayName, bundleParaInvitacion(null), 4)
            if (sendGrupoCtrl(estafeta, groupId, Grupo.Subtipo.PRESENTACION,
                    Grupo.encodePresentacion(m.peerId, bytes))
            ) {
                storage.setMemberPresentado(groupId, m.peerId)
            }
        }
    }

    /**
     * Una invitacion de presentacion necesita una direccion que otros puedan
     * alcanzar: el onion publicado o, en depuracion, el bus local (peer de
     * prueba y arnes instrumentado). Con la direccion provisional del
     * arranque es mejor esperar al proximo tick que repartir una invitacion
     * inservible que dejaria el par roto.
     */
    private fun direccionPresentable(a: String): Boolean =
        a.endsWith(".onion") ||
            (direccionesLocalesPermitidas && a.startsWith("loopback://"))

    /** Copias que esperaban sesion con este peer: se cifran ahora. El envio
     * lo dispara quien llama (retryNow / processRetryTick). */
    private fun cifrarCopiasDiferidas(peer: String) {
        val diferidas = storage.deferredCopiesFor(peer)
        if (diferidas.isEmpty()) return
        bloqueado(sessionLock) {
            val ratchet = session(peer) ?: return
            for (d in diferidas) {
                storage.deleteMessageRow(d.id)
                if (!storage.isActiveMember(d.groupId, peer)) continue
                val group = storage.group(d.groupId) ?: continue
                runCatching {
                    // Una nota de voz que esperaba sesion (§8.3): el audio o
                    // el aviso, segun lo que este miembro haya dicho que oye.
                    val padre = storage.storedMessage(d.parentId)
                    val payload = if (padre != null && esNotaVozDeGrupo(padre)) {
                        payloadNotaVozPara(group, d.parentId, d.anteriorAutor, peer)
                    } else {
                        payloadMensajeGrupo(
                            group, d.parentId, d.anteriorAutor,
                            payloadTextoPara(peer, d.body, d.replyTo, TextPayload.mencionesDeTexto(d.menciones)),
                        )
                    }
                    encolarGrupoBajoLock(
                        peer, ratchet, payload, "group_copy", d.parentId,
                        d.ephemeralTtl, grupoCoste = d.groupId,
                    )
                }.onFailure { Log.w(TAG, "Copia diferida a ${peer.take(8)} imposible", it) }
            }
        }
    }

    /** Cifra y encola un paquete GRUPO hacia un peer. Llamar con [sessionLock].
     * [grupoCoste] acumula el tamaño del sobre en el medidor del grupo
     * (lote 2): el coste del abanico, medido donde nace. */
    private fun encolarGrupoBajoLock(
        destino: String,
        ratchet: RatchetState,
        payload: ByteArray,
        msgType: String,
        groupParent: String?,
        ttl: Int?,
        grupoCoste: String? = null,
    ): String {
        val packet = Packet.newMessage(payload, MsgType.GRUPO)
        val sessionBytes = cifrar(ratchet, packet, destino)
        val envelope = sellar(destino, ratchet, sessionBytes, conHandshake = true)
        guardarRatchet(destino, ratchet)
        storage.enqueueMessage(
            msgId = packet.msgId.hex(), peerId = destino, direction = "outgoing",
            ciphertextBlob = envelope, bucketSize = packet.bucket, msgType = msgType,
            ephemeralTtl = ttl, groupParent = groupParent,
        )
        if (grupoCoste != null) storage.sumarBytesGrupo(grupoCoste, envelope.size)
        return packet.msgId.hex()
    }

    /** Un mensaje de control de grupo hacia un peer con sesion. true si quedo
     * en cola (el envio y sus reintentos van por el camino de siempre). */
    private fun sendGrupoCtrl(
        destino: String,
        groupId: String,
        subtipo: Grupo.Subtipo,
        cuerpo: ByteArray = ByteArray(0),
    ): Boolean {
        bloqueado(sessionLock) {
            val ratchet = session(destino) ?: run {
                Log.w(TAG, "Control de grupo sin sesion con ${destino.take(8)}: no se encola")
                return false
            }
            encolarGrupoBajoLock(
                destino, ratchet, Grupo.encode(subtipo, groupId, cuerpo),
                "group_ctrl", groupId, null, grupoCoste = groupId,
            )
        }
        return true
    }

    private fun reprocesarHuerfanos(groupId: String) {
        val ttl = storage.getGroupEphemeralTtl(groupId)
        for (o in storage.groupOrphans(groupId)) {
            if (!storage.isActiveMember(groupId, o.remitente)) continue
            try {
                if (promoverHuerfanoVoz(groupId, o, ttl)) continue
                val m = decodificarHuerfano(groupId, o.cuerpo)
                val contenido = TextPayload.decode(m.textoPayload)
                val menciones = mencionesValidas(groupId, contenido.texto, contenido.menciones)
                val hueco = anotarCadena(groupId, o.remitente, m)
                storage.promoteOrphan(
                    o.id, contenido.texto, contenido.respuestaA, ttl,
                    TextPayload.mencionesATexto(menciones),
                    menciones.any { it.peerId == peerId || it.peerId == Grupo.MENCION_TODOS },
                    anteriorAutor = m.anteriorDelAutor, hueco = hueco,
                )
                storage.cerrarHueco(o.id)
            } catch (e: Exception) {
                // Un huerfano ilegible no va a mejorar con el tiempo.
                storage.deleteMessageRow(o.id)
            }
        }
    }

    /**
     * Un huerfano que es una nota de voz de grupo (§8): su fichero y su fila
     * de adjunto, en la misma fila en que esperaba. true si lo era.
     */
    private fun promoverHuerfanoVoz(groupId: String, o: SecureStorage.GroupOrphan, ttl: Int?): Boolean {
        val frame = runCatching { Grupo.decode(o.cuerpo) }.getOrNull() ?: return false
        if (frame.groupId != groupId || frame.subtipo != Grupo.Subtipo.VOZ) return false
        val v = Grupo.decodeVoz(frame.cuerpo)
        if (v == null || v.grupoMsgId != o.id) {
            storage.deleteMessageRow(o.id)
            return true
        }
        val nombre = nombreNotaVozGrupo(o.id)
        writeAttachment(o.id, v.audio)
        storage.promoteOrphanVoz(o.id, nombre, pickBucket(o.cuerpo.size), ttl)
        storage.setDuracionVoz(o.id, v.duracionMs)
        storage.cerrarHueco(o.id)
        return true
    }

    // ---------------- Estado para la UI ----------------

    /** La huella de un contacto: de sus claves, o del hash del QR compacto mientras esperan. */
    private fun huellaDe(c: SecureStorage.StoredContact): String =
        c.identidad?.fingerprint()
            ?: c.pendienteHash?.let { PublicIdentity.fingerprintDeHash(it) }
            ?: ""

    /** El nombre local lo puso la presentacion, no el usuario: «Miembro ab12cd34». */
    private fun esNombreAutomatico(c: SecureStorage.StoredContact): Boolean =
        c.displayName == TextosMotor.marcaMiembro(c.peerId) ||
            // 2.30 (§19.1): quien entró por «Mi QR» o el enlace de Mi perfil,
            // o por un QR compacto sin nombre, tampoco tiene nombre puesto.
            c.displayName == TextosMotor.marcaSinNombre(c.peerId)

    /**
     * Lo que se pinta (2.15, docs/diseno-grupos-200.md §7): el nombre local si
     * lo puso el usuario; si no, el visible que el contacto eligio, con «~»
     * delante porque lo dice el y no lo ha comprobado nadie (sin tilde si la
     * huella esta verificada); y si tampoco hay, «Miembro ab12cd34».
     */
    private fun nombreMostrado(c: SecureStorage.StoredContact, repetidos: Set<String>): String {
        // Las marcas automaticas se guardan en español y se pintan en el
        // idioma de la app (§4.125); lo que escribio el usuario, tal cual.
        if (!esNombreAutomatico(c)) return TextosMotor.nombreParaPintar(c.displayName, c.peerId)
        val visible = c.nombreVisible ?: return TextosMotor.nombreParaPintar(c.displayName, c.peerId)
        val base = if (c.verified) visible else "~$visible"
        return if (visible in repetidos) "$base · ${c.peerId.take(4)}" else base
    }

    /**
     * 2.15: a un nombre automatico (o al visible con «~») se le pega detras el
     * grupo por el que se le conoce: «Miembro ab12cd34 · Tres». Con mas de dos
     * grupos, los dos primeros y cuantos quedan. Un nombre que puso el
     * usuario va solo: el ya sabe quien es.
     */
    private fun conGrupos(nombre: String, c: SecureStorage.StoredContact, grupos: List<String>): String {
        if (!esNombreAutomatico(c) || grupos.isEmpty()) return nombre
        val lista = grupos.take(2).joinToString(", ") + if (grupos.size > 2) " +${grupos.size - 2}" else ""
        return "$nombre · $lista"
    }

    /** Si hay ratchet con el peer, en memoria o guardado. Sin el no se puede enviar (§8.24). */
    private fun tieneSesion(peerId: String): Boolean =
        sessions.containsKey(peerId) || storage.loadRatchetStateJson(peerId) != null

    /**
     * Estado de la curacion post-cuantica con un contacto (2.1.0,
     * docs/diseno-ratchet-postcuantico.md §4.8), para la ficha. Sale del
     * estado del ratchet y no de una columna: es la unica fuente de verdad, y
     * asi no hay nada que pueda contar una cosa distinta de lo que hace la
     * criptografia. null si no hay sesion.
     *
     * @property activaDesde ms desde la epoca; 0 mientras los dos carriles no
     *   hayan cerrado (el contacto no tiene 2.1, o todavia no ha dado tiempo).
     * @property parada un carril se detuvo (§4.5): rehacer la sesion lo reactiva.
     */
    data class CuracionPq(val activaDesde: Long, val parada: Boolean)

    fun curacionPq(peerId: String): CuracionPq? = bloqueado(sessionLock) {
        val pq = session(peerId)?.pq ?: return null
        CuracionPq(pq.activaDesde, pq.mi.parado || pq.su.parado)
    }

    private fun session(peerId: String): RatchetState? {
        sessions[peerId]?.let { return it }
        val json = storage.loadRatchetStateJson(peerId) ?: return null
        // Una sesion que no se puede leer **no puede tirar la app**: este
        // metodo esta en el camino de todo envio y toda recepcion. Pasa de
        // verdad al actualizar: las sesiones v1 no llevan claves de cabecera y
        // no hay de donde sacarlas, asi que se descartan.
        //
        // Se devuelve null, que el motor ya sabe tratar como "sin sesion": el
        // contacto sigue existiendo y la conversacion se rehace en cuanto
        // llegue un handshake. Sin invitacion nueva no hay forma de
        // recuperarla, y fingir lo contrario seria peor.
        return try {
            RatchetStateCodec.decode(json).also { sessions[peerId] = it }
        } catch (e: Exception) {
            Log.w(TAG, "Sesion ilegible con ${peerId.take(8)}: se descarta (${e.message})")
            null
        }
    }

    // ---------------- Siembra para capturas (solo debug) ----------------

    /**
     * Puebla un contacto «Bob» y una conversacion de ejemplo para las capturas
     * de la web, en el idioma que la app tenga puesto al llamarla. No usa
     * criptografia real: escribe filas para que la UI las pinte, con los tres
     * estados de mensaje visibles (entregado, sin confirmar, en cola) y un
     * adjunto con nombre natural.
     *
     * Solo lo llama [es.secureaudit.privchat.debug.DemoReceiver], que vive en
     * `src/debug` y no existe en release; alli nadie llama a esto y R8 lo borra.
     *
     * Las claves de Bob son deterministas para que volver a sembrar
     * **reemplace** la siembra anterior en vez de acumular contactos.
     *
     * @param fotoDemo el JPEG de ejemplo, dibujado por quien llama: el motor
     *   ya no sabe de `android.graphics` (vive en el nucleo portable) y la
     *   siembra era lo unico que necesitaba un lienzo.
     */
    fun seedDemoConversation(script: DemoScript, fotoDemo: ByteArray, verified: Boolean = false, todoEntregado: Boolean = false) {
        val identidadBob = PublicIdentity(ByteArray(32) { 0x0B }, ByteArray(MlDsa.PUBLIC_KEY_BYTES) { 0x2B }, ByteArray(32) { 0x1B })
        val bob = identidadBob.peerId
        val ahora = ahoraMs() / 1000.0
        val base = ahora - 15 * 60
        val lejos = ahora + 3650.0 * 24 * 3600 // ~10 anos: la cola no lo tocara

        // Re-siembra limpia.
        storage.deleteContact(bob)
        storage.upsertContact(bob, script.contactName, null, identidadBob, verified = verified)

        fun fila(id: String, dir: String, cuerpo: String, tipo: String, estado: String, offset: Int) {
            storage.enqueueMessage(
                msgId = id, peerId = bob, direction = dir, ciphertextBlob = ByteArray(0),
                bucketSize = "b1k", body = cuerpo, msgType = tipo,
            )
            when (estado) {
                "acked" -> storage.markAcked(id)
                else -> storage.markState(id, estado)
            }
            storage.debugSeedTimes(id, base + offset, lejos)
        }

        fila("demo-1", "incoming", script.inMsg1, "text", "acked", 0)
        fila("demo-2", "outgoing", script.outMsg1, "text", "acked", 40)
        // Foto de ejemplo: se dibuja en memoria (sin Context) y se comprime a
        // JPEG, para que la burbuja muestre una miniatura real. El nombre
        // acaba en .jpg para que la UI la trate como imagen.
        writeAttachment("demo-foto", fotoDemo)
        fila("demo-foto", "outgoing", "foto-ejemplo.jpg", "attachment", "acked", 80)
        fila("demo-3", "incoming", script.inMsg2, "text", "acked", 120)
        // Nota de voz de ejemplo: basta un fichero con nombre nota-voz-*.aac
        // para que salga la burbuja de audio; no se decodifica hasta el play.
        writeAttachment("demo-voz", ByteArray(84 * 1024))
        fila("demo-voz", "incoming", "nota-voz-ejemplo.aac", "attachment", "acked", 150)
        // El adjunto generico sigue existiendo, para la captura del 📎.
        writeAttachment("demo-4", ByteArray(253 * 1024))
        fila("demo-4", "outgoing", script.attachName, "attachment", "acked", 170)
        // Un enlace en un mensaje, para la captura del enlace subrayado.
        // `todoEntregado`: las capturas de la web sin «sin confirmar» ni «en cola» (14-11).
        fila("demo-5", "outgoing", script.outMsg2 + " https://privchat.wiki", "text", if (todoEntregado) "acked" else "sent_unconfirmed", 200)
        fila("demo-6", "outgoing", script.outMsg3, "text", if (todoEntregado) "acked" else "pending", 230)

        // Dos invitaciones para la captura de invitaciones: una ya usada por
        // Bob y otra libre. Los ids tienen que ser 32 hex (los valida
        // `Invitation.encode` al construir el QR); deterministas para poder
        // reemplazarlos al re-sembrar.
        val invUsed = "b0".repeat(16)
        val invFree = "a1".repeat(16)
        // Limpia tanto los ids nuevos como los literales de una siembra vieja.
        for (id in listOf(invUsed, invFree, "demo-inv-used", "demo-inv-free")) {
            storage.deleteInvitation(id)
        }
        storage.createInvitation(invUsed, script.contactName)
        storage.markInvitationUsed(invUsed, bob)
        storage.createInvitation(invFree, script.inviteFreeLabel)

        refresh()
    }

    /**
     * Un grupo de ejemplo para las capturas de la web: yo de admin, Bob y un
     * segundo contacto, con tres mensajes ya entregados. Todo son filas en la
     * base — nada viaja por la red. Solo lo llama el seeder de debug, despues
     * de [seedDemoConversation] (reutiliza a Bob).
     */
    fun seedDemoGrupo(nombre: String, miembro2: String, inMsg1: String, outMsg1: String, inMsg2: String) {
        val bob = PublicIdentity(ByteArray(32) { 0x0B }, ByteArray(MlDsa.PUBLIC_KEY_BYTES) { 0x2B }, ByteArray(32) { 0x1B }).peerId
        val identidadClara = PublicIdentity(ByteArray(32) { 0x0C }, ByteArray(MlDsa.PUBLIC_KEY_BYTES) { 0x2C }, ByteArray(32) { 0x1C })
        val clara = identidadClara.peerId
        storage.upsertContact(clara, miembro2, null, identidadClara, verified = true)

        val groupId = "d6".repeat(16)
        val ahora = ahoraMs() / 1000.0
        val base = ahora - 10 * 60
        val lejos = ahora + 3650.0 * 24 * 3600

        storage.deleteGroup(groupId)
        storage.createGroup(
            groupId = groupId, nombre = nombre, adminPeerId = peerId,
            adminIdentidad = identity.publicBundle(),
            soyAdmin = true, estado = "activo", listaVersion = 1, listaFirmada = ByteArray(0),
        )
        storage.upsertGroupMember(groupId, peerId, address, "activo")
        storage.upsertGroupMember(groupId, bob, null, "activo")
        storage.upsertGroupMember(groupId, clara, null, "activo")

        fun fila(id: String, dir: String, cuerpo: String, remitente: String?, offset: Int) {
            storage.deleteMessageRow(id)
            storage.enqueueMessage(
                msgId = id, peerId = groupId, direction = dir, ciphertextBlob = ByteArray(0),
                bucketSize = "TEXT", body = cuerpo, msgType = "group_text", remitente = remitente,
            )
            storage.markAcked(id)
            storage.debugSeedTimes(id, base + offset, lejos)
        }
        fila("demo-g1", "incoming", inMsg1, bob, 0)
        fila("demo-g2", "outgoing", outMsg1, null, 60)
        fila("demo-g3", "incoming", inMsg2, clara, 120)

        refresh()
    }

    // ---------------- Foto de perfil (1.13.0, docs/diseno-foto-perfil.md) ----------------

    /** Mi foto de perfil, o null si no tengo. */
    fun miFoto(): ByteArray? =
        storage.getSetting(AJUSTE_MI_FOTO)?.takeIf { it.isNotEmpty() }?.let { Base64Estandar.descodificar(it) }

    /** El contador de mi foto (epoch ms de cuando la puse o quite); 0 = nunca. */
    fun miFotoVersion(): Long = storage.getSetting(AJUSTE_MI_FOTO_VERSION)?.toLongOrNull() ?: 0L

    fun perfilSoloVerificados(): Boolean = storage.getSetting(AJUSTE_PERFIL_SOLO_VERIFICADOS) == "1"

    /**
     * Poner, cambiar o quitar (null) mi foto: se guarda y sale hacia todos
     * los contactos que saben recibirla (y que esten verificados, si asi se
     * pidio). El contador crece siempre: un reintento viejo nunca pisa esta.
     */
    fun ponerMiFoto(jpeg: ByteArray?) {
        require(jpeg == null || jpeg.size in 1..PerfilPayload.MAX_FOTO_BYTES) { "Foto de perfil fuera de limites" }
        val version = maxOf(ahoraMs(), miFotoVersion() + PASO_VERSION_PERFIL)
        storage.setSetting(AJUSTE_MI_FOTO, jpeg?.let { Base64Estandar.codificar(it) } ?: "")
        storage.setSetting(AJUSTE_MI_FOTO_VERSION, version.toString())
        for (c in storage.listContacts()) {
            if (elegiblePerfil(c)) encolarPerfil(c, version, jpeg)
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** Mi nombre visible (2.15, docs/diseno-grupos-200.md §7), o null si no he puesto ninguno. */
    fun miNombre(): String? = storage.getSetting(AJUSTE_MI_NOMBRE)?.takeIf { it.isNotBlank() }

    /**
     * Poner, cambiar o quitar (null o vacio) mi nombre visible. Viaja como la
     * foto —dentro del ratchet, con el mismo contador— y solo a quien ha
     * enseñado que lo lee. Nadie lo firma y el admin de ningun grupo lo afirma:
     * es lo que yo digo de mi, y cada receptor lo pinta con «~» hasta que me
     * renombre o me verifique.
     */
    fun ponerMiNombre(nombre: String?) {
        val limpio = nombre?.trim().orEmpty()
        require(limpio.encodeToByteArray().size <= PerfilPayload.MAX_NOMBRE_BYTES) { "Nombre visible demasiado largo" }
        if (limpio == miNombre().orEmpty()) return
        val version = maxOf(ahoraMs(), miFotoVersion() + PASO_VERSION_PERFIL)
        storage.setSetting(AJUSTE_MI_NOMBRE, limpio)
        storage.setSetting(AJUSTE_MI_FOTO_VERSION, version.toString())
        val foto = miFoto()
        for (c in storage.listContacts()) {
            if (c.soportaGrande && elegiblePerfil(c)) encolarPerfil(c, version, foto)
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** Mi frase de estado (2.30, docs/diseno-apariencia.md §19.2), o null si no hay. */
    fun miEstado(): String? = storage.getSetting(AJUSTE_MI_ESTADO)?.takeIf { it.isNotBlank() }

    /** Mi portada (2.30, §19.3): el nombre de un fondo de chat, o null si no hay. */
    fun miPortada(): String? = storage.getSetting(AJUSTE_MI_PORTADA)?.takeIf { it.isNotBlank() }

    /** Poner, cambiar o quitar (null o vacia) mi frase de estado. Solo sale a quien la lee. */
    fun ponerMiEstado(estado: String?) {
        val limpio = estado?.trim()?.replace('\n', ' ').orEmpty()
        require(limpio.encodeToByteArray().size <= PerfilPayload.MAX_ESTADO_BYTES) { "Frase de estado demasiado larga" }
        if (limpio == miEstado().orEmpty()) return
        storage.setSetting(AJUSTE_MI_ESTADO, limpio)
        mandarPerfilExtra()
    }

    /** Poner, cambiar o quitar (null) mi portada: el nombre de un fondo de chat. */
    fun ponerMiPortada(portada: String?) {
        val limpio = portada?.trim().orEmpty()
        require(limpio.encodeToByteArray().size <= PerfilPayload.MAX_PORTADA_BYTES) { "Portada demasiado larga" }
        if (limpio == miPortada().orEmpty()) return
        storage.setSetting(AJUSTE_MI_PORTADA, limpio)
        mandarPerfilExtra()
    }

    /** Contador nuevo y el perfil a los que leen la frase y la portada. */
    private fun mandarPerfilExtra() {
        val version = maxOf(ahoraMs(), miFotoVersion() + PASO_VERSION_PERFIL)
        storage.setSetting(AJUSTE_MI_FOTO_VERSION, version.toString())
        val foto = miFoto()
        for (c in storage.listContacts()) {
            if (c.soportaPerfil2 && elegiblePerfil(c)) encolarPerfil(c, version, foto)
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** «Mi foto solo a contactos verificados». Al apagarlo, los que faltaban la reciben. */
    fun setPerfilSoloVerificados(solo: Boolean) {
        storage.setSetting(AJUSTE_PERFIL_SOLO_VERIFICADOS, if (solo) "1" else "0")
        if (!solo) for (c in storage.listContacts()) enviarMiFotoSiToca(c.peerId)
        refresh()
    }

    private fun elegiblePerfil(c: SecureStorage.StoredContact): Boolean =
        c.soportaPerfil && (!perfilSoloVerificados() || c.verified) && c.panicoRecibido == null

    /** Si nos llegó el aviso de pánico de [peerId] (y no se ha ocultado): su PrivChat ya no existe. */
    private fun panicoRecibidoDe(peerId: String): Boolean =
        storage.listContacts().firstOrNull { it.peerId == peerId }?.panicoRecibido != null

    /** Una fila 'perfil' en la cola: no es un mensaje, no se pinta, no se cuenta. */
    private fun encolarPerfil(c: SecureStorage.StoredContact, version: Long, foto: ByteArray?) {
        bloqueado(sessionLock) {
            val ratchet = session(c.peerId) ?: return
            storage.deletePendingPerfil(c.peerId)
            // El nombre visible (2.15, §7) solo a quien ha enseñado FLAG_GRANDE:
            // un 2.14 devolveria null ante los bytes de mas y perderia la foto.
            val nombre = if (c.soportaGrande || c.soportaPerfil2) miNombre().orEmpty() else null
            // 2.30 (§19.4): la frase y la portada solo a quien ha enseñado FLAG_PERFIL2.
            val estado = if (c.soportaPerfil2) miEstado().orEmpty() else null
            val portada = if (c.soportaPerfil2) miPortada().orEmpty() else null
            // O297: el contador que viaja depende de lo que este contacto lee (ver [contadorDePerfil]).
            val packet = Packet.newMessage(PerfilPayload.encode(contadorDePerfil(c, version), foto, nombre, estado, portada), MsgType.PERFIL)
            enqueueOutgoing(
                peerId = c.peerId, ratchet = ratchet, packet = packet,
                storageId = packet.msgId.hex(), body = null, msgType = "perfil", ttl = null,
            )
            storage.setPerfilEnviado(c.peerId, version)
        }
    }

    /**
     * El contador con el que mi perfil de la versión [version] le sale a [c] (O297, 29-11-2026).
     *
     * El mismo perfil sale en tres formas según lo que el contacto ha enseñado que lee: la de siempre (la foto), con
     * el nombre visible (2.15) y con la frase y la portada (2.30). Quien recibe **solo aplica un perfil con el contador
     * mayor que el que tiene** (y así son las versiones publicadas: no se puede cambiar). Antes las tres formas salían
     * con el mismo contador, y a quien ya tenía la corta —porque escribió antes de actualizarse— la completa le
     * llegaba con el contador que ya tenía y la tiraba: no veía la frase ni la portada hasta que yo cambiara algo.
     *
     * Ahora cada forma lleva el suyo: [version], [version] + 1 y [version] + 2. Un contacto solo va a más (no desaprende
     * nada), así que la forma más completa siempre le llega con un contador mayor. Y cada cambio de mi perfil estrena
     * versión de tres en tres ([PASO_VERSION_PERFIL]), para que la corta de la versión nueva quede por encima de la
     * completa de la anterior. Ni el cable ni la base cambian: es el mismo campo, con otro valor.
     */
    private fun contadorDePerfil(c: SecureStorage.StoredContact, version: Long): Long =
        if (perfilComoLa231) version else version + when {
            c.soportaPerfil2 -> 2
            c.soportaGrande -> 1
            else -> 0
        }

    /**
     * Las parejas que el fallo de O297 dejó atascadas **antes** de este arreglo: un contacto que lee la frase y la
     * portada, pero que recibió mi perfil sin ellas con el contador de ahora, no las tiene, y yo no sé cuáles son. Una
     * sola vez por instalación, y solo si tengo frase o portada: a los contactos que las leen se les vuelve a deber el
     * perfil, y les sale —con el contador de la forma completa, que es mayor— la próxima vez que den señal de vida
     * (regla 2 de §3.3). Cuesta, como mucho, un perfil por cada uno de esos contactos, una vez.
     */
    private fun curarPerfilesAtascados() {
        if (perfilComoLa231 || storage.getSetting(AJUSTE_CURA_O297) == "1") return
        if (miEstado() != null || miPortada() != null) {
            var cuantos = 0
            for (c in storage.listContacts()) {
                if (c.soportaPerfil2 && c.perfilEnviado > 0) {
                    storage.setPerfilEnviado(c.peerId, 0)
                    cuantos++
                }
            }
            if (cuantos > 0) Log.i(TAG, "Perfil: a $cuantos contactos les volvera a salir con la frase y la portada (O297)")
        }
        storage.setSetting(AJUSTE_CURA_O297, "1")
    }

    /** Regla 2 de §3.3: si tengo foto (o nombre visible) y a este contacto le toca, se la mando. */
    private fun enviarMiFotoSiToca(peerId: String) {
        val c = storage.listContacts().firstOrNull { it.peerId == peerId } ?: return
        val version = miFotoVersion()
        val foto = miFoto()
        val algoExtra = c.soportaPerfil2 && (miEstado() != null || miPortada() != null)
        if (foto == null && (miNombre() == null || !c.soportaGrande) && !algoExtra) return
        if (version == 0L || !elegiblePerfil(c) || c.perfilEnviado >= version) return
        encolarPerfil(c, version, foto)
        diferido.ejecutar { runCatching { processRetryTick(peerId) } }
    }

    // Los cuatro «aprenderSoporte*» de 1.x (perfil, un solo uso, menciones,
    // archivos grandes) desaparecieron con los bits de capacidad del cable
    // (docs/diseno-firmas-postcuanticas.md §4.9): un 2.0 sabe todo eso, y
    // las columnas soporta_* nacen a 1 a la espera de la proxima funcion.

    private fun receivePerfil(sender: String, packet: Packet) {
        val contenido = PerfilPayload.decode(packet.payload)
        if (contenido == null) {
            Log.w(TAG, "Foto de perfil ilegible de ${sender.take(8)}: confirmada e ignorada")
        } else {
            val c = storage.listContacts().firstOrNull { it.peerId == sender }
            if (c != null && contenido.contador > c.fotoVersion) {
                storage.setContactFoto(sender, contenido.foto, contenido.contador)
                // 2.15 (§7): el nombre que el eligio, si el perfil lo decia.
                if (contenido.nombre != null) storage.setContactNombreVisible(sender, contenido.nombre)
                // 2.30 (§19.4): la frase y la portada, si el perfil las traia.
                if (contenido.estado != null || contenido.portada != null) {
                    storage.setContactEstadoPortada(sender, contenido.estado, contenido.portada)
                }
                Log.i(TAG, "Foto de perfil de ${sender.take(8)}: ${contenido.foto?.size ?: 0} B")
            }
            enviarMiFotoSiToca(sender)
            refresh()
        }
        sendAck(sender, packet.msgId, null)
    }

    // ---------------- Foto del grupo (§11.1 del mismo diseño) ----------------

    /** Solo el admin. null = quitarla. Abanico a los miembros activos, como la lista. */
    fun setGroupFoto(groupId: String, jpeg: ByteArray?) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo") return
        require(jpeg == null || jpeg.size in 1..PerfilPayload.MAX_FOTO_BYTES) { "Foto de grupo fuera de limites" }
        val version = maxOf(ahoraMs(), group.fotoVersion + 1)
        storage.setGroupFoto(groupId, jpeg, version)
        val cuerpo = PerfilPayload.encode(version, jpeg)
        for (m in storage.groupMembers(groupId)) {
            if (m.peerId == peerId || m.estado != "activo") continue
            runCatching { sendGrupoCtrl(m.peerId, groupId, Grupo.Subtipo.FOTO, cuerpo) }
        }
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** A un miembro que acaba de entrar (o de pedir la lista otra vez). */
    private fun enviarFotoGrupoA(groupId: String, destino: String) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin) return
        val foto = group.foto ?: return
        runCatching { sendGrupoCtrl(destino, groupId, Grupo.Subtipo.FOTO, PerfilPayload.encode(group.fotoVersion, foto)) }
    }

    private fun recibirFotoGrupo(sender: String, frame: Grupo.Frame) {
        val group = storage.group(frame.groupId) ?: return
        // Solo el admin pone la foto; cualquier otro se confirma y se ignora.
        if (group.soyAdmin || sender != group.adminPeerId) return
        val contenido = PerfilPayload.decode(frame.cuerpo) ?: return
        if (contenido.contador <= group.fotoVersion) return
        storage.setGroupFoto(frame.groupId, contenido.foto, contenido.contador)
        refresh()
    }

    // ---------------- Lote B (1.15.0, docs/diseno-lote-b.md) ----------------

    /**
     * Edita un texto propio: en local al instante y, por el cable, como una
     * respuesta citada con el bit de edicion. Un cliente viejo la pinta como
     * respuesta; uno nuevo sustituye el cuerpo si el autor coincide.
     */
    fun editarMensaje(chatId: String, msgId: String, texto: String, menciones: List<TextPayload.Mencion> = emptyList()) {
        val nuevo = texto.trim()
        if (nuevo.isBlank()) return
        val m = storage.storedMessage(msgId) ?: return
        if (!m.outgoing || m.peerId != chatId || m.msgType !in setOf("text", "group_text") || m.borradoRemoto) return
        // Mis notas: editar es cambiar la fila, nada mas.
        if (chatId == peerId) {
            storage.setEditado(msgId, nuevo)
            refresh()
            return
        }
        var mencionesTexto: String? = null
        val esGrupo = storage.group(chatId) != null
        if (esGrupo) {
            comprobarPermiso(chatId, Grupo.PERMISO_ESCRIBIR)
            comprobarPermiso(chatId, Grupo.PERMISO_EDITAR)
            val validas = mencionesValidas(chatId, nuevo, menciones).filter { it.peerId != peerId }
            mencionesTexto = TextPayload.mencionesATexto(validas)
            val contactos = storage.listContacts().associateBy { it.peerId }
            enviarTextoAGrupo(
                chatId,
                { d -> payloadTextoPara(d, nuevo, msgId, validas, esEdicion = true, contactos = contactos) },
                "group_edicion", nuevo, msgId,
            )
        } else {
            if (storage.isBloqueado(chatId)) throw Bloqueado(chatId)
            val ttl = storage.getEphemeralTtl(chatId)
            bloqueado(sessionLock) {
                val ratchet = session(chatId) ?: throw SinSesion(chatId)
                val packet = Packet.newMessage(codificarTexto(nuevo, msgId, esEdicion = true))
                enqueueOutgoing(chatId, ratchet, packet, packet.msgId.hex(), nuevo, "edicion", ttl, msgId)
            }
        }
        storage.setEditado(msgId, nuevo, mencionesTexto)
        refresh()
        // En un grupo las copias estan encoladas bajo el peer_id de CADA
        // miembro, asi que un tick filtrado por el id del grupo no vacia
        // ninguna: hay que pedir el general, como hacen sendGroupText y
        // reaccionarEnGrupo. Con el filtrado, la lapida (o la edicion) se
        // quedaba en la cola hasta que otra cosa disparase un tick --en el
        // telefono, hasta el siguiente del servicio; en una prueba sin
        // servicio, para siempre--. Fallo 72.
        if (esGrupo) processRetryTick() else processRetryTick(chatId)
    }

    /**
     * Pide al otro extremo (o a todo el grupo) que deje el mensaje como
     * lapida; aqui se deja igual. Es una peticion: un cliente viejo pinta una
     * respuesta vacia y no borra nada, y la interfaz lo dice antes.
     */
    fun eliminarParaTodos(chatId: String, msgId: String) {
        val m = storage.storedMessage(msgId) ?: return
        if (m.peerId != chatId || m.borradoRemoto) return
        if (m.msgType !in setOf("text", "attachment", "group_text")) return
        val esGrupo = storage.group(chatId) != null
        if (esGrupo) {
            // Lo mio, con «editar y eliminar lo propio» abierto para mi; lo
            // de otro, solo si soy admin o moderador (1.19.0). Un cliente
            // viejo pinta la peticion como respuesta vacia y no borra nada.
            if (m.outgoing) {
                comprobarPermiso(chatId, Grupo.PERMISO_EDITAR)
            } else if (!esPrivilegiado(chatId, peerId)) {
                throw SinPermiso(chatId)
            }
            enviarTextoAGrupo(chatId, { codificarTexto("", msgId, esBorrado = true) }, "group_borrado", "", msgId)
        } else {
            if (!m.outgoing) return
            if (storage.isBloqueado(chatId)) throw Bloqueado(chatId)
            val ttl = storage.getEphemeralTtl(chatId)
            bloqueado(sessionLock) {
                val ratchet = session(chatId) ?: throw SinSesion(chatId)
                val packet = Packet.newMessage(codificarTexto("", msgId, esBorrado = true))
                enqueueOutgoing(chatId, ratchet, packet, packet.msgId.hex(), "", "borrado", ttl, msgId)
            }
        }
        dejarComoLapida(msgId)
        refresh()
        // En un grupo las copias estan encoladas bajo el peer_id de CADA
        // miembro, asi que un tick filtrado por el id del grupo no vacia
        // ninguna: hay que pedir el general, como hacen sendGroupText y
        // reaccionarEnGrupo. Con el filtrado, la lapida (o la edicion) se
        // quedaba en la cola hasta que otra cosa disparase un tick --en el
        // telefono, hasta el siguiente del servicio; en una prueba sin
        // servicio, para siempre--. Fallo 72.
        if (esGrupo) processRetryTick() else processRetryTick(chatId)
    }

    private fun dejarComoLapida(msgId: String, porOtro: Boolean = false) {
        storage.marcarBorradoRemoto(msgId, porOtro)
        val file = Fichero(attachmentsDir, msgId)
        if (file.exists()) SecureDelete.wipe(file)
    }

    /**
     * Lo que llega con el bit de edicion o de borrado. Editar: solo el autor,
     * y en un grupo con «escribir» y «editar y eliminar lo propio» abiertos
     * para el (1.19.0). Borrar: el autor en las mismas condiciones, o el
     * admin o un moderador sobre cualquier mensaje del grupo, tambien uno
     * mio: entonces mi propia burbuja queda como lapida.
     */
    private fun aplicarEdicionOBorrado(sender: String, chatId: String, contenido: TextPayload.Contenido, esGrupo: Boolean) {
        val objetivo = contenido.respuestaA ?: return
        val original = storage.storedMessage(objetivo) ?: return
        if (original.peerId != chatId || original.borradoRemoto) return
        val esAutor = !original.outgoing && (!esGrupo || original.remitente == sender)
        val privilegiado = esGrupo && esPrivilegiado(chatId, sender)
        val puedeEditarLoSuyo = !esGrupo || !permisoCerradoPara(chatId, sender, Grupo.PERMISO_EDITAR)
        val puedeEscribir = !esGrupo || !permisoCerradoPara(chatId, sender, Grupo.PERMISO_ESCRIBIR)
        when {
            // Historia (2.9.0, docs/diseno-reels.md §6.4): «Quitar» del autor
            // es esta misma peticion sobre su clip. Se va entero, con fichero.
            contenido.esBorrado && !esGrupo && original.msgType == "reel" && !original.outgoing -> {
                borrarClipLocal(objetivo)
                Log.i(TAG, "Historia ${objetivo.take(8)} retirada a peticion de ${sender.take(8)}")
            }
            contenido.esBorrado && original.msgType in setOf("text", "attachment", "group_text") &&
                ((esAutor && puedeEditarLoSuyo) || privilegiado) -> {
                // Sobre un mensaje MIO solo puede pedirlo un privilegiado: la
                // burbuja dira quien fue, no «lo eliminaste tu».
                dejarComoLapida(objetivo, porOtro = original.outgoing)
                Log.i(TAG, "Mensaje ${objetivo.take(8)} dejado como lapida a peticion de ${sender.take(8)}")
            }
            contenido.esEdicion && original.msgType in setOf("text", "group_text") && contenido.texto.isNotBlank() &&
                esAutor && puedeEditarLoSuyo && puedeEscribir -> {
                val menciones = if (esGrupo) mencionesValidas(chatId, contenido.texto, contenido.menciones) else emptyList()
                storage.setEditado(
                    objetivo, contenido.texto,
                    TextPayload.mencionesATexto(menciones),
                    menciones.any { it.peerId == peerId || it.peerId == Grupo.MENCION_TODOS },
                )
            }
        }
    }

    /** Una fila logica de grupo con su abanico de copias, para lo que no es un texto normal. */
    private fun enviarTextoAGrupo(groupId: String, payloadPara: (String) -> ByteArray, msgType: String, body: String, replyTo: String?): String {
        val group = storage.group(groupId) ?: throw IllegalStateException("grupo desconocido")
        if (group.estado != "activo") throw IllegalStateException("grupo no activo")
        if (storage.memberRol(groupId, peerId) == Grupo.ROL_SOLO_LECTURA) throw SoloLectura(groupId)
        val destinatarios = storage.groupMembers(groupId).filter { it.estado == "activo" && it.peerId != peerId }
        val grupoMsgId = CryptoPrimitives.randomBytes(Grupo.MSG_ID_BYTES).hex()
        bloqueado(sessionLock) {
            val anterior = encadenarPropio(group, grupoMsgId)
            storage.enqueueMessage(
                msgId = grupoMsgId, peerId = groupId, direction = "outgoing",
                ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = body,
                msgType = msgType, ephemeralTtl = group.ephemeralTtl, replyTo = replyTo,
                anteriorAutor = anterior,
            )
            for (m in destinatarios.shuffled()) {
                val ratchet = sesionParaEnviar(m.peerId) ?: continue
                // El payload puede ser distinto por miembro (v2 con menciones
                // para quien las lee, v1 para el resto).
                val payload = payloadMensajeGrupo(group, grupoMsgId, anterior, payloadPara(m.peerId))
                runCatching {
                    encolarGrupoBajoLock(m.peerId, ratchet, payload, "group_copy", grupoMsgId, group.ephemeralTtl, grupoCoste = groupId)
                }.onFailure { Log.w(TAG, "Copia a ${m.peerId.take(8)} imposible", it) }
            }
        }
        return grupoMsgId
    }

    /** Un control de grupo (encuesta, voto) como fila logica + copias, para el ACK y el reintento. */
    private fun enviarControlAGrupo(groupId: String, subtipo: Grupo.Subtipo, cuerpo: ByteArray, idLogico: String, msgType: String, body: String, replyTo: String?) {
        val group = storage.group(groupId) ?: return
        val destinatarios = storage.groupMembers(groupId).filter { it.estado == "activo" && it.peerId != peerId }
        bloqueado(sessionLock) {
            storage.enqueueMessage(
                msgId = idLogico, peerId = groupId, direction = "outgoing",
                ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = body,
                msgType = msgType, ephemeralTtl = group.ephemeralTtl, replyTo = replyTo,
            )
            val payload = Grupo.encode(subtipo, groupId, cuerpo)
            for (m in destinatarios.shuffled()) {
                val ratchet = sesionParaEnviar(m.peerId) ?: continue
                runCatching {
                    encolarGrupoBajoLock(m.peerId, ratchet, payload, "group_copy", idLogico, group.ephemeralTtl, grupoCoste = groupId)
                }.onFailure { Log.w(TAG, "Copia de control a ${m.peerId.take(8)} imposible", it) }
            }
        }
    }

    // ---- Encuestas (§3 del diseno) ----

    fun crearEncuesta(groupId: String, pregunta: String, opciones: List<String>, multiple: Boolean): String {
        val group = storage.group(groupId) ?: throw IllegalStateException("grupo desconocido")
        if (group.estado != "activo") throw IllegalStateException("grupo no activo")
        comprobarPermiso(groupId, Grupo.PERMISO_ENCUESTAS)
        val limpias = opciones.map { it.trim() }.filter { it.isNotEmpty() }
        val id = CryptoPrimitives.randomBytes(Grupo.MSG_ID_BYTES).hex()
        val encuesta = Grupo.Encuesta(id, multiple, pregunta.trim(), limpias)
        val cuerpo = Grupo.encodeEncuesta(encuesta) // valida limites
        storage.insertEncuesta(id, groupId, limpias, multiple)
        enviarControlAGrupo(groupId, Grupo.Subtipo.ENCUESTA, cuerpo, id, "encuesta", encuesta.pregunta, null)
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
        return id
    }

    /** Mi voto (vacio = lo retiro). El ultimo cuenta, aqui y en cada miembro. */
    fun votar(groupId: String, encuestaId: String, indices: List<Int>) {
        if (storage.encuestaGrupo(encuestaId) != groupId) return
        if (storage.encuestaAutor(encuestaId)?.second == true) throw EncuestaCerrada(encuestaId)
        if (storage.memberRol(groupId, peerId) == Grupo.ROL_SOLO_LECTURA) throw SoloLectura(groupId)
        val voto = Grupo.Voto(encuestaId, indices.distinct().sorted())
        val cuerpo = Grupo.encodeVoto(voto)
        storage.guardarVoto(encuestaId, peerId, voto.indices)
        val idLogico = CryptoPrimitives.randomBytes(Grupo.MSG_ID_BYTES).hex()
        enviarControlAGrupo(groupId, Grupo.Subtipo.VOTO, cuerpo, idLogico, "group_voto", "", encuestaId)
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    private fun recibirEncuesta(sender: String, frame: Grupo.Frame) {
        val group = storage.group(frame.groupId) ?: return
        if (group.estado != "activo" || !storage.isActiveMember(frame.groupId, sender)) return
        if (storage.memberRol(frame.groupId, sender) == Grupo.ROL_SOLO_LECTURA) return
        if (permisoCerradoPara(frame.groupId, sender, Grupo.PERMISO_ENCUESTAS)) return
        val e = Grupo.decodeEncuesta(frame.cuerpo) ?: return
        if (storage.messageExists(e.encuestaId)) {
            // Repetida: lo unico que puede traer de nuevo es el cierre
            // (1.21.0), y solo si lo pide su autor o el admin.
            if (e.cerrada) {
                val datos = storage.encuestaAutor(e.encuestaId)
                val autor = datos?.first
                val yaCerrada = datos?.second == true
                if (!yaCerrada && (autor == sender || sender == group.adminPeerId)) {
                    storage.cerrarEncuesta(e.encuestaId)
                    refresh()
                }
            }
            return
        }
        storage.insertEncuesta(e.encuestaId, frame.groupId, e.opciones, e.multiple, autor = sender)
        storage.enqueueMessage(
            msgId = e.encuestaId, peerId = frame.groupId, direction = "incoming",
            ciphertextBlob = ByteArray(0), bucketSize = "TEXT", body = e.pregunta,
            msgType = "encuesta", ephemeralTtl = group.ephemeralTtl, remitente = sender,
        )
        refresh()
        onIncomingText?.invoke(frame.groupId, TextoAviso.deEncuesta(e.pregunta))
    }

    private fun recibirVoto(sender: String, frame: Grupo.Frame) {
        val group = storage.group(frame.groupId) ?: return
        if (group.estado != "activo" || !storage.isActiveMember(frame.groupId, sender)) return
        if (storage.memberRol(frame.groupId, sender) == Grupo.ROL_SOLO_LECTURA) return
        val v = Grupo.decodeVoto(frame.cuerpo) ?: return
        if (storage.encuestaGrupo(v.encuestaId) != frame.groupId) return
        // Cerrada: se confirma y se ignora (1.21.0).
        if (storage.encuestaAutor(v.encuestaId)?.second == true) return
        // Un cliente modificado puede votar todas las opciones de una encuesta
        // de opcion unica; el receptor impone lo que el emisor debia
        // (auditoria 2026-09, B-3).
        val encuesta = storage.encuestasDe(frame.groupId)[v.encuestaId]
        if (encuesta != null && !encuesta.multiple && v.indices.size > 1) return
        storage.guardarVoto(v.encuestaId, sender, v.indices)
        refresh()
    }

    /**
     * Cierra una encuesta: la cierra quien la creo o el admin, y no se
     * reabre. Viaja como la MISMA encuesta con el bit puesto, asi que no hay
     * subtipo nuevo que un cliente anterior tenga que aprender
     * (docs/diseno-grupos-cierre.md §3).
     */
    fun cerrarEncuesta(groupId: String, encuestaId: String) {
        val group = storage.group(groupId) ?: return
        if (group.estado != "activo") return
        val datos = storage.encuestaAutor(encuestaId) ?: return
        if (datos.second) return
        val soyAutor = datos.first == null
        if (!soyAutor && !group.soyAdmin) throw SinPermiso(groupId)
        val fila = storage.storedMessage(encuestaId) ?: return
        val opciones = storage.encuestasDe(groupId)[encuestaId] ?: return
        val cuerpo = Grupo.encodeEncuesta(
            Grupo.Encuesta(encuestaId, opciones.multiple, fila.body, opciones.opciones, cerrada = true),
        )
        storage.cerrarEncuesta(encuestaId)
        val idLogico = CryptoPrimitives.randomBytes(Grupo.MSG_ID_BYTES).hex()
        enviarControlAGrupo(groupId, Grupo.Subtipo.ENCUESTA, cuerpo, idLogico, "group_cierre", "", encuestaId)
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    // ---- El que llega tarde pregunta (§2 del diseno de cierre) ----

    /**
     * Pide al admin la lista, los roles y los permisos de los grupos en los
     * que no los tengo. Es lo que cierra el hueco de la 1.15.0: quien
     * actualiza **despues** de un cambio de roles no se enteraba hasta el
     * cambio siguiente. Se pide una vez por grupo y como mucho una al dia.
     */
    private fun pedirEstadoGrupos() {
        val ahora = ahoraMs() / 1000.0
        for (g in storage.listGroups()) {
            if (g.soyAdmin || g.estado != "activo" || g.caducado) continue
            if (g.rolesVersion > 0 && g.permisosVersion > 0) continue
            if (g.solicitado != null && ahora - g.solicitado < 24 * 3600) continue
            val que = Grupo.PIDE_LISTA or Grupo.PIDE_ROLES or Grupo.PIDE_PERMISOS
            if (sendGrupoCtrl(g.adminPeerId, g.groupId, Grupo.Subtipo.SOLICITO, Grupo.encodeSolicito(que))) {
                storage.setGroupSolicitado(g.groupId, ahora)
                Log.i(TAG, "Grupo ${g.groupId.take(8)}: pedido el estado al admin")
            }
        }
    }

    /** Solo el admin responde, y solo con lo que ya tiene firmado: no firma nada nuevo. */
    private fun recibirSolicito(sender: String, frame: Grupo.Frame) {
        val group = storage.group(frame.groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo") return
        if (!storage.isActiveMember(frame.groupId, sender)) return
        val que = Grupo.decodeSolicito(frame.cuerpo) ?: return
        if (que and Grupo.PIDE_LISTA != 0) {
            group.listaFirmada?.let { sendGrupoCtrl(sender, frame.groupId, subtipoLista(group), it) }
        }
        if (que and Grupo.PIDE_ROLES != 0) enviarRolesA(frame.groupId, sender)
        if (que and Grupo.PIDE_PERMISOS != 0) enviarPermisosA(frame.groupId, sender)
        diferido.ejecutar { runCatching { processRetryTick(sender) } }
    }

    // ---- El moderador propone un miembro (§4 del diseno de cierre) ----

    /**
     * Un moderador propone a un contacto suyo. El admin decide y firma; el
     * moderador solo pone la ficha y luego hace de estafeta, porque es el
     * unico que conoce a los dos. Nada de esto permite firmar una lista ni
     * meter a nadie sin que acepte.
     */
    fun proponerMiembro(groupId: String, peerIdCandidato: String) {
        val group = storage.group(groupId) ?: return
        if (group.estado != "activo") return
        if (group.soyAdmin) {
            addMembersToGroup(groupId, listOf(peerIdCandidato))
            return
        }
        if (!storage.isModerador(groupId, peerId)) throw SinPermiso(groupId)
        val c = storage.listContacts().firstOrNull { it.peerId == peerIdCandidato } ?: throw SinSesion(peerIdCandidato)
        if (storage.groupMembers(groupId).any { it.peerId == peerIdCandidato && it.estado != "salido" }) return
        val ficha = Grupo.Miembro(peerIdCandidato, c.address.orEmpty())
        val cuerpo = Grupo.encodePeticion(Grupo.Peticion(Grupo.PETICION_ANADIR, peerIdCandidato, ficha))
        if (!sendGrupoCtrl(group.adminPeerId, groupId, Grupo.Subtipo.PETICION, cuerpo)) throw SinSesion(group.adminPeerId)
        storage.insertPeticion(groupId, peerIdCandidato, Grupo.PETICION_ANADIR)
        refresh()
        diferido.ejecutar { runCatching { processRetryTick(group.adminPeerId) } }
    }

    /** El admin atiende la propuesta: guarda al candidato y le devuelve al moderador el sobre a entregar. */
    private fun atenderPropuesta(sender: String, groupId: String, p: Grupo.Peticion) {
        val group = storage.group(groupId) ?: return
        val m = p.miembro ?: return
        if (m.peerId != p.peerId) return
        if (m.peerId == peerId) return
        val miembros = storage.groupMembers(groupId)
        if (miembros.any { it.peerId == m.peerId && it.estado != "salido" }) return
        if (miembros.count { it.estado != "salido" } >= Grupo.MAX_MIEMBROS_PRODUCTO) {
            Log.i(TAG, "Propuesta de ${sender.take(8)} rechazada: el grupo esta lleno")
            return
        }
        // 2.15 (§3.1): si con el se cruza de 16, los miembros de ahora tienen
        // que leer el regimen grande (al candidato no se le puede preguntar).
        val vigente = try {
            asegurarRegimen(groupId, listOf(m.peerId), comprobarNuevos = false)
        } catch (e: SinCapacidadGrande) {
            Log.i(TAG, "Propuesta de ${sender.take(8)} rechazada: ${e.peerIds.size} miembros sin la version de grupos grandes")
            return
        }
        val lista = vigente.listaFirmada ?: return
        storage.upsertGroupMember(groupId, m.peerId, m.onion.ifBlank { null }, "invitado")
        // Por quien pasan sus presentaciones: el moderador que lo propuso.
        storage.setMemberPresentador(groupId, m.peerId, sender)
        // El sobre que el moderador entregara, envuelto con el destinatario
        // delante: el estafeta tiene que saber para quien es, y puede
        // proponer a mas de uno.
        sendGrupoCtrl(
            sender, groupId, subtipoInvitacionDe(vigente),
            Grupo.encodePresentacion(m.peerId, Grupo.encodeInvitacionDe(peerId, identity.publicBundle(), lista)),
        )
        Log.i(TAG, "Propuesta de ${sender.take(8)}: ${m.peerId.take(8)} invitado via estafeta")
        refresh()
        diferido.ejecutar { runCatching { processRetryTick(sender) } }
    }

    /**
     * Llega un `INVITACION_DE`. Dos papeles:
     *
     * - Si el candidato es **otro** (yo soy el moderador y el admin me lo
     *   devuelve), lo entrego por mi sesion 1:1 con el.
     * - Si soy **yo** el candidato, verifico que la lista la firma la clave
     *   del admin que el sobre declara y que quien me lo entrega esta en esa
     *   lista, y aparece la invitacion de siempre.
     */
    private fun recibirInvitacionDe(sender: String, frame: Grupo.Frame, v3: Boolean) {
        val grupoPropio = storage.group(frame.groupId)
        // Papel 1: soy el moderador y el admin me devuelve el sobre envuelto
        // con el destinatario. Solo lo entrego a quien YO propuse.
        if (grupoPropio != null && grupoPropio.estado == "activo" && !grupoPropio.soyAdmin &&
            sender == grupoPropio.adminPeerId
        ) {
            val relevo = runCatching { Grupo.decodePresentacion(frame.cuerpo) }.getOrNull() ?: return
            if (storage.peticiones(frame.groupId)[relevo.peerId] != Grupo.PETICION_ANADIR) {
                Log.w(TAG, "Sobre para ${relevo.peerId.take(8)}, a quien no propuse: descartado")
                return
            }
            // Con el mismo subtipo con que llego: el formato lo decide el admin.
            sendGrupoCtrl(relevo.peerId, frame.groupId, frame.subtipo ?: Grupo.Subtipo.INVITACION_DE, relevo.invitacion)
            Log.i(TAG, "Invitacion entregada a ${relevo.peerId.take(8)} de parte del admin")
            diferido.ejecutar { runCatching { processRetryTick(relevo.peerId) } }
            return
        }

        // Papel 2: soy el candidato.
        val inv = Grupo.decodeInvitacionDe(frame.cuerpo) ?: return
        val lista = try {
            Grupo.decodeListaDe(inv.lista, v3)
        } catch (e: Grupo.ListaInvalida) {
            Log.w(TAG, "INVITACION_DE con lista ilegible: descartada", e)
            return
        }
        if (!lista.contiene(inv.adminPeerId)) {
            Log.w(TAG, "INVITACION_DE cuyo admin no esta en su propia lista: descartada")
            return
        }
        // La identidad del admin viene en el sobre (decodeInvitacionDe ya
        // comprobo que es la del peer_id que dice); la lista tiene que
        // verificar con ella, o el estafeta esta inventando.
        if (!Grupo.verificarListaDe(lista, inv.admin, frame.groupId)) {
            Log.w(TAG, "INVITACION_DE con firma que no es del admin declarado: descartada")
            return
        }

        val group = grupoPropio
        // Quien me lo entrega tiene que estar en la lista del admin.
        if (!lista.contiene(sender)) {
            Log.w(TAG, "INVITACION_DE de alguien que no esta en la lista: descartada")
            return
        }
        if (storage.listContacts().none { it.peerId == sender }) return
        if (group != null) {
            if (group.adminPeerId != inv.adminPeerId) return
            if (lista.version < group.listaVersion) return
            if (group.estado == "activo") return
            storage.saveGroupLista(frame.groupId, lista.version, lista.nombre, inv.lista)
            storage.setGroupEstado(frame.groupId, "invitado")
        } else {
            storage.createGroup(
                groupId = frame.groupId, nombre = lista.nombre, adminPeerId = inv.adminPeerId,
                adminIdentidad = inv.admin, soyAdmin = false,
                estado = "invitado", listaVersion = lista.version, listaFirmada = inv.lista,
            )
        }
        if (v3) storage.setGroupFormato(frame.groupId, 3)
        storage.replaceGroupMembers(frame.groupId, lista.miembros.map { it.aFila() })
        // Mi estafeta es quien me lo entrego: por ahi tendra que ir mi
        // aceptacion, porque con el admin no tengo sesion todavia.
        storage.upsertGroupMember(frame.groupId, peerId, address, "invitado")
        storage.setMemberPresentador(frame.groupId, peerId, sender)
        Log.i(TAG, "Invitacion al grupo ${frame.groupId.take(8)} entregada por ${sender.take(8)}")
        refresh()
    }

    // ---- Solo lectura (§4 del diseno) ----

    /** El admin decide quien escribe. Firma los roles de todos y los reparte. */
    fun setSoloLectura(groupId: String, target: String, soloLectura: Boolean) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo" || target == peerId) return
        // Un moderador no se silencia: primero se le quita el cargo (1.19.0).
        if (soloLectura && storage.isModerador(groupId, target)) return
        storage.setMemberRol(groupId, target, if (soloLectura) Grupo.ROL_SOLO_LECTURA else Grupo.ROL_MIEMBRO)
        publicarRoles(groupId)
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    private fun publicarRoles(groupId: String) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin) return
        val activos = storage.groupMembers(groupId).filter { it.estado == "activo" }
        val roles = activos.map { it.peerId to it.rol }
        val version = group.rolesVersion + 1
        val firmados = try {
            if (group.grande) {
                Grupo.encodeRoles3(Grupo.firmarRoles3(identity, groupId, version, roles))
            } else {
                Grupo.encodeRoles(Grupo.firmarRoles(identity, groupId, version, roles))
            }
        } catch (e: Grupo.ListaInvalida) {
            Log.w(TAG, "No se pudieron firmar los roles del grupo ${groupId.take(8)}", e)
            return
        }
        storage.saveGroupRoles(groupId, version, firmados)
        for (m in activos) {
            if (m.peerId == peerId) continue
            runCatching { sendGrupoCtrl(m.peerId, groupId, subtipoRoles(group), firmados) }
                .onFailure { Log.w(TAG, "Roles a ${m.peerId.take(8)} imposibles", it) }
        }
    }

    private fun enviarRolesA(groupId: String, destino: String) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin) return
        val firmados = group.rolesFirmados ?: return
        runCatching { sendGrupoCtrl(destino, groupId, subtipoRoles(group), firmados) }
    }

    private fun recibirRoles(sender: String, frame: Grupo.Frame, v3: Boolean) {
        val group = storage.group(frame.groupId) ?: return
        if (group.soyAdmin || sender != group.adminPeerId) return
        val roles = try {
            if (v3) Grupo.decodeRoles3(frame.cuerpo) else Grupo.decodeRoles(frame.cuerpo)
        } catch (e: Grupo.ListaInvalida) {
            Log.w(TAG, "Roles de grupo ilegibles: ignorados", e)
            return
        }
        if (roles.version <= group.rolesVersion) return
        val verifica = if (v3) {
            Grupo.verificarRoles3(roles, group.adminIdentidad ?: return, frame.groupId)
        } else {
            Grupo.verificarRoles(roles, group.adminIdentidad ?: return, frame.groupId)
        }
        if (!verifica) {
            Log.w(TAG, "Roles de grupo con firma invalida: descartados")
            return
        }
        storage.saveGroupRoles(frame.groupId, roles.version, frame.cuerpo)
        storage.clearPeticiones(frame.groupId)
        val porPeer = roles.roles.toMap()
        for (m in storage.groupMembers(frame.groupId)) {
            storage.setMemberRol(frame.groupId, m.peerId, porPeer[m.peerId] ?: Grupo.ROL_MIEMBRO)
        }
        refresh()
    }

    // ---------------- 1.19.0: menciones, moderadores y permisos (docs/diseno-grupos-moderacion.md) ----------------

    /** Admin o moderador: exento de los permisos granulares y con mano para eliminar lo de otros. */
    private fun esPrivilegiado(groupId: String, peer: String): Boolean {
        val group = storage.group(groupId) ?: return false
        return peer == group.adminPeerId || storage.isModerador(groupId, peer)
    }

    /** true si el permiso [bit] esta cerrado a «solo admin y moderadores» y [peer] no lo es. */
    private fun permisoCerradoPara(groupId: String, peer: String, bit: Int): Boolean {
        val group = storage.group(groupId) ?: return false
        return (group.permisosFlags and bit) != 0 && !esPrivilegiado(groupId, peer)
    }

    /** Antes de enviar: el solo lectura manda sobre todo; despues, el permiso. */
    private fun comprobarPermiso(groupId: String, bit: Int) {
        if (storage.memberRol(groupId, peerId) == Grupo.ROL_SOLO_LECTURA) throw SoloLectura(groupId)
        if (permisoCerradoPara(groupId, peerId, bit)) throw SinPermiso(groupId)
    }

    /**
     * El admin nombra (o quita) un moderador. Nombrar quita el solo lectura,
     * son excluyentes: salen ROLES y PERMISOS. La firma sigue siendo la del
     * admin; el moderador no firma nada (§2 del diseno).
     */
    fun setModerador(groupId: String, target: String, esModerador: Boolean) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo" || target == peerId) return
        val member = storage.groupMembers(groupId).firstOrNull { it.peerId == target && it.estado == "activo" } ?: return
        if (member.moderador == esModerador) return
        storage.setMemberModerador(groupId, target, esModerador)
        if (esModerador && member.rol == Grupo.ROL_SOLO_LECTURA) {
            storage.setMemberRol(groupId, target, Grupo.ROL_MIEMBRO)
            publicarRoles(groupId)
        }
        publicarPermisos(groupId)
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    /** El admin fija los permisos granulares (bits Grupo.PERMISO_*). */
    fun setPermisosGrupo(groupId: String, flags: Int) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo") return
        publicarPermisos(groupId, flags and 0xFFFF)
        refresh()
        diferido.ejecutar { runCatching { processRetryTick() } }
    }

    private fun publicarPermisos(groupId: String, flags: Int? = null) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin) return
        val activos = storage.groupMembers(groupId).filter { it.estado == "activo" }
        val moderadores = activos.filter { it.moderador && it.peerId != peerId }.map { it.peerId }
        val nuevos = flags ?: group.permisosFlags
        val version = group.permisosVersion + 1
        val firmados = try {
            if (group.grande) {
                Grupo.encodePermisos3(Grupo.firmarPermisos3(identity, groupId, version, nuevos, moderadores))
            } else {
                Grupo.encodePermisos(Grupo.firmarPermisos(identity, groupId, version, nuevos, moderadores))
            }
        } catch (e: Grupo.ListaInvalida) {
            Log.w(TAG, "No se pudieron firmar los permisos del grupo ${groupId.take(8)}", e)
            return
        }
        storage.saveGroupPermisos(groupId, version, nuevos, firmados)
        for (m in activos) {
            if (m.peerId == peerId) continue
            runCatching { sendGrupoCtrl(m.peerId, groupId, subtipoPermisos(group), firmados) }
                .onFailure { Log.w(TAG, "Permisos a ${m.peerId.take(8)} imposibles", it) }
        }
    }

    private fun enviarPermisosA(groupId: String, destino: String) {
        val group = storage.group(groupId) ?: return
        if (!group.soyAdmin) return
        val firmados = group.permisosFirmados ?: return
        runCatching { sendGrupoCtrl(destino, groupId, subtipoPermisos(group), firmados) }
    }

    private fun recibirPermisos(sender: String, frame: Grupo.Frame, v3: Boolean) {
        val group = storage.group(frame.groupId) ?: return
        if (group.soyAdmin || sender != group.adminPeerId) return
        val permisos = try {
            if (v3) Grupo.decodePermisos3(frame.cuerpo) else Grupo.decodePermisos(frame.cuerpo)
        } catch (e: Grupo.ListaInvalida) {
            Log.w(TAG, "Permisos de grupo ilegibles: ignorados", e)
            return
        }
        if (permisos.version <= group.permisosVersion) return
        val verifica = if (v3) {
            Grupo.verificarPermisos3(permisos, group.adminIdentidad ?: return, frame.groupId)
        } else {
            Grupo.verificarPermisos(permisos, group.adminIdentidad ?: return, frame.groupId)
        }
        if (!verifica) {
            Log.w(TAG, "Permisos de grupo con firma invalida: descartados")
            return
        }
        storage.saveGroupPermisos(frame.groupId, permisos.version, permisos.flags, frame.cuerpo)
        val moderadores = permisos.moderadores.toSet()
        for (m in storage.groupMembers(frame.groupId)) {
            storage.setMemberModerador(frame.groupId, m.peerId, m.peerId in moderadores)
        }
        storage.clearPeticiones(frame.groupId)
        refresh()
    }

    /** Un moderador pide al admin que expulse a [target]. La respuesta es la lista nueva. */
    fun pedirExpulsion(groupId: String, target: String) = pedirAlAdmin(groupId, target, Grupo.PETICION_EXPULSAR)

    /** Un moderador pide al admin poner o quitar el solo lectura de [target]. */
    fun pedirSoloLectura(groupId: String, target: String, soloLectura: Boolean) =
        pedirAlAdmin(groupId, target, if (soloLectura) Grupo.PETICION_SOLO_LECTURA else Grupo.PETICION_PUEDE_ESCRIBIR)

    private fun pedirAlAdmin(groupId: String, target: String, tipo: Int) {
        val group = storage.group(groupId) ?: return
        if (group.soyAdmin || group.estado != "activo") return
        if (!storage.isModerador(groupId, peerId)) throw SinPermiso(groupId)
        // Ni al admin, ni a mi, ni a otro moderador: eso lo decide el admin.
        if (target == group.adminPeerId || target == peerId || storage.isModerador(groupId, target)) throw SinPermiso(groupId)
        if (!storage.isActiveMember(groupId, target)) return
        val cuerpo = Grupo.encodePeticion(Grupo.Peticion(tipo, target))
        if (!sendGrupoCtrl(group.adminPeerId, groupId, Grupo.Subtipo.PETICION, cuerpo)) throw SinSesion(group.adminPeerId)
        storage.insertPeticion(groupId, target, tipo)
        refresh()
        diferido.ejecutar { runCatching { processRetryTick(group.adminPeerId) } }
    }

    /** El admin atiende la peticion de un moderador como si la hubiera tocado el. */
    private fun recibirPeticion(sender: String, frame: Grupo.Frame) {
        val group = storage.group(frame.groupId) ?: return
        if (!group.soyAdmin || group.estado != "activo") return
        if (!storage.isModerador(frame.groupId, sender)) {
            Log.i(TAG, "Peticion de grupo de ${sender.take(8)}, que no es moderador: ignorada")
            return
        }
        val p = Grupo.decodePeticion(frame.cuerpo) ?: return
        // Añadir es el unico que habla de alguien que TODAVIA no es miembro.
        if (p.tipo == Grupo.PETICION_ANADIR) {
            atenderPropuesta(sender, frame.groupId, p)
            return
        }
        if (p.peerId == peerId || storage.isModerador(frame.groupId, p.peerId) || !storage.isActiveMember(frame.groupId, p.peerId)) return
        when (p.tipo) {
            Grupo.PETICION_EXPULSAR -> expelMember(frame.groupId, p.peerId)
            Grupo.PETICION_SOLO_LECTURA -> setSoloLectura(frame.groupId, p.peerId, true)
            Grupo.PETICION_PUEDE_ESCRIBIR -> setSoloLectura(frame.groupId, p.peerId, false)
        }
    }

    /** El payload de texto: con las menciones dentro, para todos (2.0). [destino] y [contactos] se quedan por la firma. */
    @Suppress("UNUSED_PARAMETER")
    private fun payloadTextoPara(
        destino: String,
        texto: String,
        replyTo: String?,
        menciones: List<TextPayload.Mencion>,
        esEdicion: Boolean = false,
        contactos: Map<String, SecureStorage.StoredContact>? = null,
    ): ByteArray = codificarTexto(texto, replyTo, esEdicion = esEdicion, menciones = menciones)

    /** Las menciones que apuntan a miembros activos y caben en el texto; el resto se ignora. */
    private fun mencionesValidas(groupId: String, texto: String, menciones: List<TextPayload.Mencion>): List<TextPayload.Mencion> {
        if (menciones.isEmpty()) return emptyList()
        val activos = storage.groupMembers(groupId).filter { it.estado == "activo" }.map { it.peerId }.toSet()
        return menciones
            // «@todos» (1.21.0) no apunta a un miembro: su peer_id es el de
            // ceros, que no es de nadie y por eso no puede chocar con una
            // persona. El resto tiene que estar activo, como siempre.
            .filter {
                (it.peerId == Grupo.MENCION_TODOS || it.peerId in activos) &&
                    it.longitud >= 1 && it.inicio >= 0 && it.inicio + it.longitud <= texto.length
            }
            .distinctBy { it.inicio }
            .sortedBy { it.inicio }
            .take(TextPayload.MAX_MENCIONES)
    }

    /**
     * Solo para la prueba de igualdad del refresco incremental
     * (`RefrescoIncrementalJvmTest`): true = cada [refresh] lo relee todo,
     * como antes de la 2.24.0, sin reutilizar nada.
     */
    internal var refrescoSinCache = false

    fun refresh() {
        // El turno se coge ANTES de leer nada: ver [cerrojoFotos].
        val turno = turnoDeFoto()
        val inicioNs = ahoraNanos()
        // El refresco incremental (2.24.0): los contadores de cada
        // conversación se leen PRIMERO, antes que ningún mensaje (ver
        // [desdeCache]). Si no se pueden leer, se relee todo como antes.
        val versiones = if (refrescoSinCache) null else runCatching { storage.versionesDeChat() }.getOrNull()
        val global = versiones?.let {
            val ahoraS = ahoraMs() / 1000
            val zona = runCatching { es.secureaudit.privchat.agenda.zonaDelAparato() }.getOrDefault("UTC")
            val desfase = runCatching { es.secureaudit.privchat.agenda.desfaseDeZona(zona, ahoraS) }.getOrDefault(0)
            ClaveGlobal(
                base = it["*"] ?: 0L,
                local = generacionCache,
                hora = formatearHora(0.0),
                dia = (ahoraS + desfase).floorDiv(86_400L),
                traductor = TextosMotor.traductor,
            )
        }
        // Las fotos son ByteArray, que en un data class se comparan por
        // referencia: leídas de nuevo, dos estados idénticos nunca eran
        // iguales, el StateFlow emitía en cada refresco (cada relleno, cada
        // ACK) y la interfaz se recomponía entera aunque no hubiera cambiado
        // nada. Se reutiliza el array del estado anterior cuando el contenido
        // es el mismo: un refresco que no cambia nada ya no emite (2.24.0,
        // docs/diagnostico-fluidez-calculadora.md §3.4).
        val anterior = _state.value
        val fotosAnteriores = HashMap<String, ByteArray>()
        anterior.contacts.forEach { c -> c.foto?.let { fotosAnteriores[c.peerId] = it } }
        anterior.grupos.forEach { g -> g.foto?.let { fotosAnteriores[g.groupId] = it } }
        anterior.notas?.foto?.let { fotosAnteriores[peerId] = it }
        fun fotoEstable(id: String, nueva: ByteArray?): ByteArray? {
            val vieja = fotosAnteriores[id] ?: return nueva
            return if (nueva != null && vieja.contentEquals(nueva)) vieja else nueva
        }
        val contacts = mutableListOf<ContactUi>()
        val conversations = mutableMapOf<String, List<MessageUi>>()
        val sinLeer = storage.unreadCounts()
        val mencionesSinLeer = storage.unreadMencionCounts()
        val pendientesPorChat = storage.pendientesPorChat()
        val gruposPorId = storage.listGroups().associateBy { it.groupId }
        val ahoraSegundos = ahoraMs() / 1000.0
        val contactosVivos = storage.listContacts()
        // Quien tiene sesion, de una consulta y no una por contacto y otra por
        // miembro de cada grupo (que leia el ratchet entero de cada uno: con
        // grupos de 200 eran cientos de lecturas por refresco).
        val conSesionEnBase = storage.peersConRatchet()
        fun conSesion(p: String) = sessions.containsKey(p) || p in conSesionEnBase
        // 2.15 (§7): dos nombres visibles iguales se distinguen con el sufijo del peer_id.
        val visiblesRepetidos = contactosVivos.filter { esNombreAutomatico(it) && it.nombreVisible != null }
            .groupingBy { it.nombreVisible!! }.eachCount().filterValues { it > 1 }.keys
        // 2.15: los grupos activos que compartes con cada uno, por nombre, para
        // que un «Miembro ab12cd34» diga de que grupo es.
        val gruposPorMiembro = storage.gruposActivosPorMiembro()
        // 2.24.0: los instantes de «restablecida» de cada contacto (T1, T4), de una consulta.
        val restablecidas = storage.ajustesConPrefijo(PREFIJO_RESTABLECIDA)
        for (contact in contactosVivos) {
            val messages = desdeCache(contact.peerId, versiones, global, null) { mensajesDeContacto(contact.peerId) }
            val gruposCompartidos = gruposPorMiembro[contact.peerId].orEmpty()
                .mapNotNull { id -> gruposPorId[id]?.let { it.nombreLocal ?: it.nombre } }
            val nombreCorto = nombreMostrado(contact, visiblesRepetidos)
            contacts.add(
                ContactUi(
                    peerId = contact.peerId,
                    name = conGrupos(nombreCorto, contact, gruposCompartidos),
                    nombreLocal = contact.displayName,
                    nombreCorto = nombreCorto,
                    grupos = gruposCompartidos,
                    nombreVisible = contact.nombreVisible,
                    estado = contact.estado,
                    portada = contact.portada,
                    nombreAutomatico = esNombreAutomatico(contact),
                    soportaGrande = contact.soportaGrande,
                    address = contact.address,
                    verified = contact.verified,
                    fingerprint = huellaDe(contact),
                    lastMessage = messages.lastOrNull()?.preview(),
                    // 1.16.0: alarma solo pasada la ventana previsible (entregaEnDuda).
                    pending = messages.any { it.entregaEnDuda(ahoraSegundos) },
                    tieneSesion = conSesion(contact.peerId),
                    // Rota porque no descifro lo suyo (1.25.0), o porque me
                    // escribe y no confirma lo mio: no puede leerme, y yo soy el
                    // lado que puede rehacerla si guardo su invitacion (C-1c).
                    sesionRota = contact.fallosSesion >= FALLOS_SESION_ROTA ||
                        storage.meEscribeSinLeerme(contact.peerId, INTENTOS_SIN_ACK),
                    ephemeralTtl = contact.ephemeralTtl,
                    viaInvitation = storage.myInviteId(contact.peerId)
                        ?.let { storage.invitation(it)?.label }?.let { TextosMotor.etiquetaParaPintar(it) },
                    // Las dos direcciones se guardan desde el principio pero no
                    // se enseñaban: saber quién invitó a quién es la mitad de
                    // recordar de qué va un contacto.
                    usedTheirInvitation = storage.peerInviteId(contact.peerId) != null,
                    unread = sinLeer[contact.peerId] ?: 0,
                    // La procedencia real de un presentado: el nombre del
                    // grupo que os presento, para que la pantalla no finja un
                    // intercambio de invitaciones que nadie hizo.
                    viaGrupo = contact.viaGroupId?.let { id ->
                        gruposPorId[id]?.let { it.nombreLocal ?: it.nombre }
                    },
                    fondo = fondoDe(contact.peerId),
                    foto = fotoEstable(contact.peerId, contact.foto),
                    bloqueado = contact.bloqueado,
                    pendientes = pendientesPorChat[contact.peerId] ?: 0,
                    soportaUnaVez = contact.soportaUnaVez,
                    pendienteClaves = contact.pendiente,
                    pendienteRechazada = contact.pendienteRechazada,
                    soportaReels = contact.soportaReels,
                    reelsExcluido = contact.reelsExcluido,
                    reelsOcultos = contact.reelsOcultos,
                    avisoPanico = contact.avisoPanico,
                    vozDistorsionada = contact.vozDistorsionada,
                    panicoRecibido = contact.panicoRecibido,
                    // Con su PrivChat borrado no hay sesión que rehacer (§3.7).
                    // 2.24.0: tambien con el paquete que mando por el ratchet (C-4).
                    puedoRehacerSesion = (contact.peerBundle != null || storage.clavesVigentes(contact.peerId) != null) && contact.panicoRecibido == null,
                    cuarentena = contact.peerId in enCuarentena,
                    curacion = curacionUi(contact.peerId, restablecidas[PREFIJO_RESTABLECIDA + contact.peerId]),
                ),
            )
            conversations[contact.peerId] = messages
        }
        // Los contactos de la identidad de 1.x (2.0, §6.2): se pintan, en
        // gris y de solo lectura, con su conversacion. Nada sale hacia ellos.
        for (contact in storage.listContactsCaducados()) {
            val messages = desdeCache(contact.peerId, versiones, global, "caducado") {
                storage.messagesFor(contact.peerId)
                    .conCitas()
                    .conReacciones(storage.reaccionesDe(contact.peerId))
            }
            contacts.add(
                ContactUi(
                    peerId = contact.peerId,
                    name = TextosMotor.nombreParaPintar(contact.displayName, contact.peerId),
                    address = contact.address,
                    verified = false,
                    fingerprint = "",
                    lastMessage = messages.lastOrNull()?.preview(),
                    pending = false,
                    tieneSesion = false,
                    ephemeralTtl = contact.ephemeralTtl,
                    viaInvitation = null,
                    usedTheirInvitation = false,
                    unread = 0,
                    fondo = fondoDe(contact.peerId),
                    foto = fotoEstable(contact.peerId, contact.foto),
                    caducado = true,
                ),
            )
            conversations[contact.peerId] = messages
        }
        // Grupos: misma mecanica que los contactos, con su conversacion bajo
        // el group_id. Los nombres de los remitentes se resuelven aqui, en
        // local — por el cable jamas viaja un nombre.
        // Dentro de un grupo (remitentes, menciones, miembros) el grupo ya se
        // sabe: el nombre corto. Las historias van con el grupo detras.
        val nombresPorPeer = contacts.associate { it.peerId to it.nombreCorto }
        val nombresConGrupo = contacts.associate { it.peerId to it.name }
        val grupos = mutableListOf<GrupoUi>()
        for (g in storage.listGroups()) {
            // Los nombres de remitentes y mencionados salen de los contactos
            // (no de la base del grupo), y «puede cerrar la encuesta» de si soy
            // admin: van en la clave.
            val mensajes = desdeCache(g.groupId, versiones, global, Triple(nombresPorPeer, g.soyAdmin, displayName)) {
                mensajesDeGrupo(g, nombresPorPeer)
            }
            val peticiones = storage.peticiones(g.groupId)
            val miembros = storage.groupMembers(g.groupId).map { miembro ->
                MiembroGrupoUi(
                    peerId = miembro.peerId,
                    nombre = when (miembro.peerId) {
                        peerId -> null // "tu": lo pone la interfaz, que sabe traducirlo
                        else -> nombresPorPeer[miembro.peerId] ?: TextosMotor.texto(TextosMotor.Clave.MIEMBRO, miembro.peerId.take(8))
                    },
                    estado = miembro.estado,
                    esAdmin = miembro.peerId == g.adminPeerId,
                    soloLectura = miembro.rol == Grupo.ROL_SOLO_LECTURA,
                    moderador = miembro.moderador,
                    // Propuesto por un moderador y todavia sin aceptar (1.21.0).
                    propuesto = miembro.estado == "invitado" && miembro.presentador != null,
                    peticionPendiente = peticiones[miembro.peerId],
                    tieneSesion = miembro.peerId == peerId || conSesion(miembro.peerId),
                )
            }
            grupos.add(
                GrupoUi(
                    groupId = g.groupId,
                    nombre = g.nombreLocal ?: g.nombre,
                    nombreOficial = g.nombre,
                    soyAdmin = g.soyAdmin,
                    estado = g.estado,
                    adminPeerId = g.adminPeerId,
                    adminNombre = if (g.soyAdmin) null else nombresPorPeer[g.adminPeerId] ?: TextosMotor.texto(TextosMotor.Clave.MIEMBRO, g.adminPeerId.take(8)),
                    enLista = g.soyAdmin || miembros.any { it.peerId == peerId && it.estado == "activo" },
                    miembros = miembros,
                    lastMessage = mensajes.lastOrNull()?.preview(),
                    unread = sinLeer[g.groupId] ?: 0,
                    ephemeralTtl = g.ephemeralTtl,
                    fondo = fondoDe(g.groupId),
                    foto = fotoEstable(g.groupId, g.foto),
                    pendientes = pendientesPorChat[g.groupId] ?: 0,
                    soloLectura = miembros.any { it.peerId == peerId && it.soloLectura },
                    bytesEnviados = g.bytesEnviados,
                    soyModerador = miembros.any { it.peerId == peerId && it.moderador },
                    permisos = g.permisosFlags,
                    mencionesSinLeer = mencionesSinLeer[g.groupId] ?: 0,
                    caducado = g.caducado,
                    conectados = miembros.count { it.estado == "activo" && it.peerId != peerId && it.tieneSesion },
                    huecos = storage.huecosDe(g.groupId),
                    grande = g.grande,
                    vozDistorsionada = storage.getSetting(AJUSTE_VOZ_DISTORSIONADA_GRUPO + g.groupId) == "1",
                    llamadasActivas = storage.getSetting(AJUSTE_LLAMADAS_GRUPO + g.groupId) == "1",
                ),
            )
            conversations[g.groupId] = mensajes
        }

        // La lista se ordena por actividad: el chat con el mensaje más reciente
        // sube arriba, como en cualquier mensajería. Un contacto sin mensajes
        // (recién añadido) usa 0, así que queda al fondo hasta que haya
        // conversación. Sin esto, el indicador de sin leer podía aparecer en un
        // chat enterrado a mitad de lista.
        val ordenados = contacts.sortedByDescending { c ->
            conversations[c.peerId]?.lastOrNull()?.createdAt ?: 0.0
        }
        val gruposOrdenados = grupos.sortedByDescending { g ->
            conversations[g.groupId]?.lastOrNull()?.createdAt ?: 0.0
        }
        // Mis notas (1.17.0): la conversacion bajo mi propio id, y su
        // «contacto» sintetico. El nombre lo pone la app en su idioma.
        // Las que tienen fecha llevan su entrada de la agenda: la pestaña
        // Agenda sale de aqui, sin otro estado que mantener.
        val notasMensajes = desdeCache(peerId, versiones, global, "notas") { mensajesDeNotas() }
        conversations[peerId] = notasMensajes
        val notas = ContactUi(
            peerId = peerId,
            name = "",
            address = null,
            verified = true,
            fingerprint = "",
            lastMessage = notasMensajes.lastOrNull()?.preview(),
            pending = false,
            tieneSesion = true,
            ephemeralTtl = null,
            viaInvitation = null,
            usedTheirInvitation = false,
            fondo = fondoDe(peerId),
            foto = fotoEstable(peerId, miFoto()),
            pendientes = pendientesPorChat[peerId] ?: 0,
            esPropio = true,
        )
        // Historias (2.9.0): las vivas ahora, por autor; las mias aparte con
        // lo que les ha llegado. Un autor oculto o bloqueado no sale (se
        // siguen recibiendo, que no hay forma de pedir que no las mande).
        val vivos = storage.reelsVivos(ahoraMs())
        val misHistorias = vivos.filter { it.outgoing }.map { clipUi(it, nombresConGrupo) }
        val historias = vivos.filter { !it.outgoing }.groupBy { it.peerId }.mapNotNull { (autor, clips) ->
            val c = contacts.firstOrNull { it.peerId == autor } ?: return@mapNotNull null
            if (c.reelsOcultos || c.bloqueado || c.caducado) return@mapNotNull null
            HistoriasAutorUi(
                peerId = autor,
                nombre = c.name,
                foto = c.foto,
                clips = clips.sortedWith(compareBy({ it.publicadoEn }, { it.indice })).map { clipUi(it, nombresConGrupo) },
                sinVer = clips.any { !it.visto },
            )
        }.sortedWith(compareByDescending<HistoriasAutorUi> { it.sinVer }.thenByDescending { h -> h.clips.maxOf { it.publicadoEn } })
        val foto = ChatState(ordenados, conversations, invitations(), gruposOrdenados, notas, historias, misHistorias, resumenRestauracion(nombresPorPeer))
        publicarFoto(turno) { foto }
        val ms = (ahoraNanos() - inicioNs) / 1_000_000
        if (ms >= 500) Log.i(TAG, "Refresco lento: $ms ms (${contactosVivos.size} contactos, ${grupos.size} grupos)")
    }

    /** Los mensajes de un 1:1 tal como los pinta la interfaz (refresco completo y [pintarYa]). */
    private fun mensajesDeContacto(peer: String): List<MessageUi> =
        storage.messagesFor(peer)
            .conCitas()
            .conReacciones(storage.reaccionesDe(peer))
            .conEntrantesAMedias(peer)

    /** Mis notas, con su entrada de la agenda las que tienen fecha. */
    private fun mensajesDeNotas(): List<MessageUi> {
        val entradas = runCatching { agenda.entradas() }.getOrDefault(emptyList()).associateBy { it.msgId }
        return storage.messagesFor(peerId)
            .conCitas()
            .conReacciones(storage.reaccionesDe(peerId))
            .map { m -> entradas[m.id]?.let { m.copy(agenda = it) } ?: m }
    }

    /** Los mensajes de un grupo, con remitentes y menciones resueltos en local. */
    private fun mensajesDeGrupo(g: SecureStorage.StoredGroup, nombresPorPeer: Map<String, String>): List<MessageUi> =
        storage.messagesFor(g.groupId)
            .conCitas()
            .conReacciones(storage.reaccionesDe(g.groupId))
            .conEncuestas(storage.encuestasDe(g.groupId), storage.votosDe(g.groupId), g.soyAdmin)
            .map { m0 ->
                // Una nota de voz propia es un abanico como un texto (§8):
                // cuenta sus copias igual. Solo para adjuntos, y solo aqui:
                // en un chat 1:1 no hay copias que contar.
                val m = if (m0.outgoing && m0.attachment != null && m0.entrega == null) {
                    val (confirmadas, total) = storage.groupCopyProgress(m0.id)
                    if (total > 0) m0.copy(entrega = confirmadas to total) else m0
                } else {
                    m0
                }
                val conNombre = if (m.remitente == null) {
                    m
                } else {
                    m.copy(remitenteNombre = nombresPorPeer[m.remitente] ?: TextosMotor.texto(TextosMotor.Clave.MIEMBRO, m.remitente.take(8)))
                }
                // Las menciones se resuelven aqui, en local, como el
                // remitente: por el cable solo viajo el peer_id.
                if (conNombre.menciones.isEmpty()) {
                    conNombre
                } else {
                    conNombre.copy(
                        menciones = conNombre.menciones.map { mn ->
                            when {
                                // «@todos» lo pinta la pantalla en su idioma.
                                mn.esTodos -> mn
                                mn.soyYo -> mn.copy(nombre = displayName)
                                else -> mn.copy(nombre = nombresPorPeer[mn.peerId] ?: TextosMotor.texto(TextosMotor.Clave.MIEMBRO, mn.peerId.take(8)))
                            }
                        },
                    )
                }
            }

    private fun clipUi(r: SecureStorage.ReelGuardado, nombres: Map<String, String>): ClipUi {
        val entrega = if (r.outgoing) {
            val copias = storage.copiasDeReel(r.id)
            if (copias.isEmpty()) null else copias.count { it.state == "acked" } to copias.size
        } else {
            null
        }
        return ClipUi(
            id = r.id,
            reelId = r.reelId,
            indice = r.indice,
            publicadoEn = r.publicadoEn,
            caducaEn = r.caducaEn,
            pie = r.pie.orEmpty(),
            visto = r.visto,
            propio = r.outgoing,
            autorPeerId = r.peerId,
            hora = formatearHora(r.publicadoEn / 1000.0),
            entrega = entrega,
            reacciones = if (r.outgoing) {
                storage.reaccionesAReel(r.id).map { ReaccionHistoriaUi(it.peerId, nombres[it.peerId] ?: it.peerId.take(8), it.emoji) }
            } else {
                emptyList()
            },
            respuestas = if (r.outgoing) storage.respuestasAReel(r.id) else 0,
        )
    }

    /** Una cita a un clip de historia (2.9.0): la fila no esta en la conversacion, se busca aparte. */
    private fun citaAHistoria(id: String): CitaUi? {
        val fila = storage.storedMessage(id) ?: return null
        return when (fila.msgType) {
            "reel" -> CitaUi(fila.id, fila.pie.orEmpty(), mia = fila.outgoing, historia = true)
            // El contacto cita SU copia: la que yo le mande. Es mia.
            "reel_copia" -> {
                val clip = storage.reelDeCopia(fila.id)?.let { storage.storedMessage(it) }
                CitaUi(fila.id, clip?.pie.orEmpty(), mia = true, historia = true)
            }
            else -> null
        }
    }

    /**
     * Marca leída la conversación de un contacto. Es puramente local: apaga el
     * indicador de "sin leer" de la lista y no envía nada al otro extremo (no
     * hay confirmaciones de lectura, a propósito). Se llama al abrir el chat.
     */
    fun markRead(peerId: String) {
        // Solo refresca si de verdad había algo sin leer: llamarlo en cada
        // recepción con el chat abierto no debe reconstruir el estado en balde.
        if (storage.markConversationRead(peerId)) refresh()
    }

    private fun invitations(): List<InvitationUi> = storage.listInvitations().map {
        InvitationUi(
            inviteId = it.inviteId,
            label = TextosMotor.etiquetaParaPintar(it.label),
            createdAt = it.createdAt,
            usedByPeerId = it.usedBy,
            usedByName = it.usedBy?.let { peer ->
                storage.listContacts().firstOrNull { c -> c.peerId == peer }?.displayName
                    ?.let { n -> TextosMotor.nombreParaPintar(n, peer) }
            },
            useCount = it.useCount,
            revoked = it.revoked,
        )
    }

    /**
     * Resuelve las citas **contra la conversacion local**, nunca contra lo que
     * venga por el cable: por el cable solo viaja el identificador. Si el
     * original ya no esta —se borro por efimero, o nunca llego— la cita se
     * queda sin texto y la pantalla lo dice.
     */
    /**
     * Dobla las reacciones sobre el mensaje al que apuntan, agrupadas por
     * emoji. La ultima de cada persona es la que vale: reaccionar otra vez
     * sustituye, y con texto vacio se quita. Una reaccion a un mensaje que ya
     * no esta —efimero borrado— se descarta sola, porque no encuentra destino.
     */
    private fun List<MessageUi>.conReacciones(
        reacciones: List<SecureStorage.ReaccionGuardada>,
    ): List<MessageUi> {
        if (reacciones.isEmpty()) return this
        // La identidad del autor. En 1:1 solo hay dos ("yo" y "el", porque el
        // entrante no trae remitente); en un grupo cada miembro es uno. Si se
        // agrupara por "mia o no", en un grupo TODOS los demas caerian en el
        // mismo cubo y la reaccion de uno **borraria** la del otro en vez de
        // sumarse. Por eso la clave es el autor de verdad.
        fun autorDe(r: SecureStorage.ReaccionGuardada) =
            if (r.mia) "yo" else (r.autor ?: "el")

        // Por mensaje y autor, la ultima gana: reaccionar otra vez sustituye
        // lo TUYO, nunca lo de otro.
        val ultima = mutableMapOf<Pair<String, String>, String>()
        for (r in reacciones) ultima[r.objetivo to autorDe(r)] = r.emoji
        if (ultima.isEmpty()) return this
        val porMensaje = mutableMapOf<String, MutableList<ReaccionUi>>()
        for ((clave, emoji) in ultima) {
            if (emoji.isEmpty()) continue
            val mia = clave.second == "yo"
            val lista = porMensaje.getOrPut(clave.first) { mutableListOf() }
            val i = lista.indexOfFirst { it.emoji == emoji }
            if (i >= 0) {
                lista[i] = lista[i].copy(cuantas = lista[i].cuantas + 1, mia = lista[i].mia || mia)
            } else {
                lista.add(ReaccionUi(emoji, 1, mia))
            }
        }
        if (porMensaje.isEmpty()) return this
        return map { m -> porMensaje[m.id]?.let { m.copy(reacciones = it) } ?: m }
    }

    private fun List<SecureStorage.StoredMessage>.conCitas(): List<MessageUi> {
        val porId = associateBy { it.id }
        return map { m ->
            val ui = m.toUi()
            val citado = m.replyTo?.let { porId[it] }
            when {
                m.replyTo == null -> ui
                citado == null -> ui.copy(replyTo = m.replyTo, cita = citaAHistoria(m.replyTo))
                else -> ui.copy(
                    replyTo = m.replyTo,
                    cita = CitaUi(
                        id = citado.id,
                        texto = if (citado.msgType == "attachment" || citado.msgType == "voz") {
                            citado.pie?.takeIf { it.isNotBlank() } ?: "[${citado.body}]"
                        } else {
                            citado.body
                        },
                        mia = citado.outgoing,
                    ),
                )
            }
        }
    }

    private fun SecureStorage.StoredMessage.toUi(): MessageUi {
        // "voz" es la nota Codec2 propia por la malla (2.20.1, fallo 109): su
        // copia local es un adjunto .c2 como cualquier otro.
        val attachment = if (msgType == "attachment" || msgType == "voz") {
            val file = Fichero(attachmentsDir, id)
            // Progreso solo para lo propio y en curso: un adjunto entrante ya
            // llega reensamblado, y uno propio ya confirmado no necesita barra.
            val transferencia = storage.transferencia(id)
            val progreso = if (outgoing) {
                val (total, acked) = storage.fragmentProgress(id, transferencia?.totalFrag ?: 0)
                if (total > 0 && acked < total) acked to total else null
            } else {
                null
            }
            AttachmentUi(
                id = id,
                name = body,
                // Un archivo grande enviado sin copia local no tiene fichero
                // propio: su tamaño lo dice la transferencia.
                sizeBytes = if (file.exists()) {
                    ContentVault.plaintextSize(file, cabeceraBytes, colaBytes)
                } else {
                    transferencia?.totalBytes ?: 0L
                },
                progreso = progreso,
                salidas = if (progreso != null) storage.fragmentSent(id) else 0,
                pie = pie ?: "",
                unaVez = unaVez != 0,
                vista = unaVez == 2,
                rendida = transferencia?.estado == "rendida",
            )
        } else {
            null
        }
        // "Entregado a n de m" de un mensaje de grupo propio: el dato ya vive
        // en la base (cada copia es una fila con su estado), aqui se cuenta.
        // Una encuesta propia es un abanico igual (lote B): cuenta lo mismo.
        val entrega = if (msgType in setOf("group_text", "encuesta") && outgoing) {
            val (confirmadas, total) = storage.groupCopyProgress(id)
            if (total > 0) confirmadas to total else null
        } else {
            null
        }
        return MessageUi(
            id = id,
            outgoing = outgoing,
            // Las marcas que escribe el propio aparato, en el idioma de la app (§4.125).
            // Un pago guarda su carga en hex: no se pinta como texto.
            body = if (msgType == TIPO_PAGO || msgType == TIPO_LLAMADA || msgType == TIPO_SALA) "" else TextosMotor.cuerpoParaPintar(body),
            attachment = attachment,
            // Lo que recogió el Buzón del contacto se dice (docs/diseno-buzon.md §5).
            state = MessageState.of(state).let { s ->
                when {
                    s != MessageState.SENT_UNCONFIRMED || !outgoing -> s
                    storage.estaEnBuzon(id) -> MessageState.EN_BUZON
                    storage.estaPorRadio(id) -> MessageState.POR_RADIO
                    else -> s
                }
            },
            attemptCount = attemptCount,
            createdAt = createdAt,
            time = formatearHora(createdAt),
            remitente = remitente,
            entrega = entrega,
            fijado = fijado,
            pendiente = pendiente,
            recordatorio = recordatorio,
            programadoPara = programado,
            editado = editado,
            borradoRemoto = borradoRemoto,
            borradoPorOtro = borradoPorOtro,
            menciones = TextPayload.mencionesDeTexto(menciones).map { mn ->
                MencionUi(
                    mn.peerId, "", mn.inicio, mn.inicio + mn.longitud,
                    soyYo = mn.peerId == this@ChatEngine.peerId,
                    esTodos = mn.peerId == Grupo.MENCION_TODOS,
                )
            },
            meMenciona = meMenciona,
            hueco = hueco,
            esPanico = panico,
            pago = if (msgType == TIPO_PAGO) PagoPayload.deHex(body)?.let { PagoPayload.decode(it) as? PagoPayload.Enviado } else null,
            llamada = if (msgType == TIPO_LLAMADA) LlamadaUi.de(body) else null,
            sala = if (msgType == TIPO_SALA) SalaUi.de(body) else null,
        )
    }

    /**
     * Los adjuntos entrantes a medio llegar (1.18.0), como burbujas sin
     * fichero con su avance; el nombre en cuanto esta el primer fragmento.
     */
    private fun List<MessageUi>.conEntrantesAMedias(peerId: String): List<MessageUi> {
        val parciales = storage.transferenciasActivas("incoming", peerId)
        if (parciales.isEmpty()) return this
        val extra = parciales.map { t ->
            // El nombre esta en el primer fragmento, que ya vive en el
            // fichero: se lee ese registro suelto, no el archivo entero.
            val nombre = ContentVault.leerFragmentoV3(contentKey, Fichero(attachmentsDir, t.id), 0)
                ?.let { AttachmentPayload.leerCabecera(it)?.name }.orEmpty()
            var recibidos = 0
            t.recibidos?.forEach { recibidos += (it.toInt() and 0xFF).countOneBits() }
            MessageUi(
                id = t.id,
                outgoing = false,
                body = nombre,
                attachment = AttachmentUi(
                    id = t.id,
                    name = nombre,
                    sizeBytes = t.totalFrag.toLong() * t.trozo,
                    progreso = recibidos to t.totalFrag,
                    enCurso = true,
                ),
                state = MessageState.ACKED,
                attemptCount = 0,
                createdAt = t.createdAt,
                time = formatearHora(t.createdAt),
            )
        }
        return (this + extra).sortedBy { it.createdAt }
    }

    /** Dobla las encuestas del grupo sobre su fila: opciones, recuento y mi voto. */
    private fun List<MessageUi>.conEncuestas(
        encuestas: Map<String, SecureStorage.EncuestaGuardada>,
        votos: List<SecureStorage.VotoGuardado>,
        soyAdmin: Boolean = false,
    ): List<MessageUi> {
        if (encuestas.isEmpty()) return this
        val votosPorEncuesta = votos.groupBy { it.encuestaId }
        return map { m ->
            val e = encuestas[m.id] ?: return@map m
            val suyos = votosPorEncuesta[m.id].orEmpty()
            val mios = suyos.firstOrNull { it.peerId == peerId }?.indices.orEmpty().toSet()
            val opciones = e.opciones.mapIndexed { i, texto ->
                OpcionEncuestaUi(texto, suyos.count { i in it.indices }, i in mios)
            }
            m.copy(
                encuesta = EncuestaUi(
                    m.id, m.body, opciones, e.multiple, suyos.count { it.indices.isNotEmpty() },
                    cerrada = e.cerrada,
                    // La cierra quien la creo (autor null = la cree yo) o el admin.
                    puedoCerrar = !e.cerrada &&
                        (e.autor == null || soyAdmin),
                ),
            )
        }
    }
}

/**
 * Los formateadores se crean una vez y se reutilizan. Construir un
 * `SimpleDateFormat` cuesta —hay que analizar el patron y cargar los datos de
 * la localizacion— y esto se llama una vez por mensaje en cada refresco.
 *
 * `SimpleDateFormat` no es seguro entre hilos, asi que van sincronizados; el
 * refresco corre en un hilo cada vez, pero eso no esta garantizado por nada.
 */
/** Hora del mensaje, con la fecha delante solo si no es de hoy (de plataforma: calendario e idioma del aparato). */
private fun formatearHora(createdAt: Double): String = formatearHoraDeMensaje(createdAt)

private fun ByteArray.hex(): String = aHex()

private fun String.unhex(): ByteArray =
    ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }

/** Huella del sobre tal cual llego, para reconocer retransmisiones. */
private fun sha256Hex(data: ByteArray): String = sha256(data).hex()

/** Claves de `settings` de la foto de perfil (docs/diseno-foto-perfil.md §4). */
private const val AJUSTE_MI_FOTO = "perfil.mi_foto"
private const val AJUSTE_MI_NOMBRE = "perfil.mi_nombre"
private const val AJUSTE_MI_ESTADO = "perfil.mi_estado"
private const val AJUSTE_MI_PORTADA = "perfil.mi_portada"
private const val AJUSTE_MI_FOTO_VERSION = "perfil.mi_foto_version"

/** Cada cambio de mi perfil estrena versión de tres en tres: los dos contadores de en medio son de sus formas más completas (O297). */
private const val PASO_VERSION_PERFIL = 3L

/** «1» cuando ya se hizo, una vez, la cura de los perfiles que O297 dejó atascados. */
private const val AJUSTE_CURA_O297 = "perfil.cura_o297"
private const val AJUSTE_PERFIL_SOLO_VERIFICADOS = "perfil.solo_verificados"

/** Historias (2.9.0): solo a verificados, solo con Wi-Fi, y si la fila del carrusel se enseña. */
private const val AJUSTE_REELS_SOLO_VERIFICADOS = "reels.solo_verificados"
private const val AJUSTE_REELS_SOLO_WIFI = "reels.solo_wifi"
private const val AJUSTE_REELS_FILA = "reels.fila"
