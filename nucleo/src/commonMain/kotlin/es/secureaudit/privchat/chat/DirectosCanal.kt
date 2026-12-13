package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.conjuntoConcurrente
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.usableSpace
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.protocol.Canal
import es.secureaudit.p2pmsg.protocol.DirectoCanal
import es.secureaudit.p2pmsg.storage.SecureDelete
import es.secureaudit.p2pmsg.transport.TransporteCanales
import es.secureaudit.privchat.llamada.DescodificadorVoz
import es.secureaudit.privchat.llamada.EncuadreVideo
import es.secureaudit.privchat.llamada.MediosLlamada
import es.secureaudit.privchat.llamada.MediosVideoSala
import es.secureaudit.privchat.llamada.MezclaSala
import es.secureaudit.privchat.llamada.TurnoDeVoz
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

private const val TAG = "DirectosCanal"

/** Lo que contesta «Emitir en directo». Lo lento (publicar el onion, el registro) va después, en otro hilo. */
enum class EmpezarDirectoCanal {
    HECHO,

    /** Tor no está en línea, o no hay con qué publicar un servicio. */
    SIN_TOR,

    /** Este aparato no tiene micrófono que abrir (o falta el permiso). */
    SIN_MICRO,

    /** Hay una llamada, una sala u otro directo en curso en este aparato. */
    OCUPADO,

    /** Ese canal no es mío, o su material no se puede abrir. */
    SIN_CANAL,

    /** Se pidió con vídeo y este aparato no tiene con qué (sin cámara, sin H.264 o sin permiso). */
    SIN_CAMARA,
}

/** Lo que contesta «Entrar» o «Ver desde el principio». */
enum class VerDirectoCanal {
    HECHO,
    SIN_TOR,
    OCUPADO,

    /** Aún no tengo las claves de ese canal, o mi clave ya no abre lo nuevo: sin ellas no se puede verificar nada. */
    SIN_CLAVES,

    /** Este aparato no puede reproducirlo (sin altavoz o sin Opus). */
    NO_DISPONIBLE,
}

/**
 * Un directo de un canal mío que este aparato guarda en disco. [hastaMs]: hasta cuándo se ofrece (null si aún se emite
 * o si su registro ya no lo ofrece). [bytes] y [segmentos]: lo que hay en disco ahora. [emitiendose]: es el que se está
 * emitiendo en este momento (no se puede borrar).
 */
data class DirectoGuardado(
    val canalId: String,
    val idHex: String,
    val empezoMs: Long,
    val hastaMs: Long?,
    val bytes: Long,
    val segmentos: Int,
    val conVideo: Boolean,
    val emitiendose: Boolean,
)

enum class FaseVerDirecto {
    /** Pidiendo y llenando el búfer: todavía no suena. */
    CARGANDO,
    SONANDO,

    /** El aforo está completo; se vuelve a intentar solo. */
    LLENO,
}

/** Los subtítulos del directo que miro (docs/diseno-traduccion-chats.md §10, F4). Los pide la persona; nunca se ponen solos. */
enum class SubtitulosVer {
    APAGADOS,
    ACTIVOS,

    /** Falta el paquete de voz: se baja en Ajustes → Idioma y traducción. */
    FALTA_PAQUETE,

    /** Este aparato no tiene con qué transcribir. */
    NO_DISPONIBLE,

    /** Este aparato no llega a tiempo: se han apagado solos. */
    ATRASADO,
}

/** Por qué se acabó, para decirlo con sus palabras (ningún error genérico). */
enum class FinDirectoCanal {
    /** Lo he terminado yo (quien emite) o he salido yo (quien mira): no hay nada que contar. */
    PROPIO,

    /** Quien emite lo ha terminado. */
    TERMINADO,

    /** El onion del directo ha dejado de contestar. */
    CORTADO,

    /** No se pudo publicar el servicio del directo. */
    SIN_TOR,

    /** El micrófono no arrancó. */
    SIN_MICRO,

    /** Se pidió con vídeo y la cámara no arrancó: no se llegó a anunciar nada. */
    SIN_CAMARA,

    /** Emitiendo, se llegó al tope de duración. */
    TOPE,

    /** Lo guardado ya no se sirve. */
    YA_NO_ESTA,

    /** Se quiso oír lo guardado y el canal no contesta (quien lo publica no está en línea ahora). */
    SIN_RESPUESTA,
}

sealed class EstadoDirectoCanal {
    /** [fin]: cómo acabó el último, hasta que la pantalla lo recoge con [DirectosCanal.olvidarFin]. */
    data class Libre(val fin: FinDirectoCanal? = null, val canalId: String? = null) : EstadoDirectoCanal()

    /**
     * Emito yo. [preparando]: el onion del directo aún se está publicando.
     * [mirando] y [maxMirando] son cuántos miran ahora y el máximo: nunca
     * quiénes. [reacciones]: cuántas van de cada una de las cuatro (❤ 👍 😮
     * 👏), sumadas; tampoco de quién.
     */
    data class Emitiendo(
        val canalId: String,
        val idHex: String,
        val desdeMs: Long,
        val preparando: Boolean,
        val mirando: Int,
        val maxMirando: Int,
        val segmentos: Int,
        val seGuarda: Boolean,
        val silenciado: Boolean,
        val aforo: Int,
        val reacciones: List<Int> = DirectoCanal.SIN_REACCIONES,
        /** Fase 7: el directo lleva vídeo; [camara]: la cámara está encendida ahora (se puede apagar sin terminar). */
        val conVideo: Boolean = false,
        val camara: Boolean = false,
        /** Se marcó «guardar» y ya no se guarda más: al disco le queda menos de la reserva, o falló una escritura. El directo sigue. */
        val guardadoLleno: Boolean = false,
        /** Con «guardar»: lo que ocupa ya en este aparato lo guardado de este directo, en bytes. No tiene tope. */
        val guardadoBytes: Long = 0,
    ) : EstadoDirectoCanal()

    /**
     * Miro yo. [guardado]: no es en vivo, es lo guardado desde el principio; [total] = cuántos segmentos tiene (-1 si aún no se sabe).
     * [reacciones]: las cuatro cuentas que dice quien emite (en lo guardado no hay). [pendiente]: la reacción que he
     * pulsado y aún no ha salido o no se ha contado (0 = ninguna); sale con la petición siguiente.
     */
    data class Viendo(
        val canalId: String,
        val idHex: String,
        val fase: FaseVerDirecto,
        val guardado: Boolean,
        val segmento: Int,
        val total: Int,
        val rechazados: Int,
        val reacciones: List<Int> = DirectoCanal.SIN_REACCIONES,
        val pendiente: Int = DirectoCanal.SIN_REACCION,
        /** Fase 7: el directo lleva vídeo. [videoNoDisponible]: este aparato no lo puede pintar (sigue con la voz). */
        val conVideo: Boolean = false,
        val videoNoDisponible: Boolean = false,
        /** Quien emite tiene la cámara apagada en lo que suena ahora. */
        val camaraApagada: Boolean = false,
        /**
         * He pulsado «Entrar» y el onion del directo **aún no ha contestado nada**: no se sabe todavía si sigue en
         * marcha. La pantalla no enseña la banda de «mirando» hasta que conteste; si lo primero que dice es que ha
         * terminado, se pasa a [Libre] con [FinDirectoCanal.TERMINADO] sin haberla enseñado.
         */
        val entrando: Boolean = false,
        /** F4 de la traducción: los subtítulos, y la línea que toca con lo que suena ahora («» = ninguna). */
        val subtitulos: SubtitulosVer = SubtitulosVer.APAGADOS,
        val subtitulo: String = "",
    ) : EstadoDirectoCanal()
}

/**
 * El directo de canal por segmentos (docs/diseno-llamadas-grupo-y-directos.md
 * §9; fase 5): quien emite corta su voz en segmentos de seis segundos, los
 * firma con las dos claves del canal y los sirve desde **un onion aparte**;
 * quien mira los va pidiendo, los verifica y los reproduce con un búfer de dos
 * segmentos. Vive al lado de [Canales] y no toca nada de lo que un canal ya
 * hacía: el registro `DIRECTO` es una publicación más.
 *
 * Lo guardado (si el emisor lo marca) se sirve 24 horas desde ese mismo onion
 * y vive en [dir], una carpeta aparte de la de los canales: son los mismos
 * bytes cifrados que se sirven, no llevan la capa del PIN, no entran en la
 * copia de seguridad ni en la mudanza, y se borran con todo lo demás.
 *
 * **Vídeo (§9.9; fase 7).** Un directo puede llevar la cámara de quien emite.
 * Entonces el segmento son diez segundos: sus 500 tramas de voz y los
 * fotogramas H.264 de ese rato, el primero clave (se pide uno al codificador en
 * cada corte), cada uno con el momento en que toca **medido en tramas de voz**.
 * La voz es el reloj en los dos lados: quien emite fecha cada fotograma con la
 * trama que sonaba cuando salió del codificador, y quien mira lo pinta cuando
 * esa trama sale por su altavoz. Si el búfer se vacía se paran las dos cosas, y
 * vuelven juntas. Cámara, codificador y descodificador son los de las salas
 * ([MediosVideoSala]): aquí no hay códec nuevo. Quien no puede pintar vídeo
 * (el paquete snap, o un aparato sin descodificador) sigue con la voz.
 *
 * **Reacciones (§9.6; fase 6).** Quien mira puede mandar una de cuatro, dentro
 * de la petición con la que pide el segmento siguiente (nunca una petición
 * aparte: lo que se ve desde fuera no cambia al reaccionar). Quien emite las
 * **suma** en cuatro contadores y los devuelve en cada respuesta. De quién es
 * cada una no se apunta en ningún sitio: ni en la base, ni en disco, ni en el
 * registro, ni en memoria (por pase solo se guarda, como en la fase 5, la hora
 * de su última petición, reaccione o no). Los contadores viven mientras se
 * emite y mueren al terminar: no se guardan con lo guardado.
 */
class DirectosCanal(
    private val canales: Canales,
    private val dir: Fichero,
    private val tor: TransporteCanales?,
    private val medios: () -> MediosLlamada?,
    private val turno: TurnoDeVoz = TurnoDeVoz(),
    private val reloj: () -> Long = { ahoraMs() },
    private val plazos: Plazos = Plazos(),
    /** Cámara y pantalla, las de las salas; null = este aparato no tiene vídeo (emite y mira solo con voz). */
    private val mediosVideo: () -> MediosVideoSala? = { null },
    /** El espacio libre del disco donde vive [dir], en bytes. Las pruebas ponen el suyo. */
    private val espacioLibre: () -> Long = { dir.mkdirs(); dir.usableSpace },
    /** Con qué transcribir y traducir los subtítulos de lo que miro; null = este aparato no puede. */
    private val motorSubtitulos: () -> MotorSubtitulos? = { null },
) {
    /** Cada plazo, con su valor de producción por defecto; las pruebas los acortan. */
    class Plazos(
        /** Cuánto retiene quien emite una petición del segmento que está a punto de salir, antes de decir «aún no». */
        val retenerMs: Long = RETENER_MS,
        /** Lo que se sigue contestando «ha terminado» tras acabar un directo que no se guarda, para quien aún tiene búfer. */
        val graciaFinMs: Long = GRACIA_FIN_MS,
        /** Quien mira reparte sus peticiones dentro de esta ventana, para no llegar todos a la vez. */
        val faseMaxMs: Long = FASE_MAX_MS,
        /** Con el aforo lleno, cada cuánto se vuelve a intentar. */
        val reintentoLlenoMs: Long = REINTENTO_LLENO_MS,
        /** Peticiones seguidas sin respuesta antes de dar el directo por cortado. */
        val fallosSeguidos: Int = FALLOS_SEGUIDOS,
        /** Lo mismo para quien acaba de pulsar «Entrar» y todavía no ha recibido nada: insiste más, en «Cargando…» (O282). */
        val fallosSinContestar: Int = FALLOS_SIN_CONTESTAR,
        val guardadoMs: Long = DirectoCanal.GUARDADO_MS,
        val aforoVoz: Int = AFORO_VOZ,
        val maxSegmentos: Int = MAX_SEGMENTOS,
        /** Segmentos en el búfer antes de empezar a sonar, en vivo. */
        val buferSegmentos: Int = BUFER_SEGMENTOS,
        /** Lo que dura un segmento, para calcular cuándo sale el siguiente y quién sigue mirando. Las pruebas, con un micro acelerado, lo acortan. */
        val periodoMs: Long = DirectoCanal.SEGUNDOS_VOZ * 1000L,
        // ---- con vídeo (fase 7)
        val aforoVideo: Int = AFORO_VIDEO,
        val periodoVideoMs: Long = DirectoCanal.SEGUNDOS_VIDEO * 1000L,
        val maxSegmentosVideo: Int = MAX_SEGMENTOS_VIDEO,
        /** Un segmento (10 s) en el búfer antes de empezar, con vídeo (§9.3, 6). */
        val buferSegmentosVideo: Int = BUFER_SEGMENTOS_VIDEO,
        /** El margen con el que empieza a sonar un directo con vídeo en vivo, en milésimas de segmento (1500 = segmento y medio). */
        val margenVideoMilesimas: Int = MARGEN_VIDEO_MILESIMAS,
        /** Tramas de voz que un segmento cerrado espera al fotograma clave del siguiente antes de salir sin él. */
        val esperaClaveTramas: Int = ESPERA_CLAVE_TRAMAS,
        /** Con menos espacio libre que esto en el disco, deja de guardarse (y lo dice). Lo guardado no tiene otro tope. */
        val reservaDiscoBytes: Long = RESERVA_DISCO_BYTES,
        /** El tope de lo servido, en milésimas de lo que cuesta el aforo lleno (1500 = vez y media). 0 o menos = sin tope. */
        val topeServidoPorMil: Int = TOPE_SERVIDO_POR_MIL,
    )

    companion object {
        /** Espectadores a la vez con solo voz (§9.5; medido en §3.7 con 16, 32 y 64). */
/** Cuántas peticiones seguidas sin respuesta se aguantan oyendo lo guardado antes de decir que el canal no contesta. */
        const val FALLOS_GUARDADO = 3

        const val AFORO_VOZ = 64

        /** Cómo empieza el nombre de una carpeta de lo guardado que se ha apartado para sobrescribirla y borrarla (O290, P1). */
        const val PREFIJO_BORRAR = "borrar-"

        /** O286: cuántos segmentos seguidos bajando justos hacen pedir otro circuito, y cuántos se piden como mucho mirando un directo. */
        const val LENTOS_PARA_OTRO_CIRCUITO = 2
        const val MAX_CIRCUITOS_PEDIDOS = 3

        /** Lo guardado con llave (O290, P2): cómo empieza cada fichero, lo que se ata a cada uno y lo que mide la llave. */
        internal val MARCA_GUARDADO = "PCDG".encodeToByteArray()
        private val AAD_GUARDADO = "privchat-directo-guardado-v1".encodeToByteArray()
        const val LLAVE_GUARDADO_BYTES = 32

        /** Lo que añade la capa a cada fichero: la marca, el nonce (12) y la etiqueta (16). */
        const val CAPA_GUARDADO_BYTES = 4 + 12 + 16

        const val RETENER_MS = 1_500L
        const val GRACIA_FIN_MS = 90_000L
        const val FASE_MAX_MS = 2_500L
        const val REINTENTO_LLENO_MS = 20_000L
        const val FALLOS_SEGUIDOS = 8

        /**
         * Los intentos de quien pulsa «Entrar» y no ha recibido nada todavía (O282). Con los 8 de siempre se rendía a
         * los ~55 s (los intentos fallan en 2–3 s y entre uno y otro se espera 1, 2… 8 s), y en la ronda de 32 a uno
         * de los 32 le pasó sin haber sonado nunca; al volver a pulsar «Entrar», entró. Con 16 son unos dos minutos y
         * cuarto de «Cargando…» (36 s + 7 × 8 s de esperas, más los intentos), que la persona puede cortar cuando
         * quiera. **La cifra no sale de una medida**: es el doble, a falta de saber cuánto le habría hecho falta.
         */
        const val FALLOS_SIN_CONTESTAR = 16

        /** Cuatro horas de emisión, y se termina solo: lo mismo que tarda en caducar la tarjeta de una llamada. */
        const val MAX_SEGMENTOS = 4 * 60 * 60 / DirectoCanal.SEGUNDOS_VOZ

        /** Dos segmentos (12 s) en vivo: es lo que tapa los ratos en que Tor se atasca (§9.3, 6). */
        const val BUFER_SEGMENTOS = 2

        /** Los segmentos que quien emite tiene a mano en memoria: lo que un espectador puede ir por detrás sin tocar el disco. */
        private const val EN_MEMORIA = 24

        /** Con vídeo, doce (dos minutos, 3 MB): cada uno pesa dieciséis veces más. */
        private const val EN_MEMORIA_VIDEO = 12

        /**
         * Espectadores a la vez con vídeo (§9.5): los mismos que con voz, por
         * orden del usuario (28-11). Cada uno le cuesta a quien emite 26 KB/s
         * de subida: con el aforo lleno, 1,7 MB/s (6 GB por hora), y el diálogo
         * de «Emitir en directo» lo dice antes de empezar. Medido por Tor hasta
         * donde dice el §9.9; el número no está probado entero.
         */
        const val AFORO_VIDEO = 64

        /**
         * Lo que sube la conexión de quien emite con vídeo y el aforo lleno, en
         * GB por hora (redondeado; 6 con 64): un segmento de 256 KB cada diez
         * segundos a cada uno. Para decirlo en el diálogo antes de empezar,
         * sacado del aforo y no escrito a mano.
         */
        val GB_HORA_VIDEO_LLENO: Int =
            ((AFORO_VIDEO.toLong() * DirectoCanal.CUANTO_VIDEO * 3600 / DirectoCanal.SEGUNDOS_VIDEO + 500_000_000) / 1_000_000_000).toInt()

        /** Las mismas cuatro horas, en segmentos de diez segundos. */
        const val MAX_SEGMENTOS_VIDEO = 4 * 60 * 60 / DirectoCanal.SEGUNDOS_VIDEO

        const val BUFER_SEGMENTOS_VIDEO = 1

        /**
         * Con vídeo y en vivo, el primer segmento empieza a sonar **medio
         * segmento después de que al siguiente le toque salir** (segmento y
         * medio de margen: orden del usuario, 28-11; §9.11). Quien mira lo ve
         * con unos 25 s de retraso en vez de 20, y a cambio aguanta que un
         * segmento se retrase cinco segundos más sin quedarse sin sonido.
         * Solo cambia cuándo empieza a sonar: las peticiones salen cuando
         * salían, el cable es el mismo y quien emite no hace nada distinto.
         * El de voz (dos segmentos de seis segundos) no cambia.
         */
        const val MARGEN_VIDEO_MILESIMAS = 1500

        /** Medio segundo: el codificador saca el clave que se le pide en uno o dos fotogramas; si no llega, no se le espera más. */
        const val ESPERA_CLAVE_TRAMAS = 25

        /**
         * Lo guardado **no tiene tope**: se guarda en el aparato de quien emite
         * y cuánto gasta es cosa suya (orden del usuario, 28-11). Un directo de
         * vídeo de las cuatro horas ocupa 369 MB (92 MB por hora); de voz, 37.
         * Lo único que lo para es el disco: con menos de esto libre deja de
         * guardarse y lo dice, para que un disco lleno no se lleve por delante
         * la base de la app (regla del fallo 124). El directo sigue en vivo y
         * lo guardado hasta ahí se sirve igual.
         */
        const val RESERVA_DISCO_BYTES = 500L * 1024 * 1024

        /**
         * El tope de lo servido (O273): vez y media lo que cuesta el aforo
         * lleno. Ver [pagar].
         */
        const val TOPE_SERVIDO_POR_MIL = 1500

        /** Lo menos que se manda esperar a quien se topa con el tope. */
        const val DESPACIO_MIN_MS = 250L

        /** El nombre de la única pantalla de vídeo de un directo, para [MediosVideoSala.pintar]. */
        const val ID_PANTALLA = "directo"

        /**
         * El muro de un canal sin lo que sobra de sus directos: de cada
         * directo queda **su último registro** (el de «ha terminado» tapa al
         * de «empieza»), y la línea de texto que el emisor pone para los
         * lectores antiguos no se pinta aquí, que sí sabemos lo que es.
         */
        fun limpiarMuro(posts: List<PostUi>): List<PostUi> {
            val registros = posts.mapNotNull { p ->
                if (p.tipoMedia == Canal.CUERPO_DIRECTO) p.media?.let { DirectoCanal.decodeRegistro(it) }?.let { p.seq to it } else null
            }
            if (registros.isEmpty()) return posts
            val avisos = registros.map { it.second.seqAviso }.filter { it >= 0 }.toSet()
            val ultimoDe = HashMap<String, Int>()
            for ((seq, r) in registros) ultimoDe[r.idHex] = maxOf(ultimoDe[r.idHex] ?: -1, seq)
            val tapados = registros.filter { (seq, r) -> ultimoDe[r.idHex] != seq }.map { it.first }.toSet()
            return posts.filterNot { p -> p.seq in tapados || (p.seq in avisos && p.tipoMedia == null) }
        }

        /** El registro de directo de una publicación del muro, o null si no lo es. */
        fun registroDe(post: PostUi): DirectoCanal.Registro? =
            if (post.tipoMedia == Canal.CUERPO_DIRECTO) post.media?.let { DirectoCanal.decodeRegistro(it) } else null

        /** Si ese directo se puede ver ahora en vivo: no ha dicho que termina y no hace más de cuatro horas que empezó. */
        fun enVivo(r: DirectoCanal.Registro, ahoraMs: Long): Boolean = !r.terminado && ahoraMs - r.empezoMs < DirectoCanal.CADUCA_MS

        /** Hasta cuándo se puede ver lo guardado (ms), o null si no se guardó o no ha terminado. [fechaSegundos]: la de su registro de fin. */
        fun guardadoHasta(r: DirectoCanal.Registro, fechaSegundos: Double): Long? =
            if (r.terminado && r.seGuarda && r.nSegmentos > 0) (fechaSegundos * 1000).toLong() + DirectoCanal.GUARDADO_MS else null

        /**
         * Lo mismo que [enVivo], contando con lo que este aparato ya sabe por [DirectosCanal.terminados]: un directo
         * cuyo onion ha dicho que terminó no está en vivo, aunque su registro de fin aún no haya llegado con el sondeo.
         */
        fun enVivo(r: DirectoCanal.Registro, ahoraMs: Long, terminados: Map<String, Int>): Boolean =
            enVivo(r, ahoraMs) && r.idHex !in terminados

        /**
         * Lo mismo que [guardadoHasta] cuando el registro del muro todavía es el de inicio pero su onion ya dijo que
         * terminó y con cuántos segmentos ([terminados]). El de inicio dice si se guarda; cuándo terminó se calcula
         * (empezó + segmentos × lo que dura cada uno), con un error de un segmento como mucho (el último puede ser
         * más corto). Cuando el sondeo traiga el registro de fin, manda ese.
         */
        fun guardadoHasta(r: DirectoCanal.Registro, fechaSegundos: Double, terminados: Map<String, Int>): Long? {
            if (r.terminado) return guardadoHasta(r, fechaSegundos)
            val total = terminados[r.idHex] ?: return null
            if (!r.seGuarda || total <= 0) return null
            return r.empezoMs + total.toLong() * r.segundosPorSegmento * 1000L + DirectoCanal.GUARDADO_MS
        }

        /**
         * El directo que el muro de un canal da por **en vivo ahora**, o null: su registro de directo más reciente, si
         * no ha terminado (ni por su registro de fin ni por [terminados]). Se mira aunque después se haya publicado
         * otra cosa en el canal: mientras se emite, la fila de la lista lo dice.
         */
        fun enVivoEnMuro(posts: List<PostUi>, ahoraMs: Long, terminados: Map<String, Int>): DirectoCanal.Registro? {
            for (i in posts.indices.reversed()) {
                val r = registroDe(posts[i]) ?: continue
                return r.takeIf { enVivo(it, ahoraMs, terminados) }
            }
            return null
        }

        /** Cuántos directos terminados se recuerdan en memoria como mucho ([terminados]). */
        private const val MAX_TERMINADOS = 64
    }

    private val _terminados = MutableStateFlow<Map<String, Int>>(emptyMap())

    /**
     * Los directos ajenos que este aparato **sabe terminados porque se lo dijo su onion** al pedirle un segmento (id en
     * hex → cuántos segmentos tuvo), mientras su registro de fin no llega con el sondeo del canal. Solo en memoria:
     * no se apunta en ningún sitio, no sobrevive a cerrar la app y no cuesta ninguna petición (sale de la que ya se
     * hacía). Con esto la tarjeta deja de ofrecer «Entrar» y la lista deja de decir «En directo» en ese momento.
     */
    val terminados: StateFlow<Map<String, Int>> = _terminados.asStateFlow()

    private fun anotarTerminado(idHex: String, total: Int) {
        val antes = _terminados.value
        if (antes[idHex] == total) return
        val nuevo = LinkedHashMap(antes)
        nuevo.remove(idHex)
        nuevo[idHex] = total.coerceAtLeast(0)
        while (nuevo.size > MAX_TERMINADOS) nuevo.remove(nuevo.keys.first())
        _terminados.value = nuevo
    }

    private val cerrojo = Cerrojo()
    private val _estado = MutableStateFlow<EstadoDirectoCanal>(EstadoDirectoCanal.Libre())
    val estado: StateFlow<EstadoDirectoCanal> = _estado.asStateFlow()

    /** Para lo que no es la pantalla (en Android, el servicio en primer plano con micrófono mientras se emite). Fuera del cerrojo. */
    @kotlin.concurrent.Volatile
    var alCambiarSistema: ((EstadoDirectoCanal) -> Unit)? = null

    private var actual: EstadoDirectoCanal
        get() = _estado.value
        set(v) {
            _estado.value = v
            runCatching { alCambiarSistema?.invoke(v) }.onFailure { Log.w(TAG, "Aviso del sistema del directo caído", it) }
        }

    /** La pantalla ya ha dicho cómo acabó. */
    fun olvidarFin() {
        val e = _estado.value
        if (e is EstadoDirectoCanal.Libre && e.fin != null) actual = EstadoDirectoCanal.Libre()
    }

    // ---------------- Quien emite ----------------

    /** Un directo que este aparato sirve: el que emite ahora, o uno terminado que aún se guarda (o está en su minuto de gracia). */
    private class Servido(
        val canalId: String,
        val id: ByteArray,
        val onion: String,
        val seGuarda: Boolean,
        val empezoMs: Long,
        val conVideo: Boolean = false,
    ) {
        val idHex = id.aHex()

        /** Con «guardar»: cuántos segmentos seguidos desde el 0 están en disco, lo que ocupan, y si ya no se guarda más (queda poco disco, o un fallo al escribir). */
        var guardados = 0
        var bytesGuardados = 0L
        var dejoDeGuardar = false

        /**
         * La llave con la que se cifra en disco lo guardado de este directo (O290, P2). La copia buena está en la
         * base cifrada; null = no se guarda, o se guardó con el formato de antes (sin llave).
         */
        var llave: ByteArray? = null

        /** Emitiendo. Al terminar pasa a false y [total] queda fijado. */
        var vivo = true
        var total = 0
        var caducaMs = Long.MAX_VALUE

        /** El último segmento sellado (-1 = ninguno) y cuándo. */
        var ultimo = -1
        var ultimoSelladoMs = 0L
        val recientes = LinkedHashMap<Int, DirectoCanal.Servible>()

        /** Quién mira: pase → última petición. Solo en memoria, y solo mientras se emite. */
        val pases = HashMap<String, Long>()
        var maxMirando = 0

        /** Las cuatro cuentas de reacciones del directo. Sumas: de quién es cada una no se apunta. Mueren al terminar. */
        val reacciones = IntArray(DirectoCanal.REACCIONES)

        /** Cuántas se han sumado en el tramo que empezó en [tramoDesdeMs]: el tope global, que no mira pases. */
        var tramoDesdeMs = 0L
        var enElTramo = 0
    }

    /** Lo que sale junto hacia el sellador: las tramas de un segmento y, con vídeo, sus fotogramas. */
    private class Lote(val n: Int, val tramas: List<ByteArray>, val fotogramas: ArrayList<DirectoCanal.FotogramaVideo>, var bytesVideo: Int)

    /** Lo que solo tiene el directo que se está emitiendo. */
    private class Emision(val servido: Servido, val llaves: Canales.LlavesEmisor, val video: MediosVideoSala?) {
        var seqAviso = -1
        val tramas = ArrayList<ByteArray>()
        var siguiente = 0
        var medios: MediosLlamada? = null
        var silenciado = false
        val sellador = HiloUnico("privchat-directo-sella")

        // ---- vídeo. Todo bajo el cerrojo.
        /** Los fotogramas del segmento que se está llenando, y lo que ocupan. */
        var fotogramas = ArrayList<DirectoCanal.FotogramaVideo>()
        var bytesVideo = 0

        /** Hasta el próximo clave no se guarda ninguno: al empezar, al encender la cámara, o si el segmento se llenó. */
        var esperaClave = true

        /** El segmento ya cerrado de voz que espera al clave del siguiente: mientras, los fotogramas que llegan son suyos. */
        var pendiente: Lote? = null
        var camara = false
        var cambiandoCamara = false
        var tirados = 0

        /** Tramas de voz desde que se emite, y cuántas iban cuando la cámara dio su último fotograma: para notar que ha dejado de dar. */
        var tramasTotales = 0L
        var ultimaImagenEn = 0L
    }

    private val servidos = HashMap<String, Servido>()
    private var emision: Emision? = null
    private var preparando = false

    private fun periodo(s: Servido): Long = if (s.conVideo) plazos.periodoVideoMs else plazos.periodoMs
    private fun aforo(s: Servido): Int = if (s.conVideo) plazos.aforoVideo else plazos.aforoVoz
    private fun tramasPorSegmento(s: Servido): Int = DirectoCanal.tramasDe(if (s.conVideo) DirectoCanal.SEGUNDOS_VIDEO else DirectoCanal.SEGUNDOS_VOZ)

    /**
     * Cámara y pantalla del directo en curso en este aparato (el que emito o
     * el que miro), para que la interfaz saque de ahí las imágenes; null si no
     * hay ninguno con vídeo. Como `GestorSala.mediosVideoActivos`.
     */
    fun mediosVideoActivos(): MediosVideoSala? = bloqueado(cerrojo) { emision?.video ?: vista?.video }

    /**
     * Solo para las pruebas: **todo** lo que este aparato tiene en memoria de
     * quienes miran cada directo que sirve, en texto. Por pase, la hora de su
     * última petición (nada más); del directo, las cuatro cuentas de
     * reacciones y el tramo del tope. Con esto una prueba comprueba que dos
     * historias en las que reaccionan personas distintas dejan lo mismo.
     */
    internal fun memoriaDeEspectadoresParaPrueba(): String = bloqueado(cerrojo) {
        servidos.values.sortedBy { it.idHex }.joinToString("\n") { s ->
            "pases=" + s.pases.entries.sortedBy { it.key }.joinToString(",") { "${it.key}:${it.value}" } +
                " max=${s.maxMirando} reacciones=${s.reacciones.toList()} tramo=${s.tramoDesdeMs}/${s.enElTramo}"
        }
    }

    /** Solo para las pruebas: deja las cuatro cuentas de cada directo en vivo en [valor], para probar el tope sin 65 000 peticiones. */
    internal fun ponerReaccionesParaPrueba(valor: Int) = bloqueado(cerrojo) {
        for (s in servidos.values) if (s.vivo) s.reacciones.fill(valor)
    }

    /** Si [onion] es el de un directo que este aparato sirve. */
    fun esDeUnDirecto(onion: String): Boolean = bloqueado(cerrojo) { servidos.containsKey(onion) }

    /**
     * Empieza un directo de voz en un canal propio. [aviso] es la línea de
     * texto para los lectores que no conocen el registro. Devuelve enseguida;
     * publicar el onion y el registro tarda y va en otro hilo: mientras,
     * [EstadoDirectoCanal.Emitiendo.preparando].
     */
    fun empezar(canalId: String, seGuarda: Boolean, aviso: String, conVideo: Boolean = false): EmpezarDirectoCanal {
        val transporte = tor ?: return EmpezarDirectoCanal.SIN_TOR
        val llaves = canales.llavesParaEmitir(canalId) ?: return EmpezarDirectoCanal.SIN_CANAL
        val m = runCatching { medios() }.getOrNull() ?: return EmpezarDirectoCanal.SIN_MICRO
        if (!runCatching { m.hayMicrofono() }.getOrDefault(true)) return EmpezarDirectoCanal.SIN_MICRO
        // Con vídeo hace falta con qué: si este aparato no lo tiene, se dice ya y no se anuncia nada.
        val mv = if (conVideo) (runCatching { mediosVideo() }.getOrNull() ?: return EmpezarDirectoCanal.SIN_CAMARA) else null
        val id = CryptoPrimitives.randomBytes(DirectoCanal.ID_BYTES)
        val ahora = reloj()
        bloqueado(cerrojo) {
            if (emision != null || vista != null || preparando) return EmpezarDirectoCanal.OCUPADO
            if (!turno.tomar(this)) return EmpezarDirectoCanal.OCUPADO
            preparando = true
        }
        actual = EstadoDirectoCanal.Emitiendo(
            canalId, id.aHex(), ahora, true, 0, 0, 0, seGuarda, false, if (conVideo) plazos.aforoVideo else plazos.aforoVoz, conVideo = conVideo,
        )
        HiloUnico("privchat-directo-empieza").also { h ->
            h.ejecutar { preparar(transporte, canalId, id, llaves, m, seGuarda, aviso, ahora, mv) }
            h.apagar()
        }
        return EmpezarDirectoCanal.HECHO
    }

    private fun preparar(
        transporte: TransporteCanales, canalId: String, id: ByteArray, llaves: Canales.LlavesEmisor,
        m: MediosLlamada, seGuarda: Boolean, aviso: String, ahora: Long, mv: MediosVideoSala?,
    ) {
        fun fallo(fin: FinDirectoCanal) {
            runCatching { mv?.parar() }
            bloqueado(cerrojo) { preparando = false }
            turno.soltar(this)
            actual = EstadoDirectoCanal.Libre(fin, canalId)
        }
        val semilla = canales.semillaOnionDirecto(canalId, id) ?: return fallo(FinDirectoCanal.SIN_TOR)
        val onion = runCatching { transporte.addChannelService(semilla) }.getOrNull()
        semilla.fill(0)
        if (onion == null) return fallo(FinDirectoCanal.SIN_TOR)
        // Han pulsado «Terminar» mientras se preparaba: no se llega a anunciar nada.
        if (!bloqueado(cerrojo) { preparando }) {
            runCatching { transporte.removeChannelService(onion) }
            runCatching { mv?.parar() }
            return
        }
        val conVideo = mv != null
        val servido = Servido(canalId, id, onion, seGuarda, ahora, conVideo)
        if (seGuarda && !pruebaFormatoDeAntes) {
            // La llave de lo guardado (O290, P2): al azar, y a la base ANTES de escribir el primer segmento. Si la base
            // no la admite, este directo no se guarda (y lo dice, como cuando queda poco disco).
            val llave = CryptoPrimitives.randomBytes(LLAVE_GUARDADO_BYTES)
            val apuntada = runCatching {
                canales.guardaConLlaveDesde(ahora)
                canales.guardarLlaveDeDirecto(servido.idHex, llave)
            }.onFailure { Log.w(TAG, "La llave de lo guardado no se pudo apuntar: este directo no se guarda", it) }.isSuccess
            if (apuntada) servido.llave = llave else servido.dejoDeGuardar = true
        }
        val em = Emision(servido, llaves, mv)
        // La cámara, ANTES de anunciar nada: si no arranca (no hay, no hay permiso, no hay codificador) se dice eso
        // y el canal no llega a publicar un directo con vídeo que no lo lleva. Lo que dé hasta que el directo esté
        // en marcha se tira ([alFotograma] mira que la emisión sea la vigente).
        if (mv != null) {
            val conCamara = runCatching { mv.empezarCamara { datos, clave, giro -> alFotograma(em, datos, clave, giro) } }
                .onFailure { Log.w(TAG, "La cámara del directo no arranca", it) }.isSuccess
            if (!conCamara) {
                runCatching { transporte.removeChannelService(onion) }
                return fallo(FinDirectoCanal.SIN_CAMARA)
            }
            em.camara = true
        }
        bloqueado(cerrojo) { servidos[onion] = servido }
        // Primero la línea para los lectores antiguos y después el registro, que dice cuál es para que los nuevos la escondan.
        val seqAviso = runCatching { canales.publicarParaDirecto(canalId, aviso.trim().encodeToByteArray()) }.getOrNull() ?: -1
        em.seqAviso = seqAviso
        val marcas = DirectoCanal.MARCA_VOZ or (if (conVideo) DirectoCanal.MARCA_VIDEO else 0) or (if (seGuarda) DirectoCanal.MARCA_SE_GUARDA else 0)
        val segundos = if (conVideo) DirectoCanal.SEGUNDOS_VIDEO else DirectoCanal.SEGUNDOS_VOZ
        val registro = DirectoCanal.Registro(id, marcas, segundos, onion, ahora, 0, seqAviso)
        val publicado = runCatching { canales.publicarParaDirecto(canalId, DirectoCanal.encodeCuerpo(registro)) }.getOrNull()
        if (publicado == null) {
            bloqueado(cerrojo) { servidos.remove(onion) }
            runCatching { transporte.removeChannelService(onion) }
            return fallo(FinDirectoCanal.SIN_TOR)
        }
        val arranca = bloqueado(cerrojo) {
            if (!preparando) {
                false
            } else {
                preparando = false
                emision = em
                em.medios = m
                true
            }
        }
        if (!arranca) {
            // «Terminar» llegó entre medias, con el registro ya publicado: se cierra como un directo sin segmentos.
            cerrar(em, FinDirectoCanal.PROPIO)
            return
        }
        // El micro: las tramas Opus de siempre; por el altavoz no sale nada (quien emite no oye a nadie).
        val silencio = ShortArray(MezclaSala.MUESTRAS)
        val conMicro = runCatching {
            m.empezarMezcla(false, { trama -> alTrama(em, trama) }, { silencio }) ||
                run { m.empezar(false, { trama -> alTrama(em, trama) }, { null }); true }
        }.getOrDefault(false)
        if (!conMicro) {
            cerrar(em, FinDirectoCanal.SIN_MICRO)
            return
        }
        // La cámara lleva un rato en marcha y lo que dio se tiró: que el directo empiece por un clave, ya, y no por el
        // que le toque (hasta dos segundos sin imagen).
        runCatching { mv?.pedirClave() }
        Log.i(TAG, "Directo ${servido.idHex.take(8)} del canal ${canalId.take(8)}: emitiendo" + if (conVideo) ", con vídeo" else "")
        publicarEmitiendo(em)
    }

    /**
     * Una trama del micrófono. Cada [tramasPorSegmento], un segmento: el reloj
     * del directo es el del micro. Con vídeo, el segmento que se cierra aquí
     * no sale todavía: se le pide un clave al codificador y espera a que
     * llegue ([alFotograma]), para que el siguiente empiece por él y los
     * fotogramas de entre medias no se pierdan. Si el clave no llega en
     * [Plazos.esperaClaveTramas] tramas, sale sin esperarle más.
     */
    private fun alTrama(em: Emision, trama: ByteArray) {
        if (trama.isEmpty() || trama.size > DirectoCanal.MAX_TRAMA) return
        val s = em.servido
        var pedirClave = false
        var camaraMuda = false
        val lote = bloqueado(cerrojo) {
            if (emision !== em) return
            em.tramas.add(trama)
            em.tramasTotales++
            val p = em.pendiente
            if (p != null) {
                if (em.tramas.size < plazos.esperaClaveTramas) return
                // El clave no ha llegado: el segmento sale ya, y de vídeo no se guarda nada hasta que llegue uno.
                em.pendiente = null
                em.esperaClave = true
                return@bloqueado p
            }
            if (em.tramas.size < tramasPorSegmento(s)) return
            val cerrado = Lote(em.siguiente++, ArrayList(em.tramas), em.fotogramas, em.bytesVideo)
            em.tramas.clear()
            em.fotogramas = ArrayList()
            em.bytesVideo = 0
            // La cámara lleva un segmento entero sin dar nada: el sistema se la ha quitado a la app (en un teléfono, al salir
            // de ella) o se ha desenchufado. Se da por apagada, que es lo que es, y se dice: la pantalla deja de enseñarla
            // como encendida y basta pulsar «Cámara» para volver a abrirla. La voz sigue.
            if (s.conVideo && em.camara && !em.cambiandoCamara && em.tramasTotales - em.ultimaImagenEn >= tramasPorSegmento(s)) {
                em.camara = false
                camaraMuda = true
            }
            // El siguiente tiene que empezar por un clave: se pide siempre que haya cámara.
            pedirClave = s.conVideo && em.camara
            if (pedirClave && cerrado.fotogramas.isNotEmpty() && !em.esperaClave) {
                // Entero hasta aquí: espera al clave, y lo que llegue entre medias es su cola.
                em.pendiente = cerrado
                null
            } else {
                // Sin imagen, o con el final recortado (no cabía): una cola detrás de un hueco no se podría descodificar.
                if (s.conVideo) em.esperaClave = true
                cerrado
            }
        }
        if (pedirClave) runCatching { em.video?.pedirClave() }
        if (camaraMuda) {
            Log.w(TAG, "Directo ${s.idHex.take(8)}: la cámara ha dejado de dar imagen; se da por apagada")
            runCatching { em.video?.pararCamara() }
            publicarEmitiendo(em)
        }
        if (lote != null) alSellador(em, lote)
    }

    private fun alSellador(em: Emision, lote: Lote) {
        em.sellador.ejecutar { sellar(em, lote) }
        val tope = if (em.servido.conVideo) plazos.maxSegmentosVideo else plazos.maxSegmentos
        if (lote.n + 1 >= tope) {
            HiloUnico("privchat-directo-tope").also { h ->
                h.ejecutar { terminarEmision(FinDirectoCanal.TOPE) }
                h.apagar()
            }
        }
    }

    /**
     * Un fotograma H.264 de la cámara, tal como sale del codificador. Su
     * momento es **la trama de voz que va ahora** (20 ms cada una): la voz es
     * el reloj, aquí y en quien mira. Con un segmento esperando su clave, lo
     * que no es clave todavía es suyo; el clave lo suelta y abre el siguiente.
     */
    private fun alFotograma(em: Emision, datos: ByteArray, clave: Boolean, giro: Int) {
        if (datos.isEmpty() || datos.size > DirectoCanal.MAX_FOTOGRAMA) return
        val s = em.servido
        val porSegmento = tramasPorSegmento(s)
        val cabe = DirectoCanal.cabeDeVideo(porSegmento)
        val peso = DirectoCanal.CABECERA_FOTOGRAMA + datos.size
        val lote = bloqueado(cerrojo) {
            if (emision !== em || !em.camara) return
            em.ultimaImagenEn = em.tramasTotales
            val p = em.pendiente
            if (p != null && !clave) {
                // La cola del segmento anterior: pasa de su final, y así va fechada.
                val t = (porSegmento + em.tramas.size) * 20
                if (p.bytesVideo + peso <= cabe && p.fotogramas.size < DirectoCanal.MAX_FOTOGRAMAS && t <= DirectoCanal.MAX_T_FOTOGRAMA_MS) {
                    p.fotogramas.add(DirectoCanal.FotogramaVideo(t, false, giro, datos))
                    p.bytesVideo += peso
                } else {
                    em.tirados++
                }
                return
            }
            if (p == null && em.esperaClave && !clave) return
            if (em.bytesVideo + peso > cabe || em.fotogramas.size >= DirectoCanal.MAX_FOTOGRAMAS) {
                // No cabe más en este segmento: lo que quede de él se tira (no se podría descodificar) y el siguiente empieza por su clave.
                em.tirados++
                em.esperaClave = true
                if (p == null) return
            } else {
                em.esperaClave = false
                em.fotogramas.add(DirectoCanal.FotogramaVideo(em.tramas.size * 20, clave, giro, datos))
                em.bytesVideo += peso
            }
            em.pendiente = null
            p
        }
        if (lote != null) alSellador(em, lote)
    }

    /** Firma (con las dos claves), cifra y deja listo un segmento. En el hilo del sellador, de uno en uno y en orden. */
    private fun sellar(em: Emision, lote: Lote) {
        val s = em.servido
        val n = lote.n
        val marcas = DirectoCanal.MARCA_VOZ or (if (s.conVideo) DirectoCanal.MARCA_VIDEO else 0)
        val servible = try {
            DirectoCanal.sellar(
                em.llaves.privadaEd25519, em.llaves.semillaMlDsa, em.llaves.canalHash, em.llaves.claveEtapa,
                DirectoCanal.Segmento(s.id, n, marcas, lote.tramas, if (s.conVideo) lote.fotogramas else emptyList()),
            )
        } catch (e: Exception) {
            Log.w(TAG, "Segmento $n sin sellar", e)
            return
        }
        if (s.seGuarda && !bloqueado(cerrojo) { s.dejoDeGuardar }) {
            // Lo guardado no tiene tope: ocupa lo que ocupe, que el disco es de quien emite. Lo único que lo para es que al
            // disco le quede menos de la reserva, o que la escritura falle (disco lleno de golpe, carpeta que ya no está).
            // En los dos casos este directo sigue en vivo, deja de guardarse y lo dice; lo guardado hasta ahí se sirve.
            // Si el espacio libre no se puede medir no se para por eso: se intenta escribir.
            // Lo que ocupa en el disco: lo de dentro y, con llave, su capa (O290, P2).
            val pesa = 4L + servible.cifrado.size + servible.sello.size + (if (s.llave != null) CAPA_GUARDADO_BYTES else 0)
            val cabe = runCatching { espacioLibre() - pesa >= plazos.reservaDiscoBytes }.getOrDefault(true)
            val guardado = cabe && runCatching { guardarSegmento(s.idHex, n, servible, s.llave) }.onFailure { Log.w(TAG, "Segmento $n sin guardar", it) }.isSuccess
            // Un fichero a medias no es un segmento: fuera, para que al volver a arrancar no se cuente.
            if (cabe && !guardado) runCatching { Fichero(carpeta(s.idHex), "$n.seg").delete() }
            bloqueado(cerrojo) {
                if (guardado && n == s.guardados) {
                    s.guardados = n + 1
                    s.bytesGuardados += pesa
                } else {
                    s.dejoDeGuardar = true
                }
            }
            if (!guardado) Log.w(TAG, "Directo ${s.idHex.take(8)}: deja de guardarse en el segmento $n" + if (!cabe) " (queda poco disco)" else "")
        }
        val enMemoria = if (s.conVideo) EN_MEMORIA_VIDEO else EN_MEMORIA
        bloqueado(cerrojo) {
            s.recientes[n] = servible
            while (s.recientes.size > enMemoria) s.recientes.remove(s.recientes.keys.first())
            s.ultimo = maxOf(s.ultimo, n)
            s.ultimoSelladoMs = reloj()
        }
        if (emision === em) publicarEmitiendo(em)
    }

    /**
     * Enciende o apaga la cámara de un directo **con vídeo** sin terminarlo:
     * mientras está apagada los segmentos salen sin fotogramas y quien mira
     * sigue oyendo. Mientras un cambio está en marcha, otro no hace nada (la
     * persona impaciente). False si no hay directo con vídeo o la cámara no
     * arranca.
     */
    fun camara(si: Boolean): Boolean {
        val em = bloqueado(cerrojo) {
            val e = emision ?: return false
            if (e.video == null || e.cambiandoCamara) return false
            if (e.camara == si) return true
            e.cambiandoCamara = true
            if (!si) e.camara = false
            e
        }
        val mv = em.video ?: return false
        val bien = if (si) {
            runCatching { mv.empezarCamara { datos, clave, giro -> alFotograma(em, datos, clave, giro) } }
                .onFailure { Log.w(TAG, "La cámara del directo no arranca", it) }.isSuccess
        } else {
            runCatching { mv.pararCamara() }
            true
        }
        bloqueado(cerrojo) {
            if (si && bien) {
                em.camara = true
                em.esperaClave = true
                em.ultimaImagenEn = em.tramasTotales
            }
            em.cambiandoCamara = false
        }
        // Lo primero que dio se tiró (aún no estaba dada por encendida): que la imagen vuelva por un clave, ya.
        if (si && bien) runCatching { mv.pedirClave() }
        publicarEmitiendo(em)
        return bien
    }

    fun silenciar(si: Boolean) {
        val em = bloqueado(cerrojo) { emision?.also { it.silenciado = si } } ?: return
        runCatching { em.medios?.silenciar(si) }
        publicarEmitiendo(em)
    }

    /** «Terminar». También vale mientras se prepara. */
    fun terminar() = terminarEmision(FinDirectoCanal.PROPIO)

    private fun terminarEmision(fin: FinDirectoCanal) {
        val em = bloqueado(cerrojo) {
            if (preparando) {
                // Aún no hay nada anunciado: se deshace sin más.
                preparando = false
                null to true
            } else {
                emision to false
            }
        }
        if (em.second) {
            turno.soltar(this)
            actual = EstadoDirectoCanal.Libre(null)
            return
        }
        cerrar(em.first ?: return, fin)
    }

    /** Para el micro, sella lo que quedaba, publica el registro de fin y deja el onion sirviendo lo que toque. */
    private fun cerrar(em: Emision, fin: FinDirectoCanal) {
        val s = em.servido
        val colas = bloqueado(cerrojo) {
            if (emision === em) emision = null else if (!s.vivo) return
            val salen = ArrayList<Lote>()
            // El segmento que esperaba su clave sale tal cual, y detrás lo que quedaba a medias.
            em.pendiente?.let { salen.add(it) }
            em.pendiente = null
            if (em.tramas.isNotEmpty()) salen.add(Lote(em.siguiente++, ArrayList(em.tramas), em.fotogramas, em.bytesVideo))
            em.tramas.clear()
            em.fotogramas = ArrayList()
            em.bytesVideo = 0
            em.camara = false
            salen
        }
        runCatching { em.medios?.parar() }
        runCatching { em.video?.parar() }
        // Lo que quedaba a medias sale como un último segmento, más corto: lo dicho hasta «Terminar» no se pierde.
        for (cola in colas) em.sellador.ejecutar { sellar(em, cola) }
        val hecho = Pestillo(1)
        em.sellador.ejecutar { hecho.abrir() }
        hecho.esperar(15_000)
        em.sellador.apagar()
        val ahora = reloj()
        val total = bloqueado(cerrojo) {
            s.vivo = false
            // Si dejó de guardarse a mitad, lo guardado llega hasta donde llegó.
            s.total = if (s.seGuarda && s.dejoDeGuardar) s.guardados else s.ultimo + 1
            s.pases.clear()
            // Las reacciones eran del directo en vivo: no se guardan con lo guardado ni se sirven después.
            s.reacciones.fill(0)
            s.caducaMs = ahora + (if (s.seGuarda && s.total > 0) plazos.guardadoMs else plazos.graciaFinMs)
            s.total
        }
        val marcas = DirectoCanal.MARCA_VOZ or DirectoCanal.MARCA_TERMINADO or (if (s.conVideo) DirectoCanal.MARCA_VIDEO else 0) or
            (if (s.seGuarda && total > 0) DirectoCanal.MARCA_SE_GUARDA else 0)
        val segundos = if (s.conVideo) DirectoCanal.SEGUNDOS_VIDEO else DirectoCanal.SEGUNDOS_VOZ
        runCatching {
            canales.publicarParaDirecto(
                s.canalId,
                DirectoCanal.encodeCuerpo(DirectoCanal.Registro(s.id, marcas, segundos, s.onion, s.empezoMs, total, em.seqAviso)),
            )
        }.onFailure { Log.w(TAG, "Fin del directo sin publicar", it) }
        turno.soltar(this)
        Log.i(TAG, "Directo ${s.idHex.take(8)} terminado: $total segmentos" + if (s.seGuarda && total > 0) ", se guarda" else "")
        actual = EstadoDirectoCanal.Libre(if (fin == FinDirectoCanal.PROPIO) null else fin, s.canalId)
    }

    private fun publicarEmitiendo(em: Emision) {
        val s = em.servido
        val e = bloqueado(cerrojo) {
            if (emision !== em) return
            EstadoDirectoCanal.Emitiendo(
                s.canalId, s.idHex, s.empezoMs, false, mirando(s, reloj()), s.maxMirando, s.ultimo + 1,
                s.seGuarda, em.silenciado, aforo(s), s.reacciones.toList(),
                conVideo = s.conVideo, camara = em.camara, guardadoLleno = s.seGuarda && s.dejoDeGuardar,
                guardadoBytes = if (s.seGuarda) s.bytesGuardados else 0,
            )
        }
        if (actual != e) actual = e
    }

    /**
     * Suma la reacción [cual] si toca. Bajo el cerrojo. [previa]: cuándo pidió
     * algo ese pase la vez anterior (null = es su primera petición).
     *
     * Dos topes, y ninguno apunta quién reacciona:
     * - **por pase**: solo cuenta si su petición anterior es de hace al menos
     *   dos tercios de segmento. Usa lo único que ya se sabía de un pase (la
     *   hora de su última petición, reaccione o no). Así pedir el mismo
     *   segmento muchas veces, o abrir muchos flujos con el mismo pase, no
     *   suma más que mirar con normalidad; y la primera petición de un pase
     *   nunca cuenta, que es lo que frena a quien estrena pase en cada una;
     * - **en total**: como mucho [Plazos.aforoVoz] por segmento, pidan quienes
     *   pidan. Es el techo de verdad, porque un pase no cuesta nada: lo más
     *   que puede inflarse un directo es como si el aforo entero reaccionara
     *   en cada segmento.
     * Lo que no cuenta se contesta con `contada = 0` y quien mira lo manda
     * otra vez con su petición siguiente.
     */
    private fun contarReaccion(s: Servido, cual: Int, previa: Long?, ahora: Long): Boolean {
        if (cual !in 1..DirectoCanal.REACCIONES || !s.vivo) return false
        if (previa == null || ahora - previa < periodo(s) * 2 / 3) return false
        if (ahora - s.tramoDesdeMs >= periodo(s)) {
            s.tramoDesdeMs = ahora
            s.enElTramo = 0
        }
        if (s.enElTramo >= aforo(s)) return false
        s.enElTramo++
        if (s.reacciones[cual - 1] < DirectoCanal.MAX_CONTADOR) s.reacciones[cual - 1]++
        return true
    }

    /** Cuántos pases han pedido algo en los dos últimos segmentos y medio. Bajo el cerrojo. */
    private fun mirando(s: Servido, ahora: Long): Int {
        val limite = ahora - periodo(s) * 5 / 2
        s.pases.entries.removeAll { it.value < limite }
        return s.pases.size
    }

    /**
     * Una petición `PCDV` que entra por el onion de un directo. Corre en un
     * hilo bloqueante de arti. De quien pide no se guarda nada: el pase vive en
     * memoria mientras se emite y solo sirve para contar y respetar el aforo.
     * Si trae una reacción, se suma a su contador y nada más: no queda apuntada
     * ni junto al pase ni en ningún otro sitio. Null = no contestar.
     */
    fun servir(onion: String, peticion: ByteArray): ByteArray? {
        val p = DirectoCanal.decodePeticion(peticion) ?: return null
        val s = bloqueado(cerrojo) { servidos[onion] } ?: return null
        if (!p.idCorto.contentEquals(s.id.copyOf(8))) return null
        val ahora = reloj()
        val pase = p.pase.aHex()
        var cambioMirando = false
        var contada = false
        // Lo único que se sabe de un pase: cuándo pidió algo la vez anterior (null = es su primera petición).
        var previa: Long? = null
        // Va a su paso (ver [pagar]): está dentro del aforo y no pedía nada desde hace dos tercios de segmento, o acaba de entrar.
        var alPaso = false
        // El aforo solo cuenta en vivo: lo guardado se baja como una publicación más.
        val lleno = bloqueado(cerrojo) {
            if (!s.vivo) {
                false
            } else {
                val antes = mirando(s, ahora)
                if (pase !in s.pases && antes >= aforo(s)) {
                    true
                } else {
                    val antesDeEsta = s.pases.put(pase, ahora)
                    previa = antesDeEsta
                    alPaso = antesDeEsta == null || ahora - antesDeEsta >= periodo(s) * 2 / 3
                    if (s.pases.size > s.maxMirando) s.maxMirando = s.pases.size
                    cambioMirando = s.pases.size != antes
                    // La reacción, si trae: a su contador. Solo de quien cabe en el aforo, y solo en vivo.
                    if (p.reaccion != DirectoCanal.SIN_REACCION) contada = contarReaccion(s, p.reaccion, antesDeEsta, ahora)
                    false
                }
            }
        }

        // A quien el tope manda volver no se le mueve la hora: así, cuando vuelva, habrá pasado su rato y ya va a su paso.
        fun comoSiNoHubieraPedido() {
            val hora = previa ?: return
            if (s.vivo && s.pases.containsKey(pase)) s.pases[pase] = hora
        }

        // Una respuesta sin segmento, en el cuanto pequeño. Si el tope no da ni para eso, no se contesta.
        fun corta(estado: Byte, n: Int, faltaMs: Int? = null): ByteArray? {
            val hay = bloqueado(cerrojo) {
                pagar(DirectoCanal.CUANTO_VOZ, alPaso, reloj()).also {
                    if (!it) {
                        sinContestar++
                        comoSiNoHubieraPedido()
                    }
                }
            }
            if (!hay) decirTope()
            return if (hay) responder(s, estado, n, null, contada, faltaMs) else null
        }

        if (lleno) return corta(DirectoCanal.ESTADO_LLENO, p.n)
        if (cambioMirando || contada) bloqueado(cerrojo) { emision?.takeIf { it.servido === s } }?.let { publicarEmitiendo(it) }

        var n = p.n
        if (n == DirectoCanal.EL_ULTIMO) {
            val (vivo, ultimo) = bloqueado(cerrojo) { s.vivo to s.ultimo }
            // De un directo terminado no hay «último»: se dice que ha terminado y cuántos tiene.
            if (!vivo) return corta(DirectoCanal.ESTADO_TERMINADO, n)
            if (ultimo < 0) return corta(DirectoCanal.ESTADO_AUN_NO, n)
            n = ultimo
        }
        // Con el tope agotado del todo, a quien no va a su paso ni se le retiene ni se le contesta: no ocupa un hilo.
        val agotado = !alPaso && bloqueado(cerrojo) {
            (quedan(reloj()) < DirectoCanal.CUANTO_VOZ).also {
                if (it) {
                    sinContestar++
                    comoSiNoHubieraPedido()
                }
            }
        }
        if (agotado) {
            decirTope()
            return null
        }
        // El que está a punto de salir: se retiene la petición un momento en vez de mandarle a volver.
        val limite = ahora + plazos.retenerMs
        while (bloqueado(cerrojo) { s.vivo && n == s.ultimo + 1 } && reloj() < limite) Pestillo(1).esperar(40)
        val (vivo, ultimo, total) = bloqueado(cerrojo) { Triple(s.vivo, s.ultimo, s.total) }
        if (n > ultimo) return corta(if (vivo) DirectoCanal.ESTADO_AUN_NO else DirectoCanal.ESTADO_TERMINADO, n)
        if (!vivo && n >= total) return corta(DirectoCanal.ESTADO_TERMINADO, n)

        // Hay segmento. Se paga antes de tocar el disco: si no llega, «más despacio» en el cuanto pequeño.
        val pesa = cuanto(s)
        val vuelve = bloqueado(cerrojo) {
            if (pagar(pesa, alPaso, reloj())) {
                null
            } else {
                despacio++
                comoSiNoHubieraPedido()
                // Cuándo habrá en el cubo para ese segmento: lo que falta, contando lo que cuesta esta misma respuesta.
                val (ritmo, _, suelo) = medidaDelTope()
                val hace = if (pesa > DirectoCanal.CUANTO_VOZ) pesa + suelo + DirectoCanal.CUANTO_VOZ else pesa.toDouble()
                val recarga = if (ritmo > 0) ((hace - fichas) / ritmo).toLong() + 1 else 60_000L
                val suPaso = previa?.takeIf { s.vivo }?.let { it + periodo(s) * 2 / 3 - reloj() } ?: Long.MAX_VALUE
                minOf(recarga, suPaso).coerceIn(DESPACIO_MIN_MS, 60_000L).toInt()
            }
        }
        if (vuelve != null) {
            decirTope()
            return corta(DirectoCanal.ESTADO_DESPACIO, n, vuelve)
        }
        val servible = bloqueado(cerrojo) { s.recientes[n] } ?: (if (s.seGuarda) runCatching { leerSegmento(s.idHex, n, s.llave) }.getOrNull() else null)
        if (servible == null) {
            // Se pagó un segmento y sale una respuesta corta: la diferencia vuelve al cubo.
            bloqueado(cerrojo) { fichas += pesa - DirectoCanal.CUANTO_VOZ }
            return responder(s, DirectoCanal.ESTADO_YA_NO, n, null, contada)
        }
        return responder(s, DirectoCanal.ESTADO_SEGMENTO, n, servible, contada)
    }

    // ---------------- El tope de lo servido (O273) ----------------

    /**
     * Lo que queda por mandar, en bytes: un cubo de fichas, **uno para todo lo
     * que sirve este aparato** (el directo en vivo y los guardados). Se llena
     * al ritmo de [Plazos.topeServidoPorMil] milésimas —vez y media— de lo que
     * cuesta el aforo lleno del directo más caro que se sirve ahora, y guarda
     * como mucho lo de dos periodos con el aforo lleno (lo que piden de golpe
     * todos los que caben si entran a la vez: el segmento con el que entran y
     * el siguiente). Empieza lleno. Puede quedar **en negativo** (hasta lo de
     * un periodo): es lo que se ha servido de más a quienes van a su paso, y
     * se devuelve antes de servir nada más del cubo. Bajo el cerrojo.
     */
    private var fichas = 0.0
    private var fichasMs = 0L
    private var cuboEstrenado = false

    /** Cuántas veces se mandó volver más tarde, y cuántas ni se contestó. Para las pruebas y el registro. */
    private var despacio = 0L
    private var sinContestar = 0L

    private fun cuanto(s: Servido): Int = if (s.conVideo) DirectoCanal.CUANTO_VIDEO else DirectoCanal.CUANTO_VOZ

    /**
     * Bajo el cerrojo: a qué ritmo se llena el cubo (bytes por ms), cuánto
     * cabe y el suelo que un segmento de vídeo no puede pisar, con lo que se
     * sirve ahora. El suelo (una respuesta corta por plaza) es para que,
     * cuando el cubo no da para otro segmento de 256 KB, quede con qué decir
     * «más despacio» en vez de callar: callar es solo para quien sigue pidiendo.
     */
    private fun medidaDelTope(): Triple<Double, Double, Double> {
        var ritmo = 0.0
        var cabe = 0.0
        var suelo = 0.0
        for (s in servidos.values) {
            val lleno = aforo(s).toDouble() * cuanto(s)
            val cortas = if (s.conVideo) aforo(s).toDouble() * DirectoCanal.CUANTO_VOZ else 0.0
            ritmo = maxOf(ritmo, lleno / periodo(s))
            cabe = maxOf(cabe, lleno * 2 + cortas)
            suelo = maxOf(suelo, cortas)
        }
        return Triple(ritmo * plazos.topeServidoPorMil / 1000.0, cabe, suelo)
    }

    /** Bajo el cerrojo: pone el cubo al día y dice cuánto tiene. */
    private fun quedan(ahora: Long): Double {
        if (plazos.topeServidoPorMil <= 0) return Double.MAX_VALUE
        val (ritmo, cabe, _) = medidaDelTope()
        fichas = if (!cuboEstrenado) cabe else minOf(cabe, fichas + (ahora - fichasMs).coerceAtLeast(0) * ritmo)
        cuboEstrenado = true
        fichasMs = ahora
        return fichas
    }

    /**
     * El tope de lo que se le puede sacar a quien emite (O273). Bajo el
     * cerrojo. True = esa respuesta de [bytes] se manda.
     *
     * Sin esto, una petición de 64 B sacaba un segmento entero (16 KB de voz,
     * 256 KB de vídeo) cuantas veces se pidiera y por cuantos flujos se
     * abrieran. Ahora hay dos reglas, y ninguna apunta de quien pide nada que
     * no se apuntara ya (la hora de la última petición de cada pase):
     *
     * - **Quien va a su paso se sirve siempre** ([alPaso]): un pase que está
     *   dentro del aforo y cuya petición anterior es de hace al menos dos
     *   tercios de segmento (lo mismo que hace falta para que una reacción
     *   cuente), o que acaba de entrar. Es como pide quien mira en vivo y al
     *   día: una vez por segmento. Como dentro caben [aforo] pases y un pase
     *   que se abandona ocupa su sitio dos segmentos y medio, por aquí no sale
     *   nunca más de vez y media el aforo lleno. Lo que se sirve así también
     *   se descuenta del cubo, que queda en negativo si hace falta: hasta que
     *   no se devuelve, del cubo no sale nada más. (Sin eso, quien llenara el
     *   aforo de pases suyos sacaría vez y media por aquí y otro tanto por el
     *   cubo.)
     * - **Todo lo demás sale del cubo**: las peticiones seguidas (quien se
     *   pone al día tras un atasco, quien llena su búfer al entrar… y quien
     *   pide lo mismo sin parar), todo lo guardado (ahí no hay pases) y las
     *   respuestas cortas a quien no está dentro. Si el cubo no da para el
     *   segmento se contesta «más despacio» en el cuanto pequeño, con cuándo
     *   volver; si no da ni para eso, no se contesta.
     *
     * Con las dos, **este aparato no sube nunca, sostenido, más de vez y media
     * lo que le costaría su aforo lleno**, pidan quienes pidan y como pidan;
     * y a quien ya mira y va a su paso no le quita su segmento nadie que pida
     * de más. Lo que no arregla: quien tiene la invitación del canal puede
     * ocupar el aforo con pases suyos (como antes) y, vaciando el cubo, dejar
     * sin ponerse al día a quien se atasca y sin bajar a quien ve lo guardado.
     * Protege la conexión de quien emite, no el sitio de quien llega.
     */
    private fun pagar(bytes: Int, alPaso: Boolean, ahora: Long): Boolean {
        if (plazos.topeServidoPorMil <= 0) return true
        val hay = quedan(ahora)
        val (_, cabe, suelo) = medidaDelTope()
        if (alPaso) {
            // La deuda no pasa de lo de un periodo con el aforo lleno: es lo más que pueden pedir de golpe los que caben.
            fichas = maxOf(-cabe / 2, hay - bytes)
            return true
        }
        val noPisar = if (bytes > DirectoCanal.CUANTO_VOZ) suelo else 0.0
        if (noPisar > hay - bytes) return false
        fichas = hay - bytes
        return true
    }

    /** Cuándo se dijo por última vez en el registro que el tope ha actuado. */
    private var topeDichoMs = 0L

    /**
     * Deja dicho en el registro que el tope ha actuado: cuántas peticiones lleva
     * mandadas volver y cuántas sin contestar. Una línea cada diez segundos
     * como mucho, y **sin nada de quien pedía** (ni su pase): son dos cuentas.
     * Fuera del cerrojo.
     */
    private fun decirTope() {
        val linea = bloqueado(cerrojo) {
            val ahora = reloj()
            if (topeDichoMs != 0L && ahora - topeDichoMs < 10_000) {
                null
            } else {
                topeDichoMs = ahora
                "Tope de lo servido: $despacio peticiones mandadas volver más tarde y $sinContestar sin contestar, desde que se abrió la app"
            }
        }
        linea?.let { Log.w(TAG, it) }
    }

    /** Solo para las pruebas: cuántas veces se mandó volver («más despacio»), cuántas no se contestó y lo que queda en el cubo. */
    internal fun topeParaPrueba(): Triple<Long, Long, Double> = bloqueado(cerrojo) { Triple(despacio, sinContestar, quedan(reloj())) }

    private fun responder(
        s: Servido, estado: Byte, n: Int, servible: DirectoCanal.Servible?, contada: Boolean = false, faltaMs: Int? = null,
    ): ByteArray {
        val (ultimo, falta, reacciones) = bloqueado(cerrojo) {
            val ultimo = if (s.vivo) s.ultimo else s.total - 1
            val base = if (s.ultimoSelladoMs > 0) s.ultimoSelladoMs else s.empezoMs
            val falta = faltaMs?.toLong() ?: if (s.vivo) (base + periodo(s) - reloj()).coerceIn(0, 60_000) else 0L
            Triple(ultimo, falta.toInt(), s.reacciones.toList())
        }
        // Un segmento con vídeo va en el cuanto grande; lo que no lleva segmento, siempre en el pequeño: decir «aún no» o
        // «lleno» no le cuesta 256 KB a quien emite.
        val cuanto = if (s.conVideo && servible != null) DirectoCanal.CUANTO_VIDEO else DirectoCanal.CUANTO_VOZ
        val bytes = DirectoCanal.encodeRespuesta(estado, n, ultimo, falta, servible, cuanto, reacciones = reacciones, contada = contada)
        runCatching { canales.contarServidoDirecto(s.canalId, bytes.size) }
        return bytes
    }

    // ---------------- Lo guardado, en disco ----------------

    private fun carpeta(idHex: String) = Fichero(dir, idHex)

    // ---------------- Borrar lo guardado: apartar y sobrescribir (O290, P1) ----------------

    /** Los directos que se están borrando a mano ahora mismo: la segunda pulsación de la papelera no hace nada. */
    private val borrandose = conjuntoConcurrente<String>()

    /** Para dar nombre a lo apartado sin repetir. */
    private var apartados = 0

    /** Las carpetas que ya están en la trituradora, por su nombre: ninguna entra dos veces. */
    private val enTrituradora = conjuntoConcurrente<String>()

    /** Lo que queda por sobrescribir (carpetas apartadas en cola o a medias). Las pruebas esperan a que llegue a cero. */
    @kotlin.concurrent.Volatile
    var triturando: Int = 0
        private set

    /**
     * Borra del disco la carpeta [c] de un directo guardado **sobrescribiendo antes cada fichero** (O290, P1; hasta
     * el 29-11-2026 solo se desenlazaban, y lo que quedaba en el disco se abría con la invitación del canal).
     *
     * En dos tiempos, porque sobrescribir tarda lo que tarda escribir lo que ocupa (un directo de cuatro horas: de
     * cinco a veinte segundos medidos en un SSD) y esto se llama desde el tick del motor y desde la pantalla:
     *  1. **ya**: la carpeta se aparta con otro nombre ([PREFIJO_BORRAR]). Desde ese instante no se sirve, no se lista
     *     y no cuenta como de ningún directo.
     *  2. **después, en su hilo**: se sobrescribe fichero a fichero con [SecureDelete.wipe] y se borra.
     * Si la app se cierra a mitad, lo apartado sigue ahí con su nombre y el arranque siguiente lo termina
     * ([terminarBorrados]). Si no se puede apartar (en Windows, con un fichero abierto), se sobrescribe donde está.
     *
     * **No garantiza borrado físico**: en un SSD o en un teléfono el disco escribe en otro sitio y la copia vieja
     * puede sobrevivir fuera del alcance del sistema. Cierra la recuperación por el sistema de ficheros.
     */
    private fun triturar(c: Fichero) {
        if (!runCatching { c.exists() }.getOrDefault(false)) return
        val apartada = bloqueado(cerrojo) { Fichero(dir, "$PREFIJO_BORRAR${c.name}-${reloj()}-${apartados++}") }
        val destino = if (runCatching { c.renameTo(apartada) }.getOrDefault(false)) apartada else c
        if (destino === c) Log.w(TAG, "Lo guardado de ${c.name.take(8)} no se pudo apartar: se sobrescribe donde está")
        sobrescribirEnSuHilo(destino)
    }

    private fun sobrescribirEnSuHilo(c: Fichero) {
        val nombre = c.name
        if (!enTrituradora.add(nombre)) return
        bloqueado(cerrojo) { triturando++ }
        val fin = {
            enTrituradora.remove(nombre)
            bloqueado(cerrojo) { triturando-- }
        }
        val h = HiloUnico("privchat-directo-tritura")
        val encolado = h.ejecutar {
            try {
                SecureDelete.wipeDirectory(c)
            } catch (e: Throwable) {
                Log.w(TAG, "Lo guardado de un directo no se pudo sobrescribir entero; se termina en el próximo arranque", e)
            } finally {
                fin()
            }
        }
        if (!encolado) fin()
        h.apagar()
    }

    /**
     * Termina lo que un cierre dejó a medias: las carpetas apartadas para borrar que siguen en [dir]. Se llama al
     * crear el gestor (sin esperar a que Tor esté en línea) y otra vez en [arrancar]. No bloquea.
     */
    fun terminarBorrados() {
        val restos = runCatching { dir.hijos()?.filter { it.name.startsWith(PREFIJO_BORRAR) } }.getOrNull().orEmpty()
        if (restos.isEmpty()) return
        Log.w(TAG, "Quedaban ${restos.size} directos guardados a medio borrar: se terminan de sobrescribir")
        for (c in restos) sobrescribirEnSuHilo(c)
    }

    /**
     * Las llaves de directos de los que ya no hay carpeta (O290, P2): se borran. Al crear el gestor, que es cuando no
     * puede haber ningún directo empezando (su llave se apunta antes de escribir su primer segmento). Pasa tras un
     * borrado que murió a mitad, y en un aparato al que la base ha llegado por una mudanza (lo guardado no viaja).
     */
    private fun olvidarLlavesSinCarpeta() {
        for (idHex in canales.directosConLlave()) {
            if (!runCatching { carpeta(idHex).exists() }.getOrDefault(true)) canales.olvidarLlaveDeDirecto(idHex)
        }
    }

    init {
        runCatching { terminarBorrados() }
        runCatching { olvidarLlavesSinCarpeta() }.onFailure { Log.w(TAG, "Las llaves de directos sin carpeta no se pudieron repasar", it) }
    }

    /**
     * Un segmento, al disco (O290, P2). Dentro va lo de siempre —`len(4) | segmento cifrado | sello cifrado`, los
     * mismos bytes que se sirven, que abre cualquiera con la invitación del canal—, y por fuera una capa más:
     *
     *     "PCDG" | ChaCha20-Poly1305(llave del directo, AAD = "privchat-directo-guardado-v1" | id del directo | n(4))
     *
     * con [llave], que es al azar, de este directo, y **solo está en la base cifrada** (detrás del PIN y del secreto
     * del aparato). El id y el número van en el AAD: un fichero no vale en el sitio de otro. Destruida la base
     * (pánico, «Borrar todo»), lo que quede de estos ficheros en el disco no se abre con nada.
     *
     * Sin [llave] se escribe como antes de P2; solo lo hacen las pruebas ([pruebaFormatoDeAntes]).
     */
    private fun guardarSegmento(idHex: String, n: Int, s: DirectoCanal.Servible, llave: ByteArray?) {
        val c = carpeta(idHex)
        c.mkdirs()
        val dentro = EscritorBytes(4 + s.cifrado.size + s.sello.size).putInt(s.cifrado.size).put(s.cifrado).put(s.sello).array()
        Fichero(c, "$n.seg").escribirBytes(if (llave == null) dentro else MARCA_GUARDADO + CryptoPrimitives.aeadEncrypt(llave, aadGuardado(idHex, n), dentro))
    }

    private fun aadGuardado(idHex: String, n: Int): ByteArray =
        AAD_GUARDADO + idHex.encodeToByteArray() + EscritorBytes(4).putInt(n).array()

    private fun llevaMarcaDeGuardado(b: ByteArray): Boolean = b.size > MARCA_GUARDADO.size && MARCA_GUARDADO.indices.all { b[it] == MARCA_GUARDADO[it] }

    /** Solo para las pruebas: guardar como antes de P2 (sin llave ni capa), para probar que lo ya guardado se sigue sirviendo sus 24 horas. */
    internal var pruebaFormatoDeAntes = false

    /**
     * Lo que ocupa en este aparato lo guardado del directo [idHex], en bytes;
     * null si este aparato no lo guarda (no es suyo, no se marcó «guardar» o
     * ya caducó). Para que quien lo emitió lo vea en su tarjeta. No toca el
     * disco: la suma se lleva al guardar y se cuenta una vez al arrancar.
     */
    fun ocupaGuardado(idHex: String): Long? =
        bloqueado(cerrojo) { servidos.values.firstOrNull { it.idHex == idHex && it.seGuarda && it.bytesGuardados > 0 }?.bytesGuardados }

    /**
     * Los directos de mis canales que este aparato tiene guardados en disco, del más reciente al más antiguo, para
     * Ajustes → Almacenamiento. Lee el disco y la base (no hace falta que Tor esté en línea): fuera del hilo que pinta.
     */
    fun guardados(): List<DirectoGuardado> {
        val enCurso = bloqueado(cerrojo) { emision?.servido?.idHex }
        val lista = ArrayList<DirectoGuardado>()
        for (canalId in canales.canalesPropiosIds()) {
            val ultimos = LinkedHashMap<String, Triple<Int, Double, DirectoCanal.Registro>>()
            for (t in canales.registrosDirectoPropios(canalId)) ultimos[t.third.idHex] = t
            for ((idHex, t) in ultimos) {
                val segmentos = runCatching { carpeta(idHex).takeIf { it.exists() }?.hijos() }.getOrNull() ?: continue
                val bytes = segmentos.sumOf { it.length() }
                if (bytes <= 0L) continue
                val (_, fecha, r) = t
                lista.add(DirectoGuardado(canalId, idHex, r.empezoMs, guardadoHasta(r, fecha), bytes, segmentos.size, r.conVideo, idHex == enCurso))
            }
        }
        return lista.sortedByDescending { it.empezoMs }
    }

    /**
     * Borra de este aparato lo guardado del directo [idHex] (Ajustes → Almacenamiento; O277). Deja de servirse en el
     * acto: a quien lo esté viendo o lo pida, su onion le contesta «ya no» y se le dice que esa emisión ya no se guarda
     * (hasta que la app se cierre o caduque; después, no contesta nadie). Y **su tarjeta deja de ofrecerlo**: se
     * publica en el canal un registro de ese directo sin la marca de guardado, que tapa al de fin, así que mis lectores
     * dejan de ver «Ver desde el principio» en su siguiente sondeo. No se puede borrar el que se está emitiendo (se
     * termina antes). False si no había nada que borrar. Toca el disco y la base: fuera del hilo que pinta.
     */
    fun borrarGuardado(idHex: String): Boolean {
        if (idHex.length != 32 || !idHex.all { it in '0'..'9' || it in 'a'..'f' }) return false
        // La persona impaciente: mientras una pulsación de la papelera está en ello, las demás no hacen nada (ni
        // borran dos veces ni publican dos registros).
        if (!borrandose.add(idHex)) return false
        try {
            bloqueado(cerrojo) {
                if (emision?.servido?.idHex == idHex) return false
                servidos.values.firstOrNull { it.idHex == idHex }?.let {
                    it.recientes.clear()
                    it.guardados = 0
                    it.bytesGuardados = 0L
                    it.llave = null
                }
            }
            // La llave, ANTES que la carpeta (O290, P2): desde aquí lo que quede en el disco ya no se abre.
            runCatching { canales.olvidarLlaveDeDirecto(idHex) }.onFailure { Log.w(TAG, "La llave del directo ${idHex.take(8)} no se pudo borrar", it) }
            val c = carpeta(idHex)
            val habia = runCatching { c.exists() }.getOrDefault(false)
            runCatching { triturar(c) }.onFailure { Log.w(TAG, "Lo guardado del directo ${idHex.take(8)} no se pudo borrar", it) }
            for (canalId in canales.canalesPropiosIds()) {
                val r = canales.registrosDirectoPropios(canalId).lastOrNull { it.third.idHex == idHex }?.third ?: continue
                if (r.terminado && r.seGuarda) {
                    runCatching { canales.publicarParaDirecto(canalId, DirectoCanal.encodeCuerpo(r.copy(marcas = r.marcas and DirectoCanal.MARCA_SE_GUARDA.inv()))) }
                        .onFailure { Log.w(TAG, "El registro del directo borrado no se pudo publicar", it) }
                }
                break
            }
            if (habia) Log.i(TAG, "Directo ${idHex.take(8)}: lo guardado se ha borrado a mano")
            return habia
        } finally {
            borrandose.remove(idHex)
        }
    }

    /**
     * Un segmento guardado. Con [llave], el fichero tiene que llevar la capa de P2 y abrir con ella (y con su id y su
     * número); sin [llave] es del formato de antes y no puede llevarla. Lo que no cuadre no se sirve.
     */
    private fun leerSegmento(idHex: String, n: Int, llave: ByteArray?): DirectoCanal.Servible? {
        val f = Fichero(carpeta(idHex), "$n.seg")
        if (!f.exists()) return null
        val crudo = f.leerBytes()
        val b = if (llave != null) {
            if (!llevaMarcaDeGuardado(crudo)) return null
            runCatching { CryptoPrimitives.aeadDecrypt(llave, aadGuardado(idHex, n), crudo.copyOfRange(MARCA_GUARDADO.size, crudo.size)) }.getOrNull() ?: return null
        } else {
            if (llevaMarcaDeGuardado(crudo)) return null
            crudo
        }
        if (b.size < 4) return null
        val len = LectorBytes(b, 0, 4).int
        if (len <= 0 || len > b.size - 4) return null
        return DirectoCanal.Servible(b.copyOfRange(4, 4 + len), b.copyOfRange(4 + len, b.size))
    }

    /**
     * Al quedar Tor en línea: vuelve a publicar el onion de cada directo
     * guardado que aún no ha caducado, **da por terminado el que se quedó a
     * medias** (la app se cerró emitiendo: sin esto su tarjeta seguiría «en
     * directo» cuatro horas), y borra lo que ya no es de nadie.
     */
    fun arrancar() {
        val transporte = tor ?: return
        val ahora = reloj()
        val conLlaveDesde = runCatching { canales.guardaConLlaveDesde(ahora) }.getOrDefault(ahora)
        val vigentes = HashSet<String>()
        for (canalId in canales.canalesPropiosIds()) {
            val ultimos = LinkedHashMap<String, Triple<Int, Double, DirectoCanal.Registro>>()
            for (t in canales.registrosDirectoPropios(canalId)) ultimos[t.third.idHex] = t
            for ((idHex, t) in ultimos) {
                var (_, fecha, r) = t
                if (bloqueado(cerrojo) { servidos.values.any { it.idHex == idHex } || emision?.servido?.idHex == idHex }) {
                    vigentes.add(idHex)
                    continue
                }
                if (!r.terminado) {
                    // Se quedó a medias. Se cierra ahora, con lo que llegó al disco si se guardaba.
                    val total = if (r.seGuarda) contarGuardados(idHex) else 0
                    val marcas = DirectoCanal.MARCA_VOZ or DirectoCanal.MARCA_TERMINADO or (r.marcas and DirectoCanal.MARCA_VIDEO) or
                        (if (r.seGuarda && total > 0) DirectoCanal.MARCA_SE_GUARDA else 0)
                    r = r.copy(marcas = marcas, nSegmentos = total)
                    fecha = ahora / 1000.0
                    runCatching { canales.publicarParaDirecto(canalId, DirectoCanal.encodeCuerpo(r)) }
                        .onFailure { Log.w(TAG, "Directo a medias sin cerrar", it) }
                    Log.w(TAG, "Directo ${idHex.take(8)} se quedó a medias: cerrado con $total segmentos")
                }
                val hasta = guardadoHasta(r, fecha) ?: continue
                if (hasta <= ahora || !carpeta(idHex).exists()) continue
                // La llave de lo guardado (O290, P2). Sin ella la carpeta es del formato de antes, que solo se sirve
                // hasta 24 horas después de que este aparato empezara a guardar con llave: pasado eso no se sirve, y
                // abajo se tritura con las carpetas que ya no son de nadie.
                val llave = runCatching { canales.llaveDeDirecto(idHex) }.getOrNull()
                if (llave == null) {
                    // Guardado con llave y la llave ya no está (un borrado que murió a mitad, una base que no es la
                    // suya): no se abre con nada. Tampoco se sirve.
                    val conCapa = runCatching { Fichero(carpeta(idHex), "0.seg").takeIf { it.exists() }?.leerBytes()?.let { llevaMarcaDeGuardado(it) } }.getOrNull() == true
                    if (conCapa || ahora >= conLlaveDesde + plazos.guardadoMs) {
                        Log.w(TAG, "Lo guardado del directo ${idHex.take(8)} no se sirve: " + if (conCapa) "falta su llave" else "es del formato de antes y ya pasó su plazo")
                        continue
                    }
                }
                val semilla = canales.semillaOnionDirecto(canalId, r.id) ?: continue
                val onion = runCatching { transporte.addChannelService(semilla) }.getOrNull()
                semilla.fill(0)
                if (onion == null || onion != r.onion) {
                    Log.w(TAG, "El onion del directo guardado ${idHex.take(8)} no se pudo volver a publicar")
                    continue
                }
                val ocupa = runCatching { carpeta(idHex).hijos()?.sumOf { it.length() } }.getOrNull() ?: 0L
                val s = Servido(canalId, r.id, onion, true, r.empezoMs, r.conVideo).also {
                    it.vivo = false
                    it.total = r.nSegmentos
                    it.ultimo = r.nSegmentos - 1
                    it.caducaMs = hasta
                    it.bytesGuardados = ocupa
                    it.llave = llave
                }
                bloqueado(cerrojo) { servidos[onion] = s }
                vigentes.add(idHex)
            }
        }
        // Carpetas que ya no son de ningún directo que se sirva.
        // (Solo lo que tiene nombre de directo: 32 hexadecimales. En esta carpeta no debería haber otra cosa, pero borrar es borrar.)
        runCatching {
            dir.hijos()?.forEach {
                if (it.name !in vigentes && it.name.length == 32 && it.name.all { c -> c in '0'..'9' || c in 'a'..'f' }) {
                    // La llave, antes que la carpeta (O290, P2).
                    runCatching { canales.olvidarLlaveDeDirecto(it.name) }
                    triturar(it)
                }
            }
        }
        // Y lo que un cierre dejó apartado a medio sobrescribir.
        runCatching { terminarBorrados() }
    }

    private fun contarGuardados(idHex: String): Int {
        var n = 0
        while (Fichero(carpeta(idHex), "$n.seg").exists()) n++
        return n
    }

    /** Lo que ya caducó deja de servirse y se borra. Lo llama el tick de siempre. */
    fun purgar() {
        val ahora = reloj()
        val fuera = bloqueado(cerrojo) {
            val f = servidos.values.filter { !it.vivo && it.caducaMs <= ahora }
            for (s in f) servidos.remove(s.onion)
            f
        }
        for (s in fuera) retirar(s)
    }

    /** Un canal que se borra o que corta su clave: sus directos dejan de servirse ya. */
    fun alQuitarCanal(canalId: String) {
        if (bloqueado(cerrojo) { emision?.servido?.canalId == canalId || preparando }) terminarEmision(FinDirectoCanal.PROPIO)
        val fuera = bloqueado(cerrojo) {
            val f = servidos.values.filter { it.canalId == canalId }
            for (s in f) servidos.remove(s.onion)
            f
        }
        for (s in fuera) retirar(s)
    }

    private fun retirar(s: Servido) {
        runCatching { tor?.removeChannelService(s.onion) }
        // La llave, antes que la carpeta (O290, P2).
        s.llave = null
        runCatching { canales.olvidarLlaveDeDirecto(s.idHex) }
        runCatching { triturar(carpeta(s.idHex)) }
    }

    // ---------------- Quien mira ----------------

    private class Vista(
        val canalId: String,
        val registro: DirectoCanal.Registro,
        val guardado: Boolean,
        val llaves: Canales.LlavesLector,
        val medios: MediosLlamada,
        val deco: DescodificadorVoz,
        /** Con qué pintar el vídeo; null si el directo no lo lleva o este aparato no puede. */
        val video: MediosVideoSala?,
    ) {
        val conVideo = registro.conVideo
        val tramasPorSegmento = DirectoCanal.tramasDe(registro.segundosPorSegmento)
        val pase = CryptoPrimitives.randomBytes(8)
        val cola = ArrayDeque<ByteArray>()

        // ---- vídeo. La voz es el reloj: [encoladas] tramas han entrado en la cola desde que miro y [sonadas] han
        // salido por el altavoz. Cada fotograma espera en [colaVideo] con la trama a la que le toca.
        var encoladas = 0L
        var sonadas = 0L
        val colaVideo = ArrayDeque<EnColaVideo>()
        var idFotograma = 0L
        var videoNoDisponible = conVideo && video == null
        var camaraApagada = false
        val pintor: HiloUnico? = if (video != null) HiloUnico("privchat-directo-pinta") else null
        var sonando = false
        var fase = FaseVerDirecto.CARGANDO
        var segmento = -1
        var total = if (guardado) registro.nSegmentos else -1
        var rechazados = 0
        var etapa = -1

        /** Las cuatro cuentas que dijo quien emite en su última respuesta. */
        var reacciones: List<Int> = DirectoCanal.SIN_REACCIONES

        /** La reacción que he pulsado y aún no se ha contado (0 = ninguna). Una sola: pulsar otra la cambia, no hace cola. */
        var pendiente = DirectoCanal.SIN_REACCION

        /** No va a llegar nada más: cuando la cola se vacíe, se acabó. */
        var agotado = false

        /** El onion del directo ha contestado ya algo que no es «ha terminado»: hasta entonces se está **entrando**. */
        var contestado = false

        /** Ya ha empezado a sonar alguna vez: el margen de la primera vez (con vídeo) no se repite al rellenar el búfer. */
        var haSonado = false

        /**
         * Con vídeo, la primera vez: cuándo empieza a sonar (0 = no hay nada
         * citado). Lo mira el hilo del altavoz, no el que pide: así esperar el
         * margen no retrasa la petición del segmento siguiente.
         */
        var sonarDesdeMs = 0L
        var fuera = false
        val despertar = Pestillo(1)

        // ---- El circuito que no da para el directo (O286). Bajo el cerrojo.
        /** Segmentos seguidos que han tardado en bajar más de tres cuartos de lo que duran. */
        var lentosSeguidos = 0

        /** Hasta cuándo no se juzga el circuito (se acaba de pedir otro, o no lo había). */
        var noJuzgarHastaMs = 0L

        /** Hay una petición de otro circuito en marcha, y cuántas se han hecho mirando este directo. */
        var pidiendoCircuito = false
        var circuitosPedidos = 0

        // ---- Subtítulos (F4 de la traducción). [sub] y [subEstado], bajo el cerrojo; [linea] es del hilo del altavoz.
        @kotlin.concurrent.Volatile
        var sub: SubtitulosDirecto? = null
        var subEstado = SubtitulosVer.APAGADOS
        @kotlin.concurrent.Volatile
        var linea: SubtitulosDirecto.Linea? = null

        /** Cuántas tramas después de su principio salió la última línea (0 = a tiempo). Para medir. */
        @kotlin.concurrent.Volatile
        var retrasoLinea = 0L
    }

    /** Un fotograma que espera su trama; [f] null = «desde aquí no hay imagen» (quien emite apagó la cámara). */
    private class EnColaVideo(val cuando: Long, val f: DirectoCanal.FotogramaVideo?)

    private var vista: Vista? = null

    /** «Entrar» en el directo en vivo de un canal al que estoy suscrito. */
    fun entrar(canalId: String, registro: DirectoCanal.Registro): VerDirectoCanal = ver(canalId, registro, guardado = false)

    /** «Ver desde el principio» lo guardado de un directo que ya terminó. */
    fun verGuardado(canalId: String, registro: DirectoCanal.Registro): VerDirectoCanal = ver(canalId, registro, guardado = true)

    private fun ver(canalId: String, registro: DirectoCanal.Registro, guardado: Boolean): VerDirectoCanal {
        val transporte = tor ?: return VerDirectoCanal.SIN_TOR
        val llaves = canales.llavesParaLeer(canalId) ?: return VerDirectoCanal.SIN_CLAVES
        val m = runCatching { medios() }.getOrNull() ?: return VerDirectoCanal.NO_DISPONIBLE
        val deco = runCatching { m.descodificador() }.getOrNull() ?: return VerDirectoCanal.NO_DISPONIBLE
        // El vídeo, si lo lleva y este aparato puede: si no, se entra igual y se oye (§13: el snap, sin H.264).
        val mv = if (registro.conVideo) runCatching { mediosVideo() }.getOrNull() else null
        val v = Vista(canalId, registro, guardado, llaves, m, deco, mv)
        bloqueado(cerrojo) {
            if (emision != null || vista != null || preparando) return VerDirectoCanal.OCUPADO
            if (!turno.tomar(this)) return VerDirectoCanal.OCUPADO
            vista = v
        }
        // Solo el altavoz: el micrófono no se abre. Mientras el búfer se llena, silencio.
        val suena = runCatching { m.empezarEscucha { sacarPcm(v) } }.getOrDefault(false)
        if (!suena) {
            bloqueado(cerrojo) { if (vista === v) vista = null }
            turno.soltar(this)
            runCatching { deco.cerrar() }
            runCatching { mv?.parar() }
            v.pintor?.apagar()
            return VerDirectoCanal.NO_DISPONIBLE
        }
        // Como quien escucha un directo en una sala: por el altavoz, salvo con auriculares. No es una llamada al oído.
        if (runCatching { m.altavozAlEmpezarVideo() }.getOrDefault(false)) runCatching { m.altavoz(true) }
        publicarViendo(v)
        HiloUnico("privchat-directo-ve").also { h ->
            h.ejecutar { bucleVer(transporte, v) }
            h.apagar()
        }
        return VerDirectoCanal.HECHO
    }

    /**
     * Reacciono al directo que miro en vivo con [cual] (1..4: ❤ 👍 😮 👏). No
     * manda nada ahora: queda pendiente y sale **dentro de la petición del
     * segmento siguiente**, así que reaccionar no cambia lo que se ve desde
     * fuera. Una por petición: pulsar varias veces seguidas deja una sola, la
     * última. False si no hay nada en vivo a lo que reaccionar.
     */
    fun reaccionar(cual: Int): Boolean {
        if (cual !in 1..DirectoCanal.REACCIONES) return false
        val v = bloqueado(cerrojo) {
            val v = vista ?: return false
            if (v.guardado || v.fuera || v.agotado) return false
            v.pendiente = cual
            v
        }
        publicarViendo(v)
        return true
    }

    /**
     * Pone o quita los subtítulos de lo que miro. Se hacen **aquí**, con la voz
     * que ya llega: no se manda ni se guarda nada. Lo que ya está en el búfer
     * sin sonar se subtitula también. Devuelve cómo han quedado.
     */
    fun subtitulos(si: Boolean): SubtitulosVer {
        val v = bloqueado(cerrojo) { vista } ?: return SubtitulosVer.APAGADOS
        if (!si) {
            val viejo = bloqueado(cerrojo) {
                val s = v.sub
                v.sub = null
                v.subEstado = SubtitulosVer.APAGADOS
                s
            }
            v.linea = null
            viejo?.cerrar()
            publicarViendo(v)
            return SubtitulosVer.APAGADOS
        }
        bloqueado(cerrojo) { if (v.sub != null) return v.subEstado }
        val motor = runCatching { motorSubtitulos() }.getOrNull()
        val estado = when {
            motor == null -> SubtitulosVer.NO_DISPONIBLE
            !motor.listo() -> SubtitulosVer.FALTA_PAQUETE
            else -> SubtitulosVer.ACTIVOS
        }
        val deco = if (estado == SubtitulosVer.ACTIVOS) runCatching { v.medios.descodificador() }.getOrNull() else null
        var nuevo: SubtitulosDirecto? = null
        val queda = bloqueado(cerrojo) {
            if (vista !== v || v.fuera) return SubtitulosVer.APAGADOS
            if (v.sub != null) return v.subEstado
            if (estado == SubtitulosVer.ACTIVOS && motor != null && deco != null) {
                val s = SubtitulosDirecto(motor, deco, { v.sonadas }, { alAtrasarse(v) })
                // Lo que espera en el búfer: su primera trama es la que sonará ahora.
                s.meter(v.encoladas - v.cola.size, v.cola.toList(), reloj)
                v.sub = s
                nuevo = s
                v.subEstado = SubtitulosVer.ACTIVOS
            } else {
                v.subEstado = if (estado == SubtitulosVer.ACTIVOS) SubtitulosVer.NO_DISPONIBLE else estado
            }
            v.subEstado
        }
        if (nuevo == null) runCatching { deco?.cerrar() }
        publicarViendo(v)
        return queda
    }

    /** Para las medidas: lo que costó el último trozo, los que se saltaron por tarde y el retraso de la última línea, en ms. Null sin subtítulos. */
    class MedidaSubtitulos(val ultimoTrozoMs: Long, val saltados: Int, val retrasoLineaMs: Long, val trozos: Int = 0, val vacios: Int = 0)

    fun medidaSubtitulos(): MedidaSubtitulos? = bloqueado(cerrojo) { vista }?.let { v -> v.sub?.let { MedidaSubtitulos(it.ultimoMs, it.saltados, v.retrasoLinea * 20, it.trozos, it.vacios) } }

    /** El aparato no llega a tiempo con los subtítulos: se apagan y se dice. En el hilo de los subtítulos. */
    private fun alAtrasarse(v: Vista) {
        val viejo = bloqueado(cerrojo) {
            val s = v.sub ?: return
            if (!s.atrasado) return
            v.sub = null
            v.subEstado = SubtitulosVer.ATRASADO
            s
        }
        v.linea = null
        // Cerrarlo desde su propio hilo lo cortaría a medias: otro hilo.
        HiloUnico("privchat-directo-subtitulos-fin").also { h ->
            h.ejecutar { viejo.cerrar() }
            h.apagar()
        }
        publicarViendo(v)
    }

    /** «Salir». */
    fun salir() {
        val v = bloqueado(cerrojo) { vista } ?: return
        acabarVista(v, FinDirectoCanal.PROPIO)
    }

    private fun acabarVista(v: Vista, fin: FinDirectoCanal) {
        bloqueado(cerrojo) {
            if (vista !== v) return
            vista = null
            v.fuera = true
        }
        v.despertar.abrir()
        runCatching { v.sub?.cerrar() }
        v.sub = null
        runCatching { v.medios.parar() }
        runCatching { v.deco.cerrar() }
        v.pintor?.apagarYa()
        runCatching { v.video?.parar() }
        turno.soltar(this)
        actual = EstadoDirectoCanal.Libre(if (fin == FinDirectoCanal.PROPIO) null else fin, v.canalId)
    }

    private fun publicarViendo(v: Vista) {
        val e = bloqueado(cerrojo) {
            if (vista !== v) return
            EstadoDirectoCanal.Viendo(
                v.canalId, v.registro.idHex, v.fase, v.guardado, v.segmento, v.total, v.rechazados, v.reacciones, v.pendiente,
                conVideo = v.conVideo, videoNoDisponible = v.videoNoDisponible, camaraApagada = v.camaraApagada,
                entrando = !v.guardado && !v.contestado,
                subtitulos = v.subEstado, subtitulo = v.linea?.texto.orEmpty(),
            )
        }
        if (actual != e) actual = e
    }

    /** Cada 20 ms, lo que suena: la trama siguiente descodificada, o silencio mientras el búfer se llena. En el hilo del altavoz. */
    private fun sacarPcm(v: Vista): ShortArray {
        var cambio = false
        var acabo = false
        var toca: ArrayList<EnColaVideo>? = null
        val trama = bloqueado(cerrojo) {
            // La cita del margen (con vídeo, la primera vez): llegada la hora, empieza a sonar con lo que haya.
            if (!v.sonando && v.sonarDesdeMs != 0L && reloj() >= v.sonarDesdeMs) {
                v.sonarDesdeMs = 0L
                if (v.cola.isNotEmpty()) {
                    v.sonando = true
                    v.haSonado = true
                    v.fase = FaseVerDirecto.SONANDO
                    cambio = true
                }
            }
            if (!v.sonando) {
                null
            } else {
                val t = v.cola.removeFirstOrNull()
                if (t != null) {
                    // La imagen, al paso de la voz: lo que tocaba con esta trama (o antes) sale ahora.
                    v.sonadas++
                    while (v.colaVideo.isNotEmpty() && v.colaVideo.first().cuando <= v.sonadas) {
                        (toca ?: ArrayList<EnColaVideo>().also { toca = it }).add(v.colaVideo.removeFirst())
                    }
                }
                if (t == null) {
                    // El búfer se ha vaciado: o se acabó, o se vuelve a llenar antes de seguir.
                    v.sonando = false
                    if (v.agotado) acabo = true else {
                        v.fase = FaseVerDirecto.CARGANDO
                        cambio = true
                    }
                }
                t
            }
        }
        // El subtítulo que toca con lo que suena (F4 de la traducción): solo se publica cuando cambia.
        v.sub?.let { s ->
            val l = s.para(v.sonadas)
            if (l !== v.linea) {
                v.linea = l
                if (l != null) v.retrasoLinea = v.sonadas - l.desde
                cambio = true
            }
        }
        if (acabo) {
            HiloUnico("privchat-directo-fin").also { h ->
                h.ejecutar { acabarVista(v, FinDirectoCanal.TERMINADO) }
                h.apagar()
            }
        } else if (cambio) {
            publicarViendo(v)
        }
        // Descodificar y pintar, fuera del hilo del altavoz: en orden, en su propio hilo.
        toca?.let { lote -> v.pintor?.ejecutar { pintar(v, lote) } }
        return if (trama == null) ShortArray(MezclaSala.MUESTRAS) else runCatching { v.deco.descodificar(trama) }.getOrElse { ShortArray(MezclaSala.MUESTRAS) }
    }

    /** Pinta lo que toca. Si este aparato no puede (no abre un descodificador), se dice una vez, se deja de intentar y la voz sigue. */
    private fun pintar(v: Vista, lote: List<EnColaVideo>) {
        val mv = v.video ?: return
        var cambio = false
        for (e in lote) {
            if (v.fuera || v.videoNoDisponible) break
            val f = e.f
            if (f == null) {
                runCatching { mv.soltar(ID_PANTALLA) }
                if (bloqueado(cerrojo) { (!v.camaraApagada).also { v.camaraApagada = true } }) cambio = true
                continue
            }
            val bien = runCatching { mv.pintar(ID_PANTALLA, EncuadreVideo.Fotograma(v.idFotograma++, f.clave, f.giro, f.datos)) }.getOrDefault(false)
            if (!bien) {
                Log.w(TAG, "Directo ${v.registro.idHex.take(8)}: este aparato no puede pintar el vídeo; sigue la voz")
                bloqueado(cerrojo) {
                    v.videoNoDisponible = true
                    v.colaVideo.clear()
                }
                runCatching { mv.soltar(ID_PANTALLA) }
                cambio = true
                break
            }
            if (bloqueado(cerrojo) { v.camaraApagada.also { v.camaraApagada = false } }) cambio = true
        }
        if (cambio) publicarViendo(v)
    }

    /** Abre y verifica un segmento probando la cadena de etapas desde donde iba el lector: acierta a la primera en la marcha normal. */
    private fun abrir(v: Vista, servible: DirectoCanal.Servible, n: Int): DirectoCanal.Segmento? {
        val orden = if (v.etapa >= 0) listOf(v.etapa) else (v.llaves.etapas..v.llaves.etapas + 16) + (0 until v.llaves.etapas).reversed()
        for (i in orden) {
            try {
                val s = DirectoCanal.abrir(v.llaves.identidad, v.llaves.clave(i), servible, v.registro.id, n)
                v.etapa = i
                return s
            } catch (e: DirectoCanal.SegmentoInvalido) {
                // Con la clave equivocada no descifra; con la buena y una firma mala, tampoco se acepta: se sigue probando y al final se rechaza.
            }
        }
        return null
    }

    /**
     * ¿Da este circuito para el directo? (O286). Un segmento que tarda en bajar más de **tres cuartos de lo que
     * dura** va justo o por detrás; dos seguidos, y se pide otro circuito ([TransporteCanales.otroCircuito]).
     *
     * Medido el 28-11-2026 con 104 lectores: a 3 les tocó un circuito de Tor que bajaba a 23–34 KiB/s cuando el vídeo
     * pide 25,6 sostenidos (un segmento de 10 s en 7,5–11 s); lo eran en **todos** sus segmentos, y entre los tres
     * hicieron la mayoría de los parones. Los demás bajaban a 54–456 KiB/s (0,6–5 s por segmento).
     *
     * El circuito nuevo se abre **al lado**: mientras se hace el encuentro (8–12 s de mediana) se sigue bajando por
     * el de antes, y solo si entra pasa a usarse. Puede salir igual de lento: se le dan dos segmentos antes de volver
     * a juzgar, y no se piden más de [MAX_CIRCUITOS_PEDIDOS] mirando un mismo directo (además del tope por destino y
     * hora de la nativa). Si no hay otro, no se vuelve a pedir hasta pasados seis segmentos.
     *
     * Cada circuito nuevo es un encuentro más con quien emite. No dice quién mira: el pase es el mismo.
     */
    private fun juzgarCircuito(transporte: TransporteCanales, v: Vista, tardoMs: Long) {
        val periodo = if (v.conVideo) plazos.periodoVideoMs else plazos.periodoMs
        val pedir = bloqueado(cerrojo) {
            if (tardoMs * 4 > periodo * 3) v.lentosSeguidos++ else v.lentosSeguidos = 0
            val toca = v.lentosSeguidos >= LENTOS_PARA_OTRO_CIRCUITO && !v.pidiendoCircuito &&
                v.circuitosPedidos < MAX_CIRCUITOS_PEDIDOS && reloj() >= v.noJuzgarHastaMs
            if (toca) {
                v.pidiendoCircuito = true
                v.circuitosPedidos++
            }
            toca
        }
        if (!pedir) return
        Log.i(TAG, "Directo ${v.registro.idHex.take(8)}: dos segmentos seguidos han bajado justos; se pide otro circuito")
        // En su hilo: bloquea lo que tarde el encuentro, y mientras se sigue pidiendo por el circuito de antes.
        val h = HiloUnico("privchat-directo-circuito")
        val encolado = h.ejecutar {
            val hay = runCatching { transporte.otroCircuito(v.registro.onion) }.getOrDefault(false)
            bloqueado(cerrojo) {
                v.pidiendoCircuito = false
                v.lentosSeguidos = 0
                v.noJuzgarHastaMs = reloj() + periodo * (if (hay) 2 else 6)
            }
            Log.i(TAG, "Directo ${v.registro.idHex.take(8)}: " + if (hay) "otro circuito listo" else "no hay otro circuito; se sigue con el que hay")
        }
        if (!encolado) bloqueado(cerrojo) { v.pidiendoCircuito = false }
        h.apagar()
    }

    private fun bucleVer(transporte: TransporteCanales, v: Vista) {
        val r = v.registro
        // Mi sitio dentro de la ventana: siempre el mismo mientras miro, distinto del de los demás.
        val fase = if (plazos.faseMaxMs > 0) CryptoPrimitives.randomInt(plazos.faseMaxMs.toInt() + 1).toLong() else 0L
        val tramasBufer = (if (v.conVideo) plazos.buferSegmentosVideo else plazos.buferSegmentos) * v.tramasPorSegmento
        var n = if (v.guardado) 0 else DirectoCanal.EL_ULTIMO
        var fallos = 0
        var repetido = false
        fun dormir(ms: Long) {
            if (ms > 0) v.despertar.esperar(ms)
        }
        while (!v.fuera) {
            // Con bastante por delante no se pide más: lo guardado se baja al ritmo al que se oye, no de golpe.
            if (bloqueado(cerrojo) { v.cola.size } > tramasBufer + v.tramasPorSegmento) {
                dormir(250)
                continue
            }
            // La reacción pendiente, si la hay, va en esta petición. En lo guardado no hay reacciones.
            val reaccion = if (v.guardado) DirectoCanal.SIN_REACCION else bloqueado(cerrojo) { v.pendiente }
            val alPedir = reloj()
            val respuesta = runCatching { transporte.channelFetch(r.onion, DirectoCanal.encodePeticion(r.id, n, v.pase, reaccion)) }.getOrNull()
                ?.let { DirectoCanal.decodeRespuesta(it) }
            val tardo = (reloj() - alPedir).coerceAtLeast(0)
            if (v.fuera) return
            if (respuesta != null && !v.guardado && respuesta.estado != DirectoCanal.ESTADO_LLENO) {
                val cambio = bloqueado(cerrojo) {
                    val antes = v.reacciones to v.pendiente
                    v.reacciones = respuesta.reacciones
                    // Contada: deja de estar pendiente (si entre tanto pulsé otra, esa sigue). Si no, sale otra vez con la siguiente.
                    if (reaccion != DirectoCanal.SIN_REACCION && respuesta.contada && v.pendiente == reaccion) v.pendiente = DirectoCanal.SIN_REACCION
                    antes != (v.reacciones to v.pendiente)
                }
                if (cambio) publicarViendo(v)
            }
            if (respuesta == null) {
                fallos++
                // Lo guardado es una publicación más: si el canal no contesta se dice pronto, como en un sondeo.
                val tope = when {
                    v.guardado -> minOf(FALLOS_GUARDADO, plazos.fallosSeguidos)
                    // Aún no ha recibido nada de este directo: no hay nada que se esté cortando, y rendirse pronto es
                    // hacerle pulsar «Entrar» otra vez. Sigue en «Cargando…» más intentos (O282).
                    !v.contestado -> maxOf(plazos.fallosSinContestar, plazos.fallosSeguidos)
                    else -> plazos.fallosSeguidos
                }
                if (fallos >= tope) {
                    // Lo que ya está en el búfer se oye; después, cortado.
                    val vacio = bloqueado(cerrojo) { v.cola.isEmpty() }
                    // «Se ha cortado» es de un directo que contestaba y deja de hacerlo. Si no ha contestado nunca (se pulsó
                    // «Entrar» y su onion no responde), no se sabe si se cortó, si terminó hace rato o si es Tor: se dice
                    // que el canal no contesta, que es lo que se sabe.
                    if (vacio) return acabarVista(v, if (v.guardado || !v.contestado) FinDirectoCanal.SIN_RESPUESTA else FinDirectoCanal.CORTADO)
                }
                dormir(minOf(1_000L * fallos, 8_000L))
                continue
            }
            fallos = 0
            if (respuesta.estado == DirectoCanal.ESTADO_TERMINADO && !v.guardado) {
                // Lo dice su propio onion, en la respuesta a una petición que se hacía de todas formas: desde ahora la
                // tarjeta y la lista dejan de ofrecerlo como «en directo», sin esperar al sondeo del canal.
                anotarTerminado(r.idHex, respuesta.nUltimo + 1)
            } else if (!v.contestado) {
                bloqueado(cerrojo) { v.contestado = true }
                publicarViendo(v)
            }
            when (respuesta.estado) {
                DirectoCanal.ESTADO_SEGMENTO -> {
                    val pedido = if (n == DirectoCanal.EL_ULTIMO) respuesta.n else n
                    val seg = respuesta.servible?.let { abrir(v, it, pedido) }
                    if (seg == null) {
                        // No lo firmó el canal, o no es el que se pidió: no se oye. Se pide otra vez; si vuelve a venir mal, se salta.
                        bloqueado(cerrojo) { v.rechazados++ }
                        Log.w(TAG, "Directo ${r.idHex.take(8)}: segmento $pedido rechazado")
                        publicarViendo(v)
                        if (repetido) {
                            repetido = false
                            n = pedido + 1
                        } else {
                            repetido = true
                            n = pedido
                            dormir(500)
                        }
                        continue
                    }
                    repetido = false
                    juzgarCircuito(transporte, v, tardo)
                    var margen = false
                    val empieza = bloqueado(cerrojo) {
                        val base = v.encoladas
                        v.cola.addAll(seg.tramas)
                        v.encoladas += seg.tramas.size
                        // Los subtítulos descodifican por su cuenta, en su hilo: aquí solo se les pasan las tramas.
                        v.sub?.meter(base, seg.tramas, reloj)
                        if (v.video != null && !v.videoNoDisponible) {
                            if (seg.conVideo && seg.fotogramas.isEmpty()) {
                                // Un segmento de un directo con vídeo que no trae imagen: la cámara está apagada.
                                v.colaVideo.addLast(EnColaVideo(base + 1, null))
                            } else {
                                // Cada segmento se descodifica solo: lo que venga antes de su primer clave no se puede pintar.
                                var conClave = false
                                for (f in seg.fotogramas) {
                                    if (f.clave) conClave = true
                                    if (conClave) v.colaVideo.addLast(EnColaVideo(base + f.tMs / 20 + 1, f))
                                }
                            }
                        }
                        v.segmento = pedido
                        val listo = !v.sonando && (v.cola.size >= tramasBufer || (v.guardado && v.cola.size >= v.tramasPorSegmento) || v.agotado)
                        // Con vídeo y en vivo, la primera vez no suena todavía (abajo): [margen].
                        // (Con la cita ya puesta —[Vista.sonarDesdeMs]— no se vuelve a entrar aquí ni se adelanta: suena a su hora.)
                        val citado = v.sonarDesdeMs != 0L
                        margen = listo && v.conVideo && !v.guardado && !v.haSonado && !citado && !v.agotado
                        if (listo && !margen && !citado) {
                            v.sonando = true
                            v.haSonado = true
                            v.fase = FaseVerDirecto.SONANDO
                        } else if (v.fase == FaseVerDirecto.LLENO) {
                            v.fase = FaseVerDirecto.CARGANDO
                        }
                        listo
                    }
                    publicarViendo(v)
                    n = pedido + 1
                    var esperado = 0L
                    if (margen) {
                        // Con vídeo el búfer es un solo segmento (diez segundos; dos serían treinta de retraso). Si sonara en
                        // cuanto llega, al acabar no quedaría margen para el siguiente, que sale cada diez segundos y tarda uno
                        // o dos en bajar: se vaciaría el búfer a cada rato (medido por Tor: de una a seis veces en tres minutos,
                        // a los dieciséis). Así que el primero empieza a sonar **cuando al siguiente le toca salir** (lo que
                        // dice `falta_ms`, menos lo que tardó esta respuesta): el margen es entonces lo que tarda en bajar un
                        // segmento frente a los diez segundos que dura, igual para todos, entren cuando entren.
                        //
                        // Y medio segmento más (§9.11; orden del usuario, 28-11): con muchos mirando, las peticiones que el
                        // tope de flujos de quien emite rechaza se reintentan uno o dos segundos después, y un camino de Tor
                        // lento tarda más; con cinco segundos más de margen esos retrasos no vacían el búfer. Ese medio
                        // segmento no se espera aquí —retrasaría la petición del siguiente, que tiene que salir a su hora—:
                        // se deja citado y lo cumple el hilo del altavoz.
                        esperado = (respuesta.faltaMs - tardo).coerceIn(0, 60_000)
                        dormir(esperado)
                        if (v.fuera) return
                        val demas = (plazos.periodoVideoMs * (plazos.margenVideoMilesimas - 1000) / 1000).coerceIn(0, 60_000)
                        bloqueado(cerrojo) {
                            if (!v.sonando && v.cola.isNotEmpty()) {
                                if (demas > 0) {
                                    v.sonarDesdeMs = reloj() + demas
                                } else {
                                    v.sonando = true
                                    v.haSonado = true
                                    v.fase = FaseVerDirecto.SONANDO
                                }
                            }
                        }
                        publicarViendo(v)
                    }
                    // Al día: el siguiente aún no existe. Se vuelve cuando toca, cada uno en su sitio de la ventana. Con vídeo se
                    // descuenta lo que tardó esta respuesta (un segmento de 256 KB tarda uno o dos segundos en bajar, y `falta_ms`
                    // se calculó antes de mandarla): sin descontarlo, cada petición saldría ese rato tarde y el margen del búfer
                    // sería ese rato menor. Si llega un poco antes de tiempo, quien emite la retiene (para eso está el plazo).
                    if (!v.guardado && n > respuesta.nUltimo) dormir(respuesta.faltaMs + fase - esperado - (if (v.conVideo) tardo else 0L))
                    if (empieza) Log.i(TAG, "Directo ${r.idHex.take(8)}: sonando desde el segmento $pedido")
                }
                DirectoCanal.ESTADO_AUN_NO -> {
                    bloqueado(cerrojo) { if (v.fase == FaseVerDirecto.LLENO) v.fase = FaseVerDirecto.CARGANDO }
                    publicarViendo(v)
                    dormir(maxOf(respuesta.faltaMs.toLong(), 300L) + fase)
                }
                DirectoCanal.ESTADO_DESPACIO -> {
                    // Quien emite ha llegado a su tope de subida (O273): se vuelve cuando dice. Sin sumarle mi sitio en la
                    // ventana, que aquí no se trata de repartirse: cuando toque, ya voy a mi paso y se me sirve seguro.
                    bloqueado(cerrojo) { if (v.fase == FaseVerDirecto.LLENO) v.fase = FaseVerDirecto.CARGANDO }
                    publicarViendo(v)
                    dormir(maxOf(respuesta.faltaMs.toLong(), DESPACIO_MIN_MS))
                }
                DirectoCanal.ESTADO_LLENO -> {
                    bloqueado(cerrojo) { v.fase = FaseVerDirecto.LLENO }
                    publicarViendo(v)
                    dormir(plazos.reintentoLlenoMs)
                }
                DirectoCanal.ESTADO_YA_NO -> {
                    // Ese ya no se sirve: en vivo se salta al último; de lo guardado, no queda nada.
                    if (v.guardado) return acabarVista(v, FinDirectoCanal.YA_NO_ESTA)
                    n = DirectoCanal.EL_ULTIMO
                }
                DirectoCanal.ESTADO_TERMINADO -> {
                    // No hay más. Lo que queda en el búfer se oye entero y después se dice que ha terminado.
                    val vacio = bloqueado(cerrojo) {
                        v.agotado = true
                        v.sub?.acabar(reloj)
                        v.total = respuesta.nUltimo + 1
                        // Ya no viene nada más: lo que haya suena ya, sin esperar a la cita del margen.
                        v.sonarDesdeMs = 0L
                        if (!v.sonando && v.cola.isNotEmpty()) {
                            v.sonando = true
                            v.fase = FaseVerDirecto.SONANDO
                        }
                        // Queda algo por oír: eso sí se enseña. Sin nada (se entró en uno ya terminado), la banda no llega a salir.
                        if (v.cola.isNotEmpty()) v.contestado = true
                        v.cola.isEmpty()
                    }
                    if (!vacio) publicarViendo(v)
                    if (vacio) acabarVista(v, FinDirectoCanal.TERMINADO)
                    return
                }
                else -> dormir(1_000)
            }
        }
    }

    /** Al cerrar el proceso: se para lo que suena y lo que se emite (con su registro de fin). */
    fun cerrar() {
        runCatching { salir() }
        runCatching { terminar() }
    }
}
