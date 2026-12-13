package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.sha256

/**
 * La negociacion de cada enlace de una sala (docs/diseno-llamadas-grupo-y-directos.md
 * §5.2 b), tal como viaja dentro del ratchet 1:1 de cada par en un paquete
 * [MsgType.LLAMADA]:
 *
 *   version(1)=1 | subtipo(1) | id_sala(16) | resto segun el subtipo
 *     SALA_ENTRO  = 9   (quien entra → cada uno de la sala)
 *         grupo(8) | marcas(1) | secreto(32) | ea(32) | onion_mio(56)
 *     SALA_VALE   = 10  (respuesta)
 *         marcas(1) | eb(32) | onion_mio(56) | n(1) | n × peer_id(8)
 *     SALA_NO     = 11  motivo(1) | n(1) | n × peer_id(8)
 *     SALA_SALGO  = 12  (sin mas)
 *     SALA_FUERA  = 13  peer_id(8)        (admin o moderador: expulsar de la sala)
 *     SALA_TIMBRE = 14  grupo(8) | marcas(1)   (§6.2: solo a quien se elige)
 *     DIRECTO_AVISO = 15  accion(1) | marcas(1) | marca_ms(8)
 *         (§10: el anuncio de un directo para contactos, a cada contacto elegido;
 *          las acciones y las marcas, las del anuncio de grupo: `Grupo.SALA_*`)
 *
 * **Son subtipos nuevos de LLAMADA a proposito, y no `OFERTA`/`RESPUESTA`**: un
 * cliente 2.27–2.31 tomaria una oferta por una llamada 1:1 y haria sonar el
 * telefono. Con estos, su `LlamadaPayload.decode` devuelve null y el sobre se
 * confirma y se tira. Y por lo mismo **no son un `LlamadaPayload.Mensaje`**:
 * no le tocan a `GestorLlamadas`, que sigue sin saber que existen.
 *
 * `grupo` son los 8 primeros bytes del SHA-256 del identificador del grupo
 * ([huellaGrupo]): con `id_sala` basta para no confundir salas, y con esto no
 * se acepta un enlace de alguien que no es de *ese* grupo. Un `peer_id(8)` son
 * los 8 primeros bytes del `peer_id`: quien lo recibe lo busca entre los
 * miembros del grupo, que es el unico sitio donde puede valer.
 *
 * El mayor mensaje, `SALA_VALE` con 31 personas dentro, son
 * 2 + 16 + 1 + 32 + 56 + 1 + 248 = 356 B: cuanto de 1 KB, como la oferta de
 * una llamada 1:1. En el cable no aparece ninguna forma nueva.
 *
 * **Oyentes (fase 3).** El bit `hablante` de `marcas` dice el papel de quien
 * manda el mensaje. Entre dos oyentes no hay enlace: a un `SALA_ENTRO` de un
 * oyente, otro oyente contesta `SALA_NO` motivo 6 con la lista de quienes
 * hablan. La lista de un `SALA_VALE` a un oyente lleva solo a quienes hablan
 * (son los unicos con los que tiene que enlazarse); la de un hablante, a todos.
 * En un **directo para contactos** las dos listas van siempre vacias: un
 * oyente no puede recibir ni un `peer_id` ajeno (§10).
 *
 * [decode] **nunca lanza**: ante una carga que no cuadra devuelve null, y el
 * receptor la confirma y la ignora.
 */
object SalaPayload {

    const val VERSION: Byte = 1
    const val ENTRO: Byte = 9
    const val VALE: Byte = 10
    const val NO: Byte = 11
    const val SALGO: Byte = 12
    const val FUERA: Byte = 13
    const val TIMBRE: Byte = 14
    const val DIRECTO_AVISO: Byte = 15

    const val ID_BYTES = 16
    const val GRUPO_BYTES = 8
    const val PEER_BYTES = 8

    /** Los que caben en la lista de un `SALA_VALE` o un `SALA_NO`: la sala entera menos quien pregunta. */
    const val MAX_DENTRO = 31

    const val MARCA_HABLANTE = 0x01
    const val MARCA_MANDO_VIDEO = 0x02
    const val MARCA_VEO_VIDEO = 0x04

    /** Solo en `SALA_TIMBRE`: la sala es un directo (la tarjeta que deja el timbre lo dice sin esperar al anuncio). */
    const val MARCA_DIRECTO = 0x08

    /** La huella de «ningun grupo»: la de un directo para contactos (§10). */
    val SIN_GRUPO: ByteArray get() = ByteArray(GRUPO_BYTES)

    const val MOTIVO_LLENA: Byte = 1
    const val MOTIVO_NO_ERES_DEL_GRUPO: Byte = 2
    const val MOTIVO_SIN_ACTIVAR: Byte = 3

    /** Ya no estoy (o nunca estuve): con la lista de a quien deje dentro. */
    const val MOTIVO_YA_NO_ESTOY: Byte = 4
    const val MOTIVO_EN_OTRA_LLAMADA: Byte = 5

    /** Los dos escuchamos: entre dos oyentes no hay enlace. Con la lista de quienes hablan. */
    const val MOTIVO_LOS_DOS_ESCUCHAMOS: Byte = 6

    /** Ya hablan todos los que caben: quien pregunta puede entrar a escuchar. */
    const val MOTIVO_HABLANTES_COMPLETOS: Byte = 7

    sealed class Mensaje {
        abstract val idSala: ByteArray
    }

    class Entro(
        override val idSala: ByteArray,
        val grupo: ByteArray,
        val marcas: Int,
        val secreto: ByteArray,
        val ea: ByteArray,
        val onion: String,
    ) : Mensaje()

    /** [dentro]: los `peer_id(8)` en hexadecimal (16 caracteres) de quien tiene dentro quien contesta. */
    class Vale(
        override val idSala: ByteArray,
        val marcas: Int,
        val eb: ByteArray,
        val onion: String,
        val dentro: List<String>,
    ) : Mensaje()

    class No(override val idSala: ByteArray, val motivo: Byte, val dentro: List<String>) : Mensaje()
    class Salgo(override val idSala: ByteArray) : Mensaje()

    /** [peer]: el `peer_id(8)` en hexadecimal de a quien se quita de la llamada. */
    class Fuera(override val idSala: ByteArray, val peer: String) : Mensaje()
    class Timbre(override val idSala: ByteArray, val grupo: ByteArray, val marcas: Int) : Mensaje()

    /** El anuncio de un directo para contactos: [accion] y [marcas] son los de `Grupo.AnuncioSala`. */
    class DirectoAviso(override val idSala: ByteArray, val accion: Int, val marcas: Int, val marcaMs: Long) : Mensaje()

    /** Los 8 bytes que dicen de que grupo es una sala sin decir cual es a quien no lo tenga. */
    fun huellaGrupo(groupIdHex: String): ByteArray =
        sha256(groupIdHex.hexToBytes(Grupo.GROUP_ID_BYTES)).copyOf(GRUPO_BYTES)

    /** El `peer_id(8)` de [peerIdHex], en hexadecimal. */
    fun peerCorto(peerIdHex: String): String = peerIdHex.take(PEER_BYTES * 2).lowercase()

    fun encode(m: Mensaje): ByteArray {
        require(m.idSala.size == ID_BYTES) { "id de sala invalido" }
        return when (m) {
            is Entro -> {
                require(m.grupo.size == GRUPO_BYTES) { "huella de grupo invalida" }
                require(m.secreto.size == LlamadaPayload.SECRETO_BYTES) { "secreto invalido" }
                require(m.ea.size == LlamadaPayload.X25519_BYTES) { "clave efimera invalida" }
                require(LlamadaPayload.onionValido(m.onion)) { "onion de sala invalido" }
                cabecera(ENTRO, m.idSala, GRUPO_BYTES + 1 + 32 + 32 + 56)
                    .put(m.grupo).put(m.marcas.toByte()).put(m.secreto).put(m.ea).put(m.onion.encodeToByteArray())
                    .array()
            }
            is Vale -> {
                require(m.eb.size == LlamadaPayload.X25519_BYTES) { "clave efimera invalida" }
                require(LlamadaPayload.onionValido(m.onion)) { "onion de sala invalido" }
                require(m.dentro.size <= MAX_DENTRO) { "demasiada gente en la lista" }
                val w = cabecera(VALE, m.idSala, 1 + 32 + 56 + 1 + m.dentro.size * PEER_BYTES)
                    .put(m.marcas.toByte()).put(m.eb).put(m.onion.encodeToByteArray()).put(m.dentro.size.toByte())
                for (p in m.dentro) w.put(peerABytes(p))
                w.array()
            }
            is No -> {
                require(m.dentro.size <= MAX_DENTRO) { "demasiada gente en la lista" }
                val w = cabecera(NO, m.idSala, 1 + 1 + m.dentro.size * PEER_BYTES).put(m.motivo).put(m.dentro.size.toByte())
                for (p in m.dentro) w.put(peerABytes(p))
                w.array()
            }
            is Salgo -> cabecera(SALGO, m.idSala, 0).array()
            is Fuera -> cabecera(FUERA, m.idSala, PEER_BYTES).put(peerABytes(m.peer)).array()
            is Timbre -> {
                require(m.grupo.size == GRUPO_BYTES) { "huella de grupo invalida" }
                cabecera(TIMBRE, m.idSala, GRUPO_BYTES + 1).put(m.grupo).put(m.marcas.toByte()).array()
            }
            is DirectoAviso -> {
                require(m.accion == Grupo.SALA_EMPIEZA || m.accion == Grupo.SALA_TERMINA) { "accion de directo invalida" }
                require(m.marcaMs > 0) { "marca de tiempo invalida" }
                cabecera(DIRECTO_AVISO, m.idSala, 1 + 1 + 8).put(m.accion.toByte()).put(m.marcas.toByte()).putLong(m.marcaMs).array()
            }
        }
    }

    private fun cabecera(subtipo: Byte, id: ByteArray, resto: Int): EscritorBytes =
        EscritorBytes(2 + ID_BYTES + resto).put(VERSION).put(subtipo).put(id)

    fun decode(bytes: ByteArray): Mensaje? = runCatching {
        if (bytes.size < 2 + ID_BYTES || bytes[0] != VERSION) return null
        val l = LectorBytes(bytes, 0, bytes.size)
        l.get()
        val subtipo = l.get()
        val id = l.bytes(ID_BYTES)
        val m: Mensaje = when (subtipo) {
            ENTRO -> {
                val grupo = l.bytes(GRUPO_BYTES)
                val marcas = l.get().toInt() and 0xff
                val secreto = l.bytes(LlamadaPayload.SECRETO_BYTES)
                val ea = l.bytes(LlamadaPayload.X25519_BYTES)
                val onion = l.bytes(LlamadaPayload.ONION_CARACTERES).decodeToString()
                if (!LlamadaPayload.onionValido(onion)) return null
                Entro(id, grupo, marcas, secreto, ea, onion)
            }
            VALE -> {
                val marcas = l.get().toInt() and 0xff
                val eb = l.bytes(LlamadaPayload.X25519_BYTES)
                val onion = l.bytes(LlamadaPayload.ONION_CARACTERES).decodeToString()
                if (!LlamadaPayload.onionValido(onion)) return null
                Vale(id, marcas, eb, onion, lista(l) ?: return null)
            }
            NO -> {
                val motivo = l.get()
                No(id, motivo, lista(l) ?: return null)
            }
            SALGO -> Salgo(id)
            FUERA -> Fuera(id, l.bytes(PEER_BYTES).toHex())
            TIMBRE -> {
                val grupo = l.bytes(GRUPO_BYTES)
                Timbre(id, grupo, l.get().toInt() and 0xff)
            }
            DIRECTO_AVISO -> {
                val accion = l.get().toInt() and 0xff
                val marcas = l.get().toInt() and 0xff
                val marca = l.long
                if ((accion != Grupo.SALA_EMPIEZA && accion != Grupo.SALA_TERMINA) || marca <= 0) return null
                DirectoAviso(id, accion, marcas, marca)
            }
            else -> return null
        }
        if (l.hasRemaining()) return null
        m
    }.getOrNull()

    private fun lista(l: LectorBytes): List<String>? {
        val n = l.get().toInt() and 0xff
        if (n > MAX_DENTRO) return null
        return List(n) { l.bytes(PEER_BYTES).toHex() }
    }

    private fun peerABytes(hex: String): ByteArray = hex.hexToBytes(PEER_BYTES)
}
