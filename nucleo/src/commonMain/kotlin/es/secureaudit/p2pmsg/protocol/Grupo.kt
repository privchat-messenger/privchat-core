package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.FirmaHibrida
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PublicIdentity
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes

/**
 * Protocolo de grupos v2 (docs/diseno-grupos.md; cambios de PrivChat 2.0 en
 * docs/diseno-firmas-postcuanticas.md §4.6). Todo lo de aqui viaja como
 * payload de un Packet con MsgType.GRUPO, es decir **dentro del AEAD del
 * ratchet** de la sesion 1:1 con cada miembro: el identificador de grupo no
 * toca el cable ni el disco fuera de SQLCipher.
 *
 *   gversion(1) | subtipo(1) | group_id(16) | cuerpo
 *
 * Un grupo es abanico sobre las sesiones 1:1: un mensaje a N miembros son N-1
 * sobres normales, indistinguibles de un 1:1 o de un dummy. No hay secreto de
 * grupo que rotar, y la autoria la autentica la sesion por la que llega cada
 * copia — sin firmas por mensaje, que crearian prueba transferible de autoria
 * (la razon por la que se descarto el modelo estrella, §1 del diseño).
 *
 * Lo que SI se firma —la lista, los roles, los permisos— lleva desde la 2.0 la
 * firma hibrida de la identidad del admin (Ed25519 ‖ ML-DSA-65).
 */
object Grupo {

    /** Version del protocolo interno de grupos, no del de hilo. 2 desde PrivChat 2.0. */
    const val GVERSION: Byte = 2

    const val GROUP_ID_BYTES = 16
    const val MSG_ID_BYTES = 16

    /**
     * El destinatario de un «@todos» (1.21.0): un peer_id de 16 bytes a
     * cero. **No es de nadie**: un peer_id sale de un hash de claves publicas
     * y el de ceros no existe, asi que no puede chocar con una persona real
     * ni con un miembro futuro. Cada telefono lo pinta con su palabra
     * —«@todos», «@all»—, igual que hace con los nombres.
     */
    const val MENCION_TODOS = "00000000000000000000000000000000"

    /**
     * El limite que aplica la interfaz (docs/diseno-grupos-200.md §2 y §11):
     * 200 desde la 2.15. Fue 12 hasta entonces, por la cuenta del abanico con
     * multimedia; sin multimedia y con el motor de envio en paralelo (§4 de
     * ese diseño) el coste que crece es el del cliente, y lo asume quien
     * entra con los numeros delante.
     *
     * [MAX_MIEMBROS_PROTOCOLO] es el techo de la lista **v2** —la de 2.0–2.14—
     * y no se toca: un cliente de esas versiones rechaza mas de 16 miembros,
     * asi que es tambien el [UMBRAL_GRANDE]: por encima de 16 el grupo pasa al
     * regimen grande (formatos v3, docs/diseno-grupos-200.md §3.1), y solo
     * cuando todos los miembros han enseñado que lo leen.
     * [MAX_MIEMBROS_PROTOCOLO_V3] es la cota de defensa de los formatos v3: un
     * admin con un cliente modificado no puede meterte en un grupo de diez mil.
     */
    const val MAX_MIEMBROS_PRODUCTO = 200
    const val MAX_MIEMBROS_PROTOCOLO = 16
    const val UMBRAL_GRANDE = 16
    const val MAX_MIEMBROS_PROTOCOLO_V3 = 1024

    /** El `anterior_del_autor` del primer mensaje de un autor en un grupo: ninguno. */
    const val CADENA_INICIO = "00000000000000000000000000000000"

    const val MAX_NOMBRE_BYTES = 64

    /** Etiqueta de dominio de la firma de la lista: esta firma no puede
     * confundirse con ninguna otra que el admin haga con su identidad. */
    private val INFO_FIRMA_LISTA = "privchat-grupo-lista-v2".encodeToByteArray()

    enum class Subtipo(val value: Byte) {
        MENSAJE(0x01),
        LISTA(0x02),
        INVITACION(0x03),
        ACEPTO(0x04),
        SALGO(0x05),
        PRESENTACION(0x06),
        PRESENTACION_ENTREGADA(0x07),

        /**
         * La nota de voz de grupo, que es tambien la voz a pulsar
         * (docs/diseno-llamadas-grupo-y-directos.md §8.1). Ocupa el hueco que
         * `diseno-grupos.md` dejo reservado al quitar ADJUNTO_FRAG. Un cliente
         * anterior confirma el subtipo desconocido y lo ignora —no veria la
         * nota y nadie se enteraria—, y por eso **solo se manda a quien ha
         * enseñado la capacidad** ([es.secureaudit.p2pmsg.protocol.Capacidades.NOTA_VOZ_GRUPO]);
         * a los demas les llega un MENSAJE de texto con el aviso.
         */
        VOZ(0x08),

        /** La foto del grupo (1.13.0): cuerpo [PerfilPayload], solo del admin. */
        FOTO(0x09),

        /** Lote B (1.15.0, docs/diseno-lote-b.md): encuesta, voto y roles
         * (solo lectura) firmados por el admin. */
        ENCUESTA(0x0A),
        VOTO(0x0B),
        ROLES(0x0C),

        /** 1.19.0 (docs/diseno-grupos-moderacion.md): los permisos
         * granulares y la lista de moderadores, firmados por el admin como
         * ROLES; y la peticion de un moderador al admin (expulsar, solo
         * lectura), que solo el admin atiende. */
        PERMISOS(0x0D),
        PETICION(0x0E),

        /** 1.21.0 (docs/diseno-grupos-cierre.md): el que llega tarde pide el
         * estado del grupo, y el sobre que un moderador entrega a alguien a
         * quien el admin todavia no conoce. */
        SOLICITO(0x0F),
        INVITACION_DE(0x10),

        /**
         * Regimen grande (2.15, docs/diseno-grupos-200.md §3): los mismos
         * cuerpos que LISTA, ROLES, PERMISOS, INVITACION e INVITACION_DE con
         * el contador de miembros a 2 bytes (y la lista sin direcciones), y
         * el mensaje con el id del anterior del mismo autor. Son subtipos
         * nuevos y no una `gversion` nueva a proposito: un 2.14 los confirma
         * e ignora, y como el admin solo los emite cuando TODOS los miembros
         * han enseñado el bit, ningun 2.14 esta dentro de un grupo que los
         * use.
         */
        LISTA3(0x11),
        ROLES3(0x12),
        PERMISOS3(0x13),
        INVITACION3(0x14),
        INVITACION_DE3(0x15),
        MENSAJE2(0x16),

        /**
         * El anuncio de una sala (docs/diseno-llamadas-grupo-y-directos.md
         * §5.2 a): «X ha empezado una llamada» y su final. Va por el abanico
         * como un mensaje, en el cuanto de 1 KB, y **no suena**. Un cliente
         * anterior confirma el subtipo desconocido y lo ignora: no ve la
         * linea y no se rompe.
         */
        LLAMADA(0x17);

        companion object {
            /** null para un subtipo desconocido: el receptor lo confirma con
             * ACK y lo ignora — un subtipo futuro no debe atascar la cola del
             * emisor reintentando 24 h contra quien jamas lo entendera. */
            fun fromByte(b: Byte): Subtipo? = entries.firstOrNull { it.value == b }
        }
    }

    /**
     * El marco comun ya abierto. [subtipo] es null si el byte no se conoce
     * (cliente futuro): se confirma y se ignora, nunca se casca.
     */
    data class Frame(
        val gversion: Byte,
        val subtipo: Subtipo?,
        val groupId: String,
        val cuerpo: ByteArray,
    )

    fun encode(subtipo: Subtipo, groupIdHex: String, cuerpo: ByteArray = ByteArray(0)): ByteArray {
        val groupId = groupIdHex.hexToBytes(GROUP_ID_BYTES)
        val buf = EscritorBytes(2 + GROUP_ID_BYTES + cuerpo.size)
        buf.put(GVERSION)
        buf.put(subtipo.value)
        buf.put(groupId)
        buf.put(cuerpo)
        return buf.array()
    }

    fun decode(bytes: ByteArray): Frame {
        if (bytes.size < 2 + GROUP_ID_BYTES) throw PacketError("Payload de grupo demasiado corto: ${bytes.size} bytes")
        val gversion = bytes[0]
        val subtipo = if (gversion == GVERSION) Subtipo.fromByte(bytes[1]) else null
        val groupId = bytes.copyOfRange(2, 2 + GROUP_ID_BYTES).toHex()
        val cuerpo = bytes.copyOfRange(2 + GROUP_ID_BYTES, bytes.size)
        return Frame(gversion, subtipo, groupId, cuerpo)
    }

    // ---------------- MENSAJE ----------------

    /**
     * Cada copia (cada envio 1:1) lleva su msg_id aleatorio propio en el
     * Packet — asi el ACK existente la confirma sin tocar nada—; la identidad
     * **logica** del mensaje de grupo es este grupo_msg_id, que va dentro del
     * cuerpo: con el se deduplica en recepcion, se citan mensajes y ni
     * siquiera los ids de dos copias coinciden entre miembros.
     */
    data class Mensaje(
        val grupoMsgId: String,
        val textoPayload: ByteArray,
        /**
         * MENSAJE2 (docs/diseno-grupos-200.md §3.4): el grupo_msg_id del
         * ultimo mensaje que ESTE autor mando a ESTE grupo, o
         * [CADENA_INICIO] en el primero. Con el, quien recibe el 48 y no
         * tiene el 47 sabe que le falta algo de ese autor — la mitad honesta
         * de la consistencia que la malla no garantiza. null en un MENSAJE.
         */
        val anteriorDelAutor: String? = null,
    )

    fun encodeMensaje(grupoMsgIdHex: String, textoPayload: ByteArray): ByteArray {
        val id = grupoMsgIdHex.hexToBytes(MSG_ID_BYTES)
        return id + textoPayload
    }

    fun decodeMensaje(cuerpo: ByteArray): Mensaje {
        if (cuerpo.size < MSG_ID_BYTES) throw PacketError("Mensaje de grupo truncado")
        return Mensaje(
            grupoMsgId = cuerpo.copyOfRange(0, MSG_ID_BYTES).toHex(),
            textoPayload = cuerpo.copyOfRange(MSG_ID_BYTES, cuerpo.size),
        )
    }

    /** `grupo_msg_id(16) | anterior_del_autor(16) | TextPayload`. */
    fun encodeMensaje2(grupoMsgIdHex: String, anteriorDelAutorHex: String, textoPayload: ByteArray): ByteArray =
        grupoMsgIdHex.hexToBytes(MSG_ID_BYTES) + anteriorDelAutorHex.hexToBytes(MSG_ID_BYTES) + textoPayload

    fun decodeMensaje2(cuerpo: ByteArray): Mensaje {
        if (cuerpo.size < 2 * MSG_ID_BYTES) throw PacketError("Mensaje de grupo (v2) truncado")
        return Mensaje(
            grupoMsgId = cuerpo.copyOfRange(0, MSG_ID_BYTES).toHex(),
            textoPayload = cuerpo.copyOfRange(2 * MSG_ID_BYTES, cuerpo.size),
            anteriorDelAutor = cuerpo.copyOfRange(MSG_ID_BYTES, 2 * MSG_ID_BYTES).toHex(),
        )
    }

    // ---------------- VOZ (docs/diseno-llamadas-grupo-y-directos.md §8.1) ----------------

    /**
     * Topes de duracion de una nota de voz de grupo, por tamaño del grupo: en
     * los de hasta [UMBRAL_GRANDE] miembros (contando a quien la manda), dos
     * minutos; en los mayores, ocho segundos. Es un tope de **coste para quien
     * envia** (N-1 sobres): con el, una nota no pasa de unos 4 MB. Quien
     * recibe gasta un cuanto por nota, sea cual sea el grupo.
     */
    const val VOZ_MAX_MS_PEQUENO = 120_000
    const val VOZ_MAX_MS_GRANDE = 8_000

    /** Lo que ocupa la cabecera de una VOZ delante del audio: id(16) + duracion(4) + marcas(1). */
    const val VOZ_CABECERA_BYTES = MSG_ID_BYTES + 4 + 1

    /**
     * El audio mas largo que cabe en UN sobre del cuanto [bucket] (el marco
     * de grupo y la cabecera de VOZ descontados). La nota va siempre en un
     * solo sobre, sin fragmentos: lo que no cabe en el cuanto de su tope no se
     * envia.
     */
    fun vozAudioMaximo(bucket: String): Int =
        capacidadBucket(bucket) - (2 + GROUP_ID_BYTES) - VOZ_CABECERA_BYTES

    /** El tope de duracion (ms) para un grupo de [miembros] personas, contando a quien envia. */
    fun vozTopeMs(miembros: Int): Int = if (miembros <= UMBRAL_GRANDE) VOZ_MAX_MS_PEQUENO else VOZ_MAX_MS_GRANDE

    /** El cuanto mayor que puede usar una nota en un grupo de [miembros] personas. */
    fun vozBucketMaximo(miembros: Int): String = if (miembros <= UMBRAL_GRANDE) "ATTACHMENT_SMALL" else "TEXT_LARGE"

    /**
     * Una nota de voz de grupo: `id(16) | duracion_ms(4) | marcas(1) | audio`.
     * [grupoMsgId] es la identidad logica del mensaje, como en [Mensaje]: con
     * el se deduplica y se reacciona. [marcas] no tiene ningun bit asignado
     * todavia: se manda a cero y **un bit desconocido se ignora**. [audio] es
     * el fichero tal como lo grabo la plataforma (Opus en Ogg), el mismo de
     * una nota de voz 1:1.
     */
    class Voz(val grupoMsgId: String, val duracionMs: Int, val marcas: Int, val audio: ByteArray)

    fun encodeVoz(grupoMsgIdHex: String, duracionMs: Int, audio: ByteArray, marcas: Int = 0): ByteArray {
        require(duracionMs in 1..VOZ_MAX_MS_PEQUENO) { "duracion de nota de voz fuera de limites" }
        require(audio.isNotEmpty()) { "nota de voz vacia" }
        val buf = EscritorBytes(VOZ_CABECERA_BYTES + audio.size)
        buf.put(grupoMsgIdHex.hexToBytes(MSG_ID_BYTES))
        buf.putInt(duracionMs)
        buf.put(marcas.toByte())
        buf.put(audio)
        return buf.array()
    }

    /** null si no cuadra: se confirma y se ignora, nunca se casca. */
    fun decodeVoz(cuerpo: ByteArray): Voz? {
        if (cuerpo.size <= VOZ_CABECERA_BYTES) return null
        return try {
            val buf = LectorBytes(cuerpo)
            val id = ByteArray(MSG_ID_BYTES).also { buf.get(it) }.toHex()
            val duracion = buf.int
            // El tope que se acepta al recibir es el mayor de los dos: el de
            // 8 s es un tope de coste de quien envia, y quien recibe puede
            // tener otra cuenta de miembros durante un alta o una baja.
            if (duracion !in 1..VOZ_MAX_MS_PEQUENO) return null
            val marcas = buf.get().toInt() and 0xFF
            Voz(id, duracion, marcas, ByteArray(buf.remaining()).also { buf.get(it) })
        } catch (e: Exception) {
            null
        }
    }

    // ---------------- LLAMADA: el anuncio de una sala (docs/diseno-llamadas-grupo-y-directos.md §5.2) ----------------

    const val SALA_ID_BYTES = 16
    const val SALA_EMPIEZA = 1
    const val SALA_TERMINA = 2

    /** Marcas del anuncio: con video; directo (solo emite quien la empieza). */
    const val SALA_MARCA_VIDEO = 0x01
    const val SALA_MARCA_DIRECTO = 0x02

    /**
     * Solo en el `DIRECTO_AVISO` de fin de un directo para contactos: el
     * directo no ha terminado, **te han quitado a ti**. Va junto al
     * `SALA_FUERA` y llega antes o después que él: con la marca, quien lo
     * recibe ve lo mismo llegue cuál llegue primero. Quien no la conozca la
     * ignora y ve «el directo ha terminado».
     */
    const val SALA_MARCA_QUITADO = 0x04

    /** Lo que tarda en apagarse sola la tarjeta de una sala sin su TERMINA (§6.2). */
    const val SALA_CADUCA_MS = 4 * 60 * 60 * 1000L

    /**
     * `id_sala(16) | accion(1) | marcas(1) | marca_ms(8)`. [marcaMs] es el
     * reloj de quien lo manda: con el se apaga la tarjeta a las cuatro horas
     * aunque el TERMINA se pierda. Un bit de [marcas] que no se conoce se
     * ignora.
     */
    class AnuncioSala(val idSala: String, val accion: Int, val marcas: Int, val marcaMs: Long)

    fun encodeAnuncioSala(a: AnuncioSala): ByteArray {
        require(a.accion == SALA_EMPIEZA || a.accion == SALA_TERMINA) { "accion de sala invalida" }
        require(a.marcaMs > 0) { "marca de sala invalida" }
        val buf = EscritorBytes(SALA_ID_BYTES + 1 + 1 + 8)
        buf.put(a.idSala.hexToBytes(SALA_ID_BYTES))
        buf.put(a.accion.toByte())
        buf.put(a.marcas.toByte())
        buf.putLong(a.marcaMs)
        return buf.array()
    }

    /** null si no cuadra o la accion no se conoce: se confirma y se ignora, nunca se casca. */
    fun decodeAnuncioSala(cuerpo: ByteArray): AnuncioSala? {
        if (cuerpo.size != SALA_ID_BYTES + 1 + 1 + 8) return null
        return try {
            val buf = LectorBytes(cuerpo)
            val id = ByteArray(SALA_ID_BYTES).also { buf.get(it) }.toHex()
            val accion = buf.get().toInt() and 0xFF
            val marcas = buf.get().toInt() and 0xFF
            val marca = buf.long
            if ((accion != SALA_EMPIEZA && accion != SALA_TERMINA) || marca <= 0) null else AnuncioSala(id, accion, marcas, marca)
        } catch (e: Exception) {
            null
        }
    }

    // ---------------- LISTA (y su firma) ----------------

    /**
     * Un miembro de la lista firmada: su `peer_id` y su direccion.
     *
     * **Las claves no viajan, y no hace falta que viajen** (2.0): el peer_id
     * es el hash de las tres claves publicas, asi que firmarlo es firmarlas,
     * y una lista no puede decir un id y llevar otra clave. Las claves de
     * cada miembro llegan, como siempre, con su invitacion en la
     * presentacion, e `Invitation.decode` las ata a ese mismo peer_id. Con
     * 2016 bytes de claves por miembro, una lista de doce iria en el bucket
     * de 256 KB; asi va en el de 16 KB, como en la 1.x.
     *
     * Los nombres tampoco viajan, y es decision, no olvido: nadie firma un
     * nombre en esta app. Quien llega por presentacion aparece como «Miembro
     * ab12cd34» y cada cual lo renombra en local.
     */
    data class Miembro(
        val peerId: String,
        val onion: String,
    )

    /**
     * La verdad sobre el grupo: nombre, version monotona y miembros, firmada
     * con la identidad del administrador. Toda actualizacion que no firme esa
     * identidad — fijada al aceptar la invitacion — se rechaza; una version no
     * creciente tambien, para que una lista vieja retransmitida no resucite
     * a un expulsado.
     */
    data class Lista(
        val version: Int,
        val nombre: String,
        val miembros: List<Miembro>,
        val firma: ByteArray,
        /** LISTA3 (regimen grande): contador de 2 bytes y sin direcciones. */
        val v3: Boolean = false,
    ) {
        fun contiene(peerId: String): Boolean = miembros.any { it.peerId == peerId }
    }

    class ListaInvalida(mensaje: String) : Exception(mensaje)

    private fun cuerpoSinFirma(version: Int, nombre: String, miembros: List<Miembro>): ByteArray {
        val nombreBytes = nombre.encodeToByteArray()
        if (nombreBytes.size > MAX_NOMBRE_BYTES) throw ListaInvalida("Nombre de grupo demasiado largo")
        if (miembros.isEmpty()) throw ListaInvalida("Una lista sin miembros no es un grupo")
        if (miembros.size > MAX_MIEMBROS_PROTOCOLO) throw ListaInvalida("Mas de $MAX_MIEMBROS_PROTOCOLO miembros")
        if (version < 1) throw ListaInvalida("La version de la lista empieza en 1")

        val size = 4 + 1 + nombreBytes.size + 1 + miembros.sumOf { m ->
            val onion = m.onion.encodeToByteArray()
            if (onion.size > 255) throw ListaInvalida("Direccion de miembro demasiado larga")
            if (m.peerId.length != MSG_ID_BYTES * 2) throw ListaInvalida("peer_id de miembro con tamano invalido")
            MSG_ID_BYTES + 1 + onion.size
        }
        val buf = EscritorBytes(size)
        buf.putInt(version)
        buf.put(nombreBytes.size.toByte())
        buf.put(nombreBytes)
        buf.put(miembros.size.toByte())
        for (m in miembros) {
            val onion = m.onion.encodeToByteArray()
            buf.put(m.peerId.hexToBytes(MSG_ID_BYTES))
            buf.put(onion.size.toByte())
            buf.put(onion)
        }
        return buf.array()
    }

    /** Lo que firma el admin: etiqueta de dominio + group_id + el cuerpo. */
    private fun dominioFirma(groupIdHex: String, cuerpo: ByteArray): ByteArray =
        INFO_FIRMA_LISTA + groupIdHex.hexToBytes(GROUP_ID_BYTES) + cuerpo

    fun firmarLista(
        admin: IdentityKeyPair,
        groupIdHex: String,
        version: Int,
        nombre: String,
        miembros: List<Miembro>,
    ): Lista {
        val cuerpo = cuerpoSinFirma(version, nombre, miembros)
        return Lista(version, nombre, miembros, admin.sign(dominioFirma(groupIdHex, cuerpo)))
    }

    fun encodeLista(lista: Lista): ByteArray {
        val cuerpo = cuerpoSinFirma(lista.version, lista.nombre, lista.miembros)
        if (lista.firma.size != FirmaHibrida.BYTES) throw ListaInvalida("Firma con tamano invalido")
        return cuerpo + lista.firma
    }

    /**
     * Decodifica **sin verificar la firma**: verificar exige saber contra que
     * identidad, y eso lo decide quien llama (la del contacto que envia una
     * INVITACION; la del admin fijado, para una LISTA). Separado a proposito
     * para que el orden sea siempre decodificar -> verificar -> aplicar, y no
     * se pueda aplicar nada sin pasar por el segundo paso.
     */
    fun decodeLista(cuerpo: ByteArray): Lista {
        try {
            val buf = LectorBytes(cuerpo)
            val version = buf.int
            if (version < 1) throw ListaInvalida("Version de lista invalida: $version")
            val nombreLen = buf.get().toInt() and 0xFF
            if (nombreLen > MAX_NOMBRE_BYTES) throw ListaInvalida("Nombre de grupo demasiado largo")
            val nombre = ByteArray(nombreLen).also { buf.get(it) }
            val n = buf.get().toInt() and 0xFF
            if (n == 0) throw ListaInvalida("Lista sin miembros")
            if (n > MAX_MIEMBROS_PROTOCOLO) throw ListaInvalida("Lista con $n miembros supera el techo de $MAX_MIEMBROS_PROTOCOLO")
            val miembros = (1..n).map {
                val peer = ByteArray(MSG_ID_BYTES).also { b -> buf.get(b) }.toHex()
                val onionLen = buf.get().toInt() and 0xFF
                val onion = ByteArray(onionLen).also { b -> buf.get(b) }
                Miembro(peer, onion.decodeToString())
            }
            val firma = ByteArray(FirmaHibrida.BYTES).also { buf.get(it) }
            if (buf.hasRemaining()) throw ListaInvalida("Sobran ${buf.remaining()} bytes en la lista")
            return Lista(version, nombre.decodeToString(), miembros, firma)
        } catch (e: ListaInvalida) {
            throw e
        } catch (e: FaltanBytes) {
            throw ListaInvalida("Lista truncada")
        }
    }

    /** true solo si la firma hibrida es del admin esperado sobre exactamente esta lista. */
    fun verificarLista(lista: Lista, admin: PublicIdentity, groupIdHex: String): Boolean {
        return try {
            val cuerpo = cuerpoSinFirma(lista.version, lista.nombre, lista.miembros)
            admin.verify(dominioFirma(groupIdHex, cuerpo), lista.firma)
        } catch (e: Exception) {
            false
        }
    }

    // ---------------- LISTA3: el regimen grande (docs/diseno-grupos-200.md §3.2) ----------------

    private val INFO_FIRMA_LISTA3 = "privchat-grupo-lista-v3".encodeToByteArray()

    /**
     * `lversion(4) | nombre_len(1) | nombre | n(2, ≤ 1024) | n × peer_id(16)`
     * mas la firma. **Sin direcciones**: la de cada miembro llega con su
     * invitacion en la presentacion, atada al mismo peer_id, y asi la lista de
     * 200 cabe en 16 KB (≈ 6,7 KB con la firma hibrida) en vez de saltar al
     * bucket de 256 KB por cada alta o baja. De paso, un miembro conoce la
     * direccion de otro cuando se presentan, no al recibir la lista.
     */
    private fun cuerpoSinFirma3(version: Int, nombre: String, miembros: List<Miembro>): ByteArray {
        val nombreBytes = nombre.encodeToByteArray()
        if (nombreBytes.size > MAX_NOMBRE_BYTES) throw ListaInvalida("Nombre de grupo demasiado largo")
        if (miembros.isEmpty()) throw ListaInvalida("Una lista sin miembros no es un grupo")
        if (miembros.size > MAX_MIEMBROS_PROTOCOLO_V3) throw ListaInvalida("Mas de $MAX_MIEMBROS_PROTOCOLO_V3 miembros")
        if (version < 1) throw ListaInvalida("La version de la lista empieza en 1")
        val buf = EscritorBytes(4 + 1 + nombreBytes.size + 2 + miembros.size * MSG_ID_BYTES)
        buf.putInt(version)
        buf.put(nombreBytes.size.toByte())
        buf.put(nombreBytes)
        buf.putShort(miembros.size.toShort())
        for (m in miembros) {
            if (m.peerId.length != MSG_ID_BYTES * 2) throw ListaInvalida("peer_id de miembro con tamano invalido")
            buf.put(m.peerId.hexToBytes(MSG_ID_BYTES))
        }
        return buf.array()
    }

    private fun dominioFirma3(groupIdHex: String, cuerpo: ByteArray): ByteArray =
        INFO_FIRMA_LISTA3 + groupIdHex.hexToBytes(GROUP_ID_BYTES) + cuerpo

    fun firmarLista3(admin: IdentityKeyPair, groupIdHex: String, version: Int, nombre: String, miembros: List<Miembro>): Lista {
        val cuerpo = cuerpoSinFirma3(version, nombre, miembros)
        return Lista(version, nombre, miembros.map { Miembro(it.peerId, "") }, admin.sign(dominioFirma3(groupIdHex, cuerpo)), v3 = true)
    }

    fun encodeLista3(lista: Lista): ByteArray {
        val cuerpo = cuerpoSinFirma3(lista.version, lista.nombre, lista.miembros)
        if (lista.firma.size != FirmaHibrida.BYTES) throw ListaInvalida("Firma con tamano invalido")
        return cuerpo + lista.firma
    }

    /** Como [decodeLista]: sin verificar; decodificar -> verificar -> aplicar. */
    fun decodeLista3(cuerpo: ByteArray): Lista {
        try {
            val buf = LectorBytes(cuerpo)
            val version = buf.int
            if (version < 1) throw ListaInvalida("Version de lista invalida: $version")
            val nombreLen = buf.get().toInt() and 0xFF
            if (nombreLen > MAX_NOMBRE_BYTES) throw ListaInvalida("Nombre de grupo demasiado largo")
            val nombre = ByteArray(nombreLen).also { buf.get(it) }
            val n = buf.short.toInt() and 0xFFFF
            if (n == 0) throw ListaInvalida("Lista sin miembros")
            if (n > MAX_MIEMBROS_PROTOCOLO_V3) throw ListaInvalida("Lista con $n miembros supera el techo de $MAX_MIEMBROS_PROTOCOLO_V3")
            val miembros = (1..n).map {
                Miembro(ByteArray(MSG_ID_BYTES).also { b -> buf.get(b) }.toHex(), "")
            }
            val firma = ByteArray(FirmaHibrida.BYTES).also { buf.get(it) }
            if (buf.hasRemaining()) throw ListaInvalida("Sobran ${buf.remaining()} bytes en la lista")
            return Lista(version, nombre.decodeToString(), miembros, firma, v3 = true)
        } catch (e: ListaInvalida) {
            throw e
        } catch (e: FaltanBytes) {
            throw ListaInvalida("Lista truncada")
        }
    }

    fun verificarLista3(lista: Lista, admin: PublicIdentity, groupIdHex: String): Boolean = try {
        admin.verify(dominioFirma3(groupIdHex, cuerpoSinFirma3(lista.version, lista.nombre, lista.miembros)), lista.firma)
    } catch (e: Exception) {
        false
    }

    /** Decodifica una lista del formato que diga [v3]. */
    fun decodeListaDe(cuerpo: ByteArray, v3: Boolean): Lista = if (v3) decodeLista3(cuerpo) else decodeLista(cuerpo)

    /** Verifica una lista con el verificador de SU formato. */
    fun verificarListaDe(lista: Lista, admin: PublicIdentity, groupIdHex: String): Boolean =
        if (lista.v3) verificarLista3(lista, admin, groupIdHex) else verificarLista(lista, admin, groupIdHex)

    // ---------------- PRESENTACION ----------------

    /**
     * Dos miembros que no se conocian no tienen sesion, y sin sesion no hay
     * por donde enviarse las copias. El admin hace de estafeta: por cada par
     * sin sesion, **inicia el de peer_id menor**, y el mayor genera una
     * invitacion 1:1 normal —una por par, el mecanismo de un solo uso queda
     * intacto— que viaja al admin con el destinatario indicado
     * (PRESENTACION) y del admin al destinatario (PRESENTACION_ENTREGADA,
     * con el emisor indicado). El destinatario ejecuta el
     * addContactFromInvitation de siempre, con la invitacion **completa**.
     */
    data class Presentacion(val peerId: String, val invitacion: ByteArray)

    fun encodePresentacion(peerIdHex: String, invitacion: ByteArray): ByteArray =
        peerIdHex.hexToBytes(MSG_ID_BYTES) + invitacion

    fun decodePresentacion(cuerpo: ByteArray): Presentacion {
        if (cuerpo.size <= MSG_ID_BYTES) throw PacketError("Presentacion truncada")
        return Presentacion(
            peerId = cuerpo.copyOfRange(0, MSG_ID_BYTES).toHex(),
            invitacion = cuerpo.copyOfRange(MSG_ID_BYTES, cuerpo.size),
        )
    }

    /** Regla determinista de quien inicia el X3DH en un par sin sesion: dos
     * inicios cruzados dejan dos sesiones en conflicto, asi que inicia
     * siempre el de peer_id menor y el mayor pone la invitacion. */
    fun iniciaElPar(mio: String, otro: String): Boolean = mio < otro

    // ---------------- ENCUESTA y VOTO (lote B, §3 del diseno) ----------------

    const val MAX_PREGUNTA_BYTES = 200
    const val MAX_OPCION_BYTES = 80
    const val MAX_OPCIONES = 8

    data class Encuesta(
        val encuestaId: String,
        val multiple: Boolean,
        val pregunta: String,
        val opciones: List<String>,
        /**
         * Cerrada (1.21.0): se reenvia la MISMA encuesta con este bit puesto.
         * No hay subtipo nuevo: quien la tenga ve el id repetido y aplica el bit.
         */
        val cerrada: Boolean = false,
    )

    fun encodeEncuesta(e: Encuesta): ByteArray {
        val pregunta = e.pregunta.encodeToByteArray()
        require(pregunta.size in 1..MAX_PREGUNTA_BYTES) { "pregunta fuera de limites" }
        require(e.opciones.size in 2..MAX_OPCIONES) { "entre 2 y $MAX_OPCIONES opciones" }
        val opciones = e.opciones.map { it.encodeToByteArray() }
        require(opciones.all { it.size in 1..MAX_OPCION_BYTES }) { "opcion fuera de limites" }
        val buf = EscritorBytes(MSG_ID_BYTES + 1 + 2 + pregunta.size + 1 + opciones.sumOf { 1 + it.size })
        buf.put(e.encuestaId.hexToBytes(MSG_ID_BYTES))
        buf.put(((if (e.multiple) 1 else 0) or (if (e.cerrada) 2 else 0)).toByte())
        buf.putShort(pregunta.size.toShort())
        buf.put(pregunta)
        buf.put(opciones.size.toByte())
        for (o in opciones) {
            buf.put(o.size.toByte())
            buf.put(o)
        }
        return buf.array()
    }

    /** null si no cuadra: se confirma y se ignora, nunca se casca. */
    fun decodeEncuesta(cuerpo: ByteArray): Encuesta? {
        return try {
            val buf = LectorBytes(cuerpo)
            val id = ByteArray(MSG_ID_BYTES).also { buf.get(it) }.toHex()
            val flags = buf.get().toInt()
            val pl = buf.short.toInt() and 0xFFFF
            if (pl !in 1..MAX_PREGUNTA_BYTES) return null
            val pregunta = ByteArray(pl).also { buf.get(it) }
            val n = buf.get().toInt() and 0xFF
            if (n !in 2..MAX_OPCIONES) return null
            val opciones = (1..n).map {
                val l = buf.get().toInt() and 0xFF
                if (l !in 1..MAX_OPCION_BYTES) return null
                ByteArray(l).also { b -> buf.get(b) }.decodeToString()
            }
            if (buf.hasRemaining()) return null
            Encuesta(id, flags and 1 != 0, pregunta.decodeToString(), opciones, flags and 2 != 0)
        } catch (e: Exception) {
            null
        }
    }

    data class Voto(val encuestaId: String, val indices: List<Int>)

    fun encodeVoto(v: Voto): ByteArray {
        require(v.indices.size <= MAX_OPCIONES && v.indices.all { it in 0 until MAX_OPCIONES }) { "voto fuera de limites" }
        val buf = EscritorBytes(MSG_ID_BYTES + 1 + v.indices.size)
        buf.put(v.encuestaId.hexToBytes(MSG_ID_BYTES))
        buf.put(v.indices.size.toByte())
        for (i in v.indices) buf.put(i.toByte())
        return buf.array()
    }

    fun decodeVoto(cuerpo: ByteArray): Voto? {
        return try {
            val buf = LectorBytes(cuerpo)
            val id = ByteArray(MSG_ID_BYTES).also { buf.get(it) }.toHex()
            val n = buf.get().toInt() and 0xFF
            if (n > MAX_OPCIONES) return null
            val indices = (1..n).map { buf.get().toInt() and 0xFF }
            if (buf.hasRemaining() || indices.any { it >= MAX_OPCIONES }) return null
            Voto(id, indices.distinct())
        } catch (e: Exception) {
            null
        }
    }

    // ---------------- ROLES (lote B, §4 del diseno) ----------------

    const val ROL_MIEMBRO = 0
    const val ROL_SOLO_LECTURA = 1
    private val INFO_FIRMA_ROLES = "privchat-grupo-roles-v2".encodeToByteArray()

    /** Quien escribe en el grupo, firmado por el admin como la lista. [v3]: ROLES3, contador de 2 bytes. */
    data class Roles(val version: Int, val roles: List<Pair<String, Int>>, val firma: ByteArray, val v3: Boolean = false)

    private fun cuerpoRoles(version: Int, roles: List<Pair<String, Int>>): ByteArray {
        if (version < 1) throw ListaInvalida("Version de roles invalida")
        if (roles.size > MAX_MIEMBROS_PROTOCOLO) throw ListaInvalida("Demasiados roles")
        val buf = EscritorBytes(4 + 1 + roles.size * (MSG_ID_BYTES + 1))
        buf.putInt(version)
        buf.put(roles.size.toByte())
        for ((peer, rol) in roles) {
            buf.put(peer.hexToBytes(MSG_ID_BYTES))
            buf.put(rol.toByte())
        }
        return buf.array()
    }

    private fun dominioRoles(groupIdHex: String, cuerpo: ByteArray): ByteArray =
        INFO_FIRMA_ROLES + groupIdHex.hexToBytes(GROUP_ID_BYTES) + cuerpo

    fun firmarRoles(admin: IdentityKeyPair, groupIdHex: String, version: Int, roles: List<Pair<String, Int>>): Roles {
        val cuerpo = cuerpoRoles(version, roles)
        return Roles(version, roles, admin.sign(dominioRoles(groupIdHex, cuerpo)))
    }

    fun encodeRoles(r: Roles): ByteArray = cuerpoRoles(r.version, r.roles) + r.firma

    fun decodeRoles(cuerpo: ByteArray): Roles {
        try {
            val buf = LectorBytes(cuerpo)
            val version = buf.int
            if (version < 1) throw ListaInvalida("Version de roles invalida")
            val n = buf.get().toInt() and 0xFF
            if (n > MAX_MIEMBROS_PROTOCOLO) throw ListaInvalida("Demasiados roles")
            val roles = (1..n).map {
                val peer = ByteArray(MSG_ID_BYTES).also { b -> buf.get(b) }.toHex()
                val rol = buf.get().toInt() and 0xFF
                if (rol > ROL_SOLO_LECTURA) throw ListaInvalida("Rol desconocido: $rol")
                peer to rol
            }
            val firma = ByteArray(FirmaHibrida.BYTES).also { buf.get(it) }
            if (buf.hasRemaining()) throw ListaInvalida("Sobran bytes en los roles")
            return Roles(version, roles, firma)
        } catch (e: ListaInvalida) {
            throw e
        } catch (e: FaltanBytes) {
            throw ListaInvalida("Roles truncados")
        }
    }

    fun verificarRoles(r: Roles, admin: PublicIdentity, groupIdHex: String): Boolean = try {
        admin.verify(dominioRoles(groupIdHex, cuerpoRoles(r.version, r.roles)), r.firma)
    } catch (e: Exception) {
        false
    }

    // ROLES3 (docs/diseno-grupos-200.md §3.3): lo mismo con n(2) y dominio v3.
    private val INFO_FIRMA_ROLES3 = "privchat-grupo-roles-v3".encodeToByteArray()

    private fun cuerpoRoles3(version: Int, roles: List<Pair<String, Int>>): ByteArray {
        if (version < 1) throw ListaInvalida("Version de roles invalida")
        if (roles.size > MAX_MIEMBROS_PROTOCOLO_V3) throw ListaInvalida("Demasiados roles")
        val buf = EscritorBytes(4 + 2 + roles.size * (MSG_ID_BYTES + 1))
        buf.putInt(version)
        buf.putShort(roles.size.toShort())
        for ((peer, rol) in roles) {
            buf.put(peer.hexToBytes(MSG_ID_BYTES))
            buf.put(rol.toByte())
        }
        return buf.array()
    }

    private fun dominioRoles3(groupIdHex: String, cuerpo: ByteArray): ByteArray =
        INFO_FIRMA_ROLES3 + groupIdHex.hexToBytes(GROUP_ID_BYTES) + cuerpo

    fun firmarRoles3(admin: IdentityKeyPair, groupIdHex: String, version: Int, roles: List<Pair<String, Int>>): Roles {
        val cuerpo = cuerpoRoles3(version, roles)
        return Roles(version, roles, admin.sign(dominioRoles3(groupIdHex, cuerpo)), v3 = true)
    }

    fun encodeRoles3(r: Roles): ByteArray = cuerpoRoles3(r.version, r.roles) + r.firma

    fun decodeRoles3(cuerpo: ByteArray): Roles {
        try {
            val buf = LectorBytes(cuerpo)
            val version = buf.int
            if (version < 1) throw ListaInvalida("Version de roles invalida")
            val n = buf.short.toInt() and 0xFFFF
            if (n > MAX_MIEMBROS_PROTOCOLO_V3) throw ListaInvalida("Demasiados roles")
            val roles = (1..n).map {
                val peer = ByteArray(MSG_ID_BYTES).also { b -> buf.get(b) }.toHex()
                val rol = buf.get().toInt() and 0xFF
                if (rol > ROL_SOLO_LECTURA) throw ListaInvalida("Rol desconocido: $rol")
                peer to rol
            }
            val firma = ByteArray(FirmaHibrida.BYTES).also { buf.get(it) }
            if (buf.hasRemaining()) throw ListaInvalida("Sobran bytes en los roles")
            return Roles(version, roles, firma, v3 = true)
        } catch (e: ListaInvalida) {
            throw e
        } catch (e: FaltanBytes) {
            throw ListaInvalida("Roles truncados")
        }
    }

    fun verificarRoles3(r: Roles, admin: PublicIdentity, groupIdHex: String): Boolean = try {
        admin.verify(dominioRoles3(groupIdHex, cuerpoRoles3(r.version, r.roles)), r.firma)
    } catch (e: Exception) {
        false
    }

    // ---------------- PERMISOS y PETICION (1.19.0, docs/diseno-grupos-moderacion.md §2 y §3) ----------------

    /** Bits de permisos: puesto = «solo admin y moderadores»; a cero = todos. */
    const val PERMISO_ESCRIBIR = 0x0001
    const val PERMISO_ENCUESTAS = 0x0002
    const val PERMISO_REACCIONAR = 0x0004
    const val PERMISO_EDITAR = 0x0008

    /** Quien puede empezar llamadas (docs/diseno-llamadas-grupo-y-directos.md §6.1). Unirse puede cualquiera. */
    const val PERMISO_LLAMADAS = 0x0010
    private val INFO_FIRMA_PERMISOS = "privchat-grupo-permisos-v2".encodeToByteArray()

    /**
     * Los permisos granulares y quienes son moderadores, firmados por el
     * admin como la lista y los roles. Un bit de [flags] que el receptor no
     * conoce se ignora.
     */
    data class Permisos(val version: Int, val flags: Int, val moderadores: List<String>, val firma: ByteArray, val v3: Boolean = false)

    private fun cuerpoPermisos(version: Int, flags: Int, moderadores: List<String>): ByteArray {
        if (version < 1) throw ListaInvalida("Version de permisos invalida")
        if (flags !in 0..0xFFFF) throw ListaInvalida("Permisos fuera de rango")
        if (moderadores.size > MAX_MIEMBROS_PROTOCOLO) throw ListaInvalida("Demasiados moderadores")
        val buf = EscritorBytes(4 + 2 + 1 + moderadores.size * MSG_ID_BYTES)
        buf.putInt(version)
        buf.putShort(flags.toShort())
        buf.put(moderadores.size.toByte())
        for (m in moderadores) buf.put(m.hexToBytes(MSG_ID_BYTES))
        return buf.array()
    }

    private fun dominioPermisos(groupIdHex: String, cuerpo: ByteArray): ByteArray =
        INFO_FIRMA_PERMISOS + groupIdHex.hexToBytes(GROUP_ID_BYTES) + cuerpo

    fun firmarPermisos(admin: IdentityKeyPair, groupIdHex: String, version: Int, flags: Int, moderadores: List<String>): Permisos {
        val cuerpo = cuerpoPermisos(version, flags, moderadores)
        return Permisos(version, flags, moderadores, admin.sign(dominioPermisos(groupIdHex, cuerpo)))
    }

    fun encodePermisos(p: Permisos): ByteArray = cuerpoPermisos(p.version, p.flags, p.moderadores) + p.firma

    fun decodePermisos(cuerpo: ByteArray): Permisos {
        try {
            val buf = LectorBytes(cuerpo)
            val version = buf.int
            if (version < 1) throw ListaInvalida("Version de permisos invalida")
            val flags = buf.short.toInt() and 0xFFFF
            val n = buf.get().toInt() and 0xFF
            if (n > MAX_MIEMBROS_PROTOCOLO) throw ListaInvalida("Demasiados moderadores")
            val moderadores = (1..n).map { ByteArray(MSG_ID_BYTES).also { b -> buf.get(b) }.toHex() }
            val firma = ByteArray(FirmaHibrida.BYTES).also { buf.get(it) }
            if (buf.hasRemaining()) throw ListaInvalida("Sobran bytes en los permisos")
            return Permisos(version, flags, moderadores, firma)
        } catch (e: ListaInvalida) {
            throw e
        } catch (e: FaltanBytes) {
            throw ListaInvalida("Permisos truncados")
        }
    }

    fun verificarPermisos(p: Permisos, admin: PublicIdentity, groupIdHex: String): Boolean = try {
        admin.verify(dominioPermisos(groupIdHex, cuerpoPermisos(p.version, p.flags, p.moderadores)), p.firma)
    } catch (e: Exception) {
        false
    }

    // PERMISOS3 (docs/diseno-grupos-200.md §3.3): lo mismo con n(2) y dominio v3.
    private val INFO_FIRMA_PERMISOS3 = "privchat-grupo-permisos-v3".encodeToByteArray()

    private fun cuerpoPermisos3(version: Int, flags: Int, moderadores: List<String>): ByteArray {
        if (version < 1) throw ListaInvalida("Version de permisos invalida")
        if (flags !in 0..0xFFFF) throw ListaInvalida("Permisos fuera de rango")
        if (moderadores.size > MAX_MIEMBROS_PROTOCOLO_V3) throw ListaInvalida("Demasiados moderadores")
        val buf = EscritorBytes(4 + 2 + 2 + moderadores.size * MSG_ID_BYTES)
        buf.putInt(version)
        buf.putShort(flags.toShort())
        buf.putShort(moderadores.size.toShort())
        for (m in moderadores) buf.put(m.hexToBytes(MSG_ID_BYTES))
        return buf.array()
    }

    private fun dominioPermisos3(groupIdHex: String, cuerpo: ByteArray): ByteArray =
        INFO_FIRMA_PERMISOS3 + groupIdHex.hexToBytes(GROUP_ID_BYTES) + cuerpo

    fun firmarPermisos3(admin: IdentityKeyPair, groupIdHex: String, version: Int, flags: Int, moderadores: List<String>): Permisos {
        val cuerpo = cuerpoPermisos3(version, flags, moderadores)
        return Permisos(version, flags, moderadores, admin.sign(dominioPermisos3(groupIdHex, cuerpo)), v3 = true)
    }

    fun encodePermisos3(p: Permisos): ByteArray = cuerpoPermisos3(p.version, p.flags, p.moderadores) + p.firma

    fun decodePermisos3(cuerpo: ByteArray): Permisos {
        try {
            val buf = LectorBytes(cuerpo)
            val version = buf.int
            if (version < 1) throw ListaInvalida("Version de permisos invalida")
            val flags = buf.short.toInt() and 0xFFFF
            val n = buf.short.toInt() and 0xFFFF
            if (n > MAX_MIEMBROS_PROTOCOLO_V3) throw ListaInvalida("Demasiados moderadores")
            val moderadores = (1..n).map { ByteArray(MSG_ID_BYTES).also { b -> buf.get(b) }.toHex() }
            val firma = ByteArray(FirmaHibrida.BYTES).also { buf.get(it) }
            if (buf.hasRemaining()) throw ListaInvalida("Sobran bytes en los permisos")
            return Permisos(version, flags, moderadores, firma, v3 = true)
        } catch (e: ListaInvalida) {
            throw e
        } catch (e: FaltanBytes) {
            throw ListaInvalida("Permisos truncados")
        }
    }

    fun verificarPermisos3(p: Permisos, admin: PublicIdentity, groupIdHex: String): Boolean = try {
        admin.verify(dominioPermisos3(groupIdHex, cuerpoPermisos3(p.version, p.flags, p.moderadores)), p.firma)
    } catch (e: Exception) {
        false
    }

    /** Lo que un moderador puede pedirle al admin sobre un miembro. */
    const val PETICION_EXPULSAR = 1
    const val PETICION_SOLO_LECTURA = 2
    const val PETICION_PUEDE_ESCRIBIR = 3

    /**
     * 1.21.0: un moderador **propone** un miembro nuevo. Lleva su peer_id y
     * su onion, que es lo que el admin necesita para ponerlo en la lista; las
     * claves llegaran con la invitacion del candidato, atadas a ese peer_id.
     */
    const val PETICION_ANADIR = 4

    /**
     * La peticion de un moderador al admin: tipo(1) | peer_id(16) [| onion].
     * Sin firma: la autentica la sesion 1:1 por la que llega, como todo lo de
     * grupo, y el admin comprueba contra SUS permisos que quien pide es
     * moderador. La respuesta es la lista o los roles nuevos.
     *
     * [miembro] solo va en [PETICION_ANADIR]; en el resto el peer_id basta
     * porque el admin ya conoce a ese miembro.
     */
    data class Peticion(val tipo: Int, val peerId: String, val miembro: Miembro? = null)

    fun encodePeticion(p: Peticion): ByteArray {
        if (p.tipo == PETICION_ANADIR) {
            val m = requireNotNull(p.miembro) { "una peticion de añadir lleva la ficha del candidato" }
            val onion = m.onion.encodeToByteArray()
            require(onion.size <= 255) { "direccion demasiado larga" }
            val buf = EscritorBytes(1 + MSG_ID_BYTES + 1 + onion.size)
            buf.put(p.tipo.toByte())
            buf.put(m.peerId.hexToBytes(MSG_ID_BYTES))
            buf.put(onion.size.toByte())
            buf.put(onion)
            return buf.array()
        }
        return byteArrayOf(p.tipo.toByte()) + p.peerId.hexToBytes(MSG_ID_BYTES)
    }

    /** null si no cuadra: se confirma y se ignora. */
    fun decodePeticion(cuerpo: ByteArray): Peticion? {
        if (cuerpo.isEmpty()) return null
        val tipo = cuerpo[0].toInt() and 0xFF
        if (tipo == PETICION_ANADIR) {
            return try {
                val buf = LectorBytes(cuerpo, 1, cuerpo.size - 1)
                val peer = ByteArray(MSG_ID_BYTES).also { buf.get(it) }.toHex()
                val n = buf.get().toInt() and 0xFF
                val onion = ByteArray(n).also { buf.get(it) }
                if (buf.hasRemaining()) return null
                val m = Miembro(peer, onion.decodeToString())
                Peticion(tipo, m.peerId, m)
            } catch (e: Exception) {
                null
            }
        }
        if (cuerpo.size != 1 + MSG_ID_BYTES) return null
        if (tipo !in PETICION_EXPULSAR..PETICION_PUEDE_ESCRIBIR) return null
        return Peticion(tipo, cuerpo.copyOfRange(1, 1 + MSG_ID_BYTES).toHex())
    }

    // ---------------- SOLICITO e INVITACION_DE (1.21.0) ----------------

    const val PIDE_LISTA = 1
    const val PIDE_ROLES = 2
    const val PIDE_PERMISOS = 4

    /** Lo que un miembro le pide al admin cuando se ha quedado atras. */
    fun encodeSolicito(que: Int): ByteArray = byteArrayOf(que.toByte())

    fun decodeSolicito(cuerpo: ByteArray): Int? =
        if (cuerpo.size == 1) cuerpo[0].toInt() and 0xFF else null

    /**
     * El sobre que un moderador entrega a un candidato al que el admin
     * todavia no conoce: dice **quien es el admin**, lleva su identidad
     * completa (2016 bytes: el candidato no la tiene y necesita verificar
     * la firma de la lista ANTES de aceptar) y la lista firmada. El candidato
     * comprueba que la identidad es la del peer_id que dice, que la firma es
     * de esa identidad y que quien se lo entrega esta tambien en la lista;
     * el estafeta no puede falsificar nada porque no puede firmar una lista
     * que verifique con la identidad del admin.
     */
    data class InvitacionDe(val adminPeerId: String, val admin: PublicIdentity, val lista: ByteArray)

    fun encodeInvitacionDe(adminPeerIdHex: String, admin: PublicIdentity, listaBytes: ByteArray): ByteArray =
        adminPeerIdHex.hexToBytes(MSG_ID_BYTES) + admin.bytes + listaBytes

    fun decodeInvitacionDe(cuerpo: ByteArray): InvitacionDe? {
        if (cuerpo.size <= MSG_ID_BYTES + PublicIdentity.BYTES) return null
        val adminPeerId = cuerpo.copyOfRange(0, MSG_ID_BYTES).toHex()
        val admin = try {
            PublicIdentity.fromBytes(cuerpo.copyOfRange(MSG_ID_BYTES, MSG_ID_BYTES + PublicIdentity.BYTES))
        } catch (e: Exception) {
            return null
        }
        // La identidad tiene que ser la del peer_id que dice: si no, el
        // estafeta podria colar una identidad suya como «el admin».
        if (admin.peerId != adminPeerId) return null
        return InvitacionDe(adminPeerId, admin, cuerpo.copyOfRange(MSG_ID_BYTES + PublicIdentity.BYTES, cuerpo.size))
    }
}
