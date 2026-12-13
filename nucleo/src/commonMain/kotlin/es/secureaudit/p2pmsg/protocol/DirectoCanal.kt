package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.crypto.ClavePrivadaEd25519
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.MlDsa

/**
 * El **directo de canal por segmentos** (docs/diseno-llamadas-grupo-y-directos.md
 * §9; fase 5). Tres cosas, y ninguna toca lo que un canal ya hacía:
 *
 * - el **registro `DIRECTO`**: una publicación más del canal (cuerpo con tipo
 *   [Canal.CUERPO_DIRECTO]), firmada y encadenada como todas, que dice «hay un
 *   directo, se pide en este otro onion» y, al acabar, «ha terminado»;
 * - el **segmento**: seis segundos de voz, firmados con las dos claves del
 *   canal (Ed25519 dentro, ML-DSA-65 como sello) y cifrados con la clave de
 *   lectura. Solo lo abre quien lee el canal, y solo lo acepta si lo firmó el
 *   canal;
 * - `PCDV`/`PCDS`: la petición de 64 B y la respuesta de un cuanto fijo, por
 *   el onion del directo, que es un servicio aparte del del canal.
 *
 * Desde la fase 6 la petición lleva además **una reacción** (§9.6): un byte,
 * una de cuatro fijas o ninguna, que quien emite **suma** sin apuntar de quién
 * es; la respuesta devuelve los cuatro contadores y dice si la que venía en
 * esa petición se contó. Viajan dentro de los mismos 64 B y del mismo cuanto:
 * reaccionar no cambia ni el tamaño ni el ritmo de lo que se ve desde fuera.
 */
object DirectoCanal {

    /**
     * 2 desde la fase 6 (la 1, la de la fase 5, no llegó a publicarse): la
     * petición gana el byte de reacción y la respuesta los contadores. Las dos
     * versiones no se entienden: una petición de la otra no se contesta.
     */
    const val VERSION: Byte = 2

    private val MAGIA_PETICION = "PCDV".encodeToByteArray()
    private val MAGIA_RESPUESTA = "PCDS".encodeToByteArray()

    const val ID_BYTES = 16

    /** Lo que dura un segmento de voz, y las tramas Opus de 20 ms que lleva. */
    const val SEGUNDOS_VOZ = 6
    const val TRAMAS_POR_SEGMENTO = SEGUNDOS_VOZ * 50

    /** Una trama Opus de la casa (12 kbit/s, 20 ms) no pasa de esto: es el tope de las llamadas. */
    const val MAX_TRAMA = 32

    /** El cuanto de la respuesta de un directo de voz: el segundo de los de un canal. Todas las respuestas miden esto. */
    const val CUANTO_VOZ = 16 * 1024

    /**
     * Con vídeo (fase 7, §9.9): diez segundos por segmento —500 tramas de voz y
     * los fotogramas H.264 de ese rato, el primero clave— en un cuanto de
     * 256 KB. Lo que no lleva segmento (aún no, lleno, terminado) sigue yendo
     * en el cuanto pequeño: que al emisor no le cueste 256 KB decir «no».
     */
    const val SEGUNDOS_VIDEO = 10
    const val CUANTO_VIDEO = 256 * 1024

    /** El mayor fotograma que cabe en un segmento (el tope de las videollamadas) y cuántos como mucho. */
    const val MAX_FOTOGRAMA = 120_000
    const val MAX_FOTOGRAMAS = 1_000

    /** Lo que un fotograma puede ir más allá del final de su segmento (el clave del siguiente tarda en salir). */
    const val MAX_T_FOTOGRAMA_MS = 0xFFFF

    /** Tramas de voz de un segmento de [segundos]. */
    fun tramasDe(segundos: Int): Int = segundos * 50

    /** `n_segmento` de «el último que tengas». */
    const val EL_ULTIMO = -1

    /** Cuánto se sirve lo guardado desde que el directo termina. */
    const val GUARDADO_MS = 24 * 60 * 60 * 1000L

    /** Un directo que no ha dicho que termina deja de ofrecerse a las cuatro horas: lo mismo que la tarjeta de una llamada. */
    const val CADUCA_MS = 4 * 60 * 60 * 1000L

    /** Las reacciones del §9.6: cuatro fijas, 1..[REACCIONES]; 0 = ninguna. El orden es el de la pantalla: ❤ 👍 😮 👏. */
    const val REACCIONES = 4
    const val SIN_REACCION = 0

    /** Cada contador viaja en dos bytes y se queda en este tope: no da la vuelta. */
    const val MAX_CONTADOR = 0xFFFF

    /** Marcas del registro. */
    const val MARCA_VOZ = 0x01
    const val MARCA_VIDEO = 0x02
    const val MARCA_SE_GUARDA = 0x04
    const val MARCA_TERMINADO = 0x08

    private val INFO_FIRMA = "privchat-canal-directo-v1".encodeToByteArray()
    private val INFO_ONION = "privchat-canal-directo-onion-v1".encodeToByteArray()

    private fun aad(canalHash: ByteArray): ByteArray = INFO_FIRMA + canalHash

    // ---------------- El registro DIRECTO ----------------

    /**
     * Lo que el canal publica al empezar y al terminar un directo.
     *
     *   id_directo(16) | marcas(1) | segundos_por_segmento(1) | onion(56) |
     *   empezo_ms(8) | n_segmentos(4) | seq_aviso(4)
     *
     * **Con vídeo** (marca [MARCA_VIDEO]; fase 7) el registro lleva detrás
     * `cuanto_kb(2)`, lo que mide en KiB la respuesta de un segmento (256), y
     * mide por tanto 92 B en vez de 90. No es un adorno: un lector que no sabe
     * de vídeo (la fase 6) solo acepta registros de 90 B justos, así que este
     * **no lo reconoce** y lo pinta como cualquier publicación que no entiende
     * («⚠», junto a la línea «hace falta una versión más nueva»), en vez de
     * ofrecer «Entrar» a algo que no sabría abrir. Un registro sin la marca es
     * byte a byte el de la fase 5.
     *
     * [nSegmentos] es 0 mientras se emite y el total al terminar. [seqAviso]
     * es la publicación de texto que el emisor pone para los lectores que no
     * conocen este registro («hace falta una versión más nueva»): quien sí lo
     * conoce la esconde. -1 = no hay.
     */
    data class Registro(
        val id: ByteArray,
        val marcas: Int,
        val segundosPorSegmento: Int,
        val onion: String,
        val empezoMs: Long,
        val nSegmentos: Int,
        val seqAviso: Int,
    ) {
        val idHex: String get() = id.aHex()
        val terminado: Boolean get() = marcas and MARCA_TERMINADO != 0
        val seGuarda: Boolean get() = marcas and MARCA_SE_GUARDA != 0
        val conVideo: Boolean get() = marcas and MARCA_VIDEO != 0

        override fun equals(other: Any?): Boolean = other is Registro && id.contentEquals(other.id) && marcas == other.marcas &&
            segundosPorSegmento == other.segundosPorSegmento && onion == other.onion && empezoMs == other.empezoMs &&
            nSegmentos == other.nSegmentos && seqAviso == other.seqAviso

        override fun hashCode(): Int = id.contentHashCode() * 31 + marcas
    }

    private const val ONION_BYTES = 56 + ".onion".length
    private const val REGISTRO_BYTES = ID_BYTES + 1 + 1 + 56 + 8 + 4 + 4

    /** El de un directo con vídeo: el mismo, y detrás `cuanto_kb(2)`. */
    private const val REGISTRO_VIDEO_BYTES = REGISTRO_BYTES + 2

    fun encodeRegistro(r: Registro): ByteArray {
        require(r.id.size == ID_BYTES) { "id de directo de ${r.id.size} bytes" }
        require(r.onion.length == ONION_BYTES && r.onion.endsWith(".onion")) { "onion del directo invalido" }
        require(r.segundosPorSegmento in 1..60) { "segundos por segmento fuera de rango" }
        require(r.nSegmentos >= 0) { "n de segmentos negativo" }
        val buf = EscritorBytes(if (r.conVideo) REGISTRO_VIDEO_BYTES else REGISTRO_BYTES)
        buf.put(r.id)
        buf.put(r.marcas.toByte())
        buf.put(r.segundosPorSegmento.toByte())
        buf.put(r.onion.removeSuffix(".onion").encodeToByteArray())
        buf.putLong(r.empezoMs)
        buf.putInt(r.nSegmentos)
        buf.putInt(r.seqAviso)
        if (r.conVideo) buf.putShort((CUANTO_VIDEO / 1024).toShort())
        return buf.array()
    }

    /** null si no cuadra. Nunca lanza: un registro raro es un registro que no se pinta. */
    fun decodeRegistro(media: ByteArray): Registro? {
        if (media.size != REGISTRO_BYTES && media.size != REGISTRO_VIDEO_BYTES) return null
        return try {
            val buf = LectorBytes(media)
            val id = ByteArray(ID_BYTES).also { buf.get(it) }
            val marcas = buf.get().toInt() and 0xFF
            val segundos = buf.get().toInt() and 0xFF
            val onion = ByteArray(56).also { buf.get(it) }.decodeToString()
            val empezo = buf.long
            val n = buf.int
            val seqAviso = buf.int
            // La talla y la marca dicen lo mismo, o no es un registro: el corto nunca lleva vídeo y el largo siempre, con el cuanto que se conoce.
            val conVideo = marcas and MARCA_VIDEO != 0
            if (conVideo != (media.size == REGISTRO_VIDEO_BYTES)) return null
            if (conVideo && (buf.short.toInt() and 0xFFFF) != CUANTO_VIDEO / 1024) return null
            if (segundos !in 1..60 || n < 0 || empezo <= 0) return null
            if (onion.length != 56 || onion.any { it !in 'a'..'z' && it !in '2'..'7' }) return null
            Registro(id, marcas, segundos, "$onion.onion", empezo, n, seqAviso)
        } catch (e: Exception) {
            null
        }
    }

    fun encodeCuerpo(r: Registro): ByteArray = Canal.encodeCuerpoMedia(Canal.CUERPO_DIRECTO, "", encodeRegistro(r))

    fun esCuerpoDirecto(cuerpo: ByteArray): Boolean =
        cuerpo.size >= 2 && cuerpo[0] == Canal.MAGIA_CUERPO && cuerpo[1] == Canal.CUERPO_DIRECTO

    /** El registro de un cuerpo, o null si no lo es (o no cuadra). Nunca lanza. */
    fun registroDe(cuerpo: ByteArray): Registro? {
        if (!esCuerpoDirecto(cuerpo)) return null
        val media = try {
            Canal.decodeCuerpoMedia(cuerpo)?.media ?: return null
        } catch (e: Canal.CanalInvalido) {
            return null
        }
        return decodeRegistro(media)
    }

    /**
     * La semilla del onion de un directo: sale de la del canal y del id del
     * directo, así que es **otro onion en cada emisión** y no hay que guardar
     * ninguna clave más para seguir sirviendo lo guardado tras reiniciar.
     */
    fun semillaOnion(semillaCanal: ByteArray, id: ByteArray): ByteArray {
        require(semillaCanal.size == 32 && id.size == ID_BYTES)
        return CryptoPrimitives.hkdf(semillaCanal, id, INFO_ONION, 32)
    }

    // ---------------- El segmento ----------------

    /**
     * Un segmento, en claro:
     *
     *   claro    = id_directo(16) | n(4) | marcas(1) | n_tramas(2) | [len(1) | trama]×n_tramas
     *   segmento = AEAD(clave de etapa, aad, claro | firma_ed(64))
     *   sello    = AEAD(clave de etapa, aad, n(4) | ML-DSA-65(dominio ‖ canal_hash ‖ claro))
     *
     * Las dos firmas son las del canal, sobre lo mismo. Nada se acepta con
     * una sola, igual que una publicación.
     *
     * **Con vídeo** (`marcas` lleva [MARCA_VIDEO]; fase 7), el claro sigue:
     *
     *   … | n_fotogramas(2) | [t_ms(2) | marcas(1) | len(3) | datos]×n_fotogramas
     *
     * `t_ms`: cuándo toca ese fotograma, en milisegundos desde la primera
     * trama de voz **de este segmento**: la imagen va al paso de la voz, que
     * es el reloj. `marcas`: bit 0 = clave; bits 1-2 = giro en cuartos de
     * vuelta (como en una videollamada). El primero es clave y lleva su
     * SPS/PPS: cada segmento se descodifica solo. Un segmento sin la marca es
     * byte a byte el de la fase 5.
     */
    class Segmento(
        val id: ByteArray, val n: Int, val marcas: Int, val tramas: List<ByteArray>,
        val fotogramas: List<FotogramaVideo> = emptyList(),
    ) {
        val conVideo: Boolean get() = marcas and MARCA_VIDEO != 0
    }

    /** Un fotograma H.264 (Annex-B) dentro de un segmento. [tMs]: desde la primera trama de voz del segmento. */
    class FotogramaVideo(val tMs: Int, val clave: Boolean, val giro: Int, val datos: ByteArray) {
        /** Lo que ocupa en el claro. */
        val enClaro: Int get() = CABECERA_FOTOGRAMA + datos.size
    }

    const val CABECERA_FOTOGRAMA = 2 + 1 + 3

    /** Un segmento listo para servir: cifrado, con su sello cifrado. */
    class Servible(val cifrado: ByteArray, val sello: ByteArray)

    /** Lo que añade el cifrado de la casa a un claro: el nonce y la etiqueta. */
    private const val AEAD_MAS = 12 + 16

    /**
     * Cuántos bytes de fotogramas (con sus cabeceras) caben en un segmento de
     * vídeo con [nTramas] tramas de voz de hasta [MAX_TRAMA] bytes, para que
     * la respuesta entera quepa en [CUANTO_VIDEO]. Quien emite recorta ahí.
     */
    fun cabeDeVideo(nTramas: Int): Int {
        val cabeceraRespuesta = 4 + 1 + 1 + 4 + 4 + 4 + REACCIONES * 2 + 1 + 4 + 4
        val sello = 4 + MlDsa.SIGNATURE_BYTES + AEAD_MAS
        val claroFijo = ID_BYTES + 4 + 1 + 2 + nTramas * (1 + MAX_TRAMA) + 2
        return CUANTO_VIDEO - cabeceraRespuesta - sello - AEAD_MAS - 64 - claroFijo
    }

    private fun claroDe(s: Segmento): ByteArray {
        require(s.id.size == ID_BYTES && s.n >= 0)
        require(s.tramas.size <= 0xFFFF)
        require(s.conVideo || s.fotogramas.isEmpty()) { "fotogramas en un segmento sin la marca de vídeo" }
        require(s.fotogramas.size <= MAX_FOTOGRAMAS) { "${s.fotogramas.size} fotogramas en un segmento" }
        val buf = EscritorBytes(
            ID_BYTES + 4 + 1 + 2 + s.tramas.sumOf { 1 + it.size } + (if (s.conVideo) 2 + s.fotogramas.sumOf { it.enClaro } else 0),
        )
        buf.put(s.id)
        buf.putInt(s.n)
        buf.put(s.marcas.toByte())
        buf.putShort(s.tramas.size.toShort())
        for (t in s.tramas) {
            require(t.size in 1..MAX_TRAMA) { "trama de ${t.size} bytes" }
            buf.put(t.size.toByte())
            buf.put(t)
        }
        if (s.conVideo) {
            buf.putShort(s.fotogramas.size.toShort())
            for (f in s.fotogramas) {
                require(f.datos.size in 1..MAX_FOTOGRAMA) { "fotograma de ${f.datos.size} bytes" }
                require(f.tMs in 0..MAX_T_FOTOGRAMA_MS) { "fotograma a los ${f.tMs} ms" }
                buf.putShort(f.tMs.toShort())
                buf.put(((if (f.clave) 1 else 0) or ((f.giro / 90 and 3) shl 1)).toByte())
                buf.put((f.datos.size shr 16).toByte()).put((f.datos.size shr 8).toByte()).put(f.datos.size.toByte())
                buf.put(f.datos)
            }
        }
        return buf.array()
    }

    private fun mensajeFirmado(canalHash: ByteArray, claro: ByteArray): ByteArray = INFO_FIRMA + canalHash + claro

    /** Firma (con las dos claves del canal) y cifra un segmento. */
    fun sellar(
        privadaEd25519: ClavePrivadaEd25519,
        semillaMlDsa: ByteArray,
        canalHash: ByteArray,
        claveEtapa: ByteArray,
        segmento: Segmento,
    ): Servible {
        val claro = claroDe(segmento)
        val mensaje = mensajeFirmado(canalHash, claro)
        val firmaEd = CryptoPrimitives.sign(privadaEd25519, mensaje)
        val firmaPq = MlDsa.firmar(semillaMlDsa, mensaje)
        val cifrado = CryptoPrimitives.aeadEncrypt(claveEtapa, aad(canalHash), claro + firmaEd)
        val sello = CryptoPrimitives.aeadEncrypt(
            claveEtapa, aad(canalHash),
            EscritorBytes(4 + MlDsa.SIGNATURE_BYTES).putInt(segmento.n).put(firmaPq).array(),
        )
        return Servible(cifrado, sello)
    }

    class SegmentoInvalido(mensaje: String, causa: Throwable? = null) : Exception(mensaje, causa)

    /**
     * Abre y **verifica** un segmento recibido: descifra con [claveEtapa],
     * comprueba la firma Ed25519 y el sello ML-DSA contra [identidad], y que
     * sea el segmento [nEsperado] del directo [idEsperado]. Lanza
     * [SegmentoInvalido] en cuanto algo no cuadra; lo que devuelve está
     * verificado entero.
     */
    fun abrir(
        identidad: Canal.IdentidadCanal,
        claveEtapa: ByteArray,
        servible: Servible,
        idEsperado: ByteArray,
        nEsperado: Int,
    ): Segmento {
        val canalHash = identidad.canalHash
        val registro = try {
            CryptoPrimitives.aeadDecrypt(claveEtapa, aad(canalHash), servible.cifrado)
        } catch (e: Exception) {
            throw SegmentoInvalido("el segmento no descifra con la clave del canal", e)
        }
        if (registro.size < ID_BYTES + 4 + 1 + 2 + 64) throw SegmentoInvalido("segmento truncado")
        val claro = registro.copyOfRange(0, registro.size - 64)
        val firmaEd = registro.copyOfRange(registro.size - 64, registro.size)
        val mensaje = mensajeFirmado(canalHash, claro)
        val edOk = try {
            CryptoPrimitives.verify(CryptoPrimitives.rawToEd25519PublicKey(identidad.ed25519), mensaje, firmaEd)
        } catch (e: Exception) {
            false
        }
        if (!edOk) throw SegmentoInvalido("la firma Ed25519 del segmento no es del canal")
        val selloClaro = try {
            CryptoPrimitives.aeadDecrypt(claveEtapa, aad(canalHash), servible.sello)
        } catch (e: Exception) {
            throw SegmentoInvalido("el sello del segmento no descifra", e)
        }
        if (selloClaro.size != 4 + MlDsa.SIGNATURE_BYTES) throw SegmentoInvalido("sello con talla invalida")
        val nSello = LectorBytes(selloClaro, 0, 4).int
        val firmaPq = selloClaro.copyOfRange(4, selloClaro.size)
        if (!MlDsa.verificar(identidad.mlDsa, mensaje, firmaPq)) throw SegmentoInvalido("el sello ML-DSA del segmento no es del canal")
        try {
            val buf = LectorBytes(claro)
            val id = ByteArray(ID_BYTES).also { buf.get(it) }
            val n = buf.int
            val marcas = buf.get().toInt() and 0xFF
            val cuantas = buf.short.toInt() and 0xFFFF
            if (!id.contentEquals(idEsperado)) throw SegmentoInvalido("segmento de otro directo")
            if (n != nEsperado || nSello != n) throw SegmentoInvalido("segmento $n donde se pidio el $nEsperado")
            val tramas = ArrayList<ByteArray>(cuantas)
            repeat(cuantas) {
                val len = buf.get().toInt() and 0xFF
                if (len !in 1..MAX_TRAMA) throw SegmentoInvalido("trama de $len bytes")
                tramas.add(ByteArray(len).also { buf.get(it) })
            }
            val fotogramas = ArrayList<FotogramaVideo>()
            if (marcas and MARCA_VIDEO != 0) {
                val cuantos = buf.short.toInt() and 0xFFFF
                if (cuantos > MAX_FOTOGRAMAS) throw SegmentoInvalido("$cuantos fotogramas en un segmento")
                repeat(cuantos) {
                    val t = buf.short.toInt() and 0xFFFF
                    val m = buf.get().toInt() and 0xFF
                    val largo = ((buf.get().toInt() and 0xFF) shl 16) or ((buf.get().toInt() and 0xFF) shl 8) or (buf.get().toInt() and 0xFF)
                    if (largo !in 1..MAX_FOTOGRAMA) throw SegmentoInvalido("fotograma de $largo bytes")
                    fotogramas.add(FotogramaVideo(t, m and 1 != 0, ((m shr 1) and 3) * 90, ByteArray(largo).also { buf.get(it) }))
                }
            }
            if (buf.hasRemaining()) throw SegmentoInvalido("sobran bytes en el segmento")
            return Segmento(id, n, marcas, tramas, fotogramas)
        } catch (e: FaltanBytes) {
            throw SegmentoInvalido("segmento truncado", e)
        }
    }

    // ---------------- PCDV: la petición ----------------

    const val PETICION_BYTES = Canal.PETICION_BYTES

    /**
     * La petición, SIEMPRE de 64 B:
     *
     *   "PCDV"(4) | version(1) | id_directo(8) | n_segmento(4) | pase(8) | reaccion(1) | relleno al azar
     *
     * [reaccion]: 0 = ninguna; 1..[REACCIONES] = una de las cuatro. Una por
     * petición, y la petición es la misma de pedir el segmento: reaccionar no
     * manda nada aparte. Un valor fuera de rango se lee como «ninguna».
     *
     * [pase] son ocho bytes al azar que el espectador saca al entrar y repite
     * mientras mira: es lo único con lo que quien emite puede contar cuántos
     * miran y respetar el aforo, porque cada petición llega por un flujo
     * nuevo. No es una identidad: no sale de nada, no se guarda y cambia cada
     * vez que se entra. Dice lo mismo que ya decía el circuito (§9.4, G6).
     */
    class Peticion(val idCorto: ByteArray, val n: Int, val pase: ByteArray, val reaccion: Int)

    fun encodePeticion(id: ByteArray, n: Int, pase: ByteArray, reaccion: Int = SIN_REACCION): ByteArray {
        require(id.size == ID_BYTES && pase.size == 8)
        require(reaccion in SIN_REACCION..REACCIONES) { "reaccion fuera de rango: $reaccion" }
        val buf = EscritorBytes(PETICION_BYTES)
        buf.put(MAGIA_PETICION)
        buf.put(VERSION)
        buf.put(id.copyOf(8))
        buf.putInt(n)
        buf.put(pase)
        buf.put(reaccion.toByte())
        buf.put(CryptoPrimitives.randomBytes(PETICION_BYTES - buf.position()))
        return buf.array()
    }

    /** null = no es una petición válida; el servicio no contesta nada. */
    fun decodePeticion(bytes: ByteArray): Peticion? {
        if (bytes.size != PETICION_BYTES) return null
        if (!bytes.copyOfRange(0, 4).contentEquals(MAGIA_PETICION)) return null
        if (bytes[4] != VERSION) return null
        val n = LectorBytes(bytes, 13, 4).int
        if (n < EL_ULTIMO) return null
        val reaccion = (bytes[25].toInt() and 0xFF).let { if (it in 1..REACCIONES) it else SIN_REACCION }
        return Peticion(bytes.copyOfRange(5, 13), n, bytes.copyOfRange(17, 25), reaccion)
    }

    // ---------------- PCDS: la respuesta ----------------

    /** Va el segmento pedido. */
    const val ESTADO_SEGMENTO: Byte = 0

    /** Ese segmento aún no existe: vuelve dentro de `falta_ms`. */
    const val ESTADO_AUN_NO: Byte = 1

    /** El aforo está completo. */
    const val ESTADO_LLENO: Byte = 2

    /** El directo terminó y ese segmento no existe: no hay más. */
    const val ESTADO_TERMINADO: Byte = 3

    /** Ese segmento existió y ya no se sirve (el directo no se guarda, o lo guardado caducó). */
    const val ESTADO_YA_NO: Byte = 4

    /**
     * Ese segmento existe, pero quien emite ha llegado a su tope de subida
     * (O273): vuelve dentro de `falta_ms`. Va en el cuanto pequeño.
     */
    const val ESTADO_DESPACIO: Byte = 5

    /**
     * La respuesta, siempre de [CUANTO_VOZ] bytes, lleve lo que lleve:
     *
     *   "PCDS"(4) | version(1) | estado(1) | n(4) | n_ultimo(4) | falta_ms(4) |
     *   reacciones(4 × 2) | contada(1) |
     *   len(4) | segmento | len_sello(4) | sello | relleno al azar
     *
     * [nUltimo] es el último segmento que existe (-1 = ninguno todavía) y
     * [faltaMs] lo que se calcula que tarda el siguiente: con eso el
     * espectador sabe cuándo volver sin sondear a ciegas.
     *
     * [reacciones]: cuántas lleva sumadas el directo de cada una de las
     * cuatro, hasta [MAX_CONTADOR]. [contada]: si la reacción que venía en
     * esta petición se ha sumado; si no (iba demasiado seguida de la anterior),
     * quien mira la manda otra vez con la petición siguiente. No dice nada de
     * las de los demás.
     */
    class Respuesta(
        val estado: Byte, val n: Int, val nUltimo: Int, val faltaMs: Int, val servible: Servible?,
        val reacciones: List<Int> = SIN_REACCIONES, val contada: Boolean = false,
    )

    /** Cuatro ceros. */
    val SIN_REACCIONES: List<Int> = List(REACCIONES) { 0 }

    fun encodeRespuesta(
        estado: Byte, n: Int, nUltimo: Int, faltaMs: Int, servible: Servible?, cuanto: Int = CUANTO_VOZ,
        reacciones: List<Int> = SIN_REACCIONES, contada: Boolean = false,
    ): ByteArray {
        val cabe = 4 + 1 + 1 + 4 + 4 + 4 + REACCIONES * 2 + 1 + 4 + (servible?.cifrado?.size ?: 0) + 4 + (servible?.sello?.size ?: 0)
        require(cabe <= cuanto) { "el segmento no cabe en el cuanto: $cabe bytes" }
        require(estado != ESTADO_SEGMENTO || servible != null) { "respuesta de segmento sin segmento" }
        require(reacciones.size == REACCIONES) { "hacen falta $REACCIONES contadores" }
        val buf = EscritorBytes(cuanto)
        buf.put(MAGIA_RESPUESTA)
        buf.put(VERSION)
        buf.put(estado)
        buf.putInt(n)
        buf.putInt(nUltimo)
        buf.putInt(faltaMs.coerceAtLeast(0))
        for (c in reacciones) buf.putShort(c.coerceIn(0, MAX_CONTADOR).toShort())
        buf.put(if (contada) 1 else 0)
        buf.putInt(servible?.cifrado?.size ?: 0)
        servible?.let { buf.put(it.cifrado) }
        buf.putInt(servible?.sello?.size ?: 0)
        servible?.let { buf.put(it.sello) }
        buf.put(CryptoPrimitives.randomBytes(buf.remaining()))
        return buf.array()
    }

    /** null si no es una respuesta de directo bien formada. Nunca lanza. */
    fun decodeRespuesta(bytes: ByteArray): Respuesta? {
        if (bytes.size < 26 + REACCIONES * 2 + 1) return null
        return try {
            val buf = LectorBytes(bytes)
            val magia = ByteArray(4).also { buf.get(it) }
            if (!magia.contentEquals(MAGIA_RESPUESTA)) return null
            if (buf.get() != VERSION) return null
            val estado = buf.get()
            val n = buf.int
            val nUltimo = buf.int
            val falta = buf.int
            val reacciones = List(REACCIONES) { buf.short.toInt() and 0xFFFF }
            val contada = buf.get().toInt() == 1
            val len = buf.int
            if (len < 0 || len > buf.remaining()) return null
            val cifrado = ByteArray(len).also { buf.get(it) }
            val lenSello = buf.int
            if (lenSello < 0 || lenSello > buf.remaining()) return null
            val sello = ByteArray(lenSello).also { buf.get(it) }
            if (estado == ESTADO_SEGMENTO && (len == 0 || lenSello == 0)) return null
            if (falta < 0 || nUltimo < -1) return null
            Respuesta(estado, n, nUltimo, falta, if (len > 0 && lenSello > 0) Servible(cifrado, sello) else null, reacciones, contada)
        } catch (e: Exception) {
            null
        }
    }
}
