package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.MlDsa
import es.secureaudit.p2pmsg.crypto.ClavePrivadaEd25519
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes
import es.secureaudit.p2pmsg.comun.latin1
import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.comun.Base64Url

/**
 * Protocolo de canales v2 (docs/diseno-canales.md; cambios de PrivChat 2.0 en
 * docs/diseno-firmas-postcuanticas.md §4.5). Nada de esto pasa por la
 * mensajeria: viaja por flujos del servicio onion PROPIO de cada canal, con
 * su propia magia, y muere con el flujo.
 *
 * Las publicaciones van **firmadas hacia dentro y cifradas hacia fuera**:
 * cada registro lleva la firma Ed25519 del canal, y cada respuesta lleva
 * ademas un **sello ML-DSA-65** del ultimo registro servido, que por la
 * cadena de hashes cubre todos los anteriores. Nada se acepta con Ed25519
 * sola: el lector exige las dos, en cada sondeo, tambien en la epoca abierta.
 * El cifrado es ChaCha20-Poly1305 bajo la clave de lectura que viaja en la
 * invitacion.
 *
 * La identidad del canal son sus dos claves de firma, y **viajan en la
 * cabecera**, no en la invitacion: la invitacion lleva su hash (256 bits
 * atan lo mismo que las claves enteras) y asi sigue cabiendo en un solo QR,
 * que es lo que un objeto hecho para difundirse necesita.
 *
 * El lector pide por **epocas** (bloques de [POSTS_POR_EPOCA]), no por
 * cursores exactos: todos los lectores al dia piden lo mismo y son
 * indistinguibles entre si — es la mitigacion central del metadato del
 * lector (§2 del diseño).
 */
object Canal {

    /** Version de peticion y respuesta. 2 desde PrivChat 2.0. */
    const val VERSION: Byte = 2

    /** Version de la invitacion. 3 desde PrivChat 2.0: `canal_hash` y `desde_seq` siempre. */
    const val VERSION_INVITACION: Byte = 3

    private val MAGIA_INVITACION = "PCC".encodeToByteArray()
    private const val MAGIA_INVITACION_ASCII = "PCC"
    private val MAGIA_PETICION = "PCCF".encodeToByteArray()
    private val MAGIA_RESPUESTA = "PCCR".encodeToByteArray()

    /** Cuantas publicaciones agrupa una epoca. */
    const val POSTS_POR_EPOCA = 32

    /** Tope del texto de una publicacion, holgado y acotado. */
    const val MAX_TEXTO_BYTES = 12 * 1024

    const val MAX_NOMBRE_BYTES = 64

    /** Toda peticion se rellena a este tamano: todas identicas en el cable. */
    const val PETICION_BYTES = 64

    /**
     * Tamanos fijos de respuesta, del mas comun al mayor. La respuesta se
     * rellena al menor en el que quepa: el tamano no cuenta cuantos posts van
     * dentro con mas precision que el bucket, igual que en la mensajeria.
     * Con el sello de 3309 bytes, el de 2 KB pasa a ser el de la respuesta
     * vacia —la mayoria de los sondeos— y cualquier respuesta con registros
     * va en el de 16 KB o mas. El de 1 MB existe por las fotos (lote 2); la
     * capa Rust admite hasta 2 MB (MAX_MESSAGE_BYTES).
     */
    val BUCKETS_RESPUESTA = listOf(2 * 1024, 16 * 1024, 256 * 1024, 1024 * 1024)

    /** Tope de los bytes de media de un post (deja sitio a pie y sobrecargas
     * dentro del bucket de 1 MB). Las fotos se recomprimen hasta caber. */
    const val MAX_MEDIA_BYTES = 900 * 1024

    /** Separacion de dominio de la firma de publicaciones: la misma para las dos firmas. */
    private val INFO_FIRMA = "privchat-canal-post-v2".encodeToByteArray()

    /** Separacion de dominio del hash de identidad del canal. */
    private val INFO_ID = "privchat-canal-id-v2".encodeToByteArray()

    /** Separacion de dominio de la cadena de etapas. */
    private val INFO_ETAPA = "privchat-canal-etapa-v1".encodeToByteArray()

    /**
     * Cuantas derivaciones hacia delante prueba un lector antes de dar la
     * clave por caducada. 512 etapas es mucho mas de lo que un canal humano
     * rota, y 512 AEAD fallidos sobre 1 KB son medio milisegundo: el tope
     * esta para que un corte no cueste una busqueda infinita, no porque se
     * espere llegar a el.
     */
    const val MAX_ETAPAS_ADELANTE = 512

    /**
     * La cadena de etapas: `K_{n+1} = HKDF(K_n)`
     * (docs/diseno-canales-rotacion.md §2).
     *
     * **Solo va hacia delante, y ahi esta todo el valor**: un lector que
     * entra con `K_3` deriva `K_4`, `K_5`… sin pedir nada, pero no hay
     * manera de volver a `K_2`, asi que no puede leer lo publicado antes de
     * entrar. Lo que NO hace es echar a quien ya tenia `K_3`: para eso hace
     * falta un corte (una raiz nueva aleatoria), que expulsa a todos.
     */
    fun derivarEtapa(clave: ByteArray): ByteArray {
        require(clave.size == 32) { "clave de etapa de 32 bytes" }
        return CryptoPrimitives.hkdf(clave, ByteArray(0), INFO_ETAPA, 32)
    }

    class CanalInvalido(mensaje: String, causa: Throwable? = null) : Exception(mensaje, causa)

    // ---------------- Identidad del canal ----------------

    /**
     * Las dos claves de firma del canal. Su hash es lo que la invitacion
     * ancla y lo que el lector comprueba al recibir la cabecera.
     */
    data class IdentidadCanal(val ed25519: ByteArray, val mlDsa: ByteArray) {
        init {
            require(ed25519.size == 32) { "clave Ed25519 de canal de ${ed25519.size} bytes" }
            require(mlDsa.size == MlDsa.PUBLIC_KEY_BYTES) { "clave ML-DSA de canal de ${mlDsa.size} bytes" }
        }

        val bytes: ByteArray get() = ed25519 + mlDsa
        val canalHash: ByteArray by lazy { sha256(INFO_ID + bytes) }
        val canalId: String get() = canalId(canalHash)

        override fun equals(other: Any?): Boolean = other is IdentidadCanal && bytes.contentEquals(other.bytes)
        override fun hashCode(): Int = bytes.contentHashCode()

        companion object {
            const val BYTES = 32 + MlDsa.PUBLIC_KEY_BYTES
        }
    }

    /** El identificador local de un canal: los 16 primeros bytes de su hash, en hex. */
    fun canalId(canalHash: ByteArray): String {
        require(canalHash.size == 32) { "canal_hash de ${canalHash.size} bytes" }
        return canalHash.copyOf(16).aHex()
    }

    /** El AAD ata cada cifrado a SU canal: un registro trasplantado desde
     * otro canal con la misma clave de lectura (no deberia existir, pero
     * gratis es) no descifra. */
    private fun aad(canalHash: ByteArray): ByteArray =
        "privchat-canal-v2".encodeToByteArray() + canalHash

    // ---------------- Invitacion ----------------

    /**
     * Lo que se comparte para suscribirse. A diferencia de las invitaciones
     * 1:1, esta **existe para difundirse**: quien tiene la clave de lectura,
     * lee; el onion sin la clave solo entrega ruido.
     *
     *   "PCC"(3) | 03 | onion(1+len) | clave_lectura(32) | canal_hash(32) |
     *   desde_seq(4) | nombre_sugerido(1+len)
     *
     * [desdeSeq] es la primera publicacion que esta clave abre: 0 = desde el
     * principio. El lector arranca su cursor ahi y NO se descarga un archivo
     * que no puede abrir.
     */
    data class Invitacion(
        val onion: String,
        val claveLectura: ByteArray,
        val canalHash: ByteArray,
        val nombreSugerido: String,
        val desdeSeq: Int = 0,
    ) {
        val canalId: String get() = canalId(canalHash)
    }

    fun encodeInvitacion(inv: Invitacion): String =
        Base64Url.codificar(encodeInvitacionBytes(inv))

    fun encodeInvitacionBytes(inv: Invitacion): ByteArray {
        require(inv.claveLectura.size == 32) { "clave de lectura de 32 bytes" }
        require(inv.canalHash.size == 32) { "hash de canal de 32 bytes" }
        require(inv.desdeSeq >= 0) { "desde_seq negativo" }
        val onion = inv.onion.encodeToByteArray()
        require(onion.size in 1..255) { "direccion del canal invalida" }
        val nombre = inv.nombreSugerido.encodeToByteArray().take(MAX_NOMBRE_BYTES).toByteArray()
        val buf = EscritorBytes(3 + 1 + 1 + onion.size + 32 + 32 + 4 + 1 + nombre.size)
        buf.put(MAGIA_INVITACION)
        buf.put(VERSION_INVITACION)
        buf.put(onion.size.toByte())
        buf.put(onion)
        buf.put(inv.claveLectura)
        buf.put(inv.canalHash)
        buf.putInt(inv.desdeSeq)
        buf.put(nombre.size.toByte())
        buf.put(nombre)
        return buf.array()
    }

    /** true si el texto (pegado o escaneado) parece una invitacion de canal,
     * en cualquiera de sus dos formas. Para enrutar sin intentar decodificar. */
    fun pareceInvitacion(texto: String): Boolean {
        val limpio = texto.trim()
        return limpio.startsWith(MAGIA_INVITACION_ASCII) || limpio.startsWith("UEND")
    }

    /** La forma pegable de lo escaneado, como Invitation.asPastableText: los
     * bytes crudos del QR no se pueden enseñar ni reenviar; el base64 si. */
    fun asPastableText(raw: String): String {
        val limpio = raw.trim()
        if (!limpio.startsWith(MAGIA_INVITACION_ASCII)) return limpio
        return Base64Url.codificar(latin1(limpio))
    }

    /** Acepta las dos formas, como las invitaciones 1:1: bytes crudos (QR,
     * empiezan por "PCC") o su base64 (texto pegable, empieza por "UEND"). */
    fun decodeInvitacion(texto: String): Invitacion {
        val limpio = texto.trim()
        val raw = try {
            if (limpio.startsWith(MAGIA_INVITACION_ASCII)) {
                latin1(limpio)
            } else {
                Base64Url.descodificar(limpio)
            }
        } catch (e: Exception) {
            throw CanalInvalido("Eso no es una invitacion de canal", e)
        }
        try {
            val buf = LectorBytes(raw)
            val magia = ByteArray(3).also { buf.get(it) }
            if (!magia.contentEquals(MAGIA_INVITACION)) throw CanalInvalido("Eso no es una invitacion de canal")
            val version = buf.get()
            if (version == 1.toByte() || version == 2.toByte()) {
                throw CanalInvalido("Invitacion de canal de PrivChat 1.x: ese canal ya no existe con esa clave")
            }
            if (version != VERSION_INVITACION) throw CanalInvalido("Version de canal no soportada: $version")
            val onion = ByteArray(buf.get().toInt() and 0xFF).also { buf.get(it) }
            val clave = ByteArray(32).also { buf.get(it) }
            val hash = ByteArray(32).also { buf.get(it) }
            val desdeSeq = buf.int
            if (desdeSeq < 0) throw CanalInvalido("desde_seq invalido en la invitacion")
            val nombre = ByteArray(buf.get().toInt() and 0xFF).also { buf.get(it) }
            if (buf.hasRemaining()) throw CanalInvalido("Sobran bytes en la invitacion del canal")
            val direccion = onion.decodeToString()
            if (!direccion.endsWith(".onion")) throw CanalInvalido("La direccion del canal no es un onion")
            return Invitacion(direccion, clave, hash, nombre.decodeToString(), desdeSeq)
        } catch (e: CanalInvalido) {
            throw e
        } catch (e: FaltanBytes) {
            throw CanalInvalido("La invitacion del canal esta incompleta", e)
        } catch (e: Exception) {
            throw CanalInvalido("La invitacion del canal esta mal formada", e)
        }
    }

    // ---------------- Cuerpo versionado ----------------

    /**
     * Un cuerpo que empieza por 0x01 es un cuerpo con tipo. El texto sigue
     * siendo bytes UTF-8 tal cual, y 0x01 es un control que ningun texto real
     * teclea.
     *
     *   0x01 | tipo(1) | pie_len(2) | pie UTF-8 | media
     */
    const val MAGIA_CUERPO: Byte = 0x01
    const val CUERPO_FOTO: Byte = 1
    const val CUERPO_VOZ: Byte = 2

    /**
     * La foto del canal (docs/diseno-foto-perfil.md §11.2) es una
     * publicacion mas: media = el JPEG de perfil, o un solo byte 0 para
     * «sin foto». Firmada y encadenada como todo; la ultima manda.
     */
    const val CUERPO_PERFIL: Byte = 3

    /**
     * La cabecera del canal: nombre, descripcion **y las dos claves de
     * firma** (2.0). Se publica en la seq 0 y se vuelve a publicar al
     * empezar una etapa, al cortar y al recortar historia, para que un
     * lector nuevo la tenga siempre al alcance: sin ella no puede verificar
     * nada, porque la invitacion solo lleva el hash de las claves.
     * **La ultima manda**, igual que la foto, y de paso un canal puede
     * cambiar de nombre y de descripcion.
     */
    const val CUERPO_CABECERA: Byte = 4

    /**
     * El registro de un **directo** (fase 5, docs/diseno-llamadas-grupo-y-directos.md
     * §9): media = [DirectoCanal.Registro]. Una publicación más, firmada y
     * encadenada; lo que se oye no va aquí, se pide al onion del directo. Un
     * lector anterior no conoce el tipo y lo pinta «⚠», por eso el emisor
     * publica al lado una línea de texto.
     */
    const val CUERPO_DIRECTO: Byte = 5

    private fun tipoConocido(tipo: Byte): Boolean =
        tipo == CUERPO_FOTO || tipo == CUERPO_VOZ || tipo == CUERPO_PERFIL || tipo == CUERPO_CABECERA || tipo == CUERPO_DIRECTO

    class CuerpoMedia(val tipo: Byte, val pie: String, val media: ByteArray)

    fun encodeCuerpoMedia(tipo: Byte, pie: String, media: ByteArray): ByteArray {
        require(tipoConocido(tipo)) { "Tipo de cuerpo desconocido" }
        require(media.isNotEmpty() && media.size <= MAX_MEDIA_BYTES) { "Media fuera de limites" }
        val pieBytes = pie.encodeToByteArray()
        require(pieBytes.size <= MAX_TEXTO_BYTES) { "Pie demasiado largo" }
        val buf = EscritorBytes(1 + 1 + 2 + pieBytes.size + media.size)
        buf.put(MAGIA_CUERPO)
        buf.put(tipo)
        buf.putShort(pieBytes.size.toShort())
        buf.put(pieBytes)
        buf.put(media)
        return buf.array()
    }

    /**
     * null = cuerpo de texto, pintalo como siempre. Lanza [CanalInvalido]
     * si dice tener tipo y no cuadra — el lector lo enseña como ilegible, no
     * revienta.
     */
    fun decodeCuerpoMedia(cuerpo: ByteArray): CuerpoMedia? {
        if (cuerpo.isEmpty() || cuerpo[0] != MAGIA_CUERPO) return null
        try {
            val buf = LectorBytes(cuerpo)
            buf.get()
            val tipo = buf.get()
            if (!tipoConocido(tipo)) throw CanalInvalido("Tipo de cuerpo desconocido: $tipo")
            val pieLen = buf.short.toInt() and 0xFFFF
            if (pieLen > MAX_TEXTO_BYTES || pieLen > buf.remaining()) {
                throw CanalInvalido("Pie con longitud invalida")
            }
            val pie = ByteArray(pieLen).also { buf.get(it) }
            if (!buf.hasRemaining()) throw CanalInvalido("Cuerpo multimedia sin media")
            val media = ByteArray(buf.remaining()).also { buf.get(it) }
            return CuerpoMedia(tipo, pie.decodeToString(), media)
        } catch (e: FaltanBytes) {
            throw CanalInvalido("Cuerpo multimedia truncado", e)
        }
    }

    fun encodeCuerpoPerfil(jpeg: ByteArray?): ByteArray =
        encodeCuerpoMedia(CUERPO_PERFIL, "", jpeg ?: byteArrayOf(0))

    fun esCuerpoPerfil(cuerpo: ByteArray): Boolean =
        cuerpo.size >= 2 && cuerpo[0] == MAGIA_CUERPO && cuerpo[1] == CUERPO_PERFIL

    /** [foto] null = el canal quito su foto (o la carga no era una foto). */
    class FotoCanal(val foto: ByteArray?)

    /** null si el cuerpo no es una foto de canal. Nunca lanza. */
    fun decodeCuerpoPerfil(cuerpo: ByteArray): FotoCanal? {
        if (!esCuerpoPerfil(cuerpo)) return null
        val media = try {
            decodeCuerpoMedia(cuerpo)?.media
        } catch (e: CanalInvalido) {
            null
        }
        val foto = media?.takeIf { it.size in 17..PerfilPayload.MAX_FOTO_BYTES }
        return FotoCanal(foto)
    }

    // ---------------- Cabecera ----------------

    /** Nombre, descripcion y las claves del canal, firmados como todo lo demas.
     * Es contra lo que se contrasta el nombre sugerido de la invitacion, y de
     * donde el lector saca las claves con las que verifica. */
    data class Cabecera(val nombre: String, val descripcion: String, val identidad: IdentidadCanal)

    /** El media de un CUERPO_CABECERA: `len_nombre(1) | nombre | ed25519(32) | ml_dsa(1952) | descripcion`. */
    fun encodeCabecera(nombre: String, descripcion: String, identidad: IdentidadCanal): ByteArray {
        val n = nombre.encodeToByteArray()
        require(n.size in 1..MAX_NOMBRE_BYTES) { "nombre de canal invalido" }
        val d = descripcion.encodeToByteArray().take(512).toByteArray()
        val buf = EscritorBytes(1 + n.size + IdentidadCanal.BYTES + d.size)
        buf.put(n.size.toByte())
        buf.put(n)
        buf.put(identidad.bytes)
        buf.put(d)
        return buf.array()
    }

    fun decodeCabecera(media: ByteArray): Cabecera {
        try {
            val buf = LectorBytes(media)
            val n = ByteArray(buf.get().toInt() and 0xFF).also { buf.get(it) }
            val ed = ByteArray(32).also { buf.get(it) }
            val pq = ByteArray(MlDsa.PUBLIC_KEY_BYTES).also { buf.get(it) }
            val d = ByteArray(buf.remaining()).also { buf.get(it) }
            return Cabecera(n.decodeToString(), d.decodeToString(), IdentidadCanal(ed, pq))
        } catch (e: FaltanBytes) {
            throw CanalInvalido("Cabecera de canal truncada", e)
        } catch (e: IllegalArgumentException) {
            throw CanalInvalido("Cabecera de canal con claves invalidas", e)
        }
    }

    /** La cabecera envuelta como cuerpo con tipo, publicable en cualquier seq. */
    fun encodeCuerpoCabecera(nombre: String, descripcion: String, identidad: IdentidadCanal): ByteArray =
        encodeCuerpoMedia(CUERPO_CABECERA, "", encodeCabecera(nombre, descripcion, identidad))

    fun esCuerpoCabecera(cuerpo: ByteArray): Boolean =
        cuerpo.size >= 2 && cuerpo[0] == MAGIA_CUERPO && cuerpo[1] == CUERPO_CABECERA

    /** La cabecera de un cuerpo, o null si no lo es (o no cuadra). Nunca lanza. */
    fun cabeceraDe(cuerpo: ByteArray): Cabecera? {
        if (!esCuerpoCabecera(cuerpo)) return null
        val media = try {
            decodeCuerpoMedia(cuerpo)?.media ?: return null
        } catch (e: CanalInvalido) {
            return null
        }
        return try {
            decodeCabecera(media)
        } catch (e: CanalInvalido) {
            null
        }
    }

    // ---------------- Publicaciones ----------------

    /** El hash del genesis: la publicacion 0 encadena sobre ceros. */
    val HASH_GENESIS = ByteArray(32)

    /**
     * Una publicacion, en claro.
     *
     *   claro    = seq(4) | fecha_minuto(8) | hash_anterior(32) | cuerpo
     *   registro = claro | firma_ed(64)           ← lo que viaja cifrado
     *   firma_pq = ML-DSA-65(dominio ‖ claro)      ← se guarda; viaja solo como sello
     *   hash     = SHA-256(claro | firma_ed)       ← lo que encadena la siguiente
     *
     * [firmaPq] esta vacia en un post que acaba de llegar por el cable: la
     * ML-DSA viaja como sello de la respuesta ([Sello]), no en cada registro.
     */
    data class Post(
        val seq: Int,
        /** Epoch en segundos, redondeado al minuto: la fecha es contenido en
         * un medio de difusion, el redondeo evita un reloj fino. */
        val fechaSegundos: Long,
        val hashAnterior: ByteArray,
        val cuerpo: ByteArray,
        val hash: ByteArray,
        val firma: ByteArray,
        val firmaPq: ByteArray = ByteArray(0),
    ) {
        val claro: ByteArray get() = claroDe(seq, fechaSegundos, hashAnterior, cuerpo)
    }

    private fun claroDe(seq: Int, fechaSegundos: Long, hashAnterior: ByteArray, cuerpo: ByteArray): ByteArray {
        val buf = EscritorBytes(4 + 8 + 32 + cuerpo.size)
        buf.putInt(seq)
        buf.putLong(fechaSegundos)
        buf.put(hashAnterior)
        buf.put(cuerpo)
        return buf.array()
    }

    /** Lo que firman las dos primitivas: etiqueta, el hash del canal y el claro. */
    private fun mensajeFirmado(canalHash: ByteArray, claro: ByteArray): ByteArray = INFO_FIRMA + canalHash + claro

    /** Firma una publicacion nueva con las dos claves. La fecha se redondea aqui, no en quien llama. */
    fun firmarPost(
        privadaEd25519: ClavePrivadaEd25519,
        semillaMlDsa: ByteArray,
        identidad: IdentidadCanal,
        seq: Int,
        fechaSegundos: Long,
        hashAnterior: ByteArray,
        cuerpo: ByteArray,
    ): Post {
        // Texto: el tope de siempre. Cuerpo con tipo: el tope del media mas el
        // del pie y sus 4 bytes de armazon.
        val tope = if (cuerpo.isNotEmpty() && cuerpo[0] == MAGIA_CUERPO) {
            4 + MAX_TEXTO_BYTES + MAX_MEDIA_BYTES
        } else {
            MAX_TEXTO_BYTES
        }
        require(cuerpo.size <= tope) { "publicacion demasiado larga" }
        require(hashAnterior.size == 32) { "hash anterior de 32 bytes" }
        val fecha = (fechaSegundos / 60) * 60
        val claro = claroDe(seq, fecha, hashAnterior, cuerpo)
        val mensaje = mensajeFirmado(identidad.canalHash, claro)
        val firmaEd = CryptoPrimitives.sign(privadaEd25519, mensaje)
        val firmaPq = MlDsa.firmar(semillaMlDsa, mensaje)
        return Post(seq, fecha, hashAnterior, cuerpo, sha256(claro + firmaEd), firmaEd, firmaPq)
    }

    /** El registro cifrado tal como viaja: AEAD(claro | firma_ed). */
    fun cifrarPost(claveLectura: ByteArray, canalHash: ByteArray, post: Post): ByteArray {
        require(post.firma.size == 64) { "firma Ed25519 de 64 bytes" }
        return CryptoPrimitives.aeadEncrypt(claveLectura, aad(canalHash), post.claro + post.firma)
    }

    /**
     * Descifra y **parsea** un registro recibido, sin verificar la firma:
     * verificar exige las claves del canal, que el lector puede no tener
     * todavia (llegan en la cabecera, quiza en este mismo lote). Lanza
     * [CanalInvalido] si la clave no descifra o el formato no cuadra. El
     * orden es siempre abrir -> [verificarPost] -> aplicar, y nada se aplica
     * sin pasar por el segundo paso.
     */
    fun abrirPost(claveLectura: ByteArray, canalHash: ByteArray, cifrado: ByteArray): Post {
        val registro = try {
            CryptoPrimitives.aeadDecrypt(claveLectura, aad(canalHash), cifrado)
        } catch (e: Exception) {
            throw CanalInvalido("El registro no descifra con la clave del canal", e)
        }
        if (registro.size < 4 + 8 + 32 + 64) throw CanalInvalido("Registro de canal truncado")
        val claro = registro.copyOfRange(0, registro.size - 64)
        val firma = registro.copyOfRange(registro.size - 64, registro.size)
        val buf = LectorBytes(claro)
        val seq = buf.int
        val fecha = buf.long
        val hashAnterior = ByteArray(32).also { buf.get(it) }
        val cuerpo = ByteArray(buf.remaining()).also { buf.get(it) }
        if (seq < 0) throw CanalInvalido("Secuencia negativa")
        return Post(seq, fecha, hashAnterior, cuerpo, sha256(claro + firma), firma)
    }

    /** true si la firma Ed25519 del post es de esta identidad de canal. Nunca lanza. */
    fun verificarPost(identidad: IdentidadCanal, post: Post): Boolean {
        return try {
            CryptoPrimitives.verify(
                CryptoPrimitives.rawToEd25519PublicKey(identidad.ed25519),
                mensajeFirmado(identidad.canalHash, post.claro),
                post.firma,
            )
        } catch (e: Exception) {
            false
        }
    }

    // ---------------- El sello ML-DSA de la respuesta ----------------

    /**
     * La firma ML-DSA-65 del ultimo registro que la respuesta lleva. Por la
     * cadena de hashes cubre todos los anteriores, asi que **una** por
     * respuesta basta para que nada entre con Ed25519 sola, tambien en la
     * epoca abierta (docs/diseno-firmas-postcuanticas.md §4.5).
     *
     *   sello = AEAD(clave de la etapa de ese registro, aad, seq(4) | firma_pq(3309))
     */
    data class Sello(val seq: Int, val firmaPq: ByteArray)

    fun cifrarSello(claveEtapa: ByteArray, canalHash: ByteArray, seq: Int, firmaPq: ByteArray): ByteArray {
        require(firmaPq.size == MlDsa.SIGNATURE_BYTES) { "firma ML-DSA de ${firmaPq.size} bytes" }
        val claro = EscritorBytes(4 + MlDsa.SIGNATURE_BYTES).putInt(seq).put(firmaPq).array()
        return CryptoPrimitives.aeadEncrypt(claveEtapa, aad(canalHash), claro)
    }

    /** Lanza [CanalInvalido] si no descifra o no cuadra. */
    fun abrirSello(claveEtapa: ByteArray, canalHash: ByteArray, cifrado: ByteArray): Sello {
        val claro = try {
            CryptoPrimitives.aeadDecrypt(claveEtapa, aad(canalHash), cifrado)
        } catch (e: Exception) {
            throw CanalInvalido("El sello no descifra con la clave del canal", e)
        }
        if (claro.size != 4 + MlDsa.SIGNATURE_BYTES) throw CanalInvalido("Sello con talla invalida")
        val buf = LectorBytes(claro)
        val seq = buf.int
        if (seq < 0) throw CanalInvalido("Sello con secuencia negativa")
        return Sello(seq, ByteArray(MlDsa.SIGNATURE_BYTES).also { buf.get(it) })
    }

    /** true si [firmaPq] es la ML-DSA de esta identidad de canal sobre [post]. Nunca lanza. */
    fun verificarSello(identidad: IdentidadCanal, post: Post, firmaPq: ByteArray): Boolean =
        MlDsa.verificar(identidad.mlDsa, mensajeFirmado(identidad.canalHash, post.claro), firmaPq)

    // ---------------- Peticion y respuesta ----------------

    /** Peticion de sondeo, SIEMPRE de [PETICION_BYTES]: todas identicas. */
    fun encodePeticion(epocaDesde: Int): ByteArray {
        val buf = EscritorBytes(PETICION_BYTES)
        buf.put(MAGIA_PETICION)
        buf.put(VERSION)
        buf.putInt(epocaDesde)
        buf.put(CryptoPrimitives.randomBytes(PETICION_BYTES - buf.position()))
        return buf.array()
    }

    /** null = no es una peticion valida; el servicio no contesta nada. */
    fun decodePeticion(bytes: ByteArray): Int? {
        if (bytes.size != PETICION_BYTES) return null
        if (!bytes.copyOfRange(0, 4).contentEquals(MAGIA_PETICION)) return null
        if (bytes[4] != VERSION) return null
        val epoca = LectorBytes(bytes, 5, 4).int
        return if (epoca >= 0) epoca else null
    }

    /** Un registro listo para servir: cifrado, y con su sello cifrado con la misma clave. */
    data class RegistroServible(val cifrado: ByteArray, val selloCifrado: ByteArray)

    /**
     * Respuesta rellenada al menor bucket donde quepa. [registros] son los
     * posts YA cifrados con su sello; se meten los que quepan en el bucket
     * mayor, en orden, y la respuesta lleva **el sello del ultimo que cabe**:
     * si el atraso no cabe, el lector repite y sigue.
     *
     *   "PCCR"(4) | 02 | epoca_actual(4) | n(2) | [len(4) | registro]×n |
     *   len_sello(4) | sello | relleno hasta el bucket
     */
    fun encodeRespuesta(epocaActual: Int, registros: List<RegistroServible>): ByteArray {
        val selloBytes = registros.firstOrNull()?.selloCifrado?.size ?: 0
        var talla = 4 + 1 + 4 + 2 + 4 + (if (registros.isEmpty()) 0 else selloBytes)
        val caben = mutableListOf<RegistroServible>()
        for (r in registros) {
            if (talla + 4 + r.cifrado.size > BUCKETS_RESPUESTA.last()) break
            talla += 4 + r.cifrado.size
            caben.add(r)
        }
        val sello = caben.lastOrNull()?.selloCifrado ?: ByteArray(0)
        val bucket = BUCKETS_RESPUESTA.first { it >= talla }
        val buf = EscritorBytes(bucket)
        buf.put(MAGIA_RESPUESTA)
        buf.put(VERSION)
        buf.putInt(epocaActual)
        buf.putShort(caben.size.toShort())
        for (r in caben) {
            buf.putInt(r.cifrado.size)
            buf.put(r.cifrado)
        }
        buf.putInt(sello.size)
        buf.put(sello)
        buf.put(CryptoPrimitives.randomBytes(buf.remaining()))
        return buf.array()
    }

    /** [sello] es null en una respuesta sin registros. */
    data class Respuesta(val epocaActual: Int, val registros: List<ByteArray>, val sello: ByteArray?)

    fun decodeRespuesta(bytes: ByteArray): Respuesta {
        try {
            if (bytes.size < 15) throw CanalInvalido("Respuesta de canal truncada")
            val buf = LectorBytes(bytes)
            val magia = ByteArray(4).also { buf.get(it) }
            if (!magia.contentEquals(MAGIA_RESPUESTA)) throw CanalInvalido("Eso no es una respuesta de canal")
            if (buf.get() != VERSION) throw CanalInvalido("Version de respuesta no soportada")
            val epoca = buf.int
            val n = buf.short.toInt() and 0xFFFF
            val registros = mutableListOf<ByteArray>()
            repeat(n) {
                val len = buf.int
                if (len <= 0 || len > buf.remaining()) throw CanalInvalido("Registro con longitud invalida")
                registros.add(ByteArray(len).also { r -> buf.get(r) })
            }
            val lenSello = buf.int
            if (lenSello < 0 || lenSello > buf.remaining()) throw CanalInvalido("Sello con longitud invalida")
            val sello = if (lenSello == 0) null else ByteArray(lenSello).also { buf.get(it) }
            // Con registros y sin sello no hay nada que aceptar: el lector lo
            // rechaza entero. Se decide aqui para que ningun llamante lo olvide.
            if (registros.isNotEmpty() && sello == null) throw CanalInvalido("Respuesta con registros y sin sello")
            // Lo que sobra es relleno y se ignora.
            return Respuesta(epoca, registros, sello)
        } catch (e: CanalInvalido) {
            throw e
        } catch (e: FaltanBytes) {
            throw CanalInvalido("Respuesta de canal truncada", e)
        }
    }

    /** A que epoca pertenece una secuencia. */
    fun epocaDe(seq: Int): Int = seq / POSTS_POR_EPOCA

    private fun sha256(data: ByteArray): ByteArray =
        es.secureaudit.p2pmsg.comun.sha256(data)
}
