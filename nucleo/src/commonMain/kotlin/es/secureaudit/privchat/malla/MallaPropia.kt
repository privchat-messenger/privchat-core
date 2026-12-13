package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.comun.aHex
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.storage.SecureStorage

/**
 * Una **malla propia** (docs/diseno-meshtastic.md §21): un canal de
 * Meshtastic con nombre y clave aleatoria de 256 bits, o bien **privado
 * sobre la malla de todos** (un canal secundario del nodo, índices 1–7: los
 * nodos de la comunidad lo repiten sin poder abrirlo) o bien **aparte** (el
 * canal principal del nodo, índice 0: cambia la frecuencia y el nodo deja la
 * malla de todos).
 *
 * Se comparte por PrivChat mismo, como un texto cifrado de punta a punta, o
 * por QR: el enlace es nuestro y no el de Meshtastic (decisión de §21, el de
 * Meshtastic lleva además la configuración LoRa entera):
 *
 * ```
 * privchat-malla:1:<p|a>:<nombre en hex>:<clave en hex>
 * ```
 */
class MallaPropia(val nombre: String, val clave: ByteArray, val aparte: Boolean) {
    init {
        require(clave.size == CLAVE_BYTES) { "la clave de un canal son $CLAVE_BYTES bytes" }
        require(nombre.isNotBlank() && nombre.encodeToByteArray().size <= NOMBRE_MAX) { "nombre de canal de 1 a $NOMBRE_MAX bytes" }
    }

    /** El índice en el nodo que le toca por su tipo: 0 la aparte; las privadas van en el que esté libre (1–7). */
    val principal: Boolean get() = aparte

    fun enlace(): String = "$PREFIJO$VERSION:${if (aparte) "a" else "p"}:${nombre.encodeToByteArray().aHex()}:${clave.aHex()}"

    override fun equals(other: Any?): Boolean = other is MallaPropia && other.nombre == nombre && other.aparte == aparte && other.clave.contentEquals(clave)
    override fun hashCode(): Int = nombre.hashCode() * 31 + clave.contentHashCode()

    companion object {
        const val PREFIJO = "privchat-malla:"
        private const val VERSION = 1
        const val CLAVE_BYTES = 32
        /** Meshtastic admite 11 bytes de nombre de canal. */
        const val NOMBRE_MAX = 11

        /** Una malla nueva con clave al azar. */
        fun nueva(nombre: String, aparte: Boolean): MallaPropia = MallaPropia(nombre.trim(), CryptoPrimitives.randomBytes(CLAVE_BYTES), aparte)

        fun esEnlace(texto: String): Boolean = texto.trim().startsWith(PREFIJO)

        /** El enlace tal como viaja en un mensaje (puede venir con texto alrededor); null si no lo es. */
        fun deEnlace(texto: String): MallaPropia? {
            val t = texto.trim()
            val inicio = t.indexOf(PREFIJO)
            if (inicio < 0) return null
            val partes = t.substring(inicio + PREFIJO.length).split(Regex("\\s"))[0].split(":")
            if (partes.size != 4 || partes[0].toIntOrNull() != VERSION) return null
            val aparte = when (partes[1]) { "a" -> true; "p" -> false; else -> return null }
            val nombre = deHex(partes[2])?.decodeToString() ?: return null
            val clave = deHex(partes[3]) ?: return null
            return runCatching { MallaPropia(nombre, clave, aparte) }.getOrNull()
        }

        private fun deHex(h: String): ByteArray? {
            if (h.isEmpty() || h.length % 2 != 0 || !h.all { it in "0123456789abcdefABCDEF" }) return null
            return ByteArray(h.length / 2) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        }
    }
}

/**
 * Las mallas propias de este aparato y qué contacto va por cuál, en el
 * almacén cifrado. El índice del canal en el nodo es el que se le dio al
 * crearla (0 = la aparte; 1–7 las privadas); el nodo se configura aparte,
 * con el botón del usuario ([ClienteMalla.ponerCanal]).
 */
class MallasPropias(private val storage: SecureStorage, private val nodo: () -> RadioMalla? = { null }) {

    class Propia(val indice: Int, val malla: MallaPropia)

    /**
     * Crea una malla propia nueva, la guarda y la pone en el nodo si está
     * conectado. Devuelve su índice (null si no hay sitio: siete privadas).
     * El texto para compartirla es [MallaPropia.enlace]; mandarlo es cosa de
     * quien llama (un texto cifrado al contacto, o un QR).
     */
    fun crear(nombre: String, aparte: Boolean, alNodo: (Boolean) -> Unit = {}): Pair<Int, MallaPropia>? {
        val malla = runCatching { MallaPropia.nueva(nombre, aparte) }.getOrNull() ?: return null
        val indice = guardar(malla) ?: return null
        ponerEnNodo(indice, malla, alNodo)
        return indice to malla
    }

    /**
     * «Usar esta malla con <contacto>»: la malla que viene en [enlace] (del
     * mensaje del contacto) se guarda, se pone en el nodo y el contacto pasa
     * a ir por ella. Null si el enlace no vale o no hay sitio.
     */
    fun usar(peerId: String, enlace: String, alNodo: (Boolean) -> Unit = {}): Pair<Int, MallaPropia>? {
        val malla = MallaPropia.deEnlace(enlace) ?: return null
        val indice = guardar(malla) ?: return null
        asignar(peerId, indice)
        ponerEnNodo(indice, malla, alNodo)
        return indice to malla
    }

    /** Quita la malla del nodo (si es secundaria) y del almacén; sus contactos vuelven al principal. */
    fun quitarConNodo(indice: Int, alNodo: (Boolean) -> Unit = {}) {
        quitar(indice)
        val c = nodo()
        if (c != null && c.listo && indice in 1..MAX_INDICE) c.quitarCanal(indice, alNodo) else alNodo(false)
    }

    /** Vuelve a poner en el nodo todas las mallas propias guardadas (un nodo nuevo, por ejemplo). */
    fun reponerEnNodo() {
        for (p in listar()) ponerEnNodo(p.indice, p.malla) {}
    }

    private fun ponerEnNodo(indice: Int, malla: MallaPropia, alNodo: (Boolean) -> Unit) {
        val c = nodo()
        if (c == null || !c.listo) { alNodo(false); return }
        c.ponerCanal(indice, malla.nombre, malla.clave, alNodo)
    }

    fun listar(): List<Propia> = (0..MAX_INDICE).mapNotNull { i ->
        storage.getSetting(CLAVE_PROPIA + i)?.takeIf { it.isNotBlank() }?.let { MallaPropia.deEnlace(it) }?.let { Propia(i, it) }
    }

    fun de(indice: Int): MallaPropia? = listar().firstOrNull { it.indice == indice }?.malla

    /** Guarda [malla] y devuelve su índice: 0 si es aparte; si no, el primer libre de 1–7. Null si no queda sitio. */
    fun guardar(malla: MallaPropia): Int? {
        val existente = listar().firstOrNull { it.malla == malla }
        if (existente != null) return existente.indice
        val indice = if (malla.aparte) 0 else (1..MAX_INDICE).firstOrNull { de(it) == null } ?: return null
        storage.setSetting(CLAVE_PROPIA + indice, malla.enlace())
        return indice
    }

    fun quitar(indice: Int) {
        storage.setSetting(CLAVE_PROPIA + indice, "")
        // Los contactos que iban por ahí vuelven al canal principal.
        for (peer in storage.listContacts().map { it.peerId }) if (canalAsignado(peer) == indice) asignar(peer, 0)
    }

    /** La malla propia que se le asignó a [peerId] (0 = ninguna), la use ya o no. Para la pantalla. */
    fun canalAsignado(peerId: String): Int = storage.getSetting(CLAVE_CANAL + peerId)?.toIntOrNull()?.takeIf { it in 0..MAX_INDICE && (it == 0 || de(it) != null) } ?: 0

    /**
     * Por qué canal se le **envía** a [peerId]: 0 (el principal) si no tiene
     * malla propia, y también si la creamos nosotros y aún no se le ha oído
     * por ella (fallo 106): el enlace para aceptarla y lo que se diga mientras
     * tanto tienen que ir por un canal que el otro ya oye. En cuanto se le oye
     * por la nueva ([anotarOido]), se pasa a ella.
     */
    fun canalDe(peerId: String): Int {
        val a = canalAsignado(peerId)
        if (a != 0 && storage.getSetting(CLAVE_PENDIENTE + peerId) == "1" && !laUsa(peerId)) return 0
        return a
    }

    /** [peerId] va por la malla [indice] desde ya: la ha creado él y la hemos aceptado (o se vuelve a la de todos). */
    fun asignar(peerId: String, indice: Int) {
        storage.setSetting(CLAVE_CANAL + peerId, indice.toString())
        storage.setSetting(CLAVE_PENDIENTE + peerId, "")
    }

    /** La malla [indice] es nuestra y aún no la ha aceptado [peerId]: se le sigue enviando por la de todos hasta oírle por ella (fallo 106). */
    fun asignarAlCrear(peerId: String, indice: Int) {
        storage.setSetting(CLAVE_CANAL + peerId, indice.toString())
        storage.setSetting(CLAVE_PENDIENTE + peerId, if (indice == 0) "" else "1")
    }

    /** La malla propia de [peerId] (con su índice), aunque aún no la use; null si va por la de todos. */
    fun propiaDe(peerId: String): Propia? {
        val i = canalAsignado(peerId)
        return de(i)?.let { Propia(i, it) }
    }

    /**
     * Se ha oído a [peerId] por el canal [canal] del nodo: si es el de su
     * malla propia, la está usando (la ha aceptado en su teléfono). Se
     * apunta en el almacén atado a esa malla, para que una nueva en el
     * mismo índice no herede el «ya la usa».
     */
    fun anotarOido(peerId: String, canal: Int) {
        val p = propiaDe(peerId) ?: return
        if (p.indice != canal) return
        val marca = marca(p.malla)
        if (storage.getSetting(CLAVE_USA + peerId) != marca) storage.setSetting(CLAVE_USA + peerId, marca)
        if (storage.getSetting(CLAVE_PENDIENTE + peerId) == "1") storage.setSetting(CLAVE_PENDIENTE + peerId, "")
    }

    /** Si ya se ha oído a [peerId] por su malla propia de ahora alguna vez. */
    fun laUsa(peerId: String): Boolean {
        val p = propiaDe(peerId) ?: return false
        return storage.getSetting(CLAVE_USA + peerId) == marca(p.malla)
    }

    /**
     * Cómo va [peerId] por su malla propia, para la pantalla; null si no
     * tiene. [transporte] dice lo que se ha emitido y oído desde que arrancó.
     */
    fun uso(peerId: String, transporte: TransporteMalla, ahora: Long): Uso? {
        val p = propiaDe(peerId) ?: return null
        val desde = transporte.sinRespuestaDesde(peerId, p.indice)
        if (desde != null && ahora - desde >= SIN_RESPUESTA_MS) {
            // Le llega lo suyo por la de todos y no por la propia: no la ha aceptado.
            val porTodos = p.indice != 0 && (transporte.oidoPorCanal(peerId, 0) ?: 0L) >= desde
            return if (porTodos) Uso.POR_LA_DE_TODOS else Uso.SIN_RESPUESTA
        }
        return if (laUsa(peerId)) Uso.LA_USA else Uso.SIN_NOTICIAS
    }

    /** Lo que se sabe de un contacto en su malla propia. */
    enum class Uso {
        /** Se le ha oído por ella: la ha aceptado. */
        LA_USA,
        /** Aún no se le ha oído por ella (puede que aún no se haya hablado). */
        SIN_NOTICIAS,
        /** Se le envía por ella desde hace un rato y no llega nada suyo por ella. */
        SIN_RESPUESTA,
        /** Igual, pero lo suyo llega por la malla de todos: no la ha aceptado. */
        POR_LA_DE_TODOS,
    }

    private fun marca(malla: MallaPropia): String = es.secureaudit.p2pmsg.comun.sha256(malla.clave).aHex().take(16)

    companion object {
        const val MAX_INDICE = 7
        /** Cuánto se espera sin oír nada por la malla propia antes de avisar. */
        const val SIN_RESPUESTA_MS = 10 * 60_000L
        private const val CLAVE_PROPIA = "malla_propia_"
        private const val CLAVE_CANAL = "malla_canal_"
        private const val CLAVE_USA = "malla_usa_"
        private const val CLAVE_PENDIENTE = "malla_pendiente_"
    }
}
