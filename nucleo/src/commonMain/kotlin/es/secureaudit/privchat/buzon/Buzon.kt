package es.secureaudit.privchat.buzon

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.Cerca
import es.secureaudit.p2pmsg.transport.EnlaceCerca
import es.secureaudit.p2pmsg.transport.TransporteCerca
import es.secureaudit.privchat.chat.ChatEngine

/**
 * El Buzón (docs/diseno-buzon.md): un PrivChat sin pantalla en un aparato
 * del usuario que guarda y entrega **solo lo de su dueño**.
 *
 * Tres papeles, cada uno con su clase:
 * - [ServidorBuzon]: el propio Buzón. Reconoce a los contactos de su dueño
 *   por las claves del par que el dueño le da (solo las renovadas, §3), se
 *   presenta como «su Buzón», guarda lo que le dejan y entrega lo que el
 *   dueño dejó para ellos.
 * - [ClienteBuzon]: el teléfono del dueño. Le da al Buzón las claves del día
 *   y lo pendiente, y recoge lo que le dejaron.
 * - [depositante]: cualquier teléfono (el de Ana): abre como un paquete lo
 *   que el Buzón de Berta le entrega.
 *
 * Nada de esto va por el cable de Tor. Entre el teléfono y su Buzón, por el
 * enlace cercano cifrado (tramas [EnlaceCerca.TIPO_BUZON_SYNC]); entre el
 * Buzón y un contacto, los mismos sobres de siempre.
 */
object Buzon {
    /** La dirección con la que el Buzón conoce a un contacto: el prefijo y el alias en hexadecimal. */
    const val PREFIJO = "buzon:"
    const val ALIAS_BYTES = 16

    /** Hasta cuándo se encienden los objetivos del Buzón: no caducan mientras el Buzón está encendido. */
    const val SIEMPRE = 4_102_444_800_000L // 2100

    // Subtipos de las tramas de sincronización (primer byte de la carga).
    internal const val CLAVES: Byte = 1
    internal const val SALIENTES_NUEVOS: Byte = 2
    internal const val SALIENTE: Byte = 3
    internal const val PIDE: Byte = 4
    internal const val ENTRANTE: Byte = 5
    internal const val FIN: Byte = 6
    internal const val RECIBIDO: Byte = 7
    /** Del dueño al Buzón (2.21.0): cuánto disco puede ocupar lo guardado, en bytes (8 B); 0 = automático. */
    internal const val TOPE: Byte = 8

    /** Deja margen bajo el tope de trama para el alias y el subtipo. */
    internal const val MAX_SOBRE = EnlaceCerca.MAX_TRAMA - 1024

    /** Por Tor, lo que cabe en un mensaje de control (el bucket de 1 MB, con su cabecera). */
    internal const val MAX_SOBRE_TOR = es.secureaudit.p2pmsg.protocol.Buckets.ATTACHMENT_FRAGMENT -
        es.secureaudit.p2pmsg.protocol.HEADER_SIZE - 1 - ALIAS_BYTES - 64

    /** El alias de lo que llega por Tor: el Buzón no sabe de quién es (docs/diseno-buzon.md §6). */
    internal val ALIAS_TOR = ByteArray(ALIAS_BYTES)

    fun direccionDe(alias: ByteArray): String = PREFIJO + hex(alias)

    internal fun aliasDe(direccion: String): ByteArray? =
        if (direccion.startsWith(PREFIJO)) unhex(direccion.removePrefix(PREFIJO)) else null

    /** Las claves de un objetivo en una sola cadena: `n(1) ‖ clave(32)…`, la de anunciar primero. */
    internal fun codificarClaves(c: Cerca.ClavesDelPar): ByteArray {
        val todas = c.aceptadas.take(255)
        val b = EscritorBytes(1 + 32 * todas.size)
        b.put(todas.size.toByte())
        todas.forEach { b.put(it) }
        return b.array()
    }

    internal fun decodificarClaves(bytes: ByteArray): Cerca.ClavesDelPar? = runCatching {
        val l = LectorBytes(bytes)
        val n = l.get().toInt() and 0xff
        if (n == 0) return null
        val claves = List(n) { ByteArray(32).also { l.get(it) } }
        Cerca.ClavesDelPar(claves.first(), claves)
    }.getOrNull()

    /**
     * El teléfono de cualquiera: lo que el Buzón de un contacto le entrega
     * entra como un paquete (sin contar como sesión rota si viene atrasado).
     */
    fun depositante(engine: ChatEngine, cerca: TransporteCerca) {
        cerca.alSobreDeBuzon = { sobre -> engine.procesarSobre(sobre, dePaquete = true) }
    }

    internal fun huella(sobre: ByteArray): ByteArray = es.secureaudit.p2pmsg.comun.sha256(sobre)

    private const val DIGITOS = "0123456789abcdef"

    internal fun hex(b: ByteArray): String {
        val sb = StringBuilder(b.size * 2)
        for (x in b) {
            sb.append(DIGITOS[(x.toInt() shr 4) and 0xF])
            sb.append(DIGITOS[x.toInt() and 0xF])
        }
        return sb.toString()
    }

    internal fun unhex(t: String): ByteArray? {
        if (t.length % 2 != 0) return null
        return runCatching { ByteArray(t.length / 2) { i -> t.substring(2 * i, 2 * i + 2).toInt(16).toByte() } }.getOrNull()
    }
}

/**
 * El Buzón en el aparato de casa (docs/diseno-buzon.md §3–§5).
 *
 * Su dueño es el primer contacto que llega por su invitación de
 * emparejamiento. Con él tiene «En persona» encendido siempre (es su casa);
 * con cada contacto que el dueño le dio, un objetivo por alias con las
 * claves del par de ese día.
 */
class ServidorBuzon(
    private val storage: SecureStorage,
    private val engine: ChatEngine,
    private val cerca: TransporteCerca,
    /** Bytes libres en el disco donde vive el almacén, o null si no se sabe (lo mira quien monta el demonio). */
    private val espacioLibre: () -> Long? = { null },
) {
    private val hilo = HiloUnico("buzon-servidor")

    // ---------------- el tope de disco y la purga (2.21.0) ----------------
    //
    // docs/diseno-purga-buzon-y-reintentos-malla.md §1. Un solo tope para los
    // dos caminos (la red de casa y Tor), configurable desde el teléfono
    // (subtipo TOPE) o con --buzon-tope en el demonio; por defecto el menor
    // de 2 GB y el 20 % del disco libre al arrancar. Al llenarse cae, del alias
    // que más ocupa, el sobre de mayor edad × tamaño: lo grande y viejo, no lo
    // primero que llegó, y repartido por contacto. SIN caducidad por reloj, a
    // propósito: el Buzón es del dueño y existe para esperar; lo que un
    // contacto le dejó es suyo hasta que lo recoja. Nada se pierde: el
    // remitente lo reintenta hasta el ACK y lo vuelve a depositar. Y nada en
    // silencio: lo descartado se le cuenta al dueño en el siguiente FIN.

    @kotlin.concurrent.Volatile private var topeAutomatico: Long = -1L

    /** El tope vigente en bytes: el fijado (TOPE o --buzon-tope) o el automático. */
    fun topeBytes(): Long {
        val fijado = storage.getSetting(AJUSTE_TOPE)?.toLongOrNull() ?: 0L
        if (fijado > 0) return fijado
        if (topeAutomatico < 0) {
            val libre = runCatching { espacioLibre() }.getOrNull()
            topeAutomatico = if (libre != null && libre > 0) minOf(TOPE_AUTO_MAX, libre / 5) else MAX_BYTES
        }
        return topeAutomatico
    }

    /** Fija el tope (0 = automático). Lo llama el subtipo TOPE del dueño y el demonio. */
    fun setTope(bytes: Long) {
        storage.setSetting(AJUSTE_TOPE, maxOf(0L, bytes).toString())
        Log.i(TAG, if (bytes > 0) "Tope del Buzón: ${bytes / (1024 * 1024)} MB" else "Tope del Buzón: automático (${topeBytes() / (1024 * 1024)} MB)")
    }

    /** Cuántos sobres y bytes se descartaron por falta de espacio desde el último aviso al dueño, y de cuántos alias. */
    fun descartados(): Pair<Int, Int> = bloqueado(cerrojoDescartados) {
        (storage.getSetting(AJUSTE_DESCARTADOS)?.toIntOrNull() ?: 0) to (storage.getSetting(AJUSTE_DESCARTADOS_ALIAS)?.split(",")?.filter { it.isNotBlank() }?.size ?: 0)
    }

    /** Los dos contadores van juntos: una purga (hilo de la red de casa o de Tor) y un PIDE del dueño (su hilo) pueden cruzarse. */
    private val cerrojoDescartados = Cerrojo()

    private fun anotarDescartado(alias: ByteArray) = bloqueado(cerrojoDescartados) {
        val n = (storage.getSetting(AJUSTE_DESCARTADOS)?.toIntOrNull() ?: 0) + 1
        storage.setSetting(AJUSTE_DESCARTADOS, n.toString())
        val h = Buzon.hex(alias).take(8)
        val vistos = storage.getSetting(AJUSTE_DESCARTADOS_ALIAS).orEmpty().split(",").filter { it.isNotBlank() }.toMutableSet()
        if (vistos.add(h)) storage.setSetting(AJUSTE_DESCARTADOS_ALIAS, vistos.joinToString(","))
    }

    /** Lo que se le contó al dueño en un FIN que SÍ le llegó se descuenta; lo que cayó entre medias se queda para el siguiente. */
    private fun olvidarDescartados(sobres: Int, alias: Set<String>) = bloqueado(cerrojoDescartados) {
        val n = (storage.getSetting(AJUSTE_DESCARTADOS)?.toIntOrNull() ?: 0) - sobres
        storage.setSetting(AJUSTE_DESCARTADOS, maxOf(0, n).toString())
        val vistos = storage.getSetting(AJUSTE_DESCARTADOS_ALIAS).orEmpty().split(",").filter { it.isNotBlank() && it !in alias }
        storage.setSetting(AJUSTE_DESCARTADOS_ALIAS, vistos.joinToString(","))
    }

    /**
     * Hace sitio para [bytes] más: mientras no quepa (por bytes o por los
     * 5 000 sobres), borra del alias que más ocupa su sobre más pesado. Cada
     * sobre que cae se cuenta. Devuelve false si no cabe ni vacío (un sobre
     * mayor que el tope).
     */
    private fun hacerSitio(bytes: Int): Boolean {
        val tope = topeBytes()
        if (bytes > tope) return false
        val ahoraS = ahoraMs() / 1000.0
        while (true) {
            val (n, ocupados) = storage.tamanoBuzon(ENTRANTE)
            if (n < MAX_ENTRANTES && ocupados + bytes <= tope) return true
            val alias = storage.aliasBuzonQueMasOcupa(ENTRANTE) ?: return ocupados + bytes <= tope
            val liberados = storage.borrarSobreBuzonMasPesado(ENTRANTE, alias, ahoraS)
            if (liberados <= 0L) return false
            anotarDescartado(alias)
            Log.i(TAG, "Sin sitio: descartado un sobre de $liberados B del alias ${Buzon.hex(alias).take(8)} (tope ${tope / (1024 * 1024)} MB)")
        }
    }

    /**
     * Guarda un sobre para el dueño con el tope: hace sitio, escribe y, si el
     * disco está lleno de verdad (la escritura falla aunque el tope no se
     * haya alcanzado), purga una vuelta y reintenta una vez. Devuelve false si
     * se descartó.
     */
    private fun guardarEntrante(alias: ByteArray, sobre: ByteArray): Boolean {
        if (!hacerSitio(sobre.size)) {
            anotarDescartado(alias)
            Log.w(TAG, "Sobre de ${sobre.size} B descartado: no cabe en el tope de ${topeBytes() / (1024 * 1024)} MB")
            return false
        }
        val huella = Buzon.huella(sobre)
        val ok = runCatching { storage.guardarSobreBuzon(huella, alias, ENTRANTE, sobre); true }.getOrElse { e ->
            Log.w(TAG, "No se pudo guardar un sobre de ${sobre.size} B (¿disco lleno?): ${e.message}; se purga una vuelta y se reintenta")
            storage.aliasBuzonQueMasOcupa(ENTRANTE)?.let { a ->
                if (storage.borrarSobreBuzonMasPesado(ENTRANTE, a, ahoraMs() / 1000.0) > 0) anotarDescartado(a)
            }
            runCatching { storage.guardarSobreBuzon(huella, alias, ENTRANTE, sobre); true }.getOrElse { e2 ->
                Log.w(TAG, "Tampoco a la segunda: se descarta (${e2.message})")
                anotarDescartado(alias)
                false
            }
        }
        return ok
    }

    fun dueno(): String? = storage.getSetting(AJUSTE_DUENO)?.takeIf { it.isNotBlank() }

    private fun direccionDueno(): String? = dueno()?.let { storage.getOnionAddress(it) }

    fun arrancar() {
        cerca.alSobreDe = ::guardarDejado
        cerca.alEnlazar = { dir -> hilo.ejecutar { alEnlazar(dir) } }
        cerca.alTramaBuzon = { dir, carga -> if (dir == direccionDueno()) atender(carga) }
        // Con internet (§6): lo que un contacto deja por Tor, y lo que el dueño dice por Tor.
        engine.sobreAjeno = ::guardarPorTor
        engine.alControlBuzon = { peer, carga -> if (peer == dueno()) atender(carga) }
        val previo = engine.onContactoNuevo
        engine.onContactoNuevo = { peerId, inviteId ->
            previo?.invoke(peerId, inviteId)
            val miInvitacion = storage.getSetting(AJUSTE_INVITACION)
            if (dueno() == null && inviteId != null && inviteId == miInvitacion) {
                storage.setSetting(AJUSTE_DUENO, peerId)
                Log.i(TAG, "Emparejado con su dueño ${peerId.take(8)}")
                storage.getOnionAddress(peerId)?.let { cerca.reasignarInvitacion(inviteId, it) }
                cerca.quitarInvitacion(inviteId)
                activarDueno()
                // Que el teléfono sepa ya que le he oído: un sobre de vuelta cierra su apretón.
                runCatching { engine.sendDummy(peerId, porEnlace = true) }
            }
        }
        activarDueno()
        activarAlias()
        // Sin dueño todavía: se anuncia la invitación por la red de casa, para emparejar sin internet.
        if (dueno() == null) storage.getSetting(AJUSTE_INVITACION)?.let { cerca.anunciarInvitacion(it, Buzon.SIEMPRE) }
    }

    /**
     * La invitación de emparejamiento (texto pegable). Una sola: quien llegue
     * por ella es el dueño. Se anuncia también por la red de casa.
     */
    fun invitacion(): String {
        val texto = engine.createInvitation(es.secureaudit.privchat.chat.TextosMotor.MARCA_BUZON)
        val inviteId = engine.state.value.invitations.firstOrNull()?.inviteId
        if (inviteId != null) {
            storage.setSetting(AJUSTE_INVITACION, inviteId)
            if (dueno() == null) cerca.anunciarInvitacion(inviteId, Buzon.SIEMPRE)
        }
        return texto
    }

    private fun activarDueno() {
        val d = dueno() ?: return
        val dir = storage.getOnionAddress(d) ?: return
        cerca.activarContacto(d, dir, { engine.clavesCercaCon(d) }, Buzon.SIEMPRE)
    }

    private fun activarAlias() {
        val objetivos = storage.buzonObjetivos()
        val vigentes = objetivos.map { Buzon.direccionDe(it.first) }.toSet()
        // Los alias que el dueño ya no da, fuera (un contacto que quitó de la lista).
        cerca.objetivosActivos().map { it.direccion }
            .filter { it.startsWith(Buzon.PREFIJO) && it !in vigentes }
            .forEach { cerca.desactivarContacto(it) }
        for ((alias, inicia, claves) in objetivos) {
            val c = Buzon.decodificarClaves(claves) ?: continue
            cerca.activarContacto("alias-${Buzon.hex(alias).take(8)}", Buzon.direccionDe(alias), { c }, Buzon.SIEMPRE, inicia)
        }
    }

    /** Lo que un contacto deja para el dueño: se guarda sin abrir. */
    private fun guardarDejado(direccion: String, sobre: ByteArray): Boolean {
        val alias = Buzon.aliasDe(direccion) ?: return false
        if (!guardarEntrante(alias, sobre)) return false
        Log.i(TAG, "Guardado un sobre de ${sobre.size} B para el dueño")
        return true
    }

    /** Un contacto acaba de llegar: «soy su Buzón», y lo que el dueño le dejó. */
    private fun alEnlazar(direccion: String) {
        val alias = Buzon.aliasDe(direccion) ?: return
        if (!cerca.enviarTrama(direccion, EnlaceCerca.TIPO_SOY_BUZON, ByteArray(0))) return
        val salientes = storage.sobresBuzon(SALIENTE, alias)
        for ((_, _, sobre) in salientes) {
            if (!cerca.enviarTrama(direccion, EnlaceCerca.TIPO_SOBRE_BUZON, sobre)) return
        }
        if (salientes.isNotEmpty()) Log.i(TAG, "Entregados ${salientes.size} sobres del dueño")
    }

    /**
     * Al dueño, por donde se pueda: por la red de casa si está en ella, y si
     * no por Tor, como mensaje de control que se reintenta hasta que llegue.
     */
    private fun alDueno(carga: ByteArray): Boolean {
        val d = dueno() ?: return false
        val dir = direccionDueno()
        if (dir != null && cerca.enlaceVivo(dir)) return cerca.enviarTrama(dir, EnlaceCerca.TIPO_BUZON_SYNC, carga)
        if (carga.size > Buzon.MAX_SOBRE_TOR + Buzon.ALIAS_BYTES + 1) return false
        return engine.enviarControlBuzon(d, carga)
    }

    /**
     * Lo que llega por Tor y no es para mí: lo deja un contacto para mi
     * dueño (docs/diseno-buzon.md §6). Se guarda con tope, y se le manda al
     * dueño en cuanto se pueda: si su teléfono está en línea lo tendrá ya, y
     * si no, cuando vuelva.
     */
    private fun guardarPorTor(sobre: ByteArray): Boolean {
        if (dueno() == null || sobre.size > Buzon.MAX_SOBRE) return false
        // El mismo tope que por la red de casa (2.21.0): antes aquí había uno
        // propio que borraba el más viejo de quien fuera, y el otro camino no tenía.
        if (!guardarEntrante(Buzon.ALIAS_TOR, sobre)) return false
        Log.i(TAG, "Guardado por Tor un sobre de ${sobre.size} B para el dueño")
        if (sobre.size <= Buzon.MAX_SOBRE_TOR) hilo.ejecutar { alDueno(byteArrayOf(Buzon.ENTRANTE) + Buzon.ALIAS_TOR + sobre) }
        return true
    }

    private fun atender(carga: ByteArray) {
        if (carga.isEmpty()) return
        val cuerpo = carga.copyOfRange(1, carga.size)
        when (carga[0]) {
            Buzon.CLAVES -> {
                val l = LectorBytes(cuerpo)
                val n = l.short.toInt() and 0xffff
                val objetivos = List(n) {
                    val alias = ByteArray(Buzon.ALIAS_BYTES).also { a -> l.get(a) }
                    val inicia = l.get().toInt() != 0
                    val largo = l.short.toInt() and 0xffff
                    Triple(alias, inicia, ByteArray(largo).also { c -> l.get(c) })
                }
                storage.setBuzonObjetivos(objetivos)
                // Lo guardado de alias que ya no están, fuera: solo lo de quien el dueño quiere.
                val vivos = objetivos.map { Buzon.hex(it.first) }.toSet()
                for (sentido in listOf(ENTRANTE, SALIENTE)) {
                    storage.sobresBuzon(sentido).filter { Buzon.hex(it.second) !in vivos && sentido == SALIENTE }
                        .forEach { storage.borrarSobreBuzon(it.first, sentido) }
                }
                activarAlias()
                Log.i(TAG, "El dueño dio las claves de ${objetivos.size} contactos")
            }
            Buzon.SALIENTES_NUEVOS -> storage.borrarSobresBuzon(SALIENTE)
            Buzon.SALIENTE -> {
                val alias = cuerpo.copyOfRange(0, Buzon.ALIAS_BYTES)
                val sobre = cuerpo.copyOfRange(Buzon.ALIAS_BYTES, cuerpo.size)
                storage.guardarSobreBuzon(Buzon.huella(sobre), alias, SALIENTE, sobre)
            }
            Buzon.PIDE -> hilo.ejecutar {
                val entrantes = storage.sobresBuzon(ENTRANTE)
                var n = 0
                for ((_, alias, sobre) in entrantes) {
                    if (alDueno(byteArrayOf(Buzon.ENTRANTE) + alias + sobre)) n++
                }
                // FIN = entregados(4) ‖ descartados(4) ‖ alias(4) (2.21.0): un teléfono
                // anterior lee solo los 4 primeros bytes y no se entera de nada más.
                // Los descartados se descuentan solo si el FIN le llegó: si el dueño
                // no está (un PIDE rezagado, Tor caído), el aviso espera al siguiente.
                val (descartados, aliasVistos) = bloqueado(cerrojoDescartados) {
                    (storage.getSetting(AJUSTE_DESCARTADOS)?.toIntOrNull() ?: 0) to
                        storage.getSetting(AJUSTE_DESCARTADOS_ALIAS).orEmpty().split(",").filter { it.isNotBlank() }.toSet()
                }
                val llego = alDueno(byteArrayOf(Buzon.FIN) + EscritorBytes(12).putInt(n).putInt(descartados).putInt(aliasVistos.size).array())
                if (llego && descartados > 0) olvidarDescartados(descartados, aliasVistos)
                // Y un sobre con la cola del relleno: así rota también la clave del par con el dueño.
                dueno()?.let { runCatching { engine.sendDummy(it, porEnlace = true) } }
            }
            Buzon.RECIBIDO -> {
                var i = 0
                while (i + 32 <= cuerpo.size) {
                    storage.borrarSobreBuzon(cuerpo.copyOfRange(i, i + 32), ENTRANTE)
                    i += 32
                }
            }
            Buzon.TOPE -> if (cuerpo.size >= 8) setTope(LectorBytes(cuerpo).long)
            else -> Log.w(TAG, "Subtipo de sincronización desconocido: ${carga[0]}")
        }
    }

    /** Cuántos sobres guarda ahora: (para el dueño, del dueño). */
    fun guardados(): Pair<Int, Int> = storage.sobresBuzon(ENTRANTE).size to storage.sobresBuzon(SALIENTE).size

    companion object {
        private const val TAG = "Buzon"
        const val AJUSTE_DUENO = "buzon_dueno"
        const val AJUSTE_INVITACION = "buzon_invitacion"
        internal const val ENTRANTE = "entrante"

        /** Segundo límite, en sobres; el primero es [topeBytes]. */
        const val MAX_ENTRANTES = 5_000
        /** El tope de antes (2.11–2.20) y el que queda si no se puede medir el disco. */
        const val MAX_BYTES = 256L * 1024 * 1024
        /** El automático nunca pasa de aquí aunque el disco sea enorme. */
        const val TOPE_AUTO_MAX = 2L * 1024 * 1024 * 1024
        const val AJUSTE_TOPE = "buzon_tope_bytes"
        const val AJUSTE_DESCARTADOS = "buzon_descartados"
        const val AJUSTE_DESCARTADOS_ALIAS = "buzon_descartados_alias"
        internal const val SALIENTE = "saliente"
    }
}

/**
 * El teléfono (o el escritorio) del dueño de un Buzón (docs/diseno-buzon.md
 * §4–§5): le da las claves del día de los contactos que pueden dejarle
 * mensajes y lo que tiene pendiente para ellos, y recoge lo que le dejaron.
 */
class ClienteBuzon(
    private val storage: SecureStorage,
    private val engine: ChatEngine,
    private val cerca: TransporteCerca,
) {
    private val hilo = HiloUnico("buzon-cliente")

    /** El contacto que es mi Buzón, o null. */
    fun buzon(): String? = storage.getSetting(AJUSTE)?.takeIf { it.isNotBlank() }

    private fun direccion(): String? = buzon()?.let { storage.getOnionAddress(it) }

    @kotlin.concurrent.Volatile
    var ultimaSincronizacion: Long = 0
        internal set

    /** Cuántos sobres recogí en la última sincronización. */
    @kotlin.concurrent.Volatile
    var recogidos: Int = 0
        private set

    /**
     * El texto del aviso «se descartaron N mensajes de M contactos», en el
     * idioma de la app: lo pone quien monta el cliente (el motor no tiene
     * recursos). Si nadie lo pone, sale en español.
     */
    @kotlin.concurrent.Volatile
    var textoDescartados: (sobres: Int, contactos: Int) -> String = { n, m ->
        "Tu Buzón descartó $n mensaje(s) de $m contacto(s) por falta de espacio. Te llegarán por Tor cuando el contacto y tú estéis en línea, o cuando su app vuelva a dejarlos."
    }

    /** El último aviso de descartados (sobres, contactos, cuándo en ms), o null si no hay ninguno sin leer. */
    fun descartados(): Triple<Int, Int, Long>? =
        storage.getSetting(AJUSTE_DESCARTADOS)?.split(";")?.takeIf { it.size == 3 }?.let { p ->
            Triple(p[0].toIntOrNull() ?: 0, p[1].toIntOrNull() ?: 0, p[2].toLongOrNull() ?: 0L)
        }

    /** El dueño ha visto el aviso de descartados. */
    fun descartadosVistos() = storage.setSetting(AJUSTE_DESCARTADOS, "")

    /** El tope que el dueño le fijó a su Buzón (bytes; 0 = automático). Lo que se enseña en la pantalla. */
    fun tope(): Long = storage.getSetting(AJUSTE_TOPE)?.toLongOrNull() ?: 0L

    /** Fija el tope de disco del Buzón (0 = automático) y se lo manda por donde se pueda. */
    fun setTope(bytes: Long): Boolean {
        storage.setSetting(AJUSTE_TOPE, maxOf(0L, bytes).toString())
        return alBuzon(byteArrayOf(Buzon.TOPE) + EscritorBytes(8).putLong(maxOf(0L, bytes)).array())
    }

    fun arrancar() {
        cerca.alEnlazar = { dir -> if (dir == direccion()) hilo.ejecutar { sincronizar() } }
        cerca.alTramaBuzon = { dir, carga -> if (dir == direccion()) atender(carga) }
        // Con internet (§6): lo que mi Buzón me manda por Tor, y la dirección
        // del Buzón en la cola del relleno de lo que mando a quien puede dejarme.
        engine.alControlBuzon = { peer, carga -> if (peer == buzon()) atender(carga) }
        engine.colaBuzonProveedor = { destino -> colaPara(destino) }
    }

    /** Si mis contactos pueden dejarme mensajes en el Buzón por Tor (§6, opcional). */
    fun internet(): Boolean = buzon() != null && storage.getSetting(AJUSTE_INTERNET) == "1"

    fun setInternet(si: Boolean) {
        storage.setSetting(AJUSTE_INTERNET, if (si) "1" else "0")
    }

    /**
     * La dirección de mi Buzón para [destino]: la de verdad si tiene internet
     * y ese contacto puede dejarme mensajes; «no tengo» si tengo Buzón pero no
     * se la doy (así olvida la que tuviera); nada si no tengo Buzón.
     */
    private fun colaPara(destino: String): ByteArray? {
        val b = buzon() ?: return null
        if (destino == b) return null
        val dir = if (internet() && permitido(destino)) direccion() else null
        return es.secureaudit.p2pmsg.protocol.ColaBuzon.codificar(dir)
    }

    /** A mi Buzón, por donde se pueda: la red de casa o, si no, Tor. */
    private fun alBuzon(carga: ByteArray): Boolean {
        val b = buzon() ?: return false
        val dir = direccion()
        if (dir != null && cerca.enlaceVivo(dir)) return cerca.enviarTrama(dir, EnlaceCerca.TIPO_BUZON_SYNC, carga)
        return engine.enviarControlBuzon(b, carga)
    }

    /**
     * El contacto del Buzón de esta invitación: se añade o, si ya existe, se
     * reutiliza. Existe cuando se desemparejó y se vuelve a emparejar el mismo
     * Buzón (fallo 89): antes `addContactFromInvitation` fallaba con «ya
     * existe» y la pantalla decía que la invitación no valía. La sesión con el
     * Buzón sigue viva en los dos lados, así que reutilizarla es lo correcto.
     *
     * Devuelve el `peer_id` y si es nuevo (solo a uno nuevo hay que buscarlo
     * por la invitación en la red cercana).
     */
    fun contactoDelBuzon(texto: String): Pair<String, Boolean> {
        val peer = when (val leida = es.secureaudit.p2pmsg.protocol.Invitation.leer(texto)) {
            is es.secureaudit.p2pmsg.protocol.Invitation.Leida.Completa -> leida.parsed.peerId
            is es.secureaudit.p2pmsg.protocol.Invitation.Leida.Compacta -> leida.compacta.peerId
        }
        if (storage.getOnionAddress(peer) != null) return peer to false
        return engine.addContactFromInvitation(texto, es.secureaudit.privchat.chat.TextosMotor.MARCA_BUZON) to true
    }

    /** Este contacto es mi Buzón. */
    fun emparejar(peerId: String) {
        storage.setSetting(AJUSTE, peerId)
        mantener(ahoraMs() + MANTENER_MS)
    }

    fun desemparejar() {
        direccion()?.let { cerca.desactivarContacto(it) }
        storage.setSetting(AJUSTE, "")
        storage.setSetting(AJUSTE_INTERNET, "0")
        storage.olvidarBuzonContactos()
    }

    /** «En persona» con mi propio Buzón, sin que el usuario lo encienda (§4): se renueva desde el tick. */
    fun mantener(hastaMs: Long) {
        val b = buzon() ?: return
        val dir = storage.getOnionAddress(b) ?: return
        if (storage.getPendingHandshake(b) != null) {
            // Recién emparejado: el Buzón aún no sabe quién soy. El primer sobre
            // (con el apretón de sesión) sale por Tor o por el enlace de la
            // invitación, que no hay que pisar con el del contacto.
            runCatching { engine.sendDummy(b, porEnlace = true) }
            if (cerca.objetivosActivos().any { it.direccion == dir && it.invitacion }) return
        }
        cerca.activarContacto(b, dir, { engine.clavesCercaCon(b) }, hastaMs)
    }

    /**
     * Si [peerId] puede dejarme mensajes: lo que decidió el dueño o, si no
     * decidió nada, los verificados en persona (§3).
     */
    fun permitido(peerId: String): Boolean {
        storage.buzonPermitido(peerId)?.let { return it }
        return storage.listContacts().firstOrNull { it.peerId == peerId }?.verified == true
    }

    fun setPermitido(peerId: String, si: Boolean) {
        storage.setBuzonPermitido(peerId, si) { CryptoPrimitives.randomBytes(Buzon.ALIAS_BYTES) }
        hilo.ejecutar { sincronizar() }
    }

    /**
     * Desde el tick: al llegar a casa ya sincroniza el enlace nuevo
     * ([arrancar]); esto repite solo cada [CADA_MS], para no mandar lo
     * pendiente (fotos incluidas) cada medio minuto.
     */
    fun sincronizarSiToca(): Boolean {
        val dir = direccion() ?: return false
        if (cerca.enlaceVivo(dir)) {
            if (ahoraMs() - ultimaSincronizacion < CADA_MS) return false
            return sincronizar()
        }
        if (internet() && torEnLinea() && ahoraMs() - ultimaSincronizacion >= CADA_TOR_MS) return sincronizarPorTor()
        // Fase 4 de la malla (docs/diseno-meshtastic.md §12): fuera de casa, sin
        // internet y con el nodo listo, por radio; más despacio, que es aire.
        if (porRadio() && ahoraMs() - ultimaSincronizacion >= CADA_RADIO_MS) return sincronizarPorRadio()
        return false
    }

    /**
     * Si ahora mismo se puede hablar con el Buzón por la malla LoRa: el
     * interruptor encendido y el nodo listo. Lo pone la plataforma, que es
     * quien tiene el nodo; sin malla, nunca.
     */
    @kotlin.concurrent.Volatile var porRadio: () -> Boolean = { false }

    /** Si Tor está en línea ahora; sin saberlo (nadie lo dijo), se da por sí para no cambiar lo de antes. */
    @kotlin.concurrent.Volatile var torEnLinea: () -> Boolean = { true }

    /**
     * El Buzón como pasarela de su dueño (docs/diseno-meshtastic.md §12): el
     * dueño, fuera de casa y sin internet, llega por la malla a su Buzón de
     * casa. Lo mismo que [sincronizar] por el enlace, pero como mensajes de
     * control de la sesión con el Buzón, que el enrutador saca por radio
     * cuando Tor no entrega: las claves de hoy (para que el Buzón siga
     * reconociendo a los contactos), lo pendiente para cada uno (cabe lo que
     * cabe en un sobre de control, como por Tor) y «dame lo que tengas». El
     * Buzón guarda lo del dueño para que lo recojan los contactos (por la
     * red de casa o por Tor) y le manda al dueño lo que le dejaron, también
     * por radio ([ServidorBuzon.alDueno]). Nada nuevo en el cable ni en lo
     * que el Buzón sabe.
     */
    fun sincronizarPorRadio(): Boolean {
        val b = buzon() ?: return false
        val entradas = entradas()
        if (!engine.enviarControlBuzon(b, cargaClaves(entradas))) return false
        engine.enviarControlBuzon(b, byteArrayOf(Buzon.SALIENTES_NUEVOS))
        var dejados = 0
        for ((peer, alias, _) in entradas) {
            val sobres = storage.sobresParaPaquete(peer).map { it.blob } + storage.acksPendientesCopia(peer)
            for (sobre in sobres) {
                if (sobre.size > Buzon.MAX_SOBRE_TOR) continue
                if (engine.enviarControlBuzon(b, byteArrayOf(Buzon.SALIENTE) + alias + sobre)) dejados++
            }
        }
        engine.enviarControlBuzon(b, byteArrayOf(Buzon.PIDE))
        ultimaSincronizacion = ahoraMs()
        Log.i(TAG, "Sincronización con el Buzón por radio pedida: ${entradas.size} contactos, $dejados sobres")
        return true
    }

    /**
     * Fuera de casa, con el Buzón con internet (§6): las claves del día, para
     * que el Buzón siga reconociendo a mis contactos aunque yo tarde en
     * volver, y «dame lo que tengas». Lo que dejo para cada contacto no va por
     * aquí: con internet, eso ya sale directo por Tor.
     */
    fun sincronizarPorTor(): Boolean {
        val b = buzon() ?: return false
        if (!engine.enviarControlBuzon(b, cargaClaves())) return false
        engine.enviarControlBuzon(b, byteArrayOf(Buzon.PIDE))
        ultimaSincronizacion = ahoraMs()
        Log.i(TAG, "Sincronización con el Buzón por Tor pedida")
        return true
    }

    private fun entradas(): List<Triple<String, ByteArray, Cerca.ClavesDelPar>> {
        val b = buzon() ?: return emptyList()
        return storage.listContacts()
            .filter { it.peerId != b && !it.bloqueado && permitido(it.peerId) }
            .mapNotNull { c ->
                // Solo las renovadas: la de identidad no sale del teléfono (§3).
                val claves = engine.clavesCercaRenovadasCon(c.peerId) ?: return@mapNotNull null
                val alias = storage.aliasBuzon(c.peerId) { CryptoPrimitives.randomBytes(Buzon.ALIAS_BYTES) }
                Triple(c.peerId, alias, claves)
            }
    }

    private fun cargaClaves(entradas: List<Triple<String, ByteArray, Cerca.ClavesDelPar>> = entradas()): ByteArray {
        val cuerpo = EscritorBytes(1 + 2 + entradas.size * (Buzon.ALIAS_BYTES + 3 + 1 + 32 * 8))
        cuerpo.put(Buzon.CLAVES)
        cuerpo.putShort(entradas.size.toShort())
        for ((peer, alias, claves) in entradas) {
            val c = Buzon.codificarClaves(claves)
            cuerpo.put(alias)
            // El Buzón abre si me tocaría a mí: hace de mí ante ese contacto.
            cuerpo.put((if (engine.peerId < peer) 1 else 0).toByte())
            cuerpo.putShort(c.size.toShort())
            cuerpo.put(c)
        }
        return cuerpo.array().copyOf(cuerpo.position())
    }

    /** Todo lo que el Buzón tiene que saber, y lo que tiene para mí. Solo con el enlace vivo. */
    fun sincronizar(): Boolean {
        val b = buzon() ?: return false
        val dir = direccion() ?: return false
        if (!cerca.enlaceVivo(dir)) return false
        val entradas = entradas()
        // 1. A quién reconocer, con las claves de hoy.
        if (!cerca.enviarTrama(dir, EnlaceCerca.TIPO_BUZON_SYNC, cargaClaves(entradas))) return false
        // 2. Lo pendiente para cada uno, en copia: sigue saliendo por Tor si lo hay, y quien lo reciba dos veces lo descarta por su huella.
        cerca.enviarTrama(dir, EnlaceCerca.TIPO_BUZON_SYNC, byteArrayOf(Buzon.SALIENTES_NUEVOS))
        var dejados = 0
        for ((peer, alias, _) in entradas) {
            val sobres = storage.sobresParaPaquete(peer).map { it.blob } + storage.acksPendientesCopia(peer)
            for (sobre in sobres) {
                if (sobre.size > Buzon.MAX_SOBRE) continue
                if (!cerca.enviarTrama(dir, EnlaceCerca.TIPO_BUZON_SYNC, byteArrayOf(Buzon.SALIENTE) + alias + sobre)) return false
                dejados++
            }
        }
        // 3. Lo que me han dejado.
        cerca.enviarTrama(dir, EnlaceCerca.TIPO_BUZON_SYNC, byteArrayOf(Buzon.PIDE))
        // 4. Un sobre con la cola del relleno: que la clave del par con el Buzón también rote.
        runCatching { engine.sendDummy(b, porEnlace = true) }
        ultimaSincronizacion = ahoraMs()
        Log.i(TAG, "Sincronizado con el Buzón: ${entradas.size} contactos, $dejados sobres dejados")
        return true
    }

    private fun atender(carga: ByteArray) {
        if (carga.isEmpty()) return
        when (carga[0]) {
            Buzon.ENTRANTE -> {
                val sobre = carga.copyOfRange(1 + Buzon.ALIAS_BYTES, carga.size)
                runCatching { engine.procesarSobre(sobre, dePaquete = true) }
                    .onFailure { Log.w(TAG, "No se pudo abrir un sobre del Buzón", it) }
                recogidos++
                alBuzon(byteArrayOf(Buzon.RECIBIDO) + Buzon.huella(sobre))
            }
            Buzon.FIN -> {
                // entregados(4) y, desde la 2.21.0, descartados(4) ‖ alias(4); un Buzón anterior manda solo 4 B.
                val cuerpo = carga.copyOfRange(1, carga.size)
                val l = LectorBytes(cuerpo)
                val n = l.int
                val descartados = if (cuerpo.size >= 12) l.int else 0
                val alias = if (cuerpo.size >= 12) l.int else 0
                Log.i(TAG, "El Buzón entregó $n sobres" + if (descartados > 0) " y descartó $descartados de $alias contacto(s) por falta de espacio" else "")
                if (descartados > 0) avisarDescartados(descartados, alias)
            }
            else -> Unit
        }
    }

    /**
     * Nada en silencio (docs/diseno-purga-buzon-y-reintentos-malla.md §1.5):
     * el aviso queda para la pantalla del Buzón y además entra como un
     * mensaje en la conversación con el Buzón (que, como el bot no tiene
     * pantalla, es donde el dueño lo ve), con la notificación de siempre. Solo
     * local: no sale al cable.
     */
    private fun avisarDescartados(sobres: Int, contactos: Int) {
        val b = buzon() ?: return
        storage.setSetting(AJUSTE_DESCARTADOS, "$sobres;$contactos;${ahoraMs()}")
        // En la conversacion se guarda la MARCA, no el texto (2.22.1, §4.125):
        // se pinta en el idioma de la app de cada momento. La notificacion
        // sale ya traducida.
        val texto = es.secureaudit.privchat.chat.TextosMotor.texto(
            es.secureaudit.privchat.chat.TextosMotor.Clave.BUZON_DESCARTADOS, sobres.toString(), contactos.toString(),
        )
        val id = Buzon.hex(es.secureaudit.p2pmsg.crypto.CryptoPrimitives.randomBytes(16))
        runCatching {
            storage.enqueueMessage(
                msgId = id, peerId = b, direction = "incoming", ciphertextBlob = ByteArray(0), bucketSize = "TEXT",
                body = es.secureaudit.privchat.chat.TextosMotor.marcaBuzonDescartados(sobres, contactos), msgType = "text",
            )
            engine.refresh()
            engine.onIncomingText?.invoke(b, texto)
        }.onFailure { Log.w(TAG, "No se pudo anotar el aviso de descartados", it) }
    }

    companion object {
        private const val TAG = "Buzon"
        const val AJUSTE = "mi_buzon"
        const val AJUSTE_INTERNET = "mi_buzon_internet"
        const val AJUSTE_TOPE = "mi_buzon_tope_bytes"
        const val AJUSTE_DESCARTADOS = "mi_buzon_descartados"

        /** Por Tor, cada cuánto: las claves cambian cada día y lo que me dejan ya me llega solo. */
        const val CADA_TOR_MS = 30 * 60 * 1000L
        /** Por radio, menos a menudo: cada sobre son trozos en el aire (§10 de la malla). */
        const val CADA_RADIO_MS = 20 * 60 * 1000L

        /** Cada cuánto se repite la sincronización con el enlace ya vivo. */
        const val CADA_MS = 10 * 60 * 1000L

        /** Cuánto dura cada renovación de «En persona» con el propio Buzón; el tick la alarga. */
        const val MANTENER_MS = 2 * 60 * 60 * 1000L
    }
}
