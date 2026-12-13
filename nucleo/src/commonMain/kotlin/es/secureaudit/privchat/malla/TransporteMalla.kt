package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.mapaConcurrente
import es.secureaudit.p2pmsg.transport.Cerca
import es.secureaudit.p2pmsg.transport.Transport

/**
 * PrivChat por la malla (docs/diseno-meshtastic.md): un [Transport] que
 * trocea cada sobre, lo emite en difusión con el sello del par y rehace
 * los sobres que llegan. El motor no nota nada: mete y saca los mismos
 * bytes que por Tor.
 *
 * - **Quién**: los contactos que [contactos] diga, cada uno con sus claves
 *   del par (las renovadas, §6.5 de «sin internet»); sin clave no hay sello
 *   y no se manda.
 * - **Cuánto**: nunca más del límite de la región ni del 10 % de la hora
 *   (decisión 10), contando el tiempo de aire de cada trama
 *   ([TiempoDeAire]); y sin llenar la cola del nodo.
 * - **Fiabilidad** (§6): paridad en cada sobre y, si faltan trozos, un
 *   `FALTAN`. Desde la 2.21.0 (docs/diseno-purga-buzon-y-reintentos-malla.md
 *   §2, la idea de LXMF: el ritmo lo pone el medio) la espera no es fija:
 *   `max(30 s, 2 × aire del sobre × (saltos + 1))`, con el aire calculado con
 *   el módem del nodo y los saltos que dio el último trozo; a tres saltos o
 *   más solo una ronda, y nunca dos `FALTAN` al mismo contacto en menos de
 *   60 s. «Entregado» sigue siendo solo el ACK de PrivChat.
 * - **Relleno**: nunca por la malla ([enviarRelleno] devuelve false).
 * - **El aire de verdad** (fallo 103, 09-10-2026): el motor reintenta cada
 *   sobre sin confirmar a los 30 s, 60 s, 5 min... y por radio cada reintento
 *   eran otros 8 trozos; con tres mensajes pendientes por telefono el 10 %
 *   de la hora se llenaba solo de repeticiones y el firmware del nodo
 *   cortaba la emision (error 9) antes que nosotros. Ahora un sobre ya
 *   emitido hace menos de [REEMISION_MS] no se vuelve a emitir (el motor lo
 *   da por enviado; los huecos los cubre el `FALTAN`), lo que el nodo
 *   **repite de otros** cuenta como aire nuestro (el firmware lo cuenta), y
 *   cuando el nodo dice que ha frenado por el limite se deja de bombear un
 *   rato en vez de darle tramas que va a rechazar.
 * - **Pero el nodo no repite con el canal ocupado** (fallo 103 b, la misma
 *   noche): las repeticiones del firmware son «educadas» y se saltan cuando
 *   la ocupacion del canal del ultimo minuto pasa del 25 %. Con un vecino
 *   inundando el canal, la app contaba como aire propio repeticiones que su
 *   nodo no hacia (el nodo al 0,6 % y la app al tope) y se bloqueaba sin
 *   motivo. Ahora estima la ocupacion con lo que oye y lo que emite en el
 *   ultimo minuto (lo mismo que mide el firmware) y solo cuenta la
 *   repeticion si en ese momento esta por debajo del 25 %.
 * - **Solo con quien tiene malla** (fallo 105, 09-10-2026): se enviaba por
 *   radio a todo contacto con clave del par renovada, tuviera nodo o no, y
 *   los pendientes para contactos sin nodo se comian el cupo de aire sin que
 *   nadie pudiera recibirlos. [soloCon] decide a quien si (la plataforma lo
 *   guarda por contacto) y [alContactoOido] avisa al reconocer un trozo de
 *   un contacto, para marcarlo solo: quien se oye por radio tiene nodo.
 * - **El sello se pone al emitir, no al trocear** (fallo 104, 09-10-2026):
 *   el sello cambia cada 10 min y el receptor acepta el anterior, el actual
 *   y el siguiente. Un trozo troceado y encolado con el sello de entonces,
 *   que espera en la cola (aire al tope, nodo frenado) mas de 10-20 min,
 *   salia con un sello caducado y el otro lo tiraba sin decir nada: la
 *   direccion del telefono mas cargado no llegaba nunca. Ahora la cola
 *   guarda el trozo sin sello y el bombeo lo sella con el periodo de ese
 *   momento; y los sobres se rehacen por contacto e id, no por sello, para
 *   que un cambio de periodo a mitad de sobre no lo parta en dos.
 */
class TransporteMalla(private val miPeerId: String) : Transport {

    class Contacto(val peerId: String, val direccion: String, val claves: () -> Cerca.ClavesDelPar?, val canal: Int = 0)

    /** Los contactos con los que se puede hablar por la malla, con sus claves. Lo pone quien monta el transporte. */
    @kotlin.concurrent.Volatile var contactos: () -> List<Contacto> = { emptyList() }

    /** El interruptor «Usar la malla» (decisión 2): apagado de fábrica. */
    @kotlin.concurrent.Volatile var encendido: Boolean = false

    /** A qué contactos se les envía por radio (fallo 105); recibir se acepta de todos los de [contactos]. */
    @kotlin.concurrent.Volatile var soloCon: (peerId: String) -> Boolean = { true }

    /** Se ha reconocido un trozo de este contacto: tiene malla (fallo 105). */
    @kotlin.concurrent.Volatile var alContactoOido: ((peerId: String) -> Unit)? = null

    /** Se ha reconocido un trozo de este contacto llegado por este canal del nodo: para saber si ya usa su malla propia (§21). */
    @kotlin.concurrent.Volatile var alOidoEnCanal: ((peerId: String, canal: Int) -> Unit)? = null

    /**
     * Cuánto se espera, como mínimo, con un sobre a medias antes de pedir lo
     * que falta (§6): la espera real sale del aire del sobre y de los saltos
     * ([esperaFaltan]). Las pruebas la acortan.
     */
    internal var esperaMinimaMs: Long = 30_000L

    /** Si no es null, manda sobre el cálculo (solo pruebas, que no tienen aire de verdad). */
    internal var esperaFaltanMs: Long? = null

    /** Nunca dos `FALTAN` al mismo contacto en menos de esto (el freno de LXMF a sus peticiones de ruta). */
    internal var frenoFaltanMs: Long = 60_000L
    private val ultimoFaltanMs = mapaConcurrente<String, Long>()

    @kotlin.concurrent.Volatile private var cliente: RadioMalla? = null
    @kotlin.concurrent.Volatile private var onMessage: ((ByteArray) -> Unit)? = null

    /** Lo que se ha oído, para la pantalla: (sello, nodo, snr) del último trozo. */
    @kotlin.concurrent.Volatile var ultimoOido: Triple<String, Long, Float>? = null
        private set

    // ---- la cola de salida y su contabilidad de aire ----
    private val cerrojo = Cerrojo()
    /** Un trozo por emitir: a quien va (su clave da el sello al emitir), el trozo sin sello y el canal del nodo (0 = el principal; §21). */
    private class Pendiente(val contacto: Contacto, val trama: TramaMalla.Trama, val canal: Int)
    private val pendientes = ArrayDeque<Pendiente>()
    /** El reloj, para que las pruebas muevan el periodo del sello. */
    internal var reloj: () -> Long = { ahoraMs() }
    private val emisor = HiloUnico("malla-emisor")
    private val aire = ArrayDeque<Pair<Long, Double>>()   // (cuándo, ms de aire)
    /** Lo oído de otros en el último minuto (cuándo, ms): para estimar la ocupación del canal como el firmware. */
    private val oido = ArrayDeque<Pair<Long, Double>>()
    @kotlin.concurrent.Volatile private var bombeando = false
    /** Hasta cuando no se le pasan tramas al nodo porque el mismo ha dicho que frena por el limite de emision. */
    @kotlin.concurrent.Volatile private var frenadoHastaMs = 0L
    /** Cuanto se espera tras un «frenado por el limite» del nodo; las pruebas lo acortan. */
    internal var frenoMs: Long = 60_000L

    private class Emitido(val contacto: Contacto, val sobre: TramaMalla.SobreTroceado, val cuandoMs: Long, val datos: ByteArray)
    private class Rehacer(val contacto: Contacto, val r: TramaMalla.Rehaciendo) {
        /** Saltos que dio el último trozo recibido (0 si la red no lo dice). */
        @kotlin.concurrent.Volatile var saltos: Int = 0
        /** El trozo más largo visto: con él se estima el aire del sobre entero. */
        @kotlin.concurrent.Volatile var datosTrozo: Int = 0
    }

    private val emitidos = mapaConcurrente<String, Emitido>()
    private val rehaciendo = mapaConcurrente<String, Rehacer>()
    /** Sobres ya rehechos (clave → cuándo): sus trozos rezagados, la paridad que sobra, se ignoran. */
    private val completados = mapaConcurrente<String, Long>()

    /** Cuándo se oyó por última vez a un contacto por un canal del nodo («peer:canal» → ms). */
    private val oidoEnCanal = mapaConcurrente<String, Long>()
    /** Desde cuándo se le emite a un contacto por un canal sin oírle por él («peer:canal» → ms de la primera emisión). */
    private val sinRespuesta = mapaConcurrente<String, Long>()

    // ------------------------------------------------------------ el nodo

    /** Un cliente ya arrancado sobre su tubo, de la red que sea (Meshtastic o MeshCore). */
    fun conectar(c: RadioMalla) {
        cliente?.cerrar()
        cliente = c
        c.alTrama = { carga, nodo, snr, _, canal, saltos -> alTrama(carga, nodo, snr, canal, saltos) }
        c.alRepetido = { bytes ->
            val ahora = reloj()
            val ms = TiempoDeAire.ms(16 + bytes, c.modem())
            // El nodo solo repite si el canal está por debajo del 25 % (fallo 103 b).
            val repite = ocupacionCanal(ahora) < OCUPACION_PARA_REPETIR
            bloqueado(cerrojo) { oido.addLast(ahora to ms) }
            if (repite) anotarAire(ahora, ms)
        }
        c.alError = { razon, _ ->
            if (razon == Meshtastic.ERROR_LIMITE_EMISION) {
                frenadoHastaMs = reloj() + frenoMs
                Log.w(TAG, "El nodo ha frenado por el límite de emisión: no se le pasa nada en ${frenoMs / 1000} s")
            }
        }
        // Encadenado, no sustituido (fallo 97): la pantalla ya había puesto el
        // suyo para enseñar región, batería y nombre, y se quedaba sin él.
        val antes = c.alListo
        c.alListo = { antes?.invoke(); bombear() }
    }

    fun desconectar() {
        cliente?.cerrar()
        cliente = null
    }

    /** El nodo de ahora, de la red que sea. */
    val radio: RadioMalla? get() = cliente

    /** El nodo de ahora si es Meshtastic, para que la pantalla enseñe lo suyo (nombre, batería, región…). */
    val nodo: ClienteMalla? get() = cliente as? ClienteMalla

    /** El nodo de ahora si es MeshCore. */
    val nodoMeshCore: ClienteMeshCore? get() = cliente as? ClienteMeshCore

    val nodoConectado: Boolean get() = cliente?.activo == true
    val nodoListo: Boolean get() = cliente?.let { it.activo && it.listo } == true
    val nodoPuedeEmitir: Boolean get() = cliente?.puedeEmitir == true
    val region: Int get() = nodo?.lora?.region ?: Meshtastic.REGION_SIN_PONER

    // ------------------------------------------------------------ Transport

    override fun listen(onMessage: (ByteArray) -> Unit) {
        this.onMessage = onMessage
    }

    override fun myAddress(): String = ""

    override fun enviarRelleno(address: String, data: ByteArray): Boolean = false

    override fun send(address: String, data: ByteArray): Boolean {
        if (!encendido || !nodoPuedeEmitir) return false
        val datosMax = TramaMalla.datosPorTrozo(cliente?.cargaMaxima ?: Meshtastic.CARGA_MAXIMA)
        if (data.size > TramaMalla.sobreMax(datosMax)) return false
        val contacto = contactos().firstOrNull { it.direccion == address } ?: return false
        if (!soloCon(contacto.peerId)) return false
        runCatching { contacto.claves() }.getOrNull() ?: return false
        val ahora = reloj()
        // Un reintento del motor (los mismos bytes) de un sobre que ya esta en
        // el aire: se da por enviado y no se repite (fallo 103).
        val reciente = emitidos.values.firstOrNull {
            it.contacto.direccion == address && ahora - it.cuandoMs < REEMISION_MS && it.datos.contentEquals(data)
        }
        if (reciente != null) {
            Log.i(TAG, "Sobre de ${data.size} B a ${contacto.peerId.take(8)} ya emitido hace ${(ahora - reciente.cuandoMs) / 1000} s: no se repite")
            return true
        }
        // Se trocea con un sello cualquiera: el de verdad se pone al emitir (fallo 104).
        val troceado = TramaMalla.trocear(data, SIN_SELLO, datosMax = datosMax)
        emitidos[clave(contacto.peerId, troceado.id)] = Emitido(contacto, troceado, ahora, data)
        encolar(contacto, troceado.tramas.map { TramaMalla.decodificar(it)!! }, contacto.canal)
        Log.i(TAG, "Sobre de ${data.size} B a ${contacto.peerId.take(8)} troceado en ${troceado.total} (${troceado.necesarios} + paridad)")
        return true
    }

    // ------------------------------------------------------------ salida

    private fun encolar(contacto: Contacto, tramas: List<TramaMalla.Trama>, canal: Int) {
        bloqueado(cerrojo) { pendientes.addAll(tramas.map { Pendiente(contacto, it, canal) }) }
        bombear()
    }

    /** El trozo con el sello de este momento para su contacto, o null si ya no hay clave con él. */
    private fun sellar(p: Pendiente, ahora: Long): ByteArray? {
        val claves = runCatching { p.contacto.claves() }.getOrNull() ?: return null
        val t = p.trama
        return TramaMalla.codificar(TramaMalla.Trama(t.tipo, TramaMalla.sello8Actual(claves.anuncio, ahora), t.id, t.largo, t.total, t.necesarios, t.indice, t.datos))
    }

    /** El 10 % de la hora, o menos si la región pide menos. */
    private fun topeAireMs(): Double {
        val porMil = minOf(TOPE_CORTESIA_POR_MIL, cliente?.limiteDeEmisionPorMil ?: Meshtastic.limiteDeEmisionPorMil(region))
        return 3_600_000.0 * porMil / 1000.0
    }

    private fun aireUsadoMs(ahora: Long): Double {
        bloqueado(cerrojo) {
            while (aire.isNotEmpty() && aire.first().first < ahora - 3_600_000L) aire.removeFirst()
            return aire.sumOf { it.second }
        }
    }

    /** Milisegundos de aire gastados en la ultima hora (lo nuestro y lo que el nodo repite de otros) y el tope: para la pantalla. */
    fun aire(): Pair<Double, Double> = aireUsadoMs(reloj()) to topeAireMs()

    private fun anotarAire(cuando: Long, ms: Double) = bloqueado(cerrojo) { aire.addLast(cuando to ms) }

    /**
     * Ocupación del canal en el último minuto (0–1), como la mide el firmware
     * (`channel_utilization`): todo lo que se oye más lo que se emite.
     */
    fun ocupacionCanal(ahora: Long = reloj()): Double = bloqueado(cerrojo) {
        while (oido.isNotEmpty() && oido.first().first < ahora - 60_000L) oido.removeFirst()
        val oidoMs = oido.sumOf { it.second }
        val propioMs = aire.filter { it.first >= ahora - 60_000L }.sumOf { it.second }
        (oidoMs + propioMs) / 60_000.0
    }

    private fun bombear() {
        if (bombeando) return
        bombeando = true
        emisor.ejecutar {
            try {
                while (true) {
                    val c = cliente
                    val p = bloqueado(cerrojo) { pendientes.firstOrNull() } ?: break
                    if (c == null || !c.puedeEmitir) break
                    val ahora = reloj()
                    if (ahora < frenadoHastaMs) { dormir(minOf(frenadoHastaMs - ahora, 5_000L).coerceAtLeast(100L)); continue }
                    // El sello del momento de emitir (fallo 104); sin clave con ese contacto, el trozo se tira.
                    val trama = sellar(p, ahora)
                    if (trama == null) { bloqueado(cerrojo) { pendientes.removeFirstOrNull() }; continue }
                    val canal = p.canal
                    val msTrama = TiempoDeAire.msDeTrama(trama.size, c.modem())
                    val usado = aireUsadoMs(ahora)
                    if (usado + msTrama > topeAireMs()) {
                        // Esperar a que caduque lo más viejo de la hora; no se tira nada.
                        val masViejo = bloqueado(cerrojo) { aire.firstOrNull()?.first } ?: break
                        val espera = (masViejo + 3_600_000L - ahora).coerceIn(1_000L, 60_000L)
                        Log.i(TAG, "Al tope de aire (${usado.toInt()} ms de ${topeAireMs().toInt()}): se espera ${espera / 1000} s")
                        dormir(espera)
                        continue
                    }
                    if (c.huecosEnCola == 0) { dormir(500); continue }
                    val avisosAntes = c.avisosDeCola
                    val id = c.emitir(trama, canal = canal, prioridad = Meshtastic.PRIORIDAD_NORMAL)
                    if (id == 0L) { dormir(500); continue }
                    bloqueado(cerrojo) {
                        pendientes.removeFirstOrNull()
                        aire.addLast(ahora to msTrama)
                    }
                    // Lo primero que sale por este canal sin haberle oído por él desde entonces.
                    sinRespuesta.getOrPut(enCanal(p.contacto.peerId, canal)) { ahora }
                    // Una trama cada vez: hasta que el nodo diga que la ha atendido
                    // (su aviso de cola) no se le pasa la siguiente. Por Bluetooth es
                    // inmediato; por USB serie puede tardar 15–20 s (fase 0).
                    val desde = reloj()
                    while (c.avisosDeCola == avisosAntes && reloj() - desde < ESPERA_AVISO_COLA_MS && c.activo) dormir(ESPACIO_ENTRE_TRAMAS_MS)
                }
            } finally {
                bombeando = false
                if (bloqueado(cerrojo) { pendientes.isNotEmpty() } && cliente?.puedeEmitir == true) bombear()
            }
        }
    }

    private fun dormir(ms: Long) {
        Pestillo(1).esperar(ms)
    }

    // ------------------------------------------------------------ entrada

    /** Un sobre se identifica por el contacto y su id, no por el sello: el sello cambia con el periodo (fallo 104). */
    private fun clave(peerId: String, id: Int) = peerId + ":" + id.toString(16)

    /** El contacto cuyo sello (anterior, actual o siguiente) es [sello]. */
    private fun contactoDelSello(sello: ByteArray, ahora: Long): Contacto? {
        for (c in contactos()) {
            val claves = runCatching { c.claves() }.getOrNull() ?: continue
            for (k in claves.aceptadas) {
                if (TramaMalla.sellos8Esperados(k, ahora).any { it.contentEquals(sello) }) return c
            }
        }
        return null
    }

    private fun alTrama(carga: ByteArray, nodo: Long, snr: Float, canal: Int, saltos: Int) {
        val t = TramaMalla.decodificar(carga) ?: return
        val ahora = reloj()
        val contacto = contactoDelSello(t.sello, ahora) ?: return anotarDesconocida(ahora)
        ultimoOido = Triple(contacto.peerId, nodo, snr)
        val k = enCanal(contacto.peerId, canal)
        oidoEnCanal[k] = ahora
        sinRespuesta.remove(k)
        runCatching { alContactoOido?.invoke(contacto.peerId) }
        runCatching { alOidoEnCanal?.invoke(contacto.peerId, canal) }
        when (t.tipo) {
            TramaMalla.TROZO -> trozo(contacto, t, ahora, saltos)
            TramaMalla.FALTAN -> faltan(contacto, t)
        }
    }

    /**
     * Un trozo nuestro con un sello que no es de ningún contacto: de otra pareja
     * de PrivChat que comparte la malla, o de un contacto con el que las
     * claves del par se han desfasado (fallo 107, que pasó sin dejar rastro).
     * Se cuenta y se dice en el registro, como mucho una vez por minuto; sin
     * el sello ni nada que identifique a nadie.
     */
    private fun anotarDesconocida(ahora: Long) {
        val decir = bloqueado(cerrojo) {
            desconocidas++
            if (ahora - desconocidasDichasMs >= 60_000L) { desconocidasDichasMs = ahora; desconocidas.also { desconocidas = 0 } } else 0
        }
        if (decir > 0) Log.w(TAG, "$decir trozo(s) de la malla con un sello que no reconoce ningún contacto (otra pareja, o claves del par desfasadas)")
    }

    private var desconocidas = 0
    private var desconocidasDichasMs = 0L

    private fun trozo(contacto: Contacto, t: TramaMalla.Trama, ahora: Long, saltos: Int) {
        val k = clave(contacto.peerId, t.id)
        if (completados.containsKey(k)) return
        val r = rehaciendo.getOrPut(k) { Rehacer(contacto, TramaMalla.Rehaciendo(t.id, t.total, t.necesarios, t.largo, ahora)) }
        r.saltos = saltos
        if (t.datos.size > r.datosTrozo) r.datosTrozo = t.datos.size
        val entero = runCatching { r.r.poner(t, ahora) }.getOrElse {
            Log.w(TAG, "Trozo descartado: ${it.message}")
            false
        }
        if (entero) {
            rehaciendo.remove(k)
            completados[k] = ahora
            val sobre = r.r.sobre ?: return
            Log.i(TAG, "Sobre de ${sobre.size} B rehecho de ${contacto.peerId.take(8)} con ${r.r.recibidos} de ${t.total} trozos")
            runCatching { onMessage?.invoke(sobre) }.onFailure { Log.w(TAG, "El motor rechazó un sobre de la malla", it) }
        }
    }

    /** El otro no tiene algunos trozos de un sobre nuestro: se reenvían solo esos. */
    private fun faltan(contacto: Contacto, t: TramaMalla.Trama) {
        // El id es nuestro; el sello del FALTAN es el suyo. Se busca entre lo emitido a ese contacto.
        val emitido = emitidos[clave(contacto.peerId, t.id)] ?: return
        val indices = t.datos.map { it.toInt() and 0xFF }.filter { it < emitido.sobre.total }.distinct()
        if (indices.isEmpty()) return
        // Sin sello: se pone al emitir, con el periodo de ese momento (fallo 104).
        val reenvio = indices.map { i -> TramaMalla.decodificar(emitido.sobre.tramas[i])!! }
        Log.i(TAG, "FALTAN de ${contacto.peerId.take(8)}: se reenvían ${indices.size} trozos del sobre ${t.id.toString(16)}")
        encolar(emitido.contacto, reenvio, emitido.contacto.canal)
    }

    private fun enCanal(peerId: String, canal: Int) = "$peerId:$canal"

    /** Cuándo se oyó por última vez a [peerId] por el canal [canal] del nodo (ms), o null si no desde que arrancó. */
    fun oidoPorCanal(peerId: String, canal: Int): Long? = oidoEnCanal[enCanal(peerId, canal)]

    /**
     * Desde cuándo se le emite a [peerId] por [canal] sin que haya llegado
     * nada suyo por él (ms de la primera emisión), o null si no hay nada
     * pendiente de respuesta. Con una malla propia que el otro aún no ha
     * aceptado, esto crece y nunca se limpia: el aviso de la pantalla.
     */
    fun sinRespuestaDesde(peerId: String, canal: Int): Long? = sinRespuesta[enCanal(peerId, canal)]

    /**
     * Lo que no avisa solo: pedir lo que falta a los 60 s y olvidar lo viejo.
     * Lo llama el latido de la plataforma, como `TransporteCerca.mantenimiento`.
     */
    fun mantenimiento(ahora: Long = reloj()) {
        cliente?.mantenimiento(ahora)
        for ((k, r) in rehaciendo) {
            val x = r.r
            if (ahora - x.desdeMs > OLVIDAR_MS) { rehaciendo.remove(k); continue }
            if (x.sobre != null || x.recibidos >= x.necesarios) continue
            if (x.rondasPedidas >= rondasFaltan(r.saltos)) continue
            if (ahora - x.ultimoMs < esperaFaltanMs(r)) continue
            // Freno: ni dos `FALTAN` al mismo contacto en menos de [frenoFaltanMs], sea del sobre que sea.
            val ultimo = ultimoFaltanMs[r.contacto.peerId]
            if (ultimo != null && ahora - ultimo < frenoFaltanMs) {
                Log.i(TAG, "Al sobre ${x.id.toString(16)} de ${r.contacto.peerId.take(8)} le faltan trozos, pero se le pidió otro hace ${(ahora - ultimo) / 1000} s: se espera")
                continue
            }
            ultimoFaltanMs[r.contacto.peerId] = ahora
            x.rondasPedidas++
            val faltantes = x.faltantes()
            Log.i(TAG, "Al sobre ${x.id.toString(16)} de ${r.contacto.peerId.take(8)} le faltan ${faltantes.size} trozos: se piden (ronda ${x.rondasPedidas})")
            encolar(r.contacto, listOf(TramaMalla.decodificar(TramaMalla.faltan(SIN_SELLO, x.id, faltantes))!!), r.contacto.canal)
        }
        for ((k, e) in emitidos) if (ahora - e.cuandoMs > OLVIDAR_EMITIDOS_MS) emitidos.remove(k)
        for ((k, cuando) in completados) if (ahora - cuando > OLVIDAR_MS) completados.remove(k)
    }

    /**
     * Cuánto esperar con el sobre [r] a medias antes de pedir lo que falta:
     * `max(esperaMinima, 2 × aire del sobre × (saltos + 1))`. El aire es el de
     * sus `total` trozos con el módem del nodo (el trozo más largo visto, con
     * cabecera); los saltos, los que dio el último trozo (0 = la red no lo
     * dice, que cuenta como un salto). Ida y vuelta (×2) y el salto propio (+1).
     */
    private fun esperaFaltanMs(r: Rehacer): Long {
        esperaFaltanMs?.let { return it }
        val modem = cliente?.modem() ?: return esperaMinimaMs
        val datos = if (r.datosTrozo > 0) r.datosTrozo else (r.r.largo + r.r.necesarios - 1) / maxOf(1, r.r.necesarios)
        val aireSobreMs = r.r.total * TiempoDeAire.msDeTrama(TramaMalla.CABECERA + datos, modem)
        return esperaFaltan(aireSobreMs, r.saltos)
    }

    /** La regla, sola, para poder probarla: `max(esperaMinima, 2 × aire × (saltos + 1))`. */
    internal fun esperaFaltan(aireSobreMs: Double, saltos: Int): Long =
        maxOf(esperaMinimaMs, (2.0 * aireSobreMs * (maxOf(0, saltos) + 1)).toLong())

    /** Cuántas veces se pide lo que falta: dos hasta dos saltos, una a tres o más (cada ronda cuesta minutos de aire a todos). */
    internal fun rondasFaltan(saltos: Int): Int = if (saltos >= 3) 1 else RONDAS_FALTAN

    fun parar() {
        desconectar()
        bloqueado(cerrojo) { pendientes.clear() }
        sinRespuesta.clear()
    }

    private companion object {
        const val TAG = "TransporteMalla"
        /** El 10 % de la hora, en todas las regiones (decisión 10). */
        const val TOPE_CORTESIA_POR_MIL = 100
        const val ESPACIO_ENTRE_TRAMAS_MS = 150L
        const val ESPERA_AVISO_COLA_MS = 25_000L
        /** Rondas de `FALTAN` hasta dos saltos; a tres o más, una ([rondasFaltan]). */
        const val RONDAS_FALTAN = 2
        /** El sello con que se trocea y se encola: el de verdad lo pone el bombeo al emitir (fallo 104). */
        val SIN_SELLO = ByteArray(8)
        /** Por encima de esta ocupación del canal el firmware no repite lo de otros (rebroadcast «educado»). */
        const val OCUPACION_PARA_REPETIR = 0.25
        const val OLVIDAR_MS = 5 * 60_000L
        /** Un sobre emitido hace menos de esto no se vuelve a emitir aunque el motor lo reintente (fallo 103). */
        const val REEMISION_MS = 10 * 60_000L
        /** Lo emitido se recuerda lo que dure la ventana de no repetir (y para contestar `FALTAN`). */
        const val OLVIDAR_EMITIDOS_MS = REEMISION_MS
    }
}
