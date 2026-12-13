package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.sha256

/**
 * El cliente mínimo de un nodo **MeshCore** con el firmware «compañero»
 * (docs/diseno-meshcore.md, protocolo de docs.meshcore.io/companion_protocol).
 * Hace con MeshCore lo mismo que [ClienteMalla] con Meshtastic, nada más:
 *
 * - Al arrancar: `APP_START` (los ajustes de la radio), `DEVICE_QUERY`
 *   (cuántos canales caben), la hora, y el canal de PrivChat.
 * - Emite cada trama como un **datagrama de grupo** (`CMD_SEND_CHANNEL_DATA`,
 *   en inundación): los repetidores lo repiten igual que un mensaje de canal
 *   (`GRP_DATA` y `GRP_TXT` comparten el mismo camino en el firmware).
 * - Recibe los datagramas de nuestro `data_type` (`RESP_CODE_CHANNEL_DATA_RECV`)
 *   y vacía la cola del nodo cuando avisa (`PUSH_CODE_MSG_WAITING`).
 *
 * Una orden cada vez, y la siguiente cuando llega la respuesta o vence su
 * plazo, como pide el protocolo. Lo que llega del tubo entra por [recibir],
 * una trama por llamada (Bluetooth la da así; por cable la separa
 * [CableMeshCore]).
 *
 * Los canales de PrivChat van en los últimos ocho del nodo (`maxCanales - 8`
 * en adelante), lejos de los que el dueño use con la aplicación de MeshCore:
 * el 0 de PrivChat es la «malla de todos» (un secreto que todos los PrivChat
 * conocen) y del 1 al 7 las mallas propias (§21), con el secreto sacado de su
 * clave.
 */
class ClienteMeshCore(private val tubo: TuboMalla) : RadioMalla {
    override val red: RadioMalla.Red get() = RadioMalla.Red.MESHCORE

    // ---- lo que el nodo cuenta de sí (para la pantalla y para contar el aire) ----
    @kotlin.concurrent.Volatile var frecuenciaMhz: Double = 0.0
        private set
    @kotlin.concurrent.Volatile var anchoKhz: Double = 0.0
        private set
    @kotlin.concurrent.Volatile var factorDispersion: Int = 0
        private set
    @kotlin.concurrent.Volatile var tasaCodificacion: Int = 0
        private set
    @kotlin.concurrent.Volatile var potenciaDbm: Int = 0
        private set
    @kotlin.concurrent.Volatile var nombre: String = ""
        private set
    @kotlin.concurrent.Volatile var modelo: String = ""
        private set
    @kotlin.concurrent.Volatile var firmware: String = ""
        private set
    @kotlin.concurrent.Volatile var maxCanales: Int = 0
        private set
    /** Los 4 primeros bytes de la clave pública del nodo, en hexadecimal (su «número»). */
    @kotlin.concurrent.Volatile var huella: String = ""
        private set

    @kotlin.concurrent.Volatile override var listo: Boolean = false
        private set
    @kotlin.concurrent.Volatile override var huecosEnCola: Int = -1
        private set
    @kotlin.concurrent.Volatile override var avisosDeCola: Long = 0
        private set

    override var alTrama: ((ByteArray, Long, Float, Int, Int, Int) -> Unit)? = null
    override var alRepetido: ((bytesCarga: Int) -> Unit)? = null
    override var alError: ((Int, Long) -> Unit)? = null
    override var alListo: (() -> Unit)? = null
    override var alCambio: (() -> Unit)? = null

    override val activo: Boolean get() = tubo.activo
    override val puedeEmitir: Boolean get() = listo && tubo.activo
    override val cargaMaxima: Int get() = DATOS_CANAL_MAX
    override val limiteDeEmisionPorMil: Int get() = limitePorFrecuencia(frecuenciaMhz)

    override fun modem(): TiempoDeAire.Modem =
        if (factorDispersion == 0) TiempoDeAire.modemDePreajuste(0)
        else TiempoDeAire.Modem(factorDispersion, anchoKhz, maxOf(1, tasaCodificacion - 4))

    // ------------------------------------------------------------ órdenes

    private class Orden(val trama: ByteArray, val esperados: Set<Int>, val alRespuesta: (ByteArray?) -> Unit)

    private val cerrojo = Cerrojo()
    private val cola = ArrayDeque<Orden>()
    private val hilo = HiloUnico("meshcore-ordenes")
    private var bombeando = false
    private var enVuelo: Orden? = null
    private var respuesta: ByteArray? = null
    private var pestillo: Pestillo? = null
    private var sincronizando = false
    private var ultimaSincronizacionMs = 0L
    private var contador = 0L

    private fun encolar(o: Orden, alPrincipio: Boolean = false) {
        bloqueado(cerrojo) { if (alPrincipio) cola.addFirst(o) else cola.addLast(o) }
        bombear()
    }

    private fun bombear() {
        val arrancar = bloqueado(cerrojo) { if (bombeando || cola.isEmpty()) false else { bombeando = true; true } }
        if (!arrancar) return
        hilo.ejecutar {
            try {
                while (true) {
                    val o = bloqueado(cerrojo) { cola.removeFirstOrNull() } ?: break
                    val p = Pestillo(1)
                    bloqueado(cerrojo) { enVuelo = o; respuesta = null; pestillo = p }
                    val r = if (tubo.enviar(o.trama)) {
                        p.esperar(PLAZO_ORDEN_MS)
                        bloqueado(cerrojo) { respuesta }
                    } else null
                    bloqueado(cerrojo) { enVuelo = null; pestillo = null; respuesta = null }
                    if (r == null) Log.w(TAG, "El nodo no contestó a la orden ${o.trama[0].toInt() and 0xFF}")
                    runCatching { o.alRespuesta(r) }.onFailure { Log.w(TAG, "Respuesta del nodo mal atendida", it) }
                }
            } finally {
                bloqueado(cerrojo) { bombeando = false }
                if (bloqueado(cerrojo) { cola.isNotEmpty() } && tubo.activo) bombear()
            }
        }
    }

    // ------------------------------------------------------------ arranque

    override fun arrancar(): Boolean {
        listo = false
        encolar(Orden(byteArrayOf(CMD_APP_START, 0, 0, 0, 0, 0, 0, 0) + "privchat".encodeToByteArray(), setOf(RESP_SELF_INFO)) { r ->
            if (r == null) { Log.w(TAG, "El nodo no contestó a APP_START"); return@Orden }
            leerSelfInfo(r)
        })
        // Lo demás después de saber cuántos canales tiene el nodo: los de PrivChat van al final.
        encolar(ordenDeviceQuery(intentos = 3))
        return true
    }

    /**
     * `DEVICE_QUERY`, con reintentos: sin saber cuántos canales tiene el nodo
     * no se coloca ninguno (fallo 108: con 0 la malla de todos iba a la
     * ranura 1, además de a la suya, y el nodo descifraba por esa primera
     * copia; lo que llegaba por ella se tiraba sin decir nada).
     */
    private fun ordenDeviceQuery(intentos: Int): Orden = Orden(byteArrayOf(CMD_DEVICE_QUERY, VERSION_APP), setOf(RESP_DEVICE_INFO)) { r ->
            if (r != null) leerDeviceInfo(r)
            if (maxCanales < 9) {
                if (intentos > 1) { encolar(ordenDeviceQuery(intentos - 1)); return@Orden }
                Log.w(TAG, "El nodo no dice cuántos canales tiene ($maxCanales): no se le pone ninguno y no queda listo")
                return@Orden
            }
            val segundos = (ahoraMs() / 1000).toInt()
            encolar(Orden(byteArrayOf(CMD_SET_DEVICE_TIME) + le32(segundos), setOf(RESP_OK, RESP_ERR)) { })
            encolar(ordenCanal(0, NOMBRE_GENERAL, SECRETO_GENERAL) { ok ->
                if (!ok) Log.w(TAG, "No se pudo poner el canal de PrivChat en el nodo")
                listo = frecuenciaMhz > 0.0
                Log.i(TAG, "Nodo MeshCore ${if (listo) "listo" else "SIN AJUSTES"}: $modelo $firmware, $frecuenciaMhz MHz, $anchoKhz kHz, SF$factorDispersion, CR$tasaCodificacion, $maxCanales canales")
                if (listo) { alListo?.invoke(); alCambio?.invoke(); sincronizar(); revisarRanuras() }
            })
        }

    private fun leerSelfInfo(r: ByteArray) {
        if (r.size < 58) return
        potenciaDbm = r[2].toInt()
        huella = (4 until 8).joinToString("") { (r[it].toInt() and 0xFF).toString(16).padStart(2, '0') }
        frecuenciaMhz = le32(r, 48) / 1000.0
        anchoKhz = le32(r, 52) / 1000.0
        factorDispersion = r[56].toInt() and 0xFF
        tasaCodificacion = r[57].toInt() and 0xFF
        nombre = r.copyOfRange(58, r.size).decodeToString().trimEnd('\u0000').trim()
    }

    private fun leerDeviceInfo(r: ByteArray) {
        if (r.size < 4) return
        maxCanales = r[3].toInt() and 0xFF
        if (r.size >= 80) {
            modelo = r.copyOfRange(20, 60).decodeToString().trimEnd('\u0000').trim()
            firmware = r.copyOfRange(60, 80).decodeToString().trimEnd('\u0000').trim()
        }
    }

    // ------------------------------------------------------------ canales

    /** El canal del nodo donde va el [canal] de PrivChat (0–7): los ocho últimos. */
    private fun ranura(canal: Int): Int = maxCanales - 8 + canal

    /** El secreto que hay en cada ranura del nodo, según la última lectura (y lo que hemos puesto después). */
    private val secretoEnRanura = HashMap<Int, ByteArray>()

    /** El secreto de cada canal de PrivChat que hemos puesto en el nodo. */
    private val secretoDeCanal = HashMap<Int, ByteArray>()

    /**
     * Lee todas las ranuras del nodo y quita las **copias** de nuestros
     * canales que estén fuera de su sitio (fallo 108): MeshCore descifra con
     * la primera ranura que encaja, y una copia más arriba hacía que lo que
     * llegaba por ella no se supiera de qué canal de PrivChat era.
     */
    private fun revisarRanuras() {
        val total = maxCanales
        for (i in 0 until total) {
            encolar(Orden(byteArrayOf(CMD_GET_CHANNEL, i.toByte()), setOf(RESP_CHANNEL_INFO, RESP_ERR)) { r ->
                if (r != null && (r[0].toInt() and 0xFF) == RESP_CHANNEL_INFO && r.size >= 50) {
                    bloqueado(cerrojo) { secretoEnRanura[r[1].toInt() and 0xFF] = r.copyOfRange(34, 50) }
                }
                if (i == total - 1) limpiarCopias()
            })
        }
    }

    private fun limpiarCopias() {
        val nuestras = (0..7).map { ranura(it) }.toSet()
        val copias = bloqueado(cerrojo) {
            val secretos = secretoDeCanal.values.filter { s -> s.any { it != 0.toByte() } }
            secretoEnRanura.filter { (i, s) -> i !in nuestras && secretos.any { it.contentEquals(s) } }.keys.sorted()
        }
        for (i in copias) {
            Log.w(TAG, "Copia de un canal de PrivChat en la ranura $i del nodo: se quita")
            encolar(Orden(byteArrayOf(CMD_SET_CHANNEL, i.toByte()) + ByteArray(32) + ByteArray(16), setOf(RESP_OK, RESP_ERR)) { r ->
                if (r != null && r[0] == RESP_OK.toByte()) bloqueado(cerrojo) { secretoEnRanura[i] = ByteArray(16) }
            })
        }
    }

    /** El canal de PrivChat de un datagrama que llegó por la ranura [r] del nodo, o null si no es nuestra. */
    private fun canalDeRanura(r: Int): Int? {
        val directo = r - ranura(0)
        if (directo in 0..7) return directo
        // Una ranura fuera de las nuestras con un secreto nuestro (una copia que aún no se ha quitado).
        return bloqueado(cerrojo) {
            val s = secretoEnRanura[r] ?: return@bloqueado null
            secretoDeCanal.entries.firstOrNull { it.value.contentEquals(s) && s.any { b -> b != 0.toByte() } }?.key
        }
    }

    private fun ordenCanal(canal: Int, nombre: String, secreto: ByteArray, alHecho: (Boolean) -> Unit): Orden {
        val n = nombre.encodeToByteArray().let { if (it.size > 31) it.copyOf(31) else it }.copyOf(32)
        val donde = ranura(canal)
        return Orden(byteArrayOf(CMD_SET_CHANNEL, donde.toByte()) + n + secreto, setOf(RESP_OK, RESP_ERR)) { r ->
            val ok = r != null && r[0] == RESP_OK.toByte()
            if (ok) {
                val habia = bloqueado(cerrojo) {
                    secretoDeCanal[canal] = secreto
                    secretoEnRanura[donde] = secreto
                    secretoEnRanura.size
                }
                // Si ya se leyeron las ranuras, se quitan también las copias de este.
                if (habia > 1) limpiarCopias()
            }
            alHecho(ok)
        }
    }

    override fun ponerCanal(indice: Int, nombre: String, clave: ByteArray, alHecho: (Boolean) -> Unit) {
        if (indice !in 0..7 || !listo) { alHecho(false); return }
        encolar(ordenCanal(indice, nombre, secretoDe(clave), alHecho))
    }

    override fun quitarCanal(indice: Int, alHecho: (Boolean) -> Unit) {
        if (indice !in 0..7 || !listo) { alHecho(false); return }
        // El 0 no se queda vacío: vuelve a ser la malla de todos.
        if (indice == 0) encolar(ordenCanal(0, NOMBRE_GENERAL, SECRETO_GENERAL, alHecho))
        else encolar(ordenCanal(indice, "", ByteArray(16), alHecho))
    }

    // ------------------------------------------------------------ emitir

    override fun emitir(carga: ByteArray, canal: Int, prioridad: Int): Long {
        if (!puedeEmitir || carga.size > DATOS_CANAL_MAX || canal !in 0..7) return 0L
        val id = bloqueado(cerrojo) { ++contador }
        val trama = byteArrayOf(CMD_SEND_CHANNEL_DATA, ranura(canal).toByte(), RUTA_INUNDACION, DATA_TYPE.toByte(), (DATA_TYPE ushr 8).toByte()) + carga
        lateinit var orden: Orden
        orden = Orden(trama, setOf(RESP_OK, RESP_ERR)) { r ->
            when {
                r != null && r[0] == RESP_ERR.toByte() && r.size > 1 && r[1].toInt() == ERR_TABLA_LLENA -> {
                    // La cola del nodo está llena: se espera un poco y se vuelve a pedir, la primera.
                    Pestillo(1).esperar(ESPERA_TABLA_LLENA_MS)
                    encolar(orden, alPrincipio = true)
                }
                r != null && r[0] == RESP_ERR.toByte() -> {
                    Log.w(TAG, "El nodo rechazó la trama $id: error ${if (r.size > 1) r[1] else -1}")
                    alError?.invoke(if (r.size > 1) r[1].toInt() else -1, id)
                    avisosDeCola++
                }
                else -> avisosDeCola++   // aceptada (o sin respuesta: no se deja al transporte esperando)
            }
        }
        encolar(orden)
        return id
    }

    // ------------------------------------------------------------ recibir

    override fun recibir(mensaje: ByteArray) {
        if (mensaje.isEmpty()) return
        val codigo = mensaje[0].toInt() and 0xFF
        if (codigo == RESP_CHANNEL_DATA_RECV) datagrama(mensaje)
        when {
            codigo == PUSH_MSG_WAITING -> sincronizar()
            codigo >= 0x80 -> {}   // otros avisos (anuncios, registro de radio…): no son nuestros
            else -> bloqueado(cerrojo) {
                val o = enVuelo
                if (o != null && respuesta == null && (codigo in o.esperados || codigo == RESP_ERR)) {
                    respuesta = mensaje
                    pestillo?.abrir()
                }
            }
        }
    }

    private fun datagrama(m: ByteArray) {
        if (m.size < 9) return
        val snr = m[1] / 4f
        val ranuraNodo = m[4].toInt() and 0xFF
        val tipo = (m[6].toInt() and 0xFF) or ((m[7].toInt() and 0xFF) shl 8)
        val largo = m[8].toInt() and 0xFF
        if (tipo != DATA_TYPE) return   // de otra aplicación: no es nuestro, nada que decir
        if (9 + largo > m.size) { avisar("Datagrama de PrivChat cortado: ${m.size - 9} de $largo B (¿Bluetooth con poca MTU?)"); return }
        val canal = canalDeRanura(ranuraNodo)
        if (canal == null) { avisar("Datagrama de PrivChat por la ranura $ranuraNodo del nodo, que no es de ningún canal nuestro"); return }
        // Saltos: 0 = «la red no lo dice». Los bytes 2, 3 y 5 del datagrama no se leen;
        // si uno es el `path_len` del compañero, aquí es donde iría (sin tocar el aire).
        runCatching { alTrama?.invoke(m.copyOfRange(9, 9 + largo), 0L, snr, 0, canal, 0) }
            .onFailure { Log.w(TAG, "Trama de la malla mal atendida", it) }
    }

    private var ultimoAvisoMs = 0L

    /** Un descarte, en el registro; como mucho uno por minuto. */
    private fun avisar(texto: String) {
        val ahora = ahoraMs()
        val decir = bloqueado(cerrojo) { if (ahora - ultimoAvisoMs >= 60_000L) { ultimoAvisoMs = ahora; true } else false }
        if (decir) Log.w(TAG, texto)
    }

    /** Vacía la cola de mensajes del nodo: `SYNC_NEXT_MESSAGE` hasta que diga que no hay más. */
    private fun sincronizar() {
        val empezar = bloqueado(cerrojo) { if (sincronizando) false else { sincronizando = true; ultimaSincronizacionMs = ahoraMs(); true } }
        if (empezar) encolar(ordenSiguiente())
    }

    private fun ordenSiguiente(): Orden = Orden(byteArrayOf(CMD_SYNC_NEXT_MESSAGE), MENSAJES) { r ->
        val sigue = r != null && (r[0].toInt() and 0xFF) != RESP_NO_MORE_MESSAGES
        if (sigue && tubo.activo) encolar(ordenSiguiente()) else bloqueado(cerrojo) { sincronizando = false }
    }

    override fun mantenimiento(ahora: Long) {
        // Por si se perdió un aviso: cada medio minuto se mira la cola del nodo.
        if (listo && ahora - bloqueado(cerrojo) { ultimaSincronizacionMs } > SINCRONIZAR_CADA_MS) sincronizar()
    }

    override fun cerrar() {
        listo = false
        bloqueado(cerrojo) { cola.clear(); pestillo?.abrir() }
        tubo.cerrar()
        hilo.apagar()
    }

    companion object {
        private const val TAG = "ClienteMeshCore"

        /** Lo que cabe en un datagrama de canal (`MAX_CHANNEL_DATA_LENGTH` = `MAX_FRAME_SIZE` − 9). */
        const val DATOS_CANAL_MAX = 163

        /**
         * El `data_type` de PrivChat en los datagramas de grupo. 0xFF50 está en
         * el rango de pruebas (FF00–FFFF, sin registrar); antes de publicar se
         * pide uno propio en `docs/number_allocations.md` de MeshCore.
         */
        const val DATA_TYPE = 0xFF50

        /** La malla de todos en MeshCore: el mismo secreto en todos los PrivChat. */
        const val NOMBRE_GENERAL = "PrivChat"
        val SECRETO_GENERAL: ByteArray = sha256("privchat-meshcore:malla-de-todos:1".encodeToByteArray()).copyOf(16)

        /** El secreto de 16 bytes de un canal de MeshCore para la clave de 32 de una malla propia. */
        fun secretoDe(clave: ByteArray): ByteArray = sha256("privchat-meshcore:canal:1:".encodeToByteArray() + clave).copyOf(16)

        /** El límite legal de emisión según la frecuencia del nodo, en tantos por mil (como [Meshtastic.limiteDeEmisionPorMil]). */
        fun limitePorFrecuencia(mhz: Double): Int = when {
            mhz in 869.4..869.65 -> 100     // EU 868, sub-banda g3: 10 %
            mhz in 863.0..870.0 -> 10       // el resto de la banda europea: 1 %
            mhz in 433.05..434.79 -> 100    // EU 433: 10 %
            else -> 1000                    // 915 (América, Oceanía): sin límite de ciclo
        }

        // Órdenes del protocolo compañero (examples/companion_radio/MyMesh.cpp, v1.17.1)
        const val CMD_APP_START: Byte = 1
        const val CMD_SET_DEVICE_TIME: Byte = 6
        const val CMD_SYNC_NEXT_MESSAGE: Byte = 10
        const val CMD_DEVICE_QUERY: Byte = 22
        const val CMD_GET_CHANNEL: Byte = 31
        const val CMD_SET_CHANNEL: Byte = 32
        const val CMD_SEND_CHANNEL_DATA: Byte = 62
        private const val VERSION_APP: Byte = 3

        const val RESP_OK = 0
        const val RESP_ERR = 1
        const val RESP_SELF_INFO = 5
        const val RESP_NO_MORE_MESSAGES = 10
        const val RESP_DEVICE_INFO = 13
        const val RESP_CHANNEL_INFO = 18
        const val RESP_CHANNEL_DATA_RECV = 27
        const val PUSH_MSG_WAITING = 0x83
        private const val ERR_TABLA_LLENA = 3
        const val RUTA_INUNDACION: Byte = -1   // 0xFF

        /** Lo que puede contestar `SYNC_NEXT_MESSAGE`: mensajes de contacto o canal (v1 y v3), datagramas, o «no hay más». */
        private val MENSAJES = setOf(7, 8, 16, 17, RESP_CHANNEL_DATA_RECV, RESP_NO_MORE_MESSAGES)

        private const val PLAZO_ORDEN_MS = 5_000L
        private const val ESPERA_TABLA_LLENA_MS = 500L
        private const val SINCRONIZAR_CADA_MS = 30_000L

        private fun le32(v: Int): ByteArray = byteArrayOf(v.toByte(), (v ushr 8).toByte(), (v ushr 16).toByte(), (v ushr 24).toByte())
        private fun le32(b: ByteArray, p: Int): Long =
            (b[p].toLong() and 0xFF) or ((b[p + 1].toLong() and 0xFF) shl 8) or ((b[p + 2].toLong() and 0xFF) shl 16) or ((b[p + 3].toLong() and 0xFF) shl 24)
    }
}

/**
 * La cabecera de cable de MeshCore por USB serie (o TCP): de la aplicación al
 * nodo `'<'` + largo (2 B, LE) + trama; del nodo a la aplicación `'>'` +
 * largo + trama. Entre trama y trama puede haber texto del registro del
 * nodo: el desenvolvedor busca el siguiente `'>'` con un largo creíble.
 */
object CableMeshCore {
    const val A_NODO: Byte = 0x3C    // '<'
    const val DE_NODO: Byte = 0x3E   // '>'
    private const val LARGO_MAX = 512

    fun envolver(trama: ByteArray): ByteArray =
        byteArrayOf(A_NODO, trama.size.toByte(), (trama.size ushr 8).toByte()) + trama

    class Desenvolvedor(private val alTrama: (ByteArray) -> Unit) {
        private var buf = ByteArray(0)

        fun recibir(bytes: ByteArray) {
            buf += bytes
            while (true) {
                val i = buf.indexOf(DE_NODO)
                if (i < 0) { buf = ByteArray(0); return }
                if (i > 0) buf = buf.copyOfRange(i, buf.size)
                if (buf.size < 3) return
                val n = (buf[1].toInt() and 0xFF) or ((buf[2].toInt() and 0xFF) shl 8)
                if (n == 0 || n > LARGO_MAX) { buf = buf.copyOfRange(1, buf.size); continue }
                if (buf.size < 3 + n) return
                val trama = buf.copyOfRange(3, 3 + n)
                buf = buf.copyOfRange(3 + n, buf.size)
                alTrama(trama)
            }
        }
    }
}
