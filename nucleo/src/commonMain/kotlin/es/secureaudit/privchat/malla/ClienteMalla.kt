package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.mapaConcurrente
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

/**
 * El «tubo» hacia el nodo: por donde salen los `ToRadio` enteros (sin
 * cabecera de cable) y entran los `FromRadio`. Cada plataforma pone el suyo:
 * TCP o serie en el escritorio y el bot ([TuboTcp]), Bluetooth en Android y
 * en el iPhone. Lo que llega del nodo lo entrega llamando a
 * [ClienteMalla.recibir].
 */
interface TuboMalla {
    val activo: Boolean
    fun enviar(mensaje: ByteArray): Boolean
    fun cerrar()

    /** De qué red es el nodo al otro lado: lo sabe el tubo al abrirse (servicio Bluetooth o lo que contesta por el cable). */
    val red: RadioMalla.Red get() = RadioMalla.Red.MESHTASTIC
}

/**
 * El cliente mínimo del nodo Meshtastic (docs/diseno-meshtastic.md §3, §8):
 * pide la configuración al conectar, se queda con lo que importa (número de
 * nodo, radio, región, límite de emisión, y lo que la pantalla avisa: nombre,
 * posición, modo radioaficionado, batería), emite difusiones por el puerto
 * privado y entrega lo que llega por ese puerto. No sabe nada de PrivChat:
 * de eso se ocupa [TransporteMalla].
 *
 * Los cambios en el nodo (§8: región, apagar la posición, nombre neutro) van
 * siempre en dos pasos —pedir la sección y devolverla con el cambio— porque
 * el nodo exige en cada cambio la clave de sesión que da en cada respuesta,
 * y porque `set_config` sustituye la sección entera: lo que no copiáramos
 * volvería a su valor de fábrica ([reescribirVarint]).
 */
class ClienteMalla(private val tubo: TuboMalla) : RadioMalla {
    override val red: RadioMalla.Red get() = RadioMalla.Red.MESHTASTIC

    @kotlin.concurrent.Volatile var miNodo: Long = 0
        private set
    @kotlin.concurrent.Volatile var lora: Meshtastic.ConfigLora? = null
        private set
    @kotlin.concurrent.Volatile override var listo: Boolean = false
        private set
    /** Huecos en la cola de salida del nodo según su último aviso; -1 = no lo ha dicho. */
    @kotlin.concurrent.Volatile override var huecosEnCola: Int = -1
        private set

    /**
     * Cuántos avisos de cola ha mandado el nodo: uno por cada paquete que
     * atiende. Por USB serie el nodo atiende el cable cada 15–20 s y solo le
     * cabe una trama en su búfer (fase 0, 07-10), así que quien emite espera
     * a que suba antes de pasarle la siguiente.
     */
    @kotlin.concurrent.Volatile override var avisosDeCola: Long = 0
        private set

    // ---- lo que la pantalla de Ajustes → Malla enseña y avisa (§8) ----
    @kotlin.concurrent.Volatile var nombreLargo: String = ""
        private set
    @kotlin.concurrent.Volatile var nombreCorto: String = ""
        private set
    /** Modo radioaficionado (`is_licensed`): sin cifrado de Meshtastic; PrivChat no manda nada. */
    @kotlin.concurrent.Volatile var licenciado: Boolean = false
        private set
    /** Batería del nodo en %, 101 si va enchufado, null si no lo dice. */
    @kotlin.concurrent.Volatile var bateria: Int? = null
        private set
    @kotlin.concurrent.Volatile var posicion: Meshtastic.ConfigPosicion? = null
        private set
    @kotlin.concurrent.Volatile var bluetooth: Meshtastic.ConfigBluetooth? = null
        private set
    @kotlin.concurrent.Volatile var wifiEncendida: Boolean = false
        private set
    @kotlin.concurrent.Volatile var firmware: String = ""
        private set

    private var idConfig = 0L
    private val cerrojo = Cerrojo()

    /** Respuestas de administración que se esperan: id del paquete nuestro → qué hacer con la respuesta. */
    private val esperandoAdmin = mapaConcurrente<Long, Pair<Long, (Meshtastic.RespuestaAdmin?) -> Unit>>()

    /** Una trama del puerto privado de otro nodo: (carga, nodo emisor, snr, rssi, canal del nodo por el que llegó). */
    override var alTrama: ((ByteArray, Long, Float, Int, Int, Int) -> Unit)? = null

    /**
     * Un paquete de **otro** nodo al que aun le quedan saltos: el nuestro lo
     * va a repetir (`rebroadcast_mode = ALL`, el de fabrica), y eso es aire
     * nuestro que el firmware cuenta para el limite de la region y la app no
     * contaba (fallo 103). Llega con los bytes que ocupa el `Data` en la
     * radio, sea nuestro, de otra app o de otro canal (cifrado y opaco).
     */
    override var alRepetido: ((bytesCarga: Int) -> Unit)? = null

    /** Un error de enrutado del nodo para un paquete nuestro: (razón, id del paquete). */
    override var alError: ((Int, Long) -> Unit)? = null

    /** Cuando el nodo ha contado su configuración (también tras un reinicio suyo). */
    override var alListo: (() -> Unit)? = null

    /** Algo del nodo que la pantalla enseña ha cambiado (batería, nombre…). */
    override var alCambio: (() -> Unit)? = null

    override val activo: Boolean get() = tubo.activo

    /** Pide la configuración; lo demás llega por [recibir]. */
    override fun arrancar(): Boolean {
        val b = CryptoPrimitives.randomBytes(4)
        val id = ((b[0].toLong() and 0x7F) shl 24) or ((b[1].toLong() and 0xFF) shl 16) or ((b[2].toLong() and 0xFF) shl 8) or (b[3].toLong() and 0xFF)
        bloqueado(cerrojo) { idConfig = if (id == 0L) 1 else id; listo = false }
        return tubo.enviar(Meshtastic.aRadioQuieroConfig(idConfig))
    }

    override fun cerrar() {
        listo = false
        tubo.cerrar()
    }

    /** Un `FromRadio` entero, tal como lo entrega el tubo. */
    override fun recibir(mensaje: ByteArray) {
        val m = try {
            Meshtastic.deRadio(mensaje)
        } catch (e: Exception) {
            Log.w(TAG, "Mensaje del nodo ilegible (${mensaje.size} B): ${e.message}")
            return
        }
        when (m) {
            is Meshtastic.DelNodo.Info -> miNodo = m.info.miNodo
            is Meshtastic.DelNodo.Lora -> lora = m.lora
            is Meshtastic.DelNodo.Posicion -> posicion = m.posicion
            is Meshtastic.DelNodo.Bluetooth -> bluetooth = m.bluetooth
            is Meshtastic.DelNodo.Red -> wifiEncendida = m.wifi
            is Meshtastic.DelNodo.Meta -> firmware = m.meta.firmware
            is Meshtastic.DelNodo.FichaNodo -> if (m.ficha.nodo == miNodo && miNodo != 0L) {
                nombreLargo = m.ficha.nombreLargo
                nombreCorto = m.ficha.nombreCorto
                licenciado = m.ficha.licenciado
                m.ficha.bateria?.let { bateria = it }
                alCambio?.invoke()
            }
            is Meshtastic.DelNodo.ConfigCompleta -> {
                val esLaMia = bloqueado(cerrojo) { m.id == idConfig }
                if (esLaMia) {
                    listo = true
                    val l = lora
                    Log.i(TAG, "Nodo listo: región ${l?.region ?: "?"}, preajuste ${l?.preajuste ?: "?"}, saltos ${l?.saltos ?: "?"}")
                    alListo?.invoke()
                    alCambio?.invoke()
                }
            }
            is Meshtastic.DelNodo.Reiniciado -> {
                Log.i(TAG, "El nodo se ha reiniciado: se vuelve a pedir la configuración")
                arrancar()
            }
            is Meshtastic.DelNodo.Cola -> {
                huecosEnCola = m.libres
                avisosDeCola++
                // res != 0: el nodo no ha aceptado el paquete (cola llena, límite de emisión…).
                if (m.resultado != 0) Log.w(TAG, "El nodo rechazó el paquete ${m.idPaquete}: resultado ${m.resultado} (huecos ${m.libres} de ${m.maximo})")
            }
            is Meshtastic.DelNodo.Paq -> paquete(m.paquete)
            is Meshtastic.DelNodo.Otro -> {}
        }
    }

    private fun paquete(p: Meshtastic.Paquete) {
        if (p.de != miNodo && p.de != 0L && p.saltos > 0) alRepetido?.invoke(p.bytesCarga)
        val d = p.datos ?: return
        when (d.puerto) {
            Meshtastic.PUERTO_PRIVADO -> if (p.de != miNodo) alTrama?.invoke(d.carga, p.de, p.snr, p.rssi, p.canal, maxOf(0, p.saltosHechos))
            Meshtastic.PUERTO_ENRUTADO -> if (d.razonError != Meshtastic.ERROR_NINGUNO) {
                Log.w(TAG, "El nodo no pudo emitir ${d.idPeticion}: razón ${d.razonError}")
                alError?.invoke(d.razonError, d.idPeticion)
                // Una petición de administración que el nodo no ha podido atender.
                esperandoAdmin.remove(d.idPeticion)?.second?.invoke(null)
            }
            Meshtastic.PUERTO_ADMIN -> {
                val r = runCatching { Meshtastic.adminDeCarga(d.carga) }.getOrNull()
                esperandoAdmin.remove(d.idPeticion)?.second?.invoke(r)
            }
            Meshtastic.PUERTO_TELEMETRIA -> if (p.de == miNodo) {
                runCatching { Meshtastic.bateriaDeTelemetria(d.carga) }.getOrNull()?.let {
                    if (it != bateria) { bateria = it; alCambio?.invoke() }
                }
            }
        }
    }

    private fun idAlAzar(): Long {
        val b = CryptoPrimitives.randomBytes(4)
        return ((b[0].toLong() and 0xFF) shl 24) or ((b[1].toLong() and 0xFF) shl 16) or ((b[2].toLong() and 0xFF) shl 8) or (b[3].toLong() and 0xFF)
    }

    /**
     * Emite [carga] en difusión por [canal] con el puerto privado. Devuelve
     * el id del paquete en el nodo, o 0 si no se pudo pasar al tubo. No
     * mira el límite de emisión: eso lo lleva quien encola.
     */
    override fun emitir(carga: ByteArray, canal: Int, prioridad: Int): Long {
        if (!listo) return 0
        val saltos = lora?.saltos?.takeIf { it > 0 } ?: 3
        val id = idAlAzar()
        val mensaje = Meshtastic.aRadioPaquete(Meshtastic.DIFUSION, canal, id, carga, saltos = saltos, prioridad = prioridad)
        return if (tubo.enviar(mensaje)) id else 0
    }

    // ------------------------------------------------------------ administración (§8)

    /** Pide la [seccion] de la configuración; [alRespuesta] recibe null si el nodo no contesta en [plazoMs] o lo rechaza. */
    fun pedirConfig(seccion: Int, plazoMs: Long = PLAZO_ADMIN_MS, alRespuesta: (Meshtastic.RespuestaAdmin?) -> Unit) {
        if (!listo || miNodo == 0L) { alRespuesta(null); return }
        val id = idAlAzar()
        esperandoAdmin[id] = (ahoraMs() + plazoMs) to alRespuesta
        if (!tubo.enviar(Meshtastic.aRadioAdmin(miNodo, id, Meshtastic.adminPedirConfig(seccion)))) {
            esperandoAdmin.remove(id)
            alRespuesta(null)
        }
    }

    /** Devuelve al nodo la [seccion] entera con los bytes [crudo]. El nodo guarda (y con la radio, se reinicia). */
    fun ponerConfig(seccion: Int, crudo: ByteArray, passkey: ByteArray): Boolean {
        if (!listo || miNodo == 0L) return false
        return tubo.enviar(Meshtastic.aRadioAdmin(miNodo, idAlAzar(), Meshtastic.adminPonerConfig(seccion, crudo, passkey)))
    }

    /**
     * Un cambio de un campo varint de una [seccion]: la pide, la reescribe
     * con [reescribirVarint] y la devuelve. [alHecho] dice si llegó a
     * mandarse el cambio (el nodo no confirma más que con su reinicio).
     */
    fun cambiarCampo(seccion: Int, campo: Int, valor: Long, alHecho: (Boolean) -> Unit) {
        pedirConfig(seccion) { r ->
            val crudo = r?.configCrudo
            if (r == null || r.seccion != seccion || crudo == null) {
                Log.w(TAG, "El nodo no ha dado la sección $seccion: no se cambia nada")
                alHecho(false)
                return@pedirConfig
            }
            val nuevo = reescribirVarint(crudo, campo, valor)
            val enviado = ponerConfig(seccion, nuevo, r.passkey)
            Log.i(TAG, "Sección $seccion campo $campo → $valor: ${if (enviado) "enviado al nodo" else "no se pudo enviar"}")
            alHecho(enviado)
        }
    }

    /** La región del nodo (§8): el nodo se reinicia al guardarla. */
    fun cambiarRegion(region: Int, alHecho: (Boolean) -> Unit) =
        cambiarCampo(Meshtastic.SECCION_LORA, 7, region.toLong(), alHecho)

    /** Apaga el GPS del nodo (`gps_mode = DISABLED`), si lo tenía encendido. */
    fun apagarPosicion(alHecho: (Boolean) -> Unit) =
        cambiarCampo(Meshtastic.SECCION_POSICION, 13, Meshtastic.GPS_APAGADO.toLong(), alHecho)

    /** Pone nombre al nodo (`set_owner`): hace falta una clave de sesión, así que antes se le pide cualquier sección. */
    fun ponerNombre(largo: String, corto: String, alHecho: (Boolean) -> Unit) {
        pedirConfig(Meshtastic.SECCION_DISPOSITIVO) { r ->
            if (r == null || !listo || miNodo == 0L) { alHecho(false); return@pedirConfig }
            val enviado = tubo.enviar(Meshtastic.aRadioAdmin(miNodo, idAlAzar(), Meshtastic.adminPonerNombre(largo, corto, r.passkey)))
            if (enviado) { nombreLargo = largo; nombreCorto = corto.take(4); alCambio?.invoke() }
            alHecho(enviado)
        }
    }

    /**
     * Pone en el nodo el canal de una malla propia (§21): [indice] 0 = el
     * principal (el nodo cambia de frecuencia y se reinicia), 1–7 = secundario
     * sobre la malla de todos. Hace falta clave de sesión: antes se pide una
     * sección. [alHecho] dice si llegó a mandarse.
     */
    override fun ponerCanal(indice: Int, nombre: String, clave: ByteArray, alHecho: (Boolean) -> Unit) {
        pedirConfig(Meshtastic.SECCION_DISPOSITIVO) { r ->
            if (r == null || !listo || miNodo == 0L) { alHecho(false); return@pedirConfig }
            val papel = if (indice == 0) Meshtastic.CANAL_PRINCIPAL else Meshtastic.CANAL_SECUNDARIO
            val enviado = tubo.enviar(Meshtastic.aRadioAdmin(miNodo, idAlAzar(), Meshtastic.adminPonerCanal(indice, nombre, clave, papel, r.passkey)))
            Log.i(TAG, "Canal $indice «$nombre» ${if (indice == 0) "principal" else "secundario"}: ${if (enviado) "enviado al nodo" else "no se pudo enviar"}")
            alHecho(enviado)
        }
    }

    /** Quita del nodo el canal secundario [indice] (1–7). */
    override fun quitarCanal(indice: Int, alHecho: (Boolean) -> Unit) {
        if (indice !in 1..7) { alHecho(false); return }
        pedirConfig(Meshtastic.SECCION_DISPOSITIVO) { r ->
            if (r == null || !listo || miNodo == 0L) { alHecho(false); return@pedirConfig }
            alHecho(tubo.enviar(Meshtastic.aRadioAdmin(miNodo, idAlAzar(), Meshtastic.adminPonerCanal(indice, "", ByteArray(0), Meshtastic.CANAL_DESACTIVADO, r.passkey))))
        }
    }

    /** Caduca las peticiones de administración sin respuesta. Lo llama el mantenimiento del transporte. */
    override fun mantenimiento(ahora: Long) {
        for ((id, par) in esperandoAdmin) {
            if (ahora > par.first) esperandoAdmin.remove(id)?.second?.invoke(null)
        }
    }

    /** El modem con el que calcular el tiempo de aire; el de `LongFast` si el nodo aún no lo ha dicho. */
    override fun modem(): TiempoDeAire.Modem = lora?.let { TiempoDeAire.modem(it) } ?: TiempoDeAire.modemDePreajuste(0)

    override val cargaMaxima: Int get() = Meshtastic.CARGA_MAXIMA

    override val limiteDeEmisionPorMil: Int get() = Meshtastic.limiteDeEmisionPorMil(lora?.region ?: Meshtastic.REGION_SIN_PONER)

    /** Si el nodo puede emitir: con región puesta y la radio activa, y sin modo radioaficionado (§8). */
    override val puedeEmitir: Boolean get() = listo && !licenciado && (lora?.let { it.region != Meshtastic.REGION_SIN_PONER && it.emisionActiva } ?: false)

    private companion object {
        const val TAG = "ClienteMalla"
        /** Por USB serie el nodo atiende el cable cada 15–20 s en cada sentido (fase 0): 20 s no bastaban (visto el 08-10 con la sonda de administración). */
        const val PLAZO_ADMIN_MS = 60_000L
    }
}
