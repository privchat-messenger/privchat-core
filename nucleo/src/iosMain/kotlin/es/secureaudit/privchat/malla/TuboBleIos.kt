@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlinx.cinterop.BetaInteropApi::class)

package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.mapaConcurrente
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.convert
import kotlinx.cinterop.get
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.UByteVar
import platform.CoreBluetooth.CBCentralManager
import platform.CoreBluetooth.CBCentralManagerDelegateProtocol
import platform.CoreBluetooth.CBCharacteristic
import platform.CoreBluetooth.CBCharacteristicWriteWithResponse
import platform.CoreBluetooth.CBManager
import platform.CoreBluetooth.CBManagerAuthorizationNotDetermined
import platform.CoreBluetooth.CBManagerStatePoweredOn
import platform.CoreBluetooth.CBPeripheral
import platform.CoreBluetooth.CBPeripheralDelegateProtocol
import platform.CoreBluetooth.CBService
import platform.CoreBluetooth.CBUUID
import platform.Foundation.NSData
import platform.Foundation.NSError
import platform.Foundation.NSNumber
import platform.Foundation.NSUUID
import platform.Foundation.create
import platform.darwin.DISPATCH_TIME_NOW
import platform.darwin.NSObject
import platform.darwin.dispatch_after
import platform.darwin.dispatch_async
import platform.darwin.dispatch_queue_create
import platform.darwin.dispatch_time
import kotlin.concurrent.AtomicInt
import kotlin.concurrent.Volatile
import kotlinx.cinterop.ObjCSignatureOverride

/**
 * El «tubo» hacia un nodo de la malla en el iPhone: Meshtastic
 * (docs/diseno-meshtastic.md §11, fase 3) o MeshCore (docs/diseno-meshcore.md
 * §3, el servicio UART de Nordic: se escribe cada trama en `RX` y cada
 * notificación de `TX` es una trama). Con CoreBluetooth: el mismo cliente GATT que Android
 * (`TuboBle` de la app): se escribe `ToRadio`, se lee `FromRadio` hasta que
 * viene vacío y `FromNum` avisa de que hay algo que leer. El emparejamiento
 * (PIN) lo pide iOS solo, al primer acceso cifrado.
 *
 * Un solo gestor central para toda la app ([Buscador]): CoreBluetooth
 * suelta un periférico que nadie sujeta, así que los vistos se guardan, y
 * un nodo ya conocido se recupera por su identificador aunque no esté
 * anunciando. **Sin probar en un aparato**: el simulador no tiene Bluetooth
 * (`docs/pendiente-apple.md`).
 */
object TuboBleIos {
    private const val TAG = "TuboBleIos"
    val SERVICIO: CBUUID = CBUUID.UUIDWithString("6ba1b218-15a8-461f-9fa8-5dcae273eafd")
    private val A_RADIO = CBUUID.UUIDWithString("f75c76d2-129e-4dad-a1dd-7866124401e7")
    private val DE_RADIO = CBUUID.UUIDWithString("2c55e69e-4993-11ed-b878-0242ac120002")
    private val DE_NUMERO = CBUUID.UUIDWithString("ed9da18c-a800-4f66-a670-aa7547e34453")

    /** MeshCore, firmware «compañero» por Bluetooth: el servicio UART de Nordic. */
    val MESHCORE_SERVICIO: CBUUID = CBUUID.UUIDWithString("6e400001-b5a3-f393-e0a9-e50e24dcca9e")
    private val MESHCORE_RX = CBUUID.UUIDWithString("6e400002-b5a3-f393-e0a9-e50e24dcca9e")
    private val MESHCORE_TX = CBUUID.UUIDWithString("6e400003-b5a3-f393-e0a9-e50e24dcca9e")

    private fun igual(a: CBUUID?, b: CBUUID): Boolean = a?.UUIDString?.equals(b.UUIDString, ignoreCase = true) == true

    private val cola = dispatch_queue_create("privchat.malla.ble", null)

    /** El gestor central, los nodos vistos y la búsqueda en curso. */
    object Buscador {
        private var central: CBCentralManager? = null
        private val vistos = mapaConcurrente<String, CBPeripheral>()
        private var alVisto: ((String, String) -> Unit)? = null
        private var alFin: (() -> Unit)? = null
        private val buscando = AtomicInt(0)
        /** Tubos abiertos, por identificador del periférico: el delegado central les avisa de la desconexión. */
        internal val tubos = mapaConcurrente<String, Tubo>()

        private val delegado = object : NSObject(), CBCentralManagerDelegateProtocol {
            override fun centralManagerDidUpdateState(central: CBCentralManager) {
                if (central.state == CBManagerStatePoweredOn && buscando.value == 1) {
                    central.scanForPeripheralsWithServices(listOf(SERVICIO, MESHCORE_SERVICIO), null)
                }
            }

            override fun centralManager(central: CBCentralManager, didDiscoverPeripheral: CBPeripheral, advertisementData: Map<Any?, *>, RSSI: NSNumber) {
                val id = didDiscoverPeripheral.identifier.UUIDString
                vistos[id] = didDiscoverPeripheral
                alVisto?.invoke(id, didDiscoverPeripheral.name ?: id)
            }

            override fun centralManager(central: CBCentralManager, didConnectPeripheral: CBPeripheral) {
                tubos[didConnectPeripheral.identifier.UUIDString]?.conectado()
            }

            @ObjCSignatureOverride
            override fun centralManager(central: CBCentralManager, didFailToConnectPeripheral: CBPeripheral, error: NSError?) {
                tubos[didFailToConnectPeripheral.identifier.UUIDString]?.caer("no se pudo conectar: ${error?.localizedDescription ?: "?"}")
            }

            @ObjCSignatureOverride
            override fun centralManager(central: CBCentralManager, didDisconnectPeripheral: CBPeripheral, error: NSError?) {
                tubos[didDisconnectPeripheral.identifier.UUIDString]?.caer("desconectado${error?.let { ": " + it.localizedDescription } ?: ""}")
            }
        }

        internal fun gestor(): CBCentralManager = central ?: CBCentralManager(delegado, cola).also { central = it }

        /** El gestor si ya existe, sin crearlo: crearlo puede sacar el diálogo del permiso. */
        internal fun gestorSiHay(): CBCentralManager? = central

        /** El usuario ha buscado nodos de la Malla: desde entonces el diálogo del permiso tiene sentido. */
        @Volatile private var usada = false

        /**
         * Si se puede crear el gestor sin sacar el diálogo del permiso de
         * Bluetooth a destiempo (O86 de docs/diseno-apariencia.md). Crear un
         * `CBCentralManager` con el permiso «sin preguntar» saca el diálogo, y
         * con un nodo guardado el tick lo creaba al arrancar sin que nadie
         * pulsara nada. Se puede si ya existe, si el usuario ha usado la Malla
         * ([buscar]) o si el permiso ya está decidido (dado o negado:
         * `CBManager.authorization` lo lee sin preguntar nada). El «Dar
         * permiso» de la pantalla lo pide aparte.
         */
        internal fun puedeCrearGestor(): Boolean =
            central != null || usada || CBManager.authorization != CBManagerAuthorizationNotDetermined

        /** Busca nodos durante [segundos]; [alVisto] recibe (identificador, nombre) por cada uno. */
        fun buscar(segundos: Int, alVisto: (String, String) -> Unit, alFin: () -> Unit) {
            // Buscar es usar la Malla: aquí sí puede salir el diálogo del permiso.
            usada = true
            if (!buscando.compareAndSet(0, 1)) return
            this.alVisto = alVisto
            this.alFin = alFin
            val c = gestor()
            if (c.state == CBManagerStatePoweredOn) c.scanForPeripheralsWithServices(listOf(SERVICIO, MESHCORE_SERVICIO), null)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, segundos * 1_000_000_000L), cola) { parar() }
        }

        fun parar() {
            if (!buscando.compareAndSet(1, 0)) return
            central?.stopScan()
            val fin = alFin
            alVisto = null
            alFin = null
            fin?.invoke()
        }

        /** El periférico con ese identificador: visto en esta sesión o recuperado del sistema. */
        internal fun periferico(id: String): CBPeripheral? {
            vistos[id]?.let { return it }
            val uuid = NSUUID(uUIDString = id)
            val lista = gestor().retrievePeripheralsWithIdentifiers(listOf(uuid))
            val p = lista.firstOrNull() as? CBPeripheral ?: return null
            vistos[id] = p
            return p
        }
    }

    /**
     * Abre el tubo hacia el nodo [id]. [alListo] se llama una vez, cuando se
     * puede escribir; [alCaida] si se pierde después o no llegó a abrirse.
     */
    fun abrir(id: String, alMensaje: (ByteArray) -> Unit, alListo: (TuboMalla) -> Unit, alCaida: (String) -> Unit): TuboMalla? {
        // Con el permiso sin preguntar y sin que se haya usado la Malla, no se
        // crea el gestor (sacaría el diálogo al arrancar): se queda sin abrir,
        // y el tick lo vuelve a intentar cuando ya se pueda.
        if (!Buscador.puedeCrearGestor()) {
            Log.w(TAG, "Nodo $id sin abrir: el permiso de Bluetooth aún no se ha pedido")
            return null
        }
        val p = Buscador.periferico(id) ?: run { Log.w(TAG, "Nodo $id desconocido para CoreBluetooth"); return null }
        val t = Tubo(p, alMensaje, alListo, alCaida)
        Buscador.tubos[id] = t
        t.arrancar()
        return t
    }

    internal class Tubo(
        private val aparato: CBPeripheral,
        private val alMensaje: (ByteArray) -> Unit,
        private val alListo: (TuboMalla) -> Unit,
        private val alCaida: (String) -> Unit,
    ) : TuboMalla {
        private val id = aparato.identifier.UUIDString
        @Volatile override var activo: Boolean = false
            private set
        private val cerrado = AtomicInt(0)
        private var aRadio: CBCharacteristic? = null
        private var deRadio: CBCharacteristic? = null
        private var deNumero: CBCharacteristic? = null
        private var drenando = false
        private var listoDicho = false

        /** El nodo es MeshCore: escribir en `RX`, cada notificación de `TX` es una trama; sin lecturas. */
        @Volatile private var meshCore = false
        override val red: RadioMalla.Red get() = if (meshCore) RadioMalla.Red.MESHCORE else RadioMalla.Red.MESHTASTIC

        private val delegado = object : NSObject(), CBPeripheralDelegateProtocol {
            override fun peripheral(peripheral: CBPeripheral, didDiscoverServices: NSError?) {
                if (didDiscoverServices != null) { caer("sin servicios: ${didDiscoverServices.localizedDescription}"); return }
                val servicios = peripheral.services.orEmpty().mapNotNull { it as? CBService }
                val s = servicios.firstOrNull { igual(it.UUID, SERVICIO) }
                val uart = servicios.firstOrNull { igual(it.UUID, MESHCORE_SERVICIO) }
                when {
                    s != null -> peripheral.discoverCharacteristics(listOf(A_RADIO, DE_RADIO, DE_NUMERO), s)
                    uart != null -> { meshCore = true; Log.w(TAG, "El nodo $id es MeshCore"); peripheral.discoverCharacteristics(listOf(MESHCORE_RX, MESHCORE_TX), uart) }
                    else -> caer("no es un nodo de la malla (ni Meshtastic ni MeshCore)")
                }
            }

            override fun peripheral(peripheral: CBPeripheral, didDiscoverCharacteristicsForService: CBService, error: NSError?) {
                if (error != null) { caer("sin características: ${error.localizedDescription}"); return }
                if (meshCore) {
                    var tx: CBCharacteristic? = null
                    for (c in didDiscoverCharacteristicsForService.characteristics.orEmpty()) {
                        val ch = c as? CBCharacteristic ?: continue
                        if (igual(ch.UUID, MESHCORE_RX)) aRadio = ch
                        if (igual(ch.UUID, MESHCORE_TX)) tx = ch
                    }
                    val avisos = tx
                    if (aRadio == null || avisos == null) { caer("faltan características del nodo MeshCore"); return }
                    peripheral.setNotifyValue(true, avisos)
                    return
                }
                for (c in didDiscoverCharacteristicsForService.characteristics.orEmpty()) {
                    val ch = c as? CBCharacteristic ?: continue
                    when (ch.UUID.UUIDString.lowercase()) {
                        A_RADIO.UUIDString.lowercase() -> aRadio = ch
                        DE_RADIO.UUIDString.lowercase() -> deRadio = ch
                        DE_NUMERO.UUIDString.lowercase() -> deNumero = ch
                    }
                }
                val num = deNumero
                if (aRadio == null || deRadio == null || num == null) { caer("faltan características del nodo"); return }
                peripheral.setNotifyValue(true, num)
            }

            @ObjCSignatureOverride
            override fun peripheral(peripheral: CBPeripheral, didUpdateNotificationStateForCharacteristic: CBCharacteristic, error: NSError?) {
                if (error != null) { caer("sin notificación: ${error.localizedDescription}"); return }
                if (!listoDicho) {
                    listoDicho = true
                    activo = true
                    Log.w(TAG, "Tubo Bluetooth listo con $id")
                    alListo(this@Tubo)
                    drenar()
                }
            }

            @ObjCSignatureOverride
            override fun peripheral(peripheral: CBPeripheral, didUpdateValueForCharacteristic: CBCharacteristic, error: NSError?) {
                val uuid = didUpdateValueForCharacteristic.UUID.UUIDString.lowercase()
                if (meshCore) {
                    if (uuid != MESHCORE_TX.UUIDString.lowercase() || error != null) return
                    val trama = didUpdateValueForCharacteristic.value?.let { bytesDe(it) } ?: return
                    if (trama.isNotEmpty()) runCatching { alMensaje(trama) }.onFailure { Log.w(TAG, "El cliente rechazó una trama del nodo", it) }
                    return
                }
                if (uuid == DE_NUMERO.UUIDString.lowercase()) { drenar(); return }
                if (uuid != DE_RADIO.UUIDString.lowercase()) return
                if (error != null) { Log.w(TAG, "Lectura del nodo fallida: ${error.localizedDescription}"); drenando = false; return }
                val datos = didUpdateValueForCharacteristic.value?.let { bytesDe(it) } ?: ByteArray(0)
                if (datos.isEmpty()) { drenando = false; return }
                runCatching { alMensaje(datos) }.onFailure { Log.w(TAG, "El cliente rechazó un mensaje del nodo", it) }
                deRadio?.let { peripheral.readValueForCharacteristic(it) }
            }

            @ObjCSignatureOverride
            override fun peripheral(peripheral: CBPeripheral, didWriteValueForCharacteristic: CBCharacteristic, error: NSError?) {
                if (error != null) Log.w(TAG, "Escritura al nodo fallida: ${error.localizedDescription}")
                drenar()
            }
        }

        fun arrancar() {
            aparato.delegate = delegado
            Buscador.gestor().connectPeripheral(aparato, null)
        }

        internal fun conectado() {
            aparato.discoverServices(listOf(SERVICIO, MESHCORE_SERVICIO))
        }

        /** Vacía FromRadio: una lectura detrás de otra hasta que venga vacío. */
        private fun drenar() {
            if (meshCore) return
            dispatch_async(cola) {
                if (drenando || !activo || cerrado.value == 1) return@dispatch_async
                drenando = true
                deRadio?.let { aparato.readValueForCharacteristic(it) }
            }
        }

        override fun enviar(mensaje: ByteArray): Boolean {
            if (!activo || cerrado.value == 1) return false
            val c = aRadio ?: return false
            val maximo = aparato.maximumWriteValueLengthForType(CBCharacteristicWriteWithResponse).toInt()
            if (mensaje.size > maximo) { Log.w(TAG, "Mensaje de ${mensaje.size} B no cabe en ${maximo}"); return false }
            val datos = mensaje.usePinned { NSData.create(bytes = it.addressOf(0), length = mensaje.size.convert()) }
            dispatch_async(cola) { aparato.writeValue(datos, c, CBCharacteristicWriteWithResponse) }
            return true
        }

        override fun cerrar() {
            if (!cerrado.compareAndSet(0, 1)) return
            activo = false
            Buscador.tubos.remove(id)
            // Sin crear el gestor si no lo hay: cerrar no puede sacar el diálogo del permiso.
            runCatching { Buscador.gestorSiHay()?.cancelPeripheralConnection(aparato) }
        }

        internal fun caer(motivo: String) {
            val estaba = cerrado.value == 0
            cerrar()
            if (estaba) alCaida(motivo)
        }
    }

    private fun bytesDe(d: NSData): ByteArray {
        val n = d.length.toInt()
        if (n == 0) return ByteArray(0)
        val p = d.bytes!!.reinterpret<UByteVar>()
        return ByteArray(n) { p[it].toByte() }
    }
}
