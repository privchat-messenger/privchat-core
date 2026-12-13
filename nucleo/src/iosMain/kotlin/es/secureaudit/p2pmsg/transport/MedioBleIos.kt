@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlinx.cinterop.BetaInteropApi::class)

package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.mapaConcurrente
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.convert
import kotlinx.cinterop.get
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.UByteVar
import platform.CoreBluetooth.CBAdvertisementDataManufacturerDataKey
import platform.CoreBluetooth.CBAdvertisementDataServiceUUIDsKey
import platform.CoreBluetooth.CBCentralManager
import platform.CoreBluetooth.CBCentralManagerDelegateProtocol
import platform.CoreBluetooth.CBCentralManagerScanOptionAllowDuplicatesKey
import platform.CoreBluetooth.CBL2CAPChannel
import platform.CoreBluetooth.CBManagerStatePoweredOn
import platform.CoreBluetooth.CBPeripheral
import platform.CoreBluetooth.CBPeripheralDelegateProtocol
import platform.CoreBluetooth.CBPeripheralManager
import platform.CoreBluetooth.CBPeripheralManagerDelegateProtocol
import platform.CoreBluetooth.CBUUID
import platform.Foundation.NSData
import platform.Foundation.NSError
import platform.Foundation.NSInputStream
import platform.Foundation.NSNumber
import platform.Foundation.NSOutputStream
import platform.Foundation.NSStreamStatusAtEnd
import platform.Foundation.NSStreamStatusClosed
import platform.Foundation.NSStreamStatusError
import platform.darwin.DISPATCH_TIME_NOW
import platform.darwin.NSObject
import platform.darwin.dispatch_after
import platform.darwin.dispatch_queue_create
import platform.darwin.dispatch_semaphore_create
import platform.darwin.dispatch_semaphore_signal
import platform.darwin.dispatch_semaphore_t
import platform.darwin.dispatch_semaphore_wait
import platform.darwin.dispatch_time
import platform.posix.usleep
import kotlin.concurrent.AtomicInt

/**
 * «En persona» por Bluetooth LE en el iPhone (docs/diseno-sin-internet.md
 * §6.3, fase 2), con CoreBluetooth.
 *
 * - **Anuncio**: iOS no deja poner datos de fabricante, así que el sello va
 *   como un UUID de servicio de 128 bits y el `psm` del canal L2CAP como uno
 *   de 16 ([AnuncioBle]). Sin nombre.
 * - **Escaneo**: sin filtro y en primer plano, que es cuando iOS entrega los
 *   datos de fabricante de un Android y los UUID de otro iPhone.
 * - **Canal**: L2CAP sin cifrado de enlace (el apretón de [EnlaceCerca] es el
 *   que cifra y autentica). Quien abre, lo decide el transporte.
 *
 * Solo con la app abierta: iOS suspende el Bluetooth de una app en segundo
 * plano, y esto no pide modos de fondo. **Sin probar en un aparato**: el
 * simulador no tiene Bluetooth (docs/pendiente-apple.md, la hora con un
 * iPhone de verdad).
 */
class MedioBleIos : MedioCerca {
    override val nombre: String = "bluetooth-le"

    private val cola = dispatch_queue_create("privchat.cerca.ble", null)
    private val activo = AtomicInt(0)
    private var central: CBCentralManager? = null
    private var periferico: CBPeripheralManager? = null
    private var anuncios: (() -> List<ByteArray>)? = null
    private var alVer: ((ByteArray, () -> CanalCerca?) -> Unit)? = null
    private var alEntrante: ((CanalCerca) -> Unit)? = null

    /** El `psm` que iOS nos dio al publicar el canal L2CAP; 0 hasta entonces. */
    private val psm = AtomicInt(0)
    private var anunciado: ByteArray? = null
    private var indice = 0

    /** CoreBluetooth suelta un periférico que nadie sujeta: se guardan los vistos. */
    private val vistos = mapaConcurrente<String, CBPeripheral>()
    private val esperas = mapaConcurrente<String, Espera>()

    private val listo = dispatch_semaphore_create(0)
    private val estados = AtomicInt(0)

    private class Espera {
        val semaforo: dispatch_semaphore_t = dispatch_semaphore_create(0)
        var conectado = false
        var canal: CBL2CAPChannel? = null
    }

    override fun activar(
        anuncios: () -> List<ByteArray>,
        alVer: (sello: ByteArray, abrir: () -> CanalCerca?) -> Unit,
        alEntrante: (CanalCerca) -> Unit,
    ) {
        if (!activo.compareAndSet(0, 1)) return
        this.anuncios = anuncios
        this.alVer = alVer
        this.alEntrante = alEntrante
        estados.value = 0
        central = CBCentralManager(delegadoCentral, cola)
        periferico = CBPeripheralManager(delegadoPeriferico, cola)
        // El estado llega por el delegado. Se espera un poco: si no hay
        // Bluetooth (simulador, apagado o sin permiso), se lanza, y la hoja
        // dice «sin medio» en vez de buscar para siempre.
        dispatch_semaphore_wait(listo, dispatch_time(DISPATCH_TIME_NOW, 3_000_000_000L))
        if (central?.state != CBManagerStatePoweredOn || periferico?.state != CBManagerStatePoweredOn) {
            desactivar()
            throw IllegalStateException("Bluetooth no disponible (apagado, sin permiso o sin radio)")
        }
        Log.i(TAG, "Bluetooth LE activo")
    }

    override fun desactivar() {
        if (!activo.compareAndSet(1, 0)) return
        periferico?.stopAdvertising()
        val p = psm.value
        if (p != 0) periferico?.unpublishL2CAPChannel(p.convert())
        central?.stopScan()
        vistos.values.forEach { central?.cancelPeripheralConnection(it) }
        vistos.clear()
        central = null
        periferico = null
        psm.value = 0
        anunciado = null
        Log.i(TAG, "Bluetooth LE apagado")
    }

    // ---------------- Anunciar ----------------

    private fun rotar() {
        if (activo.value != 1) return
        reanunciar()
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, ROTACION_NS), cola) { rotar() }
    }

    private fun reanunciar() {
        val per = periferico ?: return
        val p = psm.value
        if (p == 0) return
        val sellos = runCatching { anuncios?.invoke() }.getOrNull().orEmpty().filter { it.size == Cerca.SELLO_BYTES }
        val siguiente = if (sellos.isEmpty()) null else sellos[indice % sellos.size]
        if (sellos.size <= 1 && per.isAdvertising && siguiente != null && anunciado?.contentEquals(siguiente) == true) return
        per.stopAdvertising()
        if (siguiente == null) {
            anunciado = null
            return
        }
        indice++
        anunciado = siguiente
        val uuids = listOf(CBUUID.UUIDWithString(AnuncioBle.uuidDelSello(siguiente)), CBUUID.UUIDWithString(AnuncioBle.uuid16DelPsm(p)))
        per.startAdvertising(mapOf(CBAdvertisementDataServiceUUIDsKey to uuids))
    }

    private val delegadoPeriferico = object : NSObject(), CBPeripheralManagerDelegateProtocol {
        override fun peripheralManagerDidUpdateState(peripheral: CBPeripheralManager) {
            if (peripheral.state == CBManagerStatePoweredOn && activo.value == 1) {
                peripheral.publishL2CAPChannelWithEncryption(false)
            }
            if (estados.addAndGet(1) == 2) dispatch_semaphore_signal(listo)
        }

        override fun peripheralManager(peripheral: CBPeripheralManager, didPublishL2CAPChannel: UShort, error: NSError?) {
            if (error != null) {
                Log.w(TAG, "No se pudo publicar el canal L2CAP: ${error.localizedDescription}")
                return
            }
            psm.value = didPublishL2CAPChannel.toInt()
            Log.i(TAG, "Canal L2CAP publicado: psm ${psm.value}")
            rotar()
        }

        override fun peripheralManager(peripheral: CBPeripheralManager, didOpenL2CAPChannel: CBL2CAPChannel?, error: NSError?) {
            val canal = didOpenL2CAPChannel ?: return
            if (activo.value != 1) return
            runCatching { alEntrante?.invoke(CanalL2capIos(canal, "l2cap←${canal.peer?.identifier?.UUIDString ?: "?"}") {}) }
        }
    }

    // ---------------- Escanear y abrir ----------------

    private val delegadoCentral = object : NSObject(), CBCentralManagerDelegateProtocol {
        override fun centralManagerDidUpdateState(central: CBCentralManager) {
            if (central.state == CBManagerStatePoweredOn && activo.value == 1) {
                central.scanForPeripheralsWithServices(null, mapOf(CBCentralManagerScanOptionAllowDuplicatesKey to true))
            }
            if (estados.addAndGet(1) == 2) dispatch_semaphore_signal(listo)
        }

        override fun centralManager(
            central: CBCentralManager,
            didDiscoverPeripheral: CBPeripheral,
            advertisementData: Map<Any?, *>,
            RSSI: NSNumber,
        ) {
            val leido = leerAnuncio(advertisementData) ?: return
            val (psmAjeno, sello) = leido
            val id = didDiscoverPeripheral.identifier.UUIDString
            vistos[id] = didDiscoverPeripheral
            alVer?.invoke(sello) { abrir(didDiscoverPeripheral, psmAjeno) }
        }

        override fun centralManager(central: CBCentralManager, didConnectPeripheral: CBPeripheral) {
            val e = esperas[didConnectPeripheral.identifier.UUIDString] ?: return
            e.conectado = true
            dispatch_semaphore_signal(e.semaforo)
        }

        override fun centralManager(central: CBCentralManager, didFailToConnectPeripheral: CBPeripheral, error: NSError?) {
            val e = esperas[didFailToConnectPeripheral.identifier.UUIDString] ?: return
            dispatch_semaphore_signal(e.semaforo)
        }
    }

    private val delegadoAparato = object : NSObject(), CBPeripheralDelegateProtocol {
        override fun peripheral(peripheral: CBPeripheral, didOpenL2CAPChannel: CBL2CAPChannel?, error: NSError?) {
            val e = esperas[peripheral.identifier.UUIDString] ?: return
            e.canal = if (error == null) didOpenL2CAPChannel else null
            dispatch_semaphore_signal(e.semaforo)
        }
    }

    /** Un Android (datos de fabricante 0xFFFF) u otro iPhone (sus dos UUID). */
    private fun leerAnuncio(datos: Map<Any?, *>): Pair<Int, ByteArray>? {
        (datos[CBAdvertisementDataManufacturerDataKey] as? NSData)?.let { nsd ->
            val b = bytesDe(nsd)
            // Los dos primeros bytes son el identificador de fabricante, en little-endian.
            if (b.size >= 2 && (b[0].toInt() and 0xff) == 0xff && (b[1].toInt() and 0xff) == 0xff) {
                return AnuncioBle.deDatosFabricante(b.copyOfRange(2, b.size))
            }
        }
        val uuids = (datos[CBAdvertisementDataServiceUUIDsKey] as? List<*>)?.mapNotNull { (it as? CBUUID)?.UUIDString } ?: return null
        if (uuids.size != 2) return null
        return AnuncioBle.deUuids(uuids)
    }

    /** Bloquea el hilo del transporte (nunca la cola de CoreBluetooth) hasta tener canal o rendirse. */
    private fun abrir(aparato: CBPeripheral, psmAjeno: Int): CanalCerca? {
        val c = central ?: return null
        val id = aparato.identifier.UUIDString
        val e = Espera()
        esperas[id] = e
        try {
            aparato.delegate = delegadoAparato
            c.connectPeripheral(aparato, null)
            dispatch_semaphore_wait(e.semaforo, dispatch_time(DISPATCH_TIME_NOW, PLAZO_NS))
            if (!e.conectado) {
                Log.w(TAG, "No se pudo conectar con $id")
                c.cancelPeripheralConnection(aparato)
                return null
            }
            aparato.openL2CAPChannel(psmAjeno.convert())
            dispatch_semaphore_wait(e.semaforo, dispatch_time(DISPATCH_TIME_NOW, PLAZO_NS))
            val canal = e.canal
            if (canal == null) {
                Log.w(TAG, "No se pudo abrir L2CAP hacia $id (psm $psmAjeno)")
                c.cancelPeripheralConnection(aparato)
                return null
            }
            return CanalL2capIos(canal, "l2cap→$id") { central?.cancelPeripheralConnection(aparato) }
        } finally {
            esperas.remove(id)
        }
    }

    companion object {
        private const val TAG = "MedioBle"
        private const val ROTACION_NS = 500_000_000L
        private const val PLAZO_NS = 8_000_000_000L

        internal fun bytesDe(d: NSData): ByteArray {
            val n = d.length.toInt()
            if (n == 0) return ByteArray(0)
            val p = d.bytes!!.reinterpret<UByteVar>()
            return ByteArray(n) { p[it].toByte() }
        }
    }
}

/**
 * Un [CanalCerca] sobre los flujos de un canal L2CAP de CoreBluetooth. Se
 * leen y escriben sin run loop, mirando si hay bytes o sitio: el enlace lee
 * desde su propio hilo y así no depende de la cola de CoreBluetooth.
 */
class CanalL2capIos(
    private val canal: CBL2CAPChannel,
    override val descripcion: String,
    private val alCerrar: () -> Unit,
) : CanalCerca {
    private val entrada: NSInputStream = canal.inputStream ?: error("canal L2CAP sin entrada")
    private val salida: NSOutputStream = canal.outputStream ?: error("canal L2CAP sin salida")
    private val cerrado = AtomicInt(0)

    init {
        entrada.open()
        salida.open()
    }

    private fun roto(estado: ULong) = estado == NSStreamStatusError || estado == NSStreamStatusAtEnd || estado == NSStreamStatusClosed

    override fun leerExacto(n: Int): ByteArray {
        val b = ByteArray(n)
        var leidos = 0
        var esperado = 0L
        while (leidos < n) {
            if (cerrado.value != 0 || roto(entrada.streamStatus)) throw IllegalStateException("el otro extremo cerró ($descripcion)")
            if (!entrada.hasBytesAvailable) {
                if (esperado > PLAZO_LECTURA_MS) throw IllegalStateException("sin datos en ${PLAZO_LECTURA_MS / 1000} s ($descripcion)")
                usleep(5_000u)
                esperado += 5
                continue
            }
            val r = b.usePinned { p -> entrada.read(p.addressOf(leidos).reinterpret(), (n - leidos).convert()) }
            if (r <= 0) throw IllegalStateException("el otro extremo cerró ($descripcion)")
            leidos += r.toInt()
            esperado = 0
        }
        return b
    }

    override fun escribir(datos: ByteArray) {
        var escritos = 0
        var esperado = 0L
        while (escritos < datos.size) {
            if (cerrado.value != 0 || roto(salida.streamStatus)) throw IllegalStateException("no se pudo escribir ($descripcion)")
            if (!salida.hasSpaceAvailable) {
                if (esperado > PLAZO_LECTURA_MS) throw IllegalStateException("sin sitio en ${PLAZO_LECTURA_MS / 1000} s ($descripcion)")
                usleep(5_000u)
                esperado += 5
                continue
            }
            val r = datos.usePinned { p -> salida.write(p.addressOf(escritos).reinterpret(), (datos.size - escritos).convert()) }
            if (r <= 0) throw IllegalStateException("no se pudo escribir ($descripcion)")
            escritos += r.toInt()
            esperado = 0
        }
    }

    override fun cerrar() {
        if (!cerrado.compareAndSet(0, 1)) return
        runCatching { entrada.close() }
        runCatching { salida.close() }
        runCatching { alCerrar() }
    }

    private companion object {
        /** Como en la red local: más que el latido (30 s), menos que el silencio muerto (120 s). */
        const val PLAZO_LECTURA_MS = 90_000L
    }
}
