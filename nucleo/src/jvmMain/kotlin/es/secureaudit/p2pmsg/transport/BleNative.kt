package es.secureaudit.p2pmsg.transport

/**
 * La frontera con `libprivchat_ble` (ble-jni/): Bluetooth LE sobre BlueZ en
 * Linux (`.so`) y sobre CoreBluetooth en macOS (`.dylib`). La comparten el
 * Buzón del bot (`--buzon --bluetooth`, docs/diseno-buzon.md §8) y «En
 * persona» del escritorio de Linux y macOS (docs/diseno-bluetooth-pc.md,
 * opción A). En Android y en el iPhone el Bluetooth lo da el sistema y esto no
 * se carga nunca.
 *
 * En macOS cambian tres cosas, todas dentro de la parte nativa: hay un solo
 * adaptador (el del sistema; [nativeAbrir] no mira el pedido y su nombre va
 * vacío), el anuncio sale como el del iPhone (UUID de servicio) aunque
 * [nativeAnunciar] reciba los mismos `psm ‖ sello`, y la «dirección» de un
 * aparato visto es su identificador de CoreBluetooth (nunca aleatoria).
 *
 * Los `Long` son identificadores, no punteros: uno viejo no encuentra nada.
 */
object BleNative {

    /**
     * Ruta absoluta de la biblioteca para el escritorio empaquetado, que la
     * busca solo en su paquete (`Nativo.candidatos`), nunca por `PATH`. Null =
     * por nombre en `java.library.path`, que es como la carga el bot.
     */
    @Volatile
    var ruta: String? = null

    @Volatile
    private var cargadaYa = false

    /** Si la biblioteca está y cargó: en Windows, o un Linux o macOS sin ella, no. */
    val cargada: Boolean get() = cargar()

    @Synchronized
    fun cargar(): Boolean {
        if (cargadaYa) return true
        cargadaYa = runCatching {
            val absoluta = ruta
            if (absoluta != null) System.load(absoluta) else System.loadLibrary("privchat_ble")
        }.isSuccess
        return cargadaYa
    }

    /** Un adaptador tal como lo enseña BlueZ. */
    data class Adaptador(
        /** `hci0`, `hci1`…: cambia al enchufar y desenchufar. */
        val nombre: String,
        /** `AA:BB:CC:DD:EE:FF`: lo que no cambia, y lo que se guarda al elegirlo. */
        val direccion: String,
        /** El nombre que le ha puesto el sistema o el usuario (puede ir vacío). */
        val alias: String,
        val encendido: Boolean,
    )

    /**
     * Los adaptadores de este equipo, por nombre. Vacía si no está la
     * biblioteca, ni BlueZ, ni adaptador; la parte nativa no espera a BlueZ
     * más de 3 s, pero es una pregunta por D-Bus: fuera del hilo de la interfaz.
     */
    fun adaptadores(): List<Adaptador> {
        if (!cargada) return emptyList()
        val planos = runCatching { nativeAdaptadores() }.getOrNull() ?: return emptyList()
        return planos.toList().chunked(4).filter { it.size == 4 }.map { (n, d, a, e) -> Adaptador(n, d, a, e == "1") }
    }

    /** Lo que ve el escaneo, desde un hilo de la parte nativa. */
    fun interface Receptor {
        fun visto(direccion: String, aleatoria: Boolean, datos: ByteArray?, uuids: Array<String>)
    }

    /** Cuatro textos por adaptador: nombre, dirección, alias y «1»/«0» (encendido). */
    @JvmStatic external fun nativeAdaptadores(): Array<String>?

    /** [adaptador]: nombre o dirección; vacío (o uno que no está) = el de BlueZ por defecto. */
    @JvmStatic external fun nativeAbrir(adaptador: String): Long
    @JvmStatic external fun nativeUltimoError(): String
    @JvmStatic external fun nativeCerrar(h: Long)
    @JvmStatic external fun nativeEscuchar(h: Long): Int
    @JvmStatic external fun nativeAceptar(h: Long): Long
    @JvmStatic external fun nativeAnunciar(h: Long, datos: ByteArray): Boolean
    @JvmStatic external fun nativeEscanear(h: Long, receptor: Receptor): Boolean
    @JvmStatic external fun nativeConectar(h: Long, direccion: String, aleatoria: Boolean, psm: Int): Long
    @JvmStatic external fun nativeLeer(flujo: Long, maximo: Int): ByteArray?
    @JvmStatic external fun nativeEscribir(flujo: Long, datos: ByteArray): Boolean
    @JvmStatic external fun nativeCerrarFlujo(flujo: Long)

    /**
     * Cómo está el Bluetooth, en bits ([ESTADO_LISTO], [ESTADO_ESCANEANDO],
     * [ESTADO_ANUNCIANDO]); 0 = el adaptador no contesta o ya no está. Una
     * biblioteca de antes del 14-11-2026 no la tiene: `UnsatisfiedLinkError`.
     */
    @JvmStatic external fun nativeEstado(h: Long): Int

    const val ESTADO_LISTO = 1
    const val ESTADO_ESCANEANDO = 2
    const val ESTADO_ANUNCIANDO = 4
}
