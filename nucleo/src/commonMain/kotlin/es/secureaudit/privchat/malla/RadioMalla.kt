package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.comun.ahoraMs

/**
 * Un nodo de radio de la malla, sea de la red que sea (docs/diseno-meshcore.md
 * §2): Meshtastic ([ClienteMalla]) o MeshCore ([ClienteMeshCore]). Es lo que
 * [TransporteMalla] necesita de él: emitir una trama por un canal, avisar de
 * las que llegan, decir cuánto cabe y cuánto aire se puede gastar. Lo demás
 * —la configuración propia de cada firmware— se queda en cada cliente.
 *
 * Las dos redes no se entienden entre sí por radio: un teléfono habla por la
 * que tenga su nodo, y el contacto le oye si su nodo es de la misma. La
 * aplicación no lo pregunta: lo averigua al conectar ([TuboMalla.red]).
 */
interface RadioMalla {
    enum class Red { MESHTASTIC, MESHCORE }

    val red: Red

    /** El tubo sigue abierto. */
    val activo: Boolean

    /** El nodo ha contado su configuración y se le puede hablar. */
    val listo: Boolean

    /** Se le pueden pasar tramas para emitir (lista, con región, sin modo radioaficionado…). */
    val puedeEmitir: Boolean

    /** Lo máximo que cabe en un paquete de esta red para nuestra trama (cabecera de [TramaMalla] incluida). */
    val cargaMaxima: Int

    /** El límite legal de emisión de la banda del nodo, en tantos por mil de la hora (1 000 = sin límite). */
    val limiteDeEmisionPorMil: Int

    /** Huecos en la cola de salida del nodo; -1 si no lo dice, 0 = esperar. */
    val huecosEnCola: Int

    /** Sube con cada trama que el nodo ha atendido: el control de flujo de [TransporteMalla]. */
    val avisosDeCola: Long

    /** Los parámetros de la radio, para contar el aire. */
    fun modem(): TiempoDeAire.Modem

    /** Emite [carga] por el [canal] del nodo (0 = la malla de todos; 1–7 las propias, §21). Devuelve un id distinto de 0, o 0 si no se pudo. */
    fun emitir(carga: ByteArray, canal: Int = 0, prioridad: Int = Meshtastic.PRIORIDAD_NORMAL): Long

    /**
     * Una trama nuestra de otro nodo: (carga, nodo emisor —0 si la red no lo
     * dice—, snr, rssi, canal por el que llegó, saltos que dio por el aire —0
     * si la red no lo dice; Meshtastic sí: `hop_start − hop_limit`—). Los saltos
     * sirven para medir cuánto esperar antes de pedir lo que falta (§6).
     */
    var alTrama: ((ByteArray, Long, Float, Int, Int, Int) -> Unit)?

    /** Un paquete de otro que nuestro nodo va a repetir (cuenta como aire nuestro). MeshCore no repite: nunca lo llama. */
    var alRepetido: ((bytesCarga: Int) -> Unit)?

    /** Un error del nodo para un paquete nuestro: (razón, id). */
    var alError: ((Int, Long) -> Unit)?

    /** El nodo está listo (también tras un reinicio suyo). */
    var alListo: (() -> Unit)?

    /** Algo que la pantalla enseña ha cambiado. */
    var alCambio: (() -> Unit)?

    /** Empieza la conversación con el nodo; lo demás llega por [recibir]. */
    fun arrancar(): Boolean

    /** Un mensaje entero del nodo, tal como lo entrega el tubo. */
    fun recibir(mensaje: ByteArray)

    /** Lo que no avisa solo (plazos de lo pedido). */
    fun mantenimiento(ahora: Long = ahoraMs())

    fun cerrar()

    /** Pone el canal [indice] (0–7) con [nombre] y [clave] de 32 bytes (§21). */
    fun ponerCanal(indice: Int, nombre: String, clave: ByteArray, alHecho: (Boolean) -> Unit)

    fun quitarCanal(indice: Int, alHecho: (Boolean) -> Unit)

    companion object {
        /** El cliente que toca para lo que hay al otro lado de [tubo]. */
        fun para(tubo: TuboMalla): RadioMalla = when (tubo.red) {
            Red.MESHTASTIC -> ClienteMalla(tubo)
            Red.MESHCORE -> ClienteMeshCore(tubo)
        }
    }
}
