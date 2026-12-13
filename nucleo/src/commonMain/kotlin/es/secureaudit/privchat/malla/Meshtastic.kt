package es.secureaudit.privchat.malla

/**
 * Los pocos mensajes del protocolo de cliente de Meshtastic que PrivChat
 * necesita (docs/diseno-meshtastic.md §13 y Apéndice B), con sus números de
 * campo tal como los publica la especificación. Nada más: ni posición, ni
 * telemetría, ni administración.
 *
 * Cómo habla un cliente con su nodo: le manda `ToRadio` y recibe `FromRadio`.
 * Al conectar envía `want_config_id` con un número al azar; el nodo contesta
 * con su `my_info`, su configuración y, al final, `config_complete_id` con
 * el mismo número. Desde ahí, cada paquete de la malla llega como
 * `FromRadio.packet` y cada paquete que se quiere emitir va en
 * `ToRadio.packet`.
 *
 * Y lo justo de **administración** del propio nodo (fase 2, §8): leer una
 * sección de su configuración, devolvérsela con un cambio y ponerle nombre.
 * Siempre al nodo conectado, nunca a otro de la malla, y siempre con la
 * clave de sesión que el nodo da en cada respuesta.
 */
object Meshtastic {
    /** Destino de una difusión: todos los nodos. */
    const val DIFUSION = 0xFFFFFFFFL

    /** El puerto de aplicaciones privadas (256–511 son para esto). */
    const val PUERTO_PRIVADO = 256

    const val PUERTO_TEXTO = 1
    const val PUERTO_ENRUTADO = 5
    const val PUERTO_FICHA_NODO = 4
    const val PUERTO_ADMIN = 6
    const val PUERTO_TELEMETRIA = 67

    /**
     * Carga máxima de `Data.payload` que el nodo acepta de verdad. La
     * especificación dice 233, pero el firmware 2.7 añade `bitfield` al
     * `Data` antes de cifrar y el puerto privado ocupa un byte más de varint:
     * medido el 07-10-2026 con dos XIAO, **226 llega y 228 no**
     * (`docs/nodos-meshtastic.md`). Dos bytes de margen.
     */
    const val CARGA_MAXIMA = 224

    /** Lo que admite el nodo por el cable (serie, TCP) en un solo mensaje. */
    const val MENSAJE_MAXIMO = 512

    // ---- regiones (Config.LoRaConfig.RegionCode) ----
    const val REGION_SIN_PONER = 0
    const val REGION_EU_868 = 3
    const val REGION_EU_433 = 2
    const val REGION_TH = 12
    const val REGION_UA_433 = 14
    const val REGION_UA_868 = 15
    const val REGION_LORA_24 = 13

    /**
     * Las regiones que se le pueden poner a un nodo (Apéndice C), con el
     * nombre que usa Meshtastic, para la lista de la pantalla. Fuera quedan
     * las bandas de radioaficionado (ITU…): exigen licencia y van sin cifrar.
     */
    val REGIONES: List<Pair<Int, String>> = listOf(
        1 to "US", 2 to "EU_433", 3 to "EU_868", 4 to "CN", 5 to "JP", 6 to "ANZ", 7 to "KR", 8 to "TW", 9 to "RU",
        10 to "IN", 11 to "NZ_865", 12 to "TH", 13 to "LORA_24", 14 to "UA_433", 15 to "UA_868", 16 to "MY_433",
        17 to "MY_919", 18 to "SG_923", 19 to "PH_433", 20 to "PH_868", 21 to "PH_915", 22 to "ANZ_433", 23 to "KZ_433",
        24 to "KZ_863", 25 to "NP_865", 26 to "BR_902", 29 to "EU_866", 30 to "EU_874", 31 to "EU_917", 32 to "EU_N_868",
    )

    fun nombreDeRegion(region: Int): String = REGIONES.firstOrNull { it.first == region }?.second ?: if (region == 0) "" else "#$region"

    /**
     * La región que **se propone** por el país del teléfono (código ISO de
     * dos letras); quien confirma es el usuario (§8). Null: que elija él.
     */
    fun regionDelPais(pais: String): Int? = when (pais.uppercase()) {
        "US", "CA", "MX", "AR", "CL", "CO", "PE", "VE", "EC", "UY", "PY", "BO", "GT", "CR", "PA", "DO", "PR", "HN", "SV", "NI", "CU", "JM" -> 1
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL",
        "PT", "RO", "SK", "SI", "ES", "SE", "GB", "CH", "NO", "IS", "LI", "AD", "MC", "SM", "VA", "RS", "BA", "ME", "MK", "AL",
        "MD", "GE", "AM", "TR", "IL", "MA", "TN", "DZ", "ZA", "KE", "NG", "GH", "EG", "SA", "AE", "QA", "OM", "KW", "BH", "JO", "LB" -> 3
        "CN" -> 4
        "JP" -> 5
        "AU", "NZ" -> 6
        "KR" -> 7
        "TW" -> 8
        "RU", "BY" -> 9
        "IN" -> 10
        "TH" -> 12
        "UA" -> 15
        "MY" -> 17
        "SG" -> 18
        "PH" -> 21
        "KZ" -> 24
        "NP" -> 25
        "BR" -> 26
        else -> null
    }

    // ---- secciones de Config (su número de campo) y AdminMessage.ConfigType ----
    const val SECCION_DISPOSITIVO = 1
    const val SECCION_POSICION = 2
    const val SECCION_RED = 4
    const val SECCION_LORA = 6
    const val SECCION_BLUETOOTH = 7

    /** El `ConfigType` con que se pide cada sección: va uno por detrás del número de campo. */
    fun tipoDeSeccion(seccion: Int): Int = seccion - 1

    // ---- Config.PositionConfig.GpsMode ----
    const val GPS_APAGADO = 0
    const val GPS_ENCENDIDO = 1
    const val GPS_NO_HAY = 2

    // ---- Config.BluetoothConfig.PairingMode ----
    const val PIN_AL_AZAR = 0
    const val PIN_FIJO = 1
    const val SIN_PIN = 2

    /** Lo que Meshtastic hace cumplir por región: el 10 % de la hora, o nada. */
    fun limiteDeEmisionPorMil(region: Int): Int = when (region) {
        REGION_EU_868, REGION_EU_433, REGION_TH, REGION_UA_433, REGION_UA_868 -> 100
        else -> 1000
    }

    // ---- prioridades de MeshPacket.Priority ----
    const val PRIORIDAD_FONDO = 10
    const val PRIORIDAD_NORMAL = 64

    // ---- razones de error de Routing.Error ----
    const val ERROR_NINGUNO = 0
    const val ERROR_LIMITE_EMISION = 9
    const val ERROR_DEMASIADO_GRANDE = 7
    const val ERROR_SIN_CANAL = 6

    class MyInfo(val miNodo: Long, val minAppVersion: Long)

    class ConfigLora(
        val usaPreajuste: Boolean,
        val preajuste: Int,
        val anchoKhz: Long,
        val factorDispersion: Long,
        val tasaCodificacion: Long,
        val region: Int,
        val saltos: Int,
        val emisionActiva: Boolean,
        val potenciaDbm: Int,
        val ignoraLimiteEmision: Boolean,
    )

    class Datos(
        val puerto: Int,
        val carga: ByteArray,
        val quiereRespuesta: Boolean = false,
        val idPeticion: Long = 0,
        /** Routing.error_reason, solo cuando [puerto] es [PUERTO_ENRUTADO]. */
        val razonError: Int = ERROR_NINGUNO,
    )

    class Paquete(
        val de: Long,
        val a: Long,
        val canal: Int,
        val id: Long,
        val datos: Datos?,
        val cifradoOpaco: Boolean,
        val saltos: Int,
        val quiereAck: Boolean,
        val prioridad: Int,
        val snr: Float,
        val rssi: Int,
        val saltosHechos: Int,
        /** Bytes del `Data` (descifrado o no) tal como van por la radio: para contar el aire de lo que el nodo repite (fallo 103). */
        val bytesCarga: Int = 0,
    )

    class Ficha(
        val nodo: Long,
        val idTexto: String,
        val nombreLargo: String,
        val nombreCorto: String,
        val clavePublica: ByteArray?,
        /** `User.is_licensed`: modo radioaficionado, sin cifrado de Meshtastic (§8). */
        val licenciado: Boolean = false,
        /** `DeviceMetrics.battery_level` en %, si lo trae; 101 = enchufado. */
        val bateria: Int? = null,
    )

    /** Lo que se mira de `Config.PositionConfig`: si el GPS está encendido; y la sección entera, para devolverla con un cambio. */
    class ConfigPosicion(val gps: Int, val crudo: ByteArray)

    class ConfigBluetooth(val activo: Boolean, val modoPin: Int, val pinFijo: Long)

    class Metadatos(val firmware: String, val modelo: Int)

    /** Lo que contesta el nodo a una petición de administración nuestra. */
    class RespuestaAdmin(
        /** La clave de sesión que hay que devolver con cualquier cambio; vacía si el firmware no la usa. */
        val passkey: ByteArray,
        /** La sección de configuración pedida (número de campo de `Config`) y sus bytes, si era `get_config`. */
        val seccion: Int,
        val configCrudo: ByteArray?,
    )

    /** Lo que puede traer un `FromRadio`; un solo campo cada vez. */
    sealed class DelNodo {
        class Paq(val paquete: Paquete) : DelNodo()
        class Info(val info: MyInfo) : DelNodo()
        class Lora(val lora: ConfigLora) : DelNodo()
        class FichaNodo(val ficha: Ficha) : DelNodo()
        class Posicion(val posicion: ConfigPosicion) : DelNodo()
        class Bluetooth(val bluetooth: ConfigBluetooth) : DelNodo()
        class Red(val wifi: Boolean) : DelNodo()
        class Meta(val meta: Metadatos) : DelNodo()
        class ConfigCompleta(val id: Long) : DelNodo()
        class Cola(val libres: Int, val maximo: Int, val idPaquete: Long, val resultado: Int) : DelNodo()
        class Reiniciado : DelNodo()
        class Otro(val campo: Int) : DelNodo()
    }

    // ------------------------------------------------------------ ToRadio

    fun aRadioQuieroConfig(id: Long): ByteArray = EscritorProto().apply { uint32(3, id) }.resultado()

    fun aRadioLatido(): ByteArray = EscritorProto().apply { mensaje(7, EscritorProto().apply { uint32(1, 1) }.resultado()) }.resultado()

    /** Un paquete para emitir: difusión por [canal], con [carga] en el puerto privado. */
    fun aRadioPaquete(
        a: Long,
        canal: Int,
        id: Long,
        carga: ByteArray,
        puerto: Int = PUERTO_PRIVADO,
        saltos: Int = 0,
        quiereAck: Boolean = false,
        prioridad: Int = PRIORIDAD_NORMAL,
        quiereRespuesta: Boolean = false,
    ): ByteArray {
        require(carga.size <= CARGA_MAXIMA) { "carga de ${carga.size} bytes: el máximo es $CARGA_MAXIMA" }
        val datos = EscritorProto().apply {
            uint32(1, puerto.toLong())
            bytes(2, carga)
            bool(3, quiereRespuesta)
        }.resultado()
        val paquete = EscritorProto().apply {
            fixed32(2, a)
            uint32(3, canal.toLong())
            mensaje(4, datos)
            fixed32(6, id)
            uint32(9, saltos.toLong())
            bool(10, quiereAck)
            uint32(11, prioridad.toLong())
        }.resultado()
        return EscritorProto().apply { mensaje(1, paquete) }.resultado()
    }

    // ------------------------------------------------------------ administración del propio nodo

    /** Un `AdminMessage` al nodo conectado ([miNodo]), con respuesta pedida. */
    fun aRadioAdmin(miNodo: Long, id: Long, admin: ByteArray): ByteArray =
        aRadioPaquete(miNodo, 0, id, admin, puerto = PUERTO_ADMIN, saltos = 0, quiereRespuesta = true)

    /** `get_config_request` de la [seccion] de `Config`. */
    fun adminPedirConfig(seccion: Int): ByteArray =
        // Siempre, también el 0 (DEVICE_CONFIG): un uint32 a 0 no se escribe y el
        // nodo recibía un AdminMessage vacío que no contestaba (fallo 100, 08-10).
        EscritorProto().apply { uint32Siempre(5, tipoDeSeccion(seccion).toLong()) }.resultado()

    /** `set_config` con la [seccion] entera ([crudo]) y la clave de sesión. */
    fun adminPonerConfig(seccion: Int, crudo: ByteArray, passkey: ByteArray): ByteArray =
        EscritorProto().apply {
            mensaje(34, EscritorProto().apply { mensaje(seccion, crudo) }.resultado())
            bytes(101, passkey)
        }.resultado()

    // ---- Channel.Role ----
    const val CANAL_DESACTIVADO = 0
    const val CANAL_PRINCIPAL = 1
    const val CANAL_SECUNDARIO = 2

    /**
     * `set_channel` (§21 del diseño): el canal [indice] del nodo con [nombre] y
     * [clave] (32 bytes), principal (índice 0: cambia la frecuencia) o
     * secundario. Con [clave] vacía y papel DESACTIVADO, lo quita.
     */
    fun adminPonerCanal(indice: Int, nombre: String, clave: ByteArray, papel: Int, passkey: ByteArray): ByteArray {
        val ajustes = EscritorProto().apply { bytes(2, clave); texto(3, nombre) }.resultado()
        val canal = EscritorProto().apply {
            int32(1, indice)
            if (papel != CANAL_DESACTIVADO) mensaje(2, ajustes)
            uint32(3, papel.toLong())
        }.resultado()
        return EscritorProto().apply { mensaje(33, canal); bytes(101, passkey) }.resultado()
    }

    /** `set_owner` con nombre largo y corto (el corto, hasta 4 caracteres). */
    fun adminPonerNombre(largo: String, corto: String, passkey: ByteArray): ByteArray =
        EscritorProto().apply {
            mensaje(32, EscritorProto().apply { texto(2, largo); texto(3, corto.take(4)) }.resultado())
            bytes(101, passkey)
        }.resultado()

    /** La respuesta del nodo a una petición nuestra (la carga de un paquete del puerto de administración). */
    fun adminDeCarga(carga: ByteArray): RespuestaAdmin {
        var passkey = ByteArray(0); var seccion = 0; var crudo: ByteArray? = null
        val l = LectorProto(carga)
        while (l.siguiente()) when (l.campo) {
            6 -> {
                val c = LectorProto(l.bytes())
                while (c.siguiente()) {
                    if (c.tipo == 2 && seccion == 0) { seccion = c.campo; crudo = c.bytes() } else c.saltar()
                }
            }
            101 -> passkey = l.bytes()
            else -> l.saltar()
        }
        return RespuestaAdmin(passkey, seccion, crudo)
    }

    // ------------------------------------------------------------ FromRadio

    fun deRadio(bytes: ByteArray): DelNodo {
        val l = LectorProto(bytes)
        var primerDesconocido = 0
        while (l.siguiente()) {
            when (l.campo) {
                2 -> return DelNodo.Paq(paquete(l.bytes()))
                3 -> return DelNodo.Info(myInfo(l.bytes()))
                4 -> return DelNodo.FichaNodo(ficha(l.bytes()))
                5 -> {
                    val config = l.bytes()
                    val c = LectorProto(config)
                    while (c.siguiente()) {
                        when (c.campo) {
                            SECCION_LORA -> return DelNodo.Lora(configLora(c.bytes()))
                            SECCION_POSICION -> return DelNodo.Posicion(configPosicion(c.bytes()))
                            SECCION_BLUETOOTH -> return DelNodo.Bluetooth(configBluetooth(c.bytes()))
                            SECCION_RED -> return DelNodo.Red(configRedWifi(c.bytes()))
                            else -> c.saltar()
                        }
                    }
                    return DelNodo.Otro(5)
                }
                7 -> return DelNodo.ConfigCompleta(l.varint())
                8 -> { l.saltar(); return DelNodo.Reiniciado() }
                11 -> return cola(l.bytes())
                13 -> return DelNodo.Meta(metadatos(l.bytes()))
                // Un campo que no conocemos (el `id` del FromRadio, o algo nuevo):
                // se salta y se sigue, que el que importa puede venir detrás.
                else -> { if (primerDesconocido == 0) primerDesconocido = l.campo; l.saltar() }
            }
        }
        return DelNodo.Otro(primerDesconocido)
    }

    private fun myInfo(b: ByteArray): MyInfo {
        var nodo = 0L
        var min = 0L
        val l = LectorProto(b)
        while (l.siguiente()) when (l.campo) {
            1 -> nodo = l.varint()
            11 -> min = l.varint()
            else -> l.saltar()
        }
        return MyInfo(nodo, min)
    }

    private fun configLora(b: ByteArray): ConfigLora {
        var usa = false; var pre = 0; var bw = 0L; var sf = 0L; var cr = 0L; var region = 0; var saltos = 0
        var tx = false; var pot = 0; var ignora = false
        val l = LectorProto(b)
        while (l.siguiente()) when (l.campo) {
            1 -> usa = l.varint() != 0L
            2 -> pre = l.varint().toInt()
            3 -> bw = l.varint()
            4 -> sf = l.varint()
            5 -> cr = l.varint()
            7 -> region = l.varint().toInt()
            8 -> saltos = l.varint().toInt()
            9 -> tx = l.varint() != 0L
            10 -> pot = l.varint().toInt()
            12 -> ignora = l.varint() != 0L
            else -> l.saltar()
        }
        return ConfigLora(usa, pre, bw, sf, cr, region, saltos, tx, pot, ignora)
    }

    private fun ficha(b: ByteArray): Ficha {
        var nodo = 0L; var id = ""; var largo = ""; var corto = ""; var clave: ByteArray? = null
        var licenciado = false; var bateria: Int? = null
        val l = LectorProto(b)
        while (l.siguiente()) when (l.campo) {
            1 -> nodo = l.varint()
            2 -> {
                val u = LectorProto(l.bytes())
                while (u.siguiente()) when (u.campo) {
                    1 -> id = u.texto()
                    2 -> largo = u.texto()
                    3 -> corto = u.texto()
                    6 -> licenciado = u.varint() != 0L
                    8 -> clave = u.bytes()
                    else -> u.saltar()
                }
            }
            6 -> bateria = bateriaDeMetricas(l.bytes())
            else -> l.saltar()
        }
        return Ficha(nodo, id, largo, corto, clave, licenciado, bateria)
    }

    /** `DeviceMetrics.battery_level`, o null si no viene. */
    fun bateriaDeMetricas(b: ByteArray): Int? {
        val l = LectorProto(b)
        while (l.siguiente()) if (l.campo == 1) return l.varint().toInt() else l.saltar()
        return null
    }

    /** La batería de un paquete de telemetría (`Telemetry.device_metrics`), o null si no es de ese tipo. */
    fun bateriaDeTelemetria(carga: ByteArray): Int? {
        val l = LectorProto(carga)
        while (l.siguiente()) if (l.campo == 2) return bateriaDeMetricas(l.bytes()) else l.saltar()
        return null
    }

    private fun configPosicion(b: ByteArray): ConfigPosicion {
        var gps = GPS_APAGADO
        val l = LectorProto(b)
        while (l.siguiente()) if (l.campo == 13) gps = l.varint().toInt() else l.saltar()
        return ConfigPosicion(gps, b)
    }

    private fun configBluetooth(b: ByteArray): ConfigBluetooth {
        var activo = false; var modo = PIN_AL_AZAR; var pin = 0L
        val l = LectorProto(b)
        while (l.siguiente()) when (l.campo) {
            1 -> activo = l.varint() != 0L
            2 -> modo = l.varint().toInt()
            3 -> pin = l.varint()
            else -> l.saltar()
        }
        return ConfigBluetooth(activo, modo, pin)
    }

    private fun configRedWifi(b: ByteArray): Boolean {
        val l = LectorProto(b)
        while (l.siguiente()) if (l.campo == 1) return l.varint() != 0L else l.saltar()
        return false
    }

    private fun metadatos(b: ByteArray): Metadatos {
        var fw = ""; var modelo = 0
        val l = LectorProto(b)
        while (l.siguiente()) when (l.campo) {
            1 -> fw = l.texto()
            9 -> modelo = l.varint().toInt()
            else -> l.saltar()
        }
        return Metadatos(fw, modelo)
    }

    private fun cola(b: ByteArray): DelNodo.Cola {
        var res = 0; var libres = 0; var max = 0; var id = 0L
        val l = LectorProto(b)
        while (l.siguiente()) when (l.campo) {
            1 -> res = l.varint().toInt()
            2 -> libres = l.varint().toInt()
            3 -> max = l.varint().toInt()
            4 -> id = l.varint()
            else -> l.saltar()
        }
        return DelNodo.Cola(libres, max, id, res)
    }

    private fun datos(b: ByteArray): Datos {
        var puerto = 0; var carga = ByteArray(0); var quiere = false; var idPet = 0L
        val l = LectorProto(b)
        while (l.siguiente()) when (l.campo) {
            1 -> puerto = l.varint().toInt()
            2 -> carga = l.bytes()
            3 -> quiere = l.varint() != 0L
            6 -> idPet = l.fixed32()
            else -> l.saltar()
        }
        var razon = ERROR_NINGUNO
        if (puerto == PUERTO_ENRUTADO) {
            // Routing { error_reason = 3 } dentro de la carga.
            runCatching {
                val r = LectorProto(carga)
                while (r.siguiente()) if (r.campo == 3) razon = r.varint().toInt() else r.saltar()
            }
        }
        return Datos(puerto, carga, quiere, idPet, razon)
    }

    private fun paquete(b: ByteArray): Paquete {
        var de = 0L; var a = 0L; var canal = 0; var id = 0L; var datos: Datos? = null; var opaco = false
        var saltos = 0; var ack = false; var prio = 0; var snr = 0f; var rssi = 0; var hechos = 0; var bytesCarga = 0
        val l = LectorProto(b)
        while (l.siguiente()) when (l.campo) {
            1 -> de = l.fixed32()
            2 -> a = l.fixed32()
            3 -> canal = l.varint().toInt()
            4 -> { val crudo = l.bytes(); bytesCarga = crudo.size; datos = datos(crudo) }
            5 -> { bytesCarga = l.bytes().size; opaco = true }
            6 -> id = l.fixed32()
            8 -> snr = l.float()
            9 -> saltos = l.varint().toInt()
            10 -> ack = l.varint() != 0L
            11 -> prio = l.varint().toInt()
            12 -> rssi = l.varint().toInt()
            15 -> hechos = l.varint().toInt()
            else -> l.saltar()
        }
        return Paquete(de, a, canal, id, datos, opaco, saltos, ack, prio, snr, rssi, hechos, bytesCarga)
    }

    // ------------------------------------------------------------ el cable (serie y TCP)

    /**
     * Por serie y por TCP cada mensaje va precedido de `0x94 0xC3 largo_alto
     * largo_bajo`. Un largo mayor que [MENSAJE_MAXIMO] es basura: se busca la
     * siguiente cabecera. Por Bluetooth no hay cabecera: cada lectura es un
     * mensaje.
     */
    object Cable {
        const val INICIO1: Byte = 0x94.toByte()
        const val INICIO2: Byte = 0xC3.toByte()

        fun envolver(mensaje: ByteArray): ByteArray {
            require(mensaje.size <= MENSAJE_MAXIMO)
            return byteArrayOf(INICIO1, INICIO2, (mensaje.size shr 8).toByte(), mensaje.size.toByte()) + mensaje
        }

        /** Acumula bytes sueltos y entrega mensajes enteros. */
        class Desenvolvedor(private val alMensaje: (ByteArray) -> Unit) {
            private var buf = ByteArray(0)

            fun recibir(trozo: ByteArray) {
                buf += trozo
                while (true) {
                    var i = 0
                    while (i + 1 < buf.size && !(buf[i] == INICIO1 && buf[i + 1] == INICIO2)) i++
                    if (i > 0) buf = buf.copyOfRange(i, buf.size)
                    if (buf.size < 4) return
                    val largo = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
                    if (largo > MENSAJE_MAXIMO) { buf = buf.copyOfRange(2, buf.size); continue }
                    if (buf.size < 4 + largo) return
                    val m = buf.copyOfRange(4, 4 + largo)
                    buf = buf.copyOfRange(4 + largo, buf.size)
                    alMensaje(m)
                }
            }
        }
    }
}
