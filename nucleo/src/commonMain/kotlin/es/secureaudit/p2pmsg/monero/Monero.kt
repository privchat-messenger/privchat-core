package es.secureaudit.p2pmsg.monero

/**
 * El monedero de Monero visto desde `commonMain` (docs/diseno-monedero-monero.md
 * §2.2): los tipos y la frontera con la pieza nativa de cada plataforma
 * ([MotorMonero]). La JVM (Android y escritorio) la da `MotorMoneroJni`
 * (jvmMain); el iPhone, por cinterop, el día de la fase 3.
 *
 * Importes en **unidades atómicas** (1 XMR = 10¹² piconeros), siempre `Long`.
 * Todas las llamadas de [Monedero] bloquean: van en el despachador de E/S,
 * nunca en el hilo de la pantalla (§2.2, la lección del ANR de los mapas).
 */

/** Un fallo del monedero con el código de privchat_monero.h y su texto. */
class MoneroExcepcion(val codigo: Int, mensaje: String) : Exception(mensaje) {
    companion object {
        const val ERROR = -1
        const val PARADO = -2
        const val SIN_RED = -3
        const val FONDOS = -4
        const val NO_PREPARADO = -5
        const val DIRECCION = -6
        const val CONTRASENA = -7
        /** El nodo pide una comisión por encima del tope (§19). */
        const val COMISION = -8
    }
}

object RedMonero {
    const val PRINCIPAL = 0
    const val STAGENET = 2
    /** Formato de la principal contra un `monerod --regtest` local (solo pruebas). */
    const val REGTEST = 100

    /** 1 XMR en unidades atómicas. */
    const val ATOMICAS_POR_XMR = 1_000_000_000_000L
}

data class SaldoMonero(val total: Long, val desbloqueado: Long)

data class MovimientoMonero(
    val txid: String,
    val entra: Boolean,
    val importe: Long,
    val comision: Long,
    val altura: Long,
    val fecha: Long,
    val pendiente: Boolean,
    val fallida: Boolean,
    val subdireccion: Int,
    val confirmaciones: Long,
    /** A dónde se pagó (las direcciones, separadas por espacios); "" si entra o si no se sabe (tras restaurar). */
    val destino: String = "",
    /** La nota de la persona, guardada en el fichero del monedero. */
    val nota: String = "",
) {
    /** Lo recibido ya se puede gastar: wallet2 bloquea 10 bloques (CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE). */
    val disponible: Boolean get() = !pendiente && !fallida && confirmaciones >= CONFIRMACIONES_DISPONIBLE

    companion object {
        const val CONFIRMACIONES_DISPONIBLE = 10L
    }
}

/** Una dirección para cobrar ya creada (la subdirección [indice] de la cuenta 0). */
data class SubdireccionMonero(val indice: Int, val direccion: String, val etiqueta: String)

/** Lo que devuelve un envío emitido: lo que se manda a Bruno en `PAGO`/enviado (§6.1). */
data class EnvioMonero(val txid: String, val claveTx: String)

data class ComprobacionPago(val recibido: Long, val enPool: Boolean, val confirmaciones: Long)

/**
 * La única puerta de red del monedero (§4.1): la petición HTTP entera, la
 * respuesta HTTP entera o null. En la app, un flujo de arti dentro del proceso
 * a un nodo `.onion`; en las pruebas, TCP al `monerod --regtest` local.
 */
fun interface TransporteMonero {
    fun peticion(host: String, puerto: String, peticion: ByteArray, plazoMs: Int, paraEmitir: Boolean): ByteArray?
}

/** Un monedero abierto. Todas las llamadas bloquean y lanzan [MoneroExcepcion]. */
interface Monedero {
    fun conectar(nodo: String)
    /** Altura del nodo; 0 si no contesta. */
    fun alturaNodo(): Long
    /** Sincroniza hasta la punta; devuelve los bloques traídos. */
    fun sincronizar(): Long
    /** Progreso: se puede leer desde otro hilo mientras [sincronizar] corre. */
    val alturaSincronizada: Long
    fun saldo(): SaldoMonero
    fun direccion(): String
    /** Subdirección nueva de la cuenta 0: (índice, dirección). Ya guardada en disco. */
    fun subdireccionNueva(etiqueta: String): Pair<Int, String>
    /** Las ya creadas, de la más antigua a la más nueva. */
    fun subdirecciones(): List<SubdireccionMonero>
    /** Las 25 palabras, en UTF-8. Quien llama las pone a ceros. */
    fun semilla(): ByteArray
    fun alturaInicio(): Long
    fun historial(): List<MovimientoMonero>
    /** La clave de una transacción enviada desde aquí (hex); null si wallet2 no la tiene. */
    fun claveTx(txid: String): String?
    /** Pone la nota de un movimiento ("" la borra); queda guardada en disco. */
    fun ponerNota(txid: String, nota: String)
    /** Construye sin emitir y devuelve la comisión. */
    fun prepararEnvio(direccion: String, importe: Long, prioridad: Int): Long
    /** Emite lo preparado para ese destino e importe. */
    fun confirmarEnvio(direccion: String, importe: Long): EnvioMonero
    fun comprobarPago(txid: String, claveTx: String, direccion: String): ComprobacionPago
    fun guardar()
    /** Corta lo que esté en vuelo; desde cualquier hilo. Después solo vale [cerrar]. */
    fun parar()
    /** Guarda y libera. */
    fun cerrar()
}

/** Lo que pone cada plataforma: crear, restaurar y abrir. */
interface MotorMonero {
    val disponible: Boolean
    fun crear(ruta: String, contrasena: ByteArray, red: Int, alturaInicio: Long, idioma: String,
              transporte: TransporteMonero): Monedero
    fun restaurar(ruta: String, contrasena: ByteArray, red: Int, semilla: ByteArray, alturaInicio: Long,
                  transporte: TransporteMonero): Monedero
    fun abrir(ruta: String, contrasena: ByteArray, red: Int, transporte: TransporteMonero): Monedero
    /** 0 no válida, 1 principal, 2 subdirección, 3 integrada. */
    fun validarDireccion(red: Int, direccion: String): Int
}

/**
 * Lee el historial que da la pieza nativa (`pm_historial`): un array de
 * objetos planos con cadenas hexadecimales, números y booleanos. Sin
 * bibliotecas de JSON en `commonMain`; si el formato no es el esperado, lanza.
 */
/** El texto de `pm_subdirecciones`: índice TAB dirección TAB etiqueta en hexadecimal, una por línea. */
internal fun leerSubdirecciones(texto: String): List<SubdireccionMonero> =
    texto.lineSequence().filter { it.isNotBlank() }.map { linea ->
        val c = linea.split('\t')
        require(c.size == 3) { "subdirecciones mal formadas" }
        SubdireccionMonero(c[0].toInt(), c[1], deHex(c[2]) ?: error("subdirecciones mal formadas"))
    }.toList()

/** Un texto UTF-8 en hexadecimal (las etiquetas y las notas); null si no lo es. */
private fun deHex(h: String): String? {
    if (h.length % 2 != 0 || h.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) return null
    return ByteArray(h.length / 2) { i -> h.substring(i * 2, i * 2 + 2).toInt(16).toByte() }.decodeToString()
}

internal fun leerHistorial(json: String): List<MovimientoMonero> {
    val s = json.trim()
    require(s.startsWith("[") && s.endsWith("]")) { "historial mal formado" }
    val cuerpo = s.substring(1, s.length - 1).trim()
    if (cuerpo.isEmpty()) return emptyList()
    val salida = ArrayList<MovimientoMonero>()
    var i = 0
    while (i < cuerpo.length) {
        val ini = cuerpo.indexOf('{', i)
        if (ini < 0) break
        val fin = cuerpo.indexOf('}', ini)
        require(fin > ini) { "historial mal formado" }
        val campos = HashMap<String, String>()
        for (par in cuerpo.substring(ini + 1, fin).split(',')) {
            val dp = par.indexOf(':')
            require(dp > 0) { "historial mal formado" }
            campos[par.substring(0, dp).trim().trim('"')] = par.substring(dp + 1).trim().trim('"')
        }
        fun n(k: String) = campos[k]?.toLongOrNull() ?: error("historial sin $k")
        fun b(k: String) = when (campos[k]) { "true" -> true; "false" -> false; else -> error("historial sin $k") }
        salida += MovimientoMonero(
            txid = campos["txid"] ?: error("historial sin txid"),
            entra = campos["sentido"] == "entra",
            importe = n("importe"),
            comision = n("comision"),
            altura = n("altura"),
            fecha = n("fecha"),
            pendiente = b("pendiente"),
            fallida = b("fallida"),
            subdireccion = n("subdireccion").toInt(),
            confirmaciones = n("confirmaciones"),
            // Opcionales: no los daba la pieza nativa de antes de la 2.26.0.
            destino = campos["destino"] ?: "",
            nota = campos["nota"]?.let(::deHex) ?: "",
        )
        i = fin + 1
    }
    return salida
}
