package es.secureaudit.p2pmsg.monero

/**
 * [MotorMonero] de la JVM (Android y escritorio) sobre [MoneroNativo].
 * Carga la biblioteca la primera vez que se usa, no antes (§2.1).
 */
object MotorMoneroJni : MotorMonero {

    override val disponible: Boolean get() = MoneroNativo.disponible

    private fun puente(t: TransporteMonero) = MoneroNativo.Transporte { host, puerto, peticion, plazoMs, para ->
        t.peticion(host, puerto, peticion, plazoMs, para == MoneroNativo.PARA_EMITIR)
    }

    private fun nacido(r: LongArray, error: Array<String?>): Monedero {
        if (r[0] == 0L) throw MoneroExcepcion(r[1].toInt(), error[0] ?: "no se pudo abrir el monedero")
        return MonederoJni(r[0])
    }

    private fun cargado() {
        if (!MoneroNativo.cargar()) throw MoneroExcepcion(MoneroExcepcion.ERROR, "privchat_monero no está")
    }

    override fun crear(ruta: String, contrasena: ByteArray, red: Int, alturaInicio: Long, idioma: String,
                       transporte: TransporteMonero): Monedero {
        cargado()
        val e = arrayOfNulls<String>(1)
        return nacido(MoneroNativo.nativeCrear(ruta, contrasena, red, alturaInicio, idioma, puente(transporte), e), e)
    }

    override fun restaurar(ruta: String, contrasena: ByteArray, red: Int, semilla: ByteArray, alturaInicio: Long,
                           transporte: TransporteMonero): Monedero {
        cargado()
        val e = arrayOfNulls<String>(1)
        return nacido(MoneroNativo.nativeRestaurar(ruta, contrasena, red, semilla, alturaInicio, puente(transporte), e), e)
    }

    override fun abrir(ruta: String, contrasena: ByteArray, red: Int, transporte: TransporteMonero): Monedero {
        cargado()
        val e = arrayOfNulls<String>(1)
        return nacido(MoneroNativo.nativeAbrir(ruta, contrasena, red, puente(transporte), e), e)
    }

    override fun validarDireccion(red: Int, direccion: String): Int {
        cargado()
        return MoneroNativo.nativeValidarDireccion(red, direccion)
    }
}

/**
 * Un monedero abierto por JNI. [asa] es el puntero nativo. Cada llamada lo usa
 * con el cerrojo de lectura puesto; [cerrar] toma el de escritura, así que
 * espera a que acaben las que están en vuelo y nadie toca memoria liberada.
 * [parar] también entra con el de lectura: corta un [sincronizar] en vuelo
 * sin esperarlo, y después [cerrar] entra en cuanto este vuelve.
 */
internal class MonederoJni(asa: Long) : Monedero {

    @Volatile
    private var asa: Long = asa
    private val cerrojo = java.util.concurrent.locks.ReentrantReadWriteLock()

    private inline fun <T> con(f: (Long) -> T): T {
        val l = cerrojo.readLock()
        l.lock()
        try {
            val h = asa
            if (h == 0L) throw MoneroExcepcion(MoneroExcepcion.ERROR, "monedero cerrado")
            return f(h)
        } finally {
            l.unlock()
        }
    }

    private fun comprobar(h: Long, codigo: Int) {
        if (codigo != 0) throw MoneroExcepcion(codigo, MoneroNativo.nativeError(h))
    }

    override fun conectar(nodo: String) = con { comprobar(it, MoneroNativo.nativeConectar(it, nodo)) }
    override fun alturaNodo(): Long = con { MoneroNativo.nativeAlturaNodo(it) }

    override fun sincronizar(): Long = con {
        val r = MoneroNativo.nativeSincronizar(it)
        comprobar(it, r[0].toInt())
        r[1]
    }

    // Sin cerrojo: lee un atómico de la pieza nativa. Si se cierra entre la
    // lectura de `asa` y la llamada, el cerrojo de lectura no estaría: por eso
    // también va con él (no espera a nadie más que a cerrar).
    override val alturaSincronizada: Long
        get() = if (asa == 0L) 0L else runCatching { con { MoneroNativo.nativeAlturaSincronizada(it) } }.getOrDefault(0L)

    override fun saldo(): SaldoMonero = con {
        val r = MoneroNativo.nativeSaldo(it)
        comprobar(it, r[0].toInt())
        SaldoMonero(r[1], r[2])
    }

    private fun falla(h: Long): Nothing = throw MoneroExcepcion(MoneroExcepcion.ERROR, MoneroNativo.nativeError(h))

    override fun direccion(): String = con { MoneroNativo.nativeDireccion(it) ?: falla(it) }

    override fun subdireccionNueva(etiqueta: String): Pair<Int, String> = con {
        val s = MoneroNativo.nativeSubdireccionNueva(it, etiqueta) ?: falla(it)
        val dp = s.indexOf(':')
        s.substring(0, dp).toInt() to s.substring(dp + 1)
    }

    override fun subdirecciones(): List<SubdireccionMonero> = con { leerSubdirecciones(MoneroNativo.nativeSubdirecciones(it) ?: falla(it)) }

    override fun semilla(): ByteArray = con { MoneroNativo.nativeSemilla(it) ?: falla(it) }

    override fun alturaInicio(): Long = con { MoneroNativo.nativeAlturaInicio(it) }

    override fun historial(): List<MovimientoMonero> = con { leerHistorial(MoneroNativo.nativeHistorial(it) ?: falla(it)) }

    override fun claveTx(txid: String): String? = con { MoneroNativo.nativeClaveTx(it, txid) }

    override fun ponerNota(txid: String, nota: String) = con { comprobar(it, MoneroNativo.nativePonerNota(it, txid, nota.encodeToByteArray())) }

    override fun prepararEnvio(direccion: String, importe: Long, prioridad: Int): Long = con {
        val r = MoneroNativo.nativePrepararEnvio(it, direccion, importe, prioridad)
        comprobar(it, r[0].toInt())
        r[1]
    }

    override fun confirmarEnvio(direccion: String, importe: Long): EnvioMonero = con {
        val r = MoneroNativo.nativeConfirmarEnvio(it, direccion, importe)
        comprobar(it, r[0]!!.toInt())
        EnvioMonero(r[1]!!, r[2]!!)
    }

    override fun comprobarPago(txid: String, claveTx: String, direccion: String): ComprobacionPago = con {
        val r = MoneroNativo.nativeComprobarPago(it, txid, claveTx, direccion)
        comprobar(it, r[0].toInt())
        ComprobacionPago(r[1], r[2] != 0L, r[3])
    }

    override fun guardar() = con { comprobar(it, MoneroNativo.nativeGuardar(it)) }

    override fun parar() {
        runCatching { con { MoneroNativo.nativeParar(it) } }
    }

    override fun cerrar() {
        val l = cerrojo.writeLock()
        l.lock()
        val h = try { asa.also { asa = 0L } } finally { l.unlock() }
        if (h != 0L) MoneroNativo.nativeCerrar(h)
    }
}
