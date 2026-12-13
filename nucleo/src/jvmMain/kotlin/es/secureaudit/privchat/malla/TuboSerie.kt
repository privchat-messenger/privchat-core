package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.Registro as Log
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import kotlin.concurrent.thread

/**
 * El «tubo» hacia un nodo Meshtastic por **USB serie** (docs/diseno-meshtastic.md
 * §11: el escritorio y el bot), con la misma cabecera de cable que TCP
 * ([Meshtastic.Cable]). **Sin bibliotecas nuevas**: el puerto se configura con
 * la orden del sistema (`mode` en Windows, `stty` en Linux y macOS) y después
 * se abre como un fichero, que es lo que el sistema ofrece de serie.
 *
 * Lo que la fase 0 enseñó del USB nativo del XIAO (`docs/nodos-meshtastic.md`):
 * el nodo solo habla con **DTR a 1**, y cambiar DTR/RTS lo reinicia. Por eso
 * `mode` deja `dtr=on rts=on` y no se toca nada más; en Linux, `-hupcl`
 * evita que al cerrar se baje DTR. Y el nodo atiende el cable cada 15–20 s
 * con sitio para una trama: el control de flujo lo lleva [TransporteMalla].
 */
class TuboSerie private constructor(
    private val puerto: String,
    private val entrada: InputStream,
    private val salida: OutputStream,
    private val cerrarPuerto: () -> Unit,
    private val alMensaje: (ByteArray) -> Unit,
) : TuboMalla {
    @Volatile private var abierto = true

    @Volatile var alCerrar: (() -> Unit)? = null

    /** El nodo es MeshCore (lo dice [detectar]); si no, Meshtastic. Cambia la cabecera de cable. */
    @Volatile private var meshCore = false
    override val red: RadioMalla.Red get() = if (meshCore) RadioMalla.Red.MESHCORE else RadioMalla.Red.MESHTASTIC

    /** Mientras [detectar] pregunta, ve también los bytes crudos. */
    @Volatile private var sonda: ((ByteArray) -> Unit)? = null

    init {
        thread(isDaemon = true, name = "malla-serie-lector") {
            // Entre trama y trama el nodo escribe sus propios registros en
            // texto: el desenvolvedor busca la siguiente cabecera y los salta.
            val entregar: (ByteArray) -> Unit = { m -> runCatching { alMensaje(m) }.onFailure { Log.w(TAG, "Mensaje del nodo descartado", it) } }
            val deMeshtastic = Meshtastic.Cable.Desenvolvedor(entregar)
            val deMeshCore = CableMeshCore.Desenvolvedor(entregar)
            val buf = ByteArray(4096)
            try {
                while (abierto) {
                    val n = entrada.read(buf)
                    if (n < 0) break
                    if (n > 0) {
                        val b = buf.copyOf(n)
                        sonda?.invoke(b)
                        if (meshCore) deMeshCore.recibir(b) else deMeshtastic.recibir(b)
                    }
                }
            } catch (e: IOException) {
                if (abierto) Log.w(TAG, "Puerto $puerto cerrado: ${e.message}")
            } finally {
                abierto = false
                runCatching { cerrarPuerto() }
                alCerrar?.invoke()
            }
        }
    }

    override val activo: Boolean get() = abierto

    override fun enviar(mensaje: ByteArray): Boolean {
        if (!abierto) return false
        return try {
            synchronized(salida) {
                salida.write(if (meshCore) CableMeshCore.envolver(mensaje) else Meshtastic.Cable.envolver(mensaje))
                salida.flush()
            }
            true
        } catch (e: IOException) {
            Log.w(TAG, "No se pudo escribir en $puerto: ${e.message}")
            false
        }
    }

    override fun cerrar() {
        abierto = false
        runCatching { cerrarPuerto() }
    }

    /**
     * Averigua de qué red es el nodo (docs/diseno-meshcore.md §3): le pregunta
     * en el idioma de MeshCore (`APP_START` con su cabecera `'<'`) y, si en
     * [plazoMs] contesta con su ficha (`'>'` … `SELF_INFO`), el tubo pasa a
     * MeshCore. Un nodo Meshtastic ignora esos bytes (no llevan su cabecera
     * 0x94 0xC3) y el tubo se queda como estaba. Antes de crear el cliente.
     */
    fun detectar(plazoMs: Long = 15_000): RadioMalla.Red {
        if (meshCore || !abierto) return red
        // Abrir el puerto con DTR/RTS reinicia un nodo ESP32 (el circuito de
        // auto-reset del USB-Serial/JTAG), y MeshCore tarda varios segundos en
        // arrancar: una sola pregunta a los 0 s se pierde y el tubo se quedaba
        // en Meshtastic por defecto (17-10-2026, con los XIAO de MeshCore). Por
        // eso se insiste cada segundo durante [plazoMs], y se corta en cuanto
        // el nodo se delata: `SELF_INFO` es MeshCore; una cabecera 0x94 0xC3
        // (que MeshCore nunca emite) es Meshtastic.
        val esMeshCore = java.util.concurrent.CountDownLatch(1)
        val esMeshtastic = java.util.concurrent.CountDownLatch(1)
        val oidoMc = CableMeshCore.Desenvolvedor { t -> if (t.isNotEmpty() && t[0].toInt() == ClienteMeshCore.RESP_SELF_INFO) esMeshCore.countDown() }
        val oidoMt = Meshtastic.Cable.Desenvolvedor { esMeshtastic.countDown() }
        sonda = { oidoMc.recibir(it); oidoMt.recibir(it) }
        try {
            val pregunta = byteArrayOf(ClienteMeshCore.CMD_APP_START, 0, 0, 0, 0, 0, 0, 0) + "privchat".encodeToByteArray()
            val limite = System.currentTimeMillis() + plazoMs
            var intentos = 0
            while (System.currentTimeMillis() < limite && esMeshCore.count > 0 && esMeshtastic.count > 0) {
                synchronized(salida) { salida.write(CableMeshCore.envolver(pregunta)); salida.flush() }
                intentos++
                esMeshCore.await(1_000, java.util.concurrent.TimeUnit.MILLISECONDS)
            }
            if (esMeshCore.count == 0L) meshCore = true
            Log.i(TAG, "Sondeo de $puerto: $intentos pregunta(s), ${if (esMeshCore.count == 0L) "contestó MeshCore" else if (esMeshtastic.count == 0L) "habló Meshtastic" else "nadie contestó"}")
        } catch (e: IOException) {
            Log.w(TAG, "No se pudo preguntar al nodo en $puerto: ${e.message}")
        } finally {
            sonda = null
        }
        Log.i(TAG, "El nodo de $puerto es ${if (meshCore) "MeshCore" else "Meshtastic"}")
        return red
    }

    companion object {
        private const val TAG = "TuboSerie"

        private val esWindows: Boolean get() = System.getProperty("os.name").orEmpty().lowercase().contains("win")

        /**
         * Los puertos serie que hay ahora: `COMn` en Windows (del registro,
         * `HARDWARE\DEVICEMAP\SERIALCOMM`), `/dev/ttyACM*` y `/dev/ttyUSB*` en
         * Linux, `/dev/cu.usbmodem*` en macOS. Un XIAO sale como «Dispositivo
         * serie USB» (ACM).
         */
        fun puertos(): List<String> = runCatching {
            if (esWindows) {
                val p = ProcessBuilder("reg", "query", "HKLM\\HARDWARE\\DEVICEMAP\\SERIALCOMM").redirectErrorStream(true).start()
                val texto = p.inputStream.bufferedReader().readText()
                p.waitFor()
                Regex("""\s(COM\d+)\s*$""", RegexOption.MULTILINE).findAll(texto).map { it.groupValues[1] }.distinct().sortedBy { it.drop(3).toIntOrNull() ?: 0 }.toList()
            } else {
                val dev = File("/dev")
                (dev.listFiles { f -> f.name.startsWith("ttyACM") || f.name.startsWith("ttyUSB") || f.name.startsWith("cu.usbmodem") || f.name.startsWith("cu.usbserial") } ?: emptyArray())
                    .map { it.absolutePath }.sorted()
            }
        }.getOrElse { Log.w(TAG, "No se pudieron listar los puertos serie: ${it.message}"); emptyList() }

        /** Si [direccion] es un puerto serie y no `host:puerto`. */
        fun esPuerto(direccion: String): Boolean =
            direccion.uppercase().startsWith("COM") || direccion.startsWith("/dev/")

        /**
         * Abre [puerto] a 115 200 baudios, 8N1, con DTR y RTS a 1 y sin que
         * nadie los toque después. Null si no se pudo (no existe, ocupado por
         * otro programa —la herramienta de Meshtastic, por ejemplo—, o sin
         * permiso: en Linux hace falta estar en el grupo `dialout`).
         *
         * En Linux y macOS el puerto se abre como un fichero tras `stty`. En
         * Windows no vale: un `ReadFile` pendiente sobre el `COM` bloquea el
         * `WriteFile` del mismo descriptor (E/S no solapada) y el `read` de Java
         * pide el búfer entero, así que el tubo se quedaba mudo (visto con los
         * XIAO el 08-10). Ahí el puerto lo lleva un **PowerShell** hijo con
         * `System.IO.Ports.SerialPort` (que sí tiene plazos y DTR/RTS), unido a
         * nosotros por su entrada y salida estándar: viene con todo Windows,
         * así que sigue sin haber bibliotecas.
         */
        fun abrir(puerto: String, alMensaje: (ByteArray) -> Unit): TuboSerie? = runCatching {
            if (esWindows) {
                val proceso = ProcessBuilder("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", guionPuente(puerto.uppercase()))
                    .redirectError(ProcessBuilder.Redirect.PIPE).start()
                // Si el puerto no abre, el guion muere enseguida con el motivo por stderr.
                Thread.sleep(1_500)
                if (!proceso.isAlive) {
                    val error = runCatching { proceso.errorStream.bufferedReader().readText() }.getOrDefault("").trim()
                    throw IOException("PowerShell no pudo abrir $puerto: ${error.take(300)}")
                }
                Log.i(TAG, "Puerto $puerto abierto (puente PowerShell)")
                TuboSerie(puerto, proceso.inputStream, proceso.outputStream, { runCatching { proceso.outputStream.close() }; runCatching { proceso.destroy() } }, alMensaje)
            } else {
                orden(
                    "stty", "-F", puerto, "115200", "cs8", "-cstopb", "-parenb", "raw", "-echo", "-echoe", "-echok", "-echoctl", "-echoke", "-hupcl", "clocal", "-crtscts",
                )
                val fichero = RandomAccessFile(puerto, "rw")
                val entrada = FileInputStream(fichero.fd)
                val salida = FileOutputStream(fichero.fd)
                Log.i(TAG, "Puerto $puerto abierto")
                TuboSerie(puerto, entrada, salida, { runCatching { fichero.close() } }, alMensaje)
            }
        }.onFailure { Log.w(TAG, "No se pudo abrir el puerto $puerto: ${it.message}") }.getOrNull()

        /**
         * El puente de Windows: lo que llega del puerto va a la salida estándar
         * tal cual y lo que entra por la entrada estándar va al puerto. La
         * entrada se lee de forma asíncrona para que un solo bucle atienda a
         * los dos lados sin bloquearse; al cerrarse la entrada (fin del
         * proceso padre) se cierra el puerto y se acaba.
         */
        private fun guionPuente(puerto: String): String = """
            ${'$'}ErrorActionPreference = 'Stop'
            ${'$'}p = New-Object System.IO.Ports.SerialPort '$puerto', 115200, 'None', 8, 'One'
            ${'$'}p.Handshake = 'None'; ${'$'}p.DtrEnable = ${'$'}true; ${'$'}p.RtsEnable = ${'$'}true
            ${'$'}p.ReadTimeout = 50; ${'$'}p.WriteTimeout = 2000
            ${'$'}p.Open()
            ${'$'}salida = [Console]::OpenStandardOutput()
            ${'$'}entrada = [Console]::OpenStandardInput()
            ${'$'}bufP = New-Object byte[] 4096
            ${'$'}bufE = New-Object byte[] 4096
            ${'$'}tarea = ${'$'}entrada.ReadAsync(${'$'}bufE, 0, 4096)
            while (${'$'}true) {
              ${'$'}ocupado = ${'$'}false
              ${'$'}n = ${'$'}p.BytesToRead
              if (${'$'}n -gt 0) {
                ${'$'}k = ${'$'}p.Read(${'$'}bufP, 0, [Math]::Min(${'$'}n, 4096))
                if (${'$'}k -gt 0) { ${'$'}salida.Write(${'$'}bufP, 0, ${'$'}k); ${'$'}salida.Flush(); ${'$'}ocupado = ${'$'}true }
              }
              if (${'$'}tarea.IsCompleted) {
                ${'$'}k = ${'$'}tarea.Result
                if (${'$'}k -le 0) { break }
                ${'$'}p.Write(${'$'}bufE, 0, ${'$'}k)
                ${'$'}tarea = ${'$'}entrada.ReadAsync(${'$'}bufE, 0, 4096)
                ${'$'}ocupado = ${'$'}true
              }
              if (-not ${'$'}ocupado) { Start-Sleep -Milliseconds 10 }
            }
            ${'$'}p.Close()
        """.trimIndent().replace("\n", "; ").replace("{; ", "{ ").replace("; }", " }")

        private fun orden(vararg partes: String) {
            val p = ProcessBuilder(*partes).redirectErrorStream(true).start()
            val texto = p.inputStream.bufferedReader().readText()
            val codigo = p.waitFor()
            if (codigo != 0) throw IOException("`${partes.joinToString(" ")}` devolvió $codigo: ${texto.trim().take(200)}")
        }
    }
}
