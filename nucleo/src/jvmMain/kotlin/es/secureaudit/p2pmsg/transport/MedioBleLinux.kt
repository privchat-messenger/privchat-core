package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.Registro as Log
import java.io.EOFException
import java.io.IOException
import kotlin.concurrent.thread

/**
 * Bluetooth LE en Linux, con BlueZ a través de `libprivchat_ble.so`: el Buzón
 * del bot (docs/diseno-buzon.md §8, fase 3c) y «En persona» del escritorio de
 * Linux (docs/diseno-bluetooth-pc.md, opción A), con el mismo código.
 *
 * Habla exactamente lo que habla la app de Android (`MedioBle.kt`): anuncio
 * con datos de fabricante 0xFFFF = `psm ‖ sello` ([AnuncioBle]), rotando un
 * sello por vez cada medio segundo; escaneo que lee esa forma y la de los
 * iPhone (UUID de servicio); y canal L2CAP sin cifrado de enlace, porque el
 * que autentica y cifra es el apretón de `EnlaceCerca`. Quien abre lo decide
 * el transporte, como siempre.
 *
 * Un visitante que pase por la puerta con «Hablar en persona» encendido para
 * el dueño lo encuentra sin unirse a ninguna wifi. A cambio, el Buzón anuncia
 * a la calle que hay un PrivChat, y por eso va solo con `--bluetooth`; en el
 * escritorio, solo mientras «En persona» está encendido.
 *
 * [adaptador] se pregunta **cada vez que se abre**: el que se eligió en
 * Ajustes (por dirección, que no cambia al enchufar; el nombre `hciN` también
 * vale); null o uno que no está = el que BlueZ toma por defecto.
 *
 * **Vigilancia** (prueba con un teléfono en la Kali, 14-11-2026: el chip se
 * reinició solo y «En persona» se quedó sordo): cada [VIGILANCIA_MS] se
 * pregunta a la parte nativa cómo está el Bluetooth ([BleNative.nativeEstado])
 * y se arregla lo que falte con [decidir]. Si el adaptador se fue (se
 * desenchufó, se apagó, el chip se colgó) y vuelve, se reabre entero: canal de
 * escucha nuevo, escaneo y anuncio; si solo falta el escaneo o el anuncio, se
 * rehace eso.
 *
 * **macOS** usa esta misma clase con `libprivchat_ble.dylib` (CoreBluetooth;
 * docs/diseno-bluetooth-pc.md, opción A). Lo que cambia queda dentro de la
 * parte nativa: el anuncio sale como el del iPhone (sello como UUID de
 * servicio de 128 bits y `psm` como uno de 16, porque macOS tampoco deja poner
 * datos de fabricante), el adaptador es el del sistema y [adaptador] no
 * cuenta, y la «dirección» de lo visto es el identificador de CoreBluetooth.
 * La primera vez que se enciende, macOS pregunta a la persona por el permiso.
 */
class MedioBleLinux(private val adaptador: () -> String? = { null }) : MedioCerca {
    override val nombre: String = "bluetooth-le"

    @Volatile private var nodo = 0L
    @Volatile private var activo = false
    @Volatile private var psm = 0
    @Volatile private var anunciado: ByteArray? = null
    /** El adaptador se fue: no se intenta anunciar hasta reabrirlo (BlueZ lo rechaza cada medio segundo). */
    @Volatile private var enPausa = false
    private var indice = 0
    private var receptor: BleNative.Receptor? = null

    override fun activar(
        anuncios: () -> List<ByteArray>,
        alVer: (sello: ByteArray, abrir: () -> CanalCerca?) -> Unit,
        alEntrante: (CanalCerca) -> Unit,
    ) {
        if (activo) return
        check(BleNative.cargada) { "no está libprivchat_ble (Bluetooth LE: Linux y macOS)" }
        val h = BleNative.nativeAbrir(runCatching { adaptador() }.getOrNull().orEmpty())
        check(h != 0L) { "sin Bluetooth: ${BleNative.nativeUltimoError()}" }
        val p = BleNative.nativeEscuchar(h)
        if (p == 0) {
            BleNative.nativeCerrar(h)
            throw IllegalStateException("no se pudo abrir el canal L2CAP de escucha: ${BleNative.nativeUltimoError()}")
        }
        nodo = h
        psm = p
        enPausa = false
        activo = true

        thread(isDaemon = true, name = "cerca-ble-servidor") {
            while (activo) {
                // El de ahora: la vigilancia puede haberlo reabierto.
                val actual = nodo
                if (actual == 0L) {
                    Thread.sleep(500)
                    continue
                }
                val f = BleNative.nativeAceptar(actual)
                if (f == 0L) {
                    if (!activo) break
                    Thread.sleep(200)
                    continue
                }
                alEntrante(CanalBle(f, "l2cap←entrante"))
            }
        }

        receptor = BleNative.Receptor { direccion, aleatoria, datos, uuids ->
            val visto = datos?.let { AnuncioBle.deDatosFabricante(it) } ?: AnuncioBle.deUuids(uuids.toList())
            if (visto != null && activo) {
                val (psmAjeno, sello) = visto
                alVer(sello) { abrir(direccion, aleatoria, psmAjeno) }
            }
        }
        escanear(h)

        thread(isDaemon = true, name = "cerca-ble-anuncio") {
            while (activo) {
                runCatching { reanunciar(anuncios()) }.onFailure { Log.w(TAG, "Anuncio BLE", it) }
                Thread.sleep(ROTACION_MS)
            }
        }

        thread(isDaemon = true, name = "cerca-ble-vigia") { vigilar() }
        Log.i(TAG, "Bluetooth LE activo: psm $psm")
    }

    private fun escanear(h: Long) {
        val r = receptor ?: return
        // Si falla, la parte nativa lo sigue intentando sola (Linux) y la vigilancia también.
        if (!BleNative.nativeEscanear(h, r)) Log.w(TAG, "No se pudo empezar a escanear: ${BleNative.nativeUltimoError()}")
    }

    /** Un sello por vez, rotando; si no cambia, no se toca el anuncio (BlueZ tiene pocas ranuras). */
    private fun reanunciar(sellos: List<ByteArray>) {
        val h = nodo
        if (h == 0L || enPausa) return
        val siguiente = if (sellos.isEmpty()) null else sellos[indice++ % sellos.size]
        val datos = siguiente?.let { AnuncioBle.datosFabricante(psm, it) }
        if (datos?.contentEquals(anunciado) == true || (datos == null && anunciado == null)) return
        if (BleNative.nativeAnunciar(h, datos ?: ByteArray(0))) {
            anunciado = datos
        } else {
            Log.w(TAG, "BlueZ no aceptó el anuncio: ${BleNative.nativeUltimoError()}")
        }
    }

    private fun vigilar() {
        var v = Vigilancia()
        while (activo) {
            Thread.sleep(VIGILANCIA_MS)
            if (!activo) break
            val h = nodo
            val estado = if (h == 0L) {
                0
            } else {
                try {
                    BleNative.nativeEstado(h)
                } catch (_: UnsatisfiedLinkError) {
                    Log.w(TAG, "La biblioteca de Bluetooth no sabe decir su estado: sin vigilancia")
                    return
                }
            }
            val (siguiente, accion) = decidir(v, estado, abierto = h != 0L, anunciando = anunciado != null)
            v = siguiente
            when (accion) {
                Accion.NADA -> {}
                Accion.ESPERAR -> {
                    // Al volver se anuncia otra vez desde cero.
                    enPausa = true
                    anunciado = null
                    if (!v.avisado) {
                        Log.w(TAG, "El Bluetooth se fue (${BleNative.nativeUltimoError()}); se espera a que vuelva")
                        v = v.copy(avisado = true)
                    }
                }
                Accion.REABRIR -> runCatching { reabrir() }.onFailure { Log.w(TAG, "No se pudo reabrir el Bluetooth", it) }
                Accion.REESCANEAR -> {
                    Log.w(TAG, "El escaneo estaba parado: se vuelve a empezar")
                    escanear(h)
                }
                Accion.REANUNCIAR -> {
                    Log.w(TAG, "El anuncio se había caído: se vuelve a anunciar")
                    anunciado = null
                }
            }
        }
    }

    /**
     * Cierra el adaptador perdido y abre el de ahora ([adaptador] otra vez: el
     * USB puede volver con otro `hciN`). Si no está todavía, [nodo] se queda en
     * 0 y la vigilancia lo vuelve a intentar.
     */
    @Synchronized
    private fun reabrir() {
        if (!activo) return
        val viejo = nodo
        nodo = 0L
        anunciado = null
        // Con nodo = 0 nadie anuncia; al abrir el nuevo, se anuncia desde cero.
        enPausa = false
        if (viejo != 0L) runCatching { BleNative.nativeCerrar(viejo) }
        val h = BleNative.nativeAbrir(runCatching { adaptador() }.getOrNull().orEmpty())
        if (h == 0L) {
            Log.w(TAG, "Bluetooth de vuelta, pero no se pudo abrir: ${BleNative.nativeUltimoError()}")
            return
        }
        val p = BleNative.nativeEscuchar(h)
        if (p == 0) {
            Log.w(TAG, "Bluetooth de vuelta, pero sin canal de escucha: ${BleNative.nativeUltimoError()}")
            BleNative.nativeCerrar(h)
            return
        }
        if (!activo) {
            BleNative.nativeCerrar(h)
            return
        }
        psm = p
        nodo = h
        escanear(h)
        // Aviso y no información: es lo que hay que ver en el registro si algo falla.
        Log.w(TAG, "El Bluetooth volvió: reabierto (psm $p)")
    }

    private fun abrir(direccion: String, aleatoria: Boolean, psmAjeno: Int): CanalCerca? {
        val h = nodo
        if (h == 0L) return null
        val f = BleNative.nativeConectar(h, direccion, aleatoria, psmAjeno)
        if (f == 0L) {
            Log.w(TAG, "No se pudo abrir L2CAP: ${BleNative.nativeUltimoError()}")
            return null
        }
        return CanalBle(f, "l2cap→ble")
    }

    @Synchronized
    override fun desactivar() {
        if (!activo) return
        activo = false
        val h = nodo
        nodo = 0L
        anunciado = null
        if (h != 0L) BleNative.nativeCerrar(h)
    }

    /** Un canal L2CAP: la trama del enlace se lee a trozos de lo que llegue. */
    private class CanalBle(private val flujo: Long, override val descripcion: String) : CanalCerca {
        @Volatile private var cerrado = false

        override fun leerExacto(n: Int): ByteArray {
            val salida = ByteArray(n)
            var leidos = 0
            while (leidos < n) {
                if (cerrado) throw EOFException("canal cerrado ($descripcion)")
                val trozo = BleNative.nativeLeer(flujo, n - leidos)
                    ?: throw EOFException("el otro extremo cerró ($descripcion): ${BleNative.nativeUltimoError()}")
                trozo.copyInto(salida, leidos)
                leidos += trozo.size
            }
            return salida
        }

        override fun escribir(datos: ByteArray) {
            if (cerrado) throw IOException("canal cerrado ($descripcion)")
            if (!BleNative.nativeEscribir(flujo, datos)) {
                throw IOException("no se pudo escribir ($descripcion): ${BleNative.nativeUltimoError()}")
            }
        }

        override fun cerrar() {
            if (cerrado) return
            cerrado = true
            BleNative.nativeCerrarFlujo(flujo)
        }
    }

    /** Lo que recuerda la vigilancia de una vuelta a la siguiente. */
    internal data class Vigilancia(
        /** El adaptador dejó de contestar y aún no se ha reabierto. */
        val perdido: Boolean = false,
        /** Vueltas seguidas sin escanear con el adaptador bien. */
        val sinEscaneo: Int = 0,
        /** Ya se dijo en el registro que se fue (para no repetirlo cada 5 s). */
        val avisado: Boolean = false,
    )

    internal enum class Accion { NADA, ESPERAR, REABRIR, REESCANEAR, REANUNCIAR }

    internal companion object {
        const val TAG = "MedioBleLinux"
        const val ROTACION_MS = 500L
        const val VIGILANCIA_MS = 5_000L

        /**
         * Vueltas seguidas sin escanear antes de pedirlo otra vez. En Linux la
         * parte nativa ya vuelve a empezar sola en 1-10 s; esto es la red de
         * debajo (y lo único en macOS).
         */
        const val VUELTAS_SIN_ESCANEO = 2

        /**
         * Qué hacer con lo que dice [BleNative.nativeEstado]. [abierto] = hay un
         * adaptador abierto (tras una reapertura fallida no lo hay); [anunciando]
         * = se cree que hay un anuncio puesto.
         */
        fun decidir(v: Vigilancia, estado: Int, abierto: Boolean, anunciando: Boolean): Pair<Vigilancia, Accion> {
            val listo = (estado and BleNative.ESTADO_LISTO) != 0
            if (!abierto) return v.copy(perdido = true, sinEscaneo = 0) to Accion.REABRIR
            if (!listo) return v.copy(perdido = true, sinEscaneo = 0) to Accion.ESPERAR
            if (v.perdido) return Vigilancia() to Accion.REABRIR
            if ((estado and BleNative.ESTADO_ESCANEANDO) == 0) {
                val n = v.sinEscaneo + 1
                return if (n >= VUELTAS_SIN_ESCANEO) {
                    v.copy(sinEscaneo = 0) to Accion.REESCANEAR
                } else {
                    v.copy(sinEscaneo = n) to Accion.NADA
                }
            }
            if (anunciando && (estado and BleNative.ESTADO_ANUNCIANDO) == 0) return v.copy(sinEscaneo = 0) to Accion.REANUNCIAR
            return v.copy(sinEscaneo = 0, avisado = false) to Accion.NADA
        }
    }
}
