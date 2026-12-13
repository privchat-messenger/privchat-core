@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.transport

import es.secureaudit.arti.PaCallbacks
import es.secureaudit.arti.pa_add_channel_service
import es.secureaudit.arti.pa_bridges_in_use
import es.secureaudit.arti.pa_channel_fetch
import es.secureaudit.arti.pa_channel_renew
import es.secureaudit.arti.pa_llamada_cerrar
import es.secureaudit.arti.pa_llamada_conectar
import es.secureaudit.arti.pa_llamada_confirmar
import es.secureaudit.arti.pa_llamada_enviar
import es.secureaudit.arti.pa_llamada_onion
import es.secureaudit.arti.pa_llamada_publicar
import es.secureaudit.arti.pa_llamada_publicar_sala
import es.secureaudit.arti.pa_llamada_recibir
import es.secureaudit.arti.pa_onion_address
import es.secureaudit.arti.pa_remove_channel_service
import es.secureaudit.arti.pa_resultado
import es.secureaudit.arti.pa_resultado_tamano
import es.secureaudit.arti.pa_send
import es.secureaudit.arti.pa_start
import es.secureaudit.arti.pa_stop
import es.secureaudit.arti.pa_tor_http_get
import es.secureaudit.arti.pa_tor_http_post
import es.secureaudit.p2pmsg.crypto.enC
import es.secureaudit.p2pmsg.crypto.salida
import kotlinx.cinterop.COpaquePointer
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.StableRef
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.asStableRef
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.readValue
import kotlinx.cinterop.staticCFunction
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.reinterpret

/*
 * La frontera con arti en iOS: la hermana `extern "C"` de la JNI
 * (arti-jni/src/capi.rs), enlazada estaticamente. Los cuatro avisos de
 * `ArtiCallback` llegan por punteros a funcion de C sin estado
 * (`staticCFunction`) con un `StableRef` al callback de Kotlin como contexto;
 * el StableRef vive mientras viva el nodo y se suelta en `nativeStop`.
 */
actual object ArtiNative : FronteraArti {
    /** Sin uso en iOS: la biblioteca va dentro del binario. Existe por la API comun. */
    actual var ruta: String? = null

    private val contextos = HashMap<Long, StableRef<ArtiCallback>>()

    override fun load(): Boolean = true

    override fun nativeStart(
        stateDir: String,
        cacheDir: String,
        hsSeed: ByteArray,
        logFilter: String,
        bridges: String,
        ptBinary: String,
        callback: ArtiCallback,
    ): Long {
        require(hsSeed.size == 32)
        val ref = StableRef.create(callback)
        val handle = memScoped {
            val cbs = alloc<PaCallbacks>()
            cbs.ctx = ref.asCPointer()
            cbs.on_status = staticCFunction(::alEstado)
            cbs.on_message = staticCFunction(::alMensaje)
            cbs.on_channel_request = staticCFunction(::aPeticionDeCanal)
            cbs.on_invitation_request = staticCFunction(::aPeticionDeInvitacion)
            stateDir.encodeToByteArray().enC { sd, nsd ->
                cacheDir.encodeToByteArray().enC { cd, ncd ->
                    hsSeed.enC { seed, _ ->
                        logFilter.encodeToByteArray().enC { lf, nlf ->
                            bridges.encodeToByteArray().enC { br, nbr ->
                                ptBinary.encodeToByteArray().enC { pt, npt ->
                                    pa_start(sd, nsd, cd, ncd, seed, lf, nlf, br, nbr, pt, npt, cbs.readValue())
                                }
                            }
                        }
                    }
                }
            }
        }.toLong()
        if (handle == 0L) {
            ref.dispose()
        } else {
            contextos[handle] = ref
        }
        return handle
    }

    override fun nativeBridgesInUse(handle: Long): Int = pa_bridges_in_use(handle.toULong())

    override fun nativeOnionAddress(handle: Long): String? =
        runCatching { salida(128) { o, c -> pa_onion_address(handle.toULong(), o, c) }.decodeToString() }.getOrNull()

    /**
     * GET por Tor: en el iPhone solo lo usan las teselas del mapa en línea
     * (docs/diseno-lugar-en-mapa.md §7.2); la versión nueva no, porque la App
     * Store actualiza sola. Mismo resultado numerado que el POST.
     */
    override fun nativeTorHttpGet(
        handle: Long,
        host: String,
        port: Int,
        useTls: Boolean,
        path: String,
        accept: String,
        userAgent: String,
        tope: Int,
        plazoMs: Int,
    ): ByteArray? {
        val id = host.encodeToByteArray().enC { h, nh ->
            path.encodeToByteArray().enC { p, np ->
                accept.encodeToByteArray().enC { a, na ->
                    userAgent.encodeToByteArray().enC { u, nu ->
                        pa_tor_http_get(
                            handle.toULong(), h, nh, port.toUShort(), if (useTls) 1 else 0,
                            p, np, a, na, u, nu, tope.coerceAtLeast(0).toUInt(), plazoMs.coerceAtLeast(0).toUInt(),
                        )
                    }
                }
            }
        }
        return resultado(id)
    }

    override fun nativeTorHttpPost(handle: Long, host: String, port: Int, useTls: Boolean, path: String, contentType: String, body: String): String? {
        val id = host.encodeToByteArray().enC { h, nh ->
            path.encodeToByteArray().enC { p, np ->
                contentType.encodeToByteArray().enC { ct, nct ->
                    body.encodeToByteArray().enC { b, nb ->
                        pa_tor_http_post(handle.toULong(), h, nh, port.toUShort(), if (useTls) 1 else 0, p, np, ct, nct, b, nb)
                    }
                }
            }
        }
        return resultado(id)?.decodeToString()
    }

    override fun nativeSend(handle: Long, address: String, data: ByteArray): Boolean =
        address.encodeToByteArray().enC { a, na -> data.enC { d, nd -> pa_send(handle.toULong(), a, na, d, nd) } } == 1

    override fun nativeAddChannelService(handle: Long, seed: ByteArray): String? =
        runCatching { seed.enC { s, ns -> salida(128) { o, c -> pa_add_channel_service(handle.toULong(), s, ns, o, c) } }.decodeToString() }.getOrNull()

    override fun nativeRemoveChannelService(handle: Long, onion: String): Boolean =
        onion.encodeToByteArray().enC { o, no -> pa_remove_channel_service(handle.toULong(), o, no) } == 1

    override fun nativeChannelFetch(handle: Long, onion: String, request: ByteArray): ByteArray? {
        val id = onion.encodeToByteArray().enC { o, no -> request.enC { r, nr -> pa_channel_fetch(handle.toULong(), o, no, r, nr) } }
        return resultado(id)
    }

    override fun nativeChannelRenew(handle: Long, onion: String): Boolean =
        onion.encodeToByteArray().enC { o, no -> pa_channel_renew(handle.toULong(), o, no) } == 1

    // ---- Llamadas (docs/diseno-videollamadas.md §15.4), por `capi.rs` ----

    override fun nativeLlamadaPublicar(handle: Long, semilla: ByteArray): Long =
        semilla.enC { s, ns -> pa_llamada_publicar(handle.toULong(), s, ns) }.coerceAtLeast(0)

    override fun nativeLlamadaPublicarSala(handle: Long, semilla: ByteArray, maxCaminos: Int): Long =
        semilla.enC { s, ns -> pa_llamada_publicar_sala(handle.toULong(), s, ns, maxCaminos) }.coerceAtLeast(0)

    override fun nativeLlamadaOnion(llamada: Long): String? =
        runCatching { salida(128) { o, c -> pa_llamada_onion(llamada, o, c) }.decodeToString() }.getOrNull()

    override fun nativeLlamadaConectar(handle: Long, onion: String, caminos: Int): Long =
        onion.encodeToByteArray().enC { o, no -> pa_llamada_conectar(handle.toULong(), o, no, caminos) }.coerceAtLeast(0)

    override fun nativeLlamadaEnviar(llamada: Long, camino: Int, datos: ByteArray): Boolean =
        datos.enC { d, nd -> pa_llamada_enviar(llamada, camino, d, nd) } == 1

    override fun nativeLlamadaConfirmar(llamada: Long, camino: Int) = pa_llamada_confirmar(llamada, camino)

    override fun nativeLlamadaRecibir(handle: Long, llamada: Long, plazoMs: Int): ByteArray? =
        resultado(pa_llamada_recibir(handle.toULong(), llamada, plazoMs))

    override fun nativeLlamadaCerrar(llamada: Long) = pa_llamada_cerrar(llamada)

    override fun nativeStop(handle: Long) {
        if (handle == 0L) return
        pa_stop(handle.toULong())
        // El nodo puede seguir vivo un momento si habia una llamada dentro
        // (un sondeo de canal), y esa llamada puede avisar todavia: el
        // StableRef se suelta, y un aviso tardio encuentra un contexto nulo.
        contextos.remove(handle)?.dispose()
    }

    /** Recoge un resultado numerado de `capi.rs`, o null si el id es un fallo. */
    private fun resultado(id: Long): ByteArray? {
        if (id <= 0) return null
        val n = pa_resultado_tamano(id.toULong())
        if (n < 0) return null
        return salida(n) { o, c -> pa_resultado(id.toULong(), o, c) }
    }
}

private fun COpaquePointer?.callback(): ArtiCallback? = this?.asStableRef<ArtiCallback>()?.get()

private fun bytes(p: CPointer<UByteVar>?, n: ULong): ByteArray =
    if (p == null || n == 0uL) ByteArray(0) else p.readBytes(n.toInt())

private fun alEstado(ctx: COpaquePointer?, texto: CPointer<UByteVar>?, n: ULong) {
    runCatching { ctx.callback()?.onStatus(bytes(texto, n).decodeToString()) }
}

private fun alMensaje(ctx: COpaquePointer?, datos: CPointer<UByteVar>?, n: ULong) {
    runCatching { ctx.callback()?.onMessage(bytes(datos, n)) }
}

/** Escribe [respuesta] en el buffer de C; negativo = «no contestes». */
private fun contestar(respuesta: ByteArray?, salida: CPointer<UByteVar>?, cap: ULong): Int {
    if (respuesta == null || salida == null || respuesta.size.toULong() > cap) return -1
    if (respuesta.isNotEmpty()) {
        respuesta.usePinned { p ->
            platform.posix.memcpy(salida, p.addressOf(0), respuesta.size.convert())
        }
    }
    return respuesta.size
}

private fun aPeticionDeCanal(ctx: COpaquePointer?, onion: CPointer<UByteVar>?, nonion: ULong, peticion: CPointer<UByteVar>?, n: ULong, salida: CPointer<UByteVar>?, cap: ULong): Int =
    runCatching { contestar(ctx.callback()?.onChannelRequest(bytes(onion, nonion).decodeToString(), bytes(peticion, n)), salida, cap) }.getOrDefault(-1)

private fun aPeticionDeInvitacion(ctx: COpaquePointer?, peticion: CPointer<UByteVar>?, n: ULong, salida: CPointer<UByteVar>?, cap: ULong): Int =
    runCatching { contestar(ctx.callback()?.onInvitationRequest(bytes(peticion, n)), salida, cap) }.getOrDefault(-1)
