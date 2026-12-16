package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.transport.BleNative.ESTADO_ANUNCIANDO
import es.secureaudit.p2pmsg.transport.BleNative.ESTADO_ESCANEANDO
import es.secureaudit.p2pmsg.transport.BleNative.ESTADO_LISTO
import es.secureaudit.p2pmsg.transport.MedioBleLinux.Accion
import es.secureaudit.p2pmsg.transport.MedioBleLinux.Companion.decidir
import es.secureaudit.p2pmsg.transport.MedioBleLinux.Vigilancia
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * La vigilancia del Bluetooth del PC (prueba con un teléfono en la Kali,
 * 14-11-2026: el chip se reinició solo, BlueZ dejó de escanear y «En persona»
 * se quedó sordo hasta cerrarlo). Se recorren los casos de verdad vuelta a
 * vuelta, con lo que diría `nativeEstado`.
 */
class VigilanciaBleTest {
    private val todo = ESTADO_LISTO or ESTADO_ESCANEANDO or ESTADO_ANUNCIANDO

    /** Pasa [estados] por la vigilancia y devuelve lo que hizo en cada vuelta. */
    private fun recorrer(vararg estados: Int, anunciando: Boolean = true, abierto: Boolean = true): List<Accion> {
        var v = Vigilancia()
        return estados.map { e ->
            val (siguiente, accion) = decidir(v, e, abierto, anunciando)
            v = siguiente
            accion
        }
    }

    @Test
    fun todo_bien_no_se_toca_nada() {
        assertEquals(List(5) { Accion.NADA }, recorrer(todo, todo, todo, todo, todo))
    }

    @Test
    fun el_chip_se_reinicia_y_deja_de_escanear() {
        // Lo de la Kali: el adaptador sigue encendido, pero sin escaneo. Una
        // vuelta se espera (Linux lo rehace solo); a la segunda se pide.
        val sinEscaneo = ESTADO_LISTO or ESTADO_ANUNCIANDO
        assertEquals(
            listOf(Accion.NADA, Accion.REESCANEAR, Accion.NADA, Accion.NADA),
            recorrer(sinEscaneo, sinEscaneo, todo, todo),
        )
    }

    @Test
    fun un_escaneo_que_vuelve_solo_no_se_pide_otra_vez() {
        val sinEscaneo = ESTADO_LISTO or ESTADO_ANUNCIANDO
        assertEquals(
            listOf(Accion.NADA, Accion.NADA, Accion.NADA, Accion.NADA),
            recorrer(sinEscaneo, todo, sinEscaneo, todo),
        )
    }

    @Test
    fun se_desenchufa_y_se_vuelve_a_enchufar() {
        // Mientras no está, se espera; al volver, se reabre entero una vez.
        assertEquals(
            listOf(Accion.ESPERAR, Accion.ESPERAR, Accion.REABRIR, Accion.NADA),
            recorrer(0, 0, ESTADO_LISTO, todo),
        )
    }

    @Test
    fun una_reapertura_que_falla_se_reintenta() {
        assertEquals(listOf(Accion.REABRIR, Accion.REABRIR), recorrer(0, 0, abierto = false))
    }

    @Test
    fun el_anuncio_que_se_cae_se_rehace() {
        val sinAnuncio = ESTADO_LISTO or ESTADO_ESCANEANDO
        assertEquals(listOf(Accion.REANUNCIAR, Accion.NADA), recorrer(sinAnuncio, todo))
    }

    @Test
    fun sin_contactos_no_hay_anuncio_que_echar_de_menos() {
        val sinAnuncio = ESTADO_LISTO or ESTADO_ESCANEANDO
        assertEquals(listOf(Accion.NADA, Accion.NADA), recorrer(sinAnuncio, sinAnuncio, anunciando = false))
    }
}
