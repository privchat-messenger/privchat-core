package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * La elección de vía de la pantalla de «Hablar en persona» (28-09-2026): con
 * las dos vías a la vez el transporte se queda con la Wi-Fi, que es más
 * rápida; «solo Bluetooth» cierra el enlace de Wi-Fi y se reencuentran por
 * Bluetooth; y al volver a automático, la Wi-Fi recupera el enlace.
 */
class ViasCercaJvmTest {

    private val transportes = mutableListOf<TransporteCerca>()

    @After
    fun limpiar() {
        transportes.forEach { runCatching { it.parar() } }
        RedDePrueba.limpiar()
    }

    private fun espera(descripcion: String, ms: Long = 20_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun extremo(peerId: String): TransporteCerca = TransporteCerca(peerId).also { t ->
        t.anadirMedio(MedioTcpPrueba("red-local", tipo = "wifi"))
        t.anadirMedio(MedioTcpPrueba("bluetooth-le", tipo = "ble"))
        t.listen { }
        transportes.add(t)
    }

    @Test
    fun conLasDosViasGanaLaWifiYSePuedeLimitarABluetoothYVolver() {
        val clave = CryptoPrimitives.randomBytes(32)
        val a = extremo("aaaa-peer")
        val b = extremo("bbbb-peer")
        val hasta = System.currentTimeMillis() + 600_000
        a.activarContacto("bbbb-peer", "dir-b", clave, hasta)
        b.activarContacto("aaaa-peer", "dir-a", clave, hasta)
        espera("enlace por Wi-Fi") { a.estado.value.viaDe["dir-b"] == "red-local" && b.estado.value.viaDe["dir-a"] == "red-local" }
        assertEquals(setOf("red-local", "bluetooth-le"), a.estado.value.mediosEnMarcha)

        // «Solo Bluetooth» en los dos: la Wi-Fi se apaga y se reencuentran por Bluetooth.
        a.usarSoloMedios(setOf("bluetooth-le"))
        b.usarSoloMedios(setOf("bluetooth-le"))
        espera("enlace por Bluetooth") { a.estado.value.viaDe["dir-b"] == "bluetooth-le" && b.estado.value.viaDe["dir-a"] == "bluetooth-le" }
        assertEquals(setOf("bluetooth-le"), a.estado.value.mediosEnMarcha)
        assertTrue(a.send("dir-b", ByteArray(300) { 7 }))

        // De vuelta a automático: la Wi-Fi vuelve y se queda con el enlace.
        a.usarSoloMedios(null)
        b.usarSoloMedios(null)
        espera("otra vez por Wi-Fi") { a.estado.value.viaDe["dir-b"] == "red-local" }
    }
}
