package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import platform.posix.usleep
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * «En persona» por la red local en el iPhone (docs/diseno-sin-internet.md
 * §6.3, fase 2), en el simulador: dos transportes con [MedioRedLocalIos] por
 * el bucle local se encuentran por la baliza multicast, abren TCP, hacen el
 * apretón de [EnlaceCerca] con la misma clave y se pasan un sobre. El
 * simulador no exige el derecho de multicast de Apple; un iPhone de verdad,
 * sí.
 */
class MedioRedLocalIosTest {

    private val transportes = mutableListOf<TransporteCerca>()

    @AfterTest
    fun limpiar() {
        transportes.forEach { runCatching { it.parar() } }
    }

    private fun espera(ms: Long = 20_000, condicion: () -> Boolean): Boolean {
        var t = 0L
        while (t < ms) {
            if (condicion()) return true
            usleep(100_000u)
            t += 100
        }
        return condicion()
    }

    @Test
    fun dos_transportes_se_encuentran_por_la_baliza_y_se_pasan_un_sobre() {
        val clave = CryptoPrimitives.randomBytes(32)
        val a = TransporteCerca("aaaa-peer").also { transportes.add(it) }
        val b = TransporteCerca("bbbb-peer").also { transportes.add(it) }
        a.anadirMedio(MedioRedLocalIos(periodoBalizaMs = 300, incluirBucleLocal = true))
        b.anadirMedio(MedioRedLocalIos(periodoBalizaMs = 300, incluirBucleLocal = true))
        val recibidos = mutableListOf<ByteArray>()
        b.listen { recibidos.add(it) }
        a.listen { }
        val hasta = 4_102_444_800_000L // 2100: no caduca en la prueba
        a.activarContacto("bbbb-peer", "dir-b", clave, hasta)
        b.activarContacto("aaaa-peer", "dir-a", clave, hasta)
        assertTrue(espera { a.enlaceVivo("dir-b") && b.enlaceVivo("dir-a") }, "los dos se enlazan por la red local")
        val sobre = CryptoPrimitives.randomBytes(1200)
        assertTrue(a.send("dir-b", sobre), "el sobre sale por el enlace")
        assertTrue(espera { recibidos.isNotEmpty() }, "el sobre llega")
        assertContentEquals(sobre, recibidos.first())
        assertEquals(setOf("dir-b"), a.enlacesVivos())
    }

    @Test
    fun con_otra_clave_no_hay_enlace() {
        val a = TransporteCerca("aaaa-peer").also { transportes.add(it) }
        val b = TransporteCerca("bbbb-peer").also { transportes.add(it) }
        a.anadirMedio(MedioRedLocalIos(periodoBalizaMs = 300, incluirBucleLocal = true))
        b.anadirMedio(MedioRedLocalIos(periodoBalizaMs = 300, incluirBucleLocal = true))
        val hasta = 4_102_444_800_000L
        a.activarContacto("bbbb-peer", "dir-b", CryptoPrimitives.randomBytes(32), hasta)
        b.activarContacto("aaaa-peer", "dir-a", CryptoPrimitives.randomBytes(32), hasta)
        usleep(3_000_000u)
        assertTrue(a.enlacesVivos().isEmpty() && b.enlacesVivos().isEmpty(), "sin el secreto del par no se enlaza nadie")
    }
}
