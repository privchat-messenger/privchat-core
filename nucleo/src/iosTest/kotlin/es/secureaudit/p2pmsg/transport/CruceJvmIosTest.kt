@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.transport

import kotlinx.cinterop.toKString
import platform.posix.getenv
import platform.posix.usleep
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue

/**
 * La mitad iOS de la prueba cruzada (ver `CruceIosJvmTest` en jvmTest): el
 * simulador anuncia, la JVM del mismo Mac abre el enlace, el iPhone manda un
 * sobre y recibe la respuesta. Solo corre con `PRIVCHAT_CRUCE=1` (al
 * simulador se le pasa como `SIMCTL_CHILD_PRIVCHAT_CRUCE`).
 */
class CruceJvmIosTest {

    @Test
    fun laJvmYElSimuladorDeIosSeEncuentranYSeHablan() {
        if (getenv("PRIVCHAT_CRUCE")?.toKString() != "1") return
        val clave = ByteArray(32) { (it * 11 + 5).toByte() }
        val sobreIos = ByteArray(1200) { (it * 3).toByte() }
        val sobreJvm = ByteArray(1200) { (it * 5 + 1).toByte() }
        val t = TransporteCerca("bbbb-cruce")
        t.anadirMedio(MedioRedLocalIos(periodoBalizaMs = 500, incluirBucleLocal = true))
        val recibidos = mutableListOf<ByteArray>()
        t.listen { recibidos.add(it) }
        t.activarContacto("aaaa-cruce", "dir-jvm", clave, 4_102_444_800_000L)
        try {
            var ms = 0
            while (ms < 180_000 && !t.enlaceVivo("dir-jvm")) { usleep(200_000u); ms += 200 }
            assertTrue(t.enlaceVivo("dir-jvm"), "la JVM abre el enlace hacia el iPhone")
            assertTrue(t.send("dir-jvm", sobreIos), "sale el sobre del iPhone")
            ms = 0
            while (ms < 60_000 && recibidos.isEmpty()) { usleep(200_000u); ms += 200 }
            assertTrue(recibidos.isNotEmpty(), "llega la respuesta de la JVM")
            assertContentEquals(sobreJvm, recibidos.first())
        } finally {
            t.parar()
        }
    }
}
