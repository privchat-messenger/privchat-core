package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList

/**
 * El medio de red local de verdad (docs/diseno-sin-internet.md §6.3): dos
 * transportes en el mismo proceso, baliza multicast por la interfaz de bucle
 * y TCP real. Si la máquina no deja multicast por el bucle local, la prueba
 * lo dice y no falla por eso.
 */
class RedLocalJvmTest {

    private val transportes = mutableListOf<TransporteCerca>()

    @After
    fun limpiar() {
        transportes.forEach { runCatching { it.parar() } }
    }

    @Test
    fun dosTransportesSeEncuentranPorLaBalizaYSeHablanPorTcp() {
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
        val clave = CryptoPrimitives.randomBytes(32)
        // Los dos usan el MISMO puerto de baliza: el segundo hereda el del primero.
        val a = TransporteCerca("aaaa-peer").also { transportes.add(it) }
        val b = TransporteCerca("bbbb-peer").also { transportes.add(it) }
        val puerto = 47_300
        a.anadirMedio(MedioRedLocal(nombre = "red-a", puertoBaliza = puerto, periodoBalizaMs = 300, incluirBucleLocal = true))
        b.anadirMedio(MedioRedLocal(nombre = "red-b", puertoBaliza = puerto, periodoBalizaMs = 300, incluirBucleLocal = true))
        val recibidosEnB = CopyOnWriteArrayList<ByteArray>()
        val recibidosEnA = CopyOnWriteArrayList<ByteArray>()
        a.listen { recibidosEnA.add(it) }
        b.listen { recibidosEnB.add(it) }
        val hasta = System.currentTimeMillis() + 60_000
        a.activarContacto("bbbb-peer", "dir-b", clave, hasta)
        b.activarContacto("aaaa-peer", "dir-a", clave, hasta)

        val limite = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < limite && !(a.enlaceVivo("dir-b") && b.enlaceVivo("dir-a"))) Thread.sleep(100)
        if (!a.enlaceVivo("dir-b")) {
            println("AVISO: esta máquina no entrega multicast por el bucle local; la prueba de red local no puede seguir aquí")
            return
        }
        val sobre = CryptoPrimitives.randomBytes(1201)
        assertTrue(a.send("dir-b", sobre))
        val limite2 = System.currentTimeMillis() + 5_000
        while (System.currentTimeMillis() < limite2 && recibidosEnB.isEmpty()) Thread.sleep(50)
        assertEquals(1, recibidosEnB.size)
        assertArrayEquals(sobre, recibidosEnB[0])
        val grande = CryptoPrimitives.randomBytes(1_048_753)
        assertTrue(b.send("dir-a", grande))
        val limite3 = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < limite3 && recibidosEnA.isEmpty()) Thread.sleep(50)
        assertArrayEquals(grande, recibidosEnA[0])
        // Al apagar uno, el otro ve caer el enlace.
        a.parar()
        val limite4 = System.currentTimeMillis() + 5_000
        while (System.currentTimeMillis() < limite4 && b.enlaceVivo("dir-a")) Thread.sleep(50)
        assertTrue(!b.enlaceVivo("dir-a"))
    }
}
