package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Apagar «En persona» mientras un enlace se está negociando (29-10-2026).
 *
 * `parar()` cerraba los enlaces que ya existían, pero uno que estaba a mitad
 * del apretón terminaba de abrirse después y se quedaba vivo: la persona lo
 * había apagado y el teléfono seguía hablando por ahí. Lo destapó
 * `BuzonJvmTest` (el teléfono «fuera de casa» recogía lo que le dejaban).
 * Se repite muchas veces apagando a los pocos milisegundos de encender, que
 * es donde cae la negociación; con el fallo, alguna vuelta acaba con un
 * enlace vivo en el lado apagado.
 */
class ApagarCercaJvmTest {

    private val transportes = mutableListOf<TransporteCerca>()

    @After
    fun limpiar() {
        transportes.forEach { runCatching { it.parar() } }
        RedDePrueba.limpiar()
    }

    private fun extremo(peerId: String): TransporteCerca = TransporteCerca(peerId).also { t ->
        t.anadirMedio(MedioTcpPrueba("red-local", tipo = "wifi"))
        t.listen { }
        transportes.add(t)
    }

    /** Mediana de lo que tarda en abrirse un enlace desde que se encienden los dos. */
    private fun calibrar(): Long {
        val tiempos = (1..5).map {
            val clave = CryptoPrimitives.randomBytes(32)
            val a = extremo("aaaa-peer")
            val b = extremo("bbbb-peer")
            val hasta = System.currentTimeMillis() + 600_000
            val t0 = System.nanoTime()
            a.activarContacto("bbbb-peer", "dir-b", clave, hasta)
            b.activarContacto("aaaa-peer", "dir-a", clave, hasta)
            while (a.enlacesVivos().isEmpty() && System.nanoTime() - t0 < 20_000_000_000L) Thread.sleep(1)
            val ms = (System.nanoTime() - t0) / 1_000_000
            a.parar(); b.parar(); transportes.clear(); RedDePrueba.limpiar()
            ms
        }.sorted()
        System.err.println("RESULTADO calibración: enlace abierto en $tiempos ms")
        return tiempos[2]
    }

    /** Espera de la vuelta [vuelta]: de 60 ms antes a 20 ms después de que el enlace suele abrirse, de 4 en 4 ms. */
    private fun esperaDe(vuelta: Int, mediana: Long): Long = (mediana - 60 + (vuelta % 20) * 4).coerceAtLeast(0)

    @Test
    fun apagarMientrasSeNegociaNoDejaNingunEnlaceVivo() {
        val mediana = calibrar()
        val sobrevivientes = mutableListOf<Int>()
        repeat(VUELTAS) { vuelta ->
            val clave = CryptoPrimitives.randomBytes(32)
            val a = extremo("aaaa-peer")
            val b = extremo("bbbb-peer")
            val hasta = System.currentTimeMillis() + 600_000
            a.activarContacto("bbbb-peer", "dir-b", clave, hasta)
            b.activarContacto("aaaa-peer", "dir-a", clave, hasta)
            // Repartido alrededor del instante en que el enlace suele abrirse: ahí cae el apretón.
            Thread.sleep(esperaDe(vuelta, mediana))
            a.parar()
            // Lo que estuviera en vuelo tiene tiempo de terminar.
            Thread.sleep(800)
            if (a.enlacesVivos().isNotEmpty()) sobrevivientes.add(vuelta)
            a.parar(); b.parar()
            transportes.clear()
            RedDePrueba.limpiar()
        }
        System.err.println("RESULTADO apagar en persona: $VUELTAS vueltas, enlaces vivos tras parar en ${sobrevivientes.size} ($sobrevivientes)")
        assertTrue("tras parar() quedó un enlace vivo en las vueltas $sobrevivientes", sobrevivientes.isEmpty())
    }

    @Test
    fun desactivarUnContactoMientrasSeNegociaNoDejaSuEnlaceVivo() {
        val mediana = calibrar()
        val sobrevivientes = mutableListOf<Int>()
        repeat(VUELTAS) { vuelta ->
            val clave = CryptoPrimitives.randomBytes(32)
            val a = extremo("aaaa-peer")
            val b = extremo("bbbb-peer")
            val hasta = System.currentTimeMillis() + 600_000
            a.activarContacto("bbbb-peer", "dir-b", clave, hasta)
            b.activarContacto("aaaa-peer", "dir-a", clave, hasta)
            Thread.sleep(esperaDe(vuelta, mediana))
            a.desactivarContacto("dir-b")
            Thread.sleep(800)
            if ("dir-b" in a.enlacesVivos()) sobrevivientes.add(vuelta)
            a.parar(); b.parar()
            transportes.clear()
            RedDePrueba.limpiar()
        }
        System.err.println("RESULTADO desactivar contacto: $VUELTAS vueltas, enlace vivo en ${sobrevivientes.size} ($sobrevivientes)")
        assertTrue("tras desactivarContacto() quedó su enlace vivo en las vueltas $sobrevivientes", sobrevivientes.isEmpty())
    }

    private companion object {
        const val VUELTAS = 60
    }
}
