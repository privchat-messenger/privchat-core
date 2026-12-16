package es.secureaudit.privchat.llamada

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** El vídeo en el cable (docs/diseno-videollamadas.md §15.7): tamaño y cadencia fijos, y resincronización. */
class EncuadreVideoComunTest {

    private fun fotograma(r: Random, n: Int) = r.nextBytes(n)

    @Test
    fun todoMensajeMideLoMismoHayaONoVideo() {
        val e = EncuadreVideo.Emisor()
        assertEquals(EncuadreVideo.TAM, e.siguiente().size, "sin nada que mandar, el mismo tamaño")
        e.meter(ByteArray(30_000) { 1 }, clave = true, giro = 90)
        repeat(20) { assertEquals(EncuadreVideo.TAM, e.siguiente().size) }
    }

    @Test
    fun idaYVueltaConFotogramasPartidos() {
        val r = Random(5)
        val e = EncuadreVideo.Emisor()
        val rx = EncuadreVideo.Receptor()
        val enviados = listOf(fotograma(r, 9_000), fotograma(r, 700), fotograma(r, 1_500), fotograma(r, 2_191), fotograma(r, 5))
        enviados.forEachIndexed { i, f -> e.meter(f, clave = i == 0, giro = 270) }
        val recibidos = ArrayList<EncuadreVideo.Fotograma>()
        repeat(12) { recibidos += rx.meter(e.siguiente()) }
        assertEquals(enviados.size, recibidos.size)
        enviados.zip(recibidos).forEach { (a, b) -> assertContentEquals(a, b.datos); assertEquals(270, b.giro) }
        assertTrue(recibidos[0].clave)
    }

    @Test
    fun trasPerderUnMensajeSeEsperaAlSiguienteClave() {
        val r = Random(9)
        val e = EncuadreVideo.Emisor()
        val rx = EncuadreVideo.Receptor()
        e.meter(fotograma(r, 4_000), clave = true, giro = 0)
        repeat(5) { e.meter(fotograma(r, 1_000), clave = false, giro = 0) }
        val m = List(6) { e.siguiente() }
        // Se pierde el segundo mensaje: el clave queda roto.
        val salida = (listOf(m[0]) + m.drop(2)).flatMap { rx.meter(it) }
        assertTrue(salida.isEmpty(), "sin clave entero no se entrega nada que el decodificador no pueda usar")
        assertTrue(rx.pideClaveLeida(), "y se pide uno")
        assertEquals(1, rx.perdidos)
        // Llega uno clave nuevo: se recupera.
        val clave = fotograma(r, 3_000)
        e.meter(clave, clave = true, giro = 0)
        val trasClave = List(4) { e.siguiente() }.flatMap { rx.meter(it) }
        assertTrue(trasClave.isNotEmpty() && trasClave[0].clave)
        assertContentEquals(clave, trasClave[0].datos)
    }

    @Test
    fun siLaColaSeDesbordaSeTiraYSePideClave() {
        val r = Random(2)
        val e = EncuadreVideo.Emisor()
        e.meter(fotograma(r, 10_000), clave = true, giro = 0)
        repeat(40) { e.meter(fotograma(r, 2_000), clave = false, giro = 0) }
        assertTrue(e.pidaClaveLeida(), "el codificador debe sacar un clave")
        // Lo que no es clave tras el desborde no entra: la cola no pasa del tope.
        var mensajes = 0
        val rx = EncuadreVideo.Receptor()
        val salida = ArrayList<EncuadreVideo.Fotograma>()
        while (mensajes < 60) { salida += rx.meter(e.siguiente()); mensajes++ }
        assertTrue(salida.size <= 21, "no se arrastra más de la cola máxima: ${salida.size}")
    }

    /**
     * Bloque 6 (compartir pantalla): `pendiente` dice cuánto queda por mandar, y un clave mayor que la cola entra entero
     * si la cola estaba vacía (es lo que hace la pantalla: no da otro fotograma hasta que lo anterior ha salido).
     */
    @Test
    fun pendienteBajaConCadaMensajeYUnClaveGrandeConLaColaVaciaNoSeTira() {
        val r = Random(6)
        val em = EncuadreVideo.Emisor()
        assertEquals(0, em.pendiente)
        val grande = fotograma(r, 97_000)
        assertTrue(grande.size > EncuadreVideo.MAX_COLA)
        em.meter(grande, true, 0)
        assertEquals(EncuadreVideo.CABECERA_FOTOGRAMA + grande.size, em.pendiente)
        assertTrue(!em.pidaClaveLeida(), "con la cola vacía no se tira ni se pide clave")
        val rx = EncuadreVideo.Receptor()
        var antes = em.pendiente
        val llegados = ArrayList<EncuadreVideo.Fotograma>()
        var mensajes = 0
        while (em.pendiente > 0) {
            llegados += rx.meter(em.siguiente())
            mensajes++
            assertTrue(em.pendiente < antes, "baja con cada mensaje")
            antes = em.pendiente
        }
        assertEquals((EncuadreVideo.CABECERA_FOTOGRAMA + grande.size + EncuadreVideo.UTILES - 1) / EncuadreVideo.UTILES, mensajes)
        assertEquals(1, llegados.size)
        assertContentEquals(grande, llegados[0].datos)
    }

    @Test
    fun loRaroNoLanza() {
        val rx = EncuadreVideo.Receptor()
        val r = Random(1)
        repeat(3000) { rx.meter(r.nextBytes(if (r.nextBoolean()) EncuadreVideo.TAM else r.nextInt(0, 3000))) }
    }

    /** F-B (docs/diseno-vista-llamada.md §3.2): quien mira sabe que llega un fotograma grande, para decir «Actualizando…». */
    @Test
    fun elReceptorDiceElTamanoDelFotogramaQueLlegaAMedias() {
        val r = Random(11)
        val e = EncuadreVideo.Emisor()
        val rx = EncuadreVideo.Receptor()
        assertEquals(0, rx.enCurso, "sin nada, cero")
        e.meter(fotograma(r, 40_000), clave = true, giro = 0)
        rx.meter(e.siguiente())
        assertEquals(40_000, rx.enCurso, "a medias, su tamaño")
        var entregados = 0
        repeat(30) { entregados += rx.meter(e.siguiente()).size }
        assertEquals(1, entregados)
        assertEquals(0, rx.enCurso, "entero, cero otra vez")
        // Uno que se pierde a medias: ya no hay fotograma en curso.
        e.meter(fotograma(r, 40_000), clave = true, giro = 0)
        rx.meter(e.siguiente())
        e.siguiente()
        rx.meter(e.siguiente())
        assertEquals(0, rx.enCurso, "roto, cero")
    }
}
