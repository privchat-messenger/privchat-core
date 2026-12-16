package es.secureaudit.p2pmsg.transport

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** La primera autoprueba se repite mientras no vuelva; ver [PrimeraAutoprueba]. */
class PrimeraAutopruebaTest {

    @Test
    fun siVuelveALaPrimeraNoEsperaNiRepite() = runBlocking {
        var pruebas = 0
        val esperas = mutableListOf<Long>()
        val ok = PrimeraAutoprueba.hastaQueVuelva(esperar = { esperas += it }) { pruebas++; true }
        assertTrue(ok)
        assertEquals(1, pruebas)
        assertTrue(esperas.isEmpty())
    }

    @Test
    fun repiteHastaQueVuelve() = runBlocking {
        var pruebas = 0
        val esperas = mutableListOf<Long>()
        val ok = PrimeraAutoprueba.hastaQueVuelva(esperar = { esperas += it }) { ++pruebas == 3 }
        assertTrue(ok)
        assertEquals(3, pruebas)
        assertEquals(listOf(60_000L, 60_000L), esperas)
    }

    @Test
    fun seRindeTrasLosIntentosYNoEsperaTrasElUltimo() = runBlocking {
        var pruebas = 0
        val esperas = mutableListOf<Long>()
        val ok = PrimeraAutoprueba.hastaQueVuelva(esperar = { esperas += it }) { pruebas++; false }
        assertFalse(ok)
        assertEquals(PrimeraAutoprueba.INTENTOS, pruebas)
        assertEquals(PrimeraAutoprueba.INTENTOS - 1, esperas.size)
    }

    @Test
    fun seDejaSiTorYaNoEsElMismo() = runBlocking {
        var pruebas = 0
        var vivo = true
        val ok = PrimeraAutoprueba.hastaQueVuelva(sigue = { vivo }, esperar = { vivo = false }) { pruebas++; false }
        assertFalse(ok)
        assertEquals(1, pruebas)
    }

    @Test
    fun unaExcepcionCuentaComoFallida() = runBlocking {
        var pruebas = 0
        val ok = PrimeraAutoprueba.hastaQueVuelva(esperar = {}) {
            if (++pruebas == 1) throw IllegalStateException("sin red") else true
        }
        assertTrue(ok)
        assertEquals(2, pruebas)
    }
}
