package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.transport.VigilanteOnion.Accion
import org.junit.Assert.assertEquals
import org.junit.Test

/** La escalera del vigilante (fallo 80): nada, reiniciar, y de cero. */
class VigilanteOnionTest {

    @Test
    fun `una fallida sola no hace nada y una buena limpia la cuenta`() {
        val v = VigilanteOnion()
        assertEquals(Accion.NADA, v.tras(false))
        assertEquals(Accion.NADA, v.tras(true))
        assertEquals(Accion.NADA, v.tras(false))
        assertEquals(1, v.fallos)
    }

    @Test
    fun `dos seguidas reinician y otras dos tras el reinicio arrancan de cero`() {
        val v = VigilanteOnion()
        assertEquals(Accion.NADA, v.tras(false))
        assertEquals(Accion.REINICIAR, v.tras(false))
        assertEquals(Accion.NADA, v.tras(false))
        assertEquals(Accion.REINICIAR_DE_CERO, v.tras(false))
        // Y vuelta a empezar la escalera, no a quedarse en «de cero».
        assertEquals(Accion.NADA, v.tras(false))
        assertEquals(Accion.REINICIAR, v.tras(false))
    }

    @Test
    fun `una autoprueba buena tras el reinicio olvida el reinicio`() {
        val v = VigilanteOnion()
        v.tras(false)
        assertEquals(Accion.REINICIAR, v.tras(false))
        assertEquals(Accion.NADA, v.tras(true))
        v.tras(false)
        assertEquals("tras una buena, el siguiente par vuelve a ser un reinicio normal", Accion.REINICIAR, v.tras(false))
    }
}
