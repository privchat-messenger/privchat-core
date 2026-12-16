package es.secureaudit.p2pmsg.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Los plazos de circuito que arti aprende en una red rápida dejan la `.onion`
 * inalcanzable al volver a abrir; ver [PlazosDeCircuito]. Aquí: que se borra
 * justo ese fichero y nada más de la carpeta de estado.
 */
class PlazosDeCircuitoTest {

    /** El fichero tal como lo escribe `tor-circmgr` 0.48, recortado (el de la VM del 11-12). */
    private val aprendido = """{"version":1,"histogram":[[145,15],[155,35],[265,32],[965,1]],"current_timeout":268}"""

    @Test
    fun borraLosPlazosYDejaGuardianesYVanguardias() {
        val dir = Files.createTempDirectory("plazos").toFile()
        try {
            val state = File(dir, "state").apply { mkdirs() }
            File(state, "circuit_timeouts.json").writeText(aprendido)
            File(state, "guards.json").writeText("{}")
            File(state, "vanguards.json").writeText("{}")
            File(dir, "hss").mkdirs()

            assertTrue(PlazosDeCircuito.olvidar(dir))

            assertFalse(File(state, "circuit_timeouts.json").exists())
            assertEquals(setOf("guards.json", "vanguards.json"), state.list()!!.toSet())
            assertTrue(File(dir, "hss").isDirectory)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun sinFicheroNoHaceNada() {
        val dir = Files.createTempDirectory("plazos").toFile()
        try {
            assertFalse(PlazosDeCircuito.olvidar(dir))
            assertFalse(File(dir, "state").exists())
        } finally {
            dir.deleteRecursively()
        }
    }
}
