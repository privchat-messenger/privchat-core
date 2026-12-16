package es.secureaudit.p2pmsg.transport

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * FALLO 80 — arti deshabilita guardianes para siempre en `guards.json` y se
 * queda sin ninguno; ver [Guardianes]. Aqui se comprueba el saneado sobre un
 * fichero con la forma exacta que escribe `tor-guardmgr` 0.45.
 */
class GuardianesTest {

    /** Un guards.json real recortado: dos guardianes sanos y uno deshabilitado. */
    private val conUnoDeshabilitado = """
        {
          "default": {
            "guards": [
              {
                "id": {"ed25519": "l8gDHGCRHGcOGH2vnhE41lJjxCzGZ9rjIUo9INYaTq8", "rsa": "9790faed9edf644877383237b298faae842afc1b"},
                "orports": ["192.3.45.50:9001"],
                "added_at": "2026-09-20T08:14:20Z",
                "added_by": {"crate": "tor-guardmgr", "version": "0.45.0"},
                "disabled": null,
                "confirmed_at": "2026-09-24T21:13:00Z",
                "unlisted_since": null
              },
              {
                "id": {"ed25519": "p57z4Ihw/yPLmzJ4fQZ8nbEf7bZii02MMXqkZRGdTb4", "rsa": "5f0c90a598ca12f5c189cfb5994eb87195ed888e"},
                "orports": ["45.84.107.84:587"],
                "added_at": "2026-09-25T22:38:00Z",
                "added_by": {"crate": "tor-guardmgr", "version": "0.45.0"},
                "disabled": {
                  "type": "TooManyIndeterminateFailures",
                  "history": {"n_successes": 3, "n_indeterminate": 17, "n_failures": 0},
                  "failure_ratio": 0.85,
                  "threshold_ratio": 0.7
                },
                "confirmed_at": "2026-09-25T22:38:00Z",
                "unlisted_since": null
              },
              {
                "id": {"ed25519": "wL84fEraAxijlLRGT3oV7pF1Rb+zuPGCNAKv1JYJv/Q", "rsa": "0a9d2a8c3e1f0b5d7c6e4f3a2b1c0d9e8f7a6b5c"},
                "orports": ["64.65.1.144:443"],
                "added_at": "2026-09-18T00:38:40Z",
                "added_by": {"crate": "tor-guardmgr", "version": "0.45.0"},
                "confirmed_at": null,
                "unlisted_since": null
              }
            ],
            "confirmed": [
              {"ed25519": "p57z4Ihw/yPLmzJ4fQZ8nbEf7bZii02MMXqkZRGdTb4", "rsa": "5f0c90a598ca12f5c189cfb5994eb87195ed888e"}
            ]
          },
          "restricted": {"guards": [], "confirmed": []},
          "bridges": {"guards": [], "confirmed": []}
        }
    """.trimIndent()

    @Test
    fun `quita la marca disabled y deja todo lo demas`() {
        val resultado = Guardianes.rehabilitar(conUnoDeshabilitado)
        assertTrue("tenia que rehabilitar uno", resultado != null)
        assertEquals(1, resultado!!.rehabilitados)

        val raiz = JSONObject(resultado.texto)
        val guardianes = raiz.getJSONObject("default").getJSONArray("guards")
        assertEquals(3, guardianes.length())
        for (i in 0 until guardianes.length()) {
            val g = guardianes.getJSONObject(i)
            assertTrue("guardian $i sigue deshabilitado", !g.has("disabled") || g.isNull("disabled"))
        }
        // Lo que no era la marca sigue ahi: identidades, puertos, fechas, la
        // lista de confirmados y las otras dos muestras.
        assertEquals("45.84.107.84:587", guardianes.getJSONObject(1).getJSONArray("orports").getString(0))
        assertEquals("2026-09-25T22:38:00Z", guardianes.getJSONObject(1).getString("confirmed_at"))
        assertEquals(1, raiz.getJSONObject("default").getJSONArray("confirmed").length())
        assertEquals(0, raiz.getJSONObject("bridges").getJSONArray("guards").length())
        assertTrue(raiz.has("restricted"))
    }

    @Test
    fun `sin deshabilitados no toca nada`() {
        val sano = JSONObject(Guardianes.rehabilitar(conUnoDeshabilitado)!!.texto).toString()
        assertNull("no habia nada que cambiar", Guardianes.rehabilitar(sano))
    }

    @Test
    fun `un fichero que no se entiende se deja en paz`() {
        assertNull(Guardianes.rehabilitar("esto no es json"))
        assertNull(Guardianes.rehabilitar("{\"default\": 7}"))
        assertNull(Guardianes.rehabilitar("{}"))
    }

    @Test
    fun `sanea el fichero en disco de forma atomica`() {
        val dir = Files.createTempDirectory("guardianes").toFile()
        try {
            val fichero = File(dir, "guards.json")
            fichero.writeText(conUnoDeshabilitado)
            assertEquals(1, Guardianes.sanearFichero(fichero))
            assertFalse("no debe quedar temporal", File(dir, "guards.json.tmp").exists())
            val raiz = JSONObject(fichero.readText())
            assertTrue(raiz.getJSONObject("default").getJSONArray("guards").getJSONObject(1).isNull("disabled"))
            // Segunda pasada: ya no hay nada que hacer y el fichero no cambia.
            val antes = fichero.readText()
            assertEquals(0, Guardianes.sanearFichero(fichero))
            assertEquals(antes, fichero.readText())
            // Y si no existe, cero sin quejarse.
            assertEquals(0, Guardianes.sanearFichero(File(dir, "no-existe.json")))
        } finally {
            dir.deleteRecursively()
        }
    }
}
