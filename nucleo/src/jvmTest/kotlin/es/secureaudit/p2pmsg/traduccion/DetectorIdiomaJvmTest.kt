package es.secureaudit.p2pmsg.traduccion

import java.io.File
import org.junit.Assume.assumeTrue
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * El detector contra los 142 mensajes cortos de la F0
 * (docs/mediciones/traduccion-2026-12-05/lingua-f0/mensajes.tsv), los mismos
 * con los que se midió lingua-rs (125 de 142).
 */
class DetectorIdiomaJvmTest {

    @Test fun corpus_de_la_f0() {
        val f = listOf("docs", "../docs").map { File(it, "mediciones/traduccion-2026-12-05/lingua-f0/mensajes.tsv") }.firstOrNull { it.isFile }
        assumeTrue("falta el corpus de la F0", f != null)
        var bien = 0; var mal = 0; var nose = 0; var total = 0
        val porLargo = sortedMapOf<Int, IntArray>()
        for (l in f!!.readLines(Charsets.UTF_8)) {
            val (id, texto) = l.split('\t', limit = 2).takeIf { it.size == 2 } ?: continue
            total++
            val d = DetectorIdioma.detectar(texto)
            val n = minOf(5, texto.trim().split(Regex("[ ]+")).size)
            val c = porLargo.getOrPut(n) { IntArray(2) }; c[1]++
            when (d) {
                id -> { bien++; c[0]++ }
                null -> { nose++; println("NO SÉ\t$id\t$texto") }
                else -> { mal++; println("FALLO\t$id\t$d\t$texto") }
            }
        }
        println("acierto $bien/$total, fallos $mal, no sé $nose")
        for ((n, c) in porLargo) println("  $n${if (n == 5) "+" else ""} palabras\t${c[0]}/${c[1]}")
        // Suelo: lo medido al escribirlo. Un fallo (decir otro idioma) es peor que un «no sé».
        assertTrue(bien >= 110, "acierto $bien/$total")
        assertTrue(mal <= 12, "fallos $mal")
    }

    @Test fun la_pista_desempata_lo_que_nadie_puede_adivinar() {
        assertEquals("de", DetectorIdioma.detectar("Okay", pista = "de"))
        assertEquals("uk", DetectorIdioma.detectar("Ок", pista = "uk"))
        assertNull(DetectorIdioma.detectar("12345 :)"))
        assertNull(DetectorIdioma.detectar("こんにちは、元気ですか"))
        assertEquals("zh", DetectorIdioma.detectar("明天五点在北站见"))
    }
}
