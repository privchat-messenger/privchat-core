package es.secureaudit.privchat.agenda

import es.secureaudit.privchat.agenda.VistaAgenda.Clase
import es.secureaudit.privchat.agenda.VistaAgenda.Nota
import es.secureaudit.privchat.agenda.VistaAgenda.Seccion
import es.secureaudit.privchat.agenda.VistaAgenda.Suelto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDateTime
import java.time.ZoneId

/**
 * Lo que pinta la pestaña Agenda (docs/diseno-calendario-notas.md §8.3): en
 * que seccion cae cada cosa, y las listas con casillas.
 */
class VistaAgendaTest {

    private val madrid = object : Zonas {
        override fun delAparato(): String = "Europe/Madrid"
        override fun desfase(zona: String, instante: Long): Int = desfaseDeZona(zona, instante)
    }

    private fun m(texto: String) = Momento.deTexto(texto)!!
    private fun f(texto: String) = Fecha.deTexto(texto)!!
    private fun en(local: String, zona: String = "Europe/Madrid"): Long =
        LocalDateTime.parse(local).atZone(ZoneId.of(zona)).toEpochSecond()

    /** Lunes 28-09-2026 a las 12:00. */
    private val ahora = en("2026-09-28T12:00")

    private fun nota(texto: String, e: Entrada?, pendiente: Boolean = false) =
        Nota(texto, texto, e?.copy(msgId = texto), pendiente)

    private fun secciones(notas: List<Nota>, sueltos: List<Suelto> = emptyList(), todas: Boolean = false) =
        VistaAgenda.lista(notas, sueltos, ahora, madrid, todas).map { it.seccion to it.texto }

    @Test
    fun cadaCosaEnSuSeccionYEnOrden() {
        val notas = listOf(
            nota("Dentista", Entrada("", cuando = m("2026-09-28T17:30"))),
            nota("Desayuno", Entrada("", cuando = m("2026-09-28T08:00"))),
            nota("Informe", Entrada("", tipo = Entrada.Tipo.TAREA, cuando = m("2026-09-29T09:00"))),
            nota("Cena", Entrada("", cuando = m("2026-10-02T21:00"))),
            nota("Viaje", Entrada("", diaEntero = true, cuando = Momento(f("2026-11-20"), 0))),
            nota("Seguro", Entrada("", tipo = Entrada.Tipo.TAREA, cuando = m("2026-09-20T10:00"))),
            nota("Coche", Entrada("", tipo = Entrada.Tipo.TAREA)),
            nota("Vieja", null, pendiente = true),
            nota("Sin nada", null),
            nota("Cita de ayer", Entrada("", cuando = m("2026-09-27T18:00"))),
            nota("Cita de hace una semana", Entrada("", cuando = m("2026-09-21T18:00"))),
        )
        assertEquals(
            listOf(
                Seccion.ATRASADO to "Seguro",
                Seccion.ATRASADO to "Cita de ayer",
                Seccion.HOY to "Desayuno",
                Seccion.HOY to "Dentista",
                Seccion.MANANA to "Informe",
                Seccion.SEMANA to "Cena",
                Seccion.DESPUES to "Viaje",
                Seccion.SIN_FECHA to "Coche",
                Seccion.SIN_FECHA to "Vieja",
            ),
            secciones(notas),
        )
        val filas = VistaAgenda.lista(notas, emptyList(), ahora, madrid)
        assertTrue("la cita de esta mañana ya fue", filas.first { it.texto == "Desayuno" }.pasada)
        assertFalse(filas.first { it.texto == "Dentista" }.pasada)
        assertEquals(Clase.PENDIENTE, filas.first { it.texto == "Vieja" }.clase)
    }

    @Test
    fun deUnaRepeticionSaleUnaFilaPorSeccion() {
        val pastilla = nota("Pastilla", Entrada("", cuando = m("2026-01-01T09:00"), regla = Regla.deTexto("D;1")))
        assertEquals(
            listOf(Seccion.HOY to "Pastilla", Seccion.MANANA to "Pastilla", Seccion.SEMANA to "Pastilla"),
            secciones(listOf(pastilla)),
        )
        val anual = nota("Cumple", Entrada("", diaEntero = true, cuando = Momento(f("2020-03-03"), 0), regla = Regla.deTexto("A;1")))
        val fila = VistaAgenda.lista(listOf(anual), emptyList(), ahora, madrid).single()
        assertEquals(Seccion.DESPUES, fila.seccion)
        assertEquals(f("2027-03-03"), fila.ocurrencia)
    }

    @Test
    fun laTareaRepetidaSinHacerSeAtrasaYLaHechaNo() {
        val base = Entrada("", tipo = Entrada.Tipo.TAREA, cuando = m("2026-01-01T09:00"), regla = Regla.deTexto("D;1"))
        // Nunca marcada: la de hoy a las 9 ya se paso.
        val sinHacer = VistaAgenda.lista(listOf(nota("Pastilla", base)), emptyList(), ahora, madrid)
        assertEquals(listOf(Seccion.ATRASADO, Seccion.MANANA, Seccion.SEMANA), sinHacer.map { it.seccion })
        assertEquals("la mas antigua de la ultima semana", f("2026-09-21"), sinHacer.first().ocurrencia)
        // Hecha hoy: nada atrasado, y la de hoy se puede deshacer.
        val hecha = VistaAgenda.lista(listOf(nota("Pastilla", base.copy(hechaHasta = f("2026-09-28")))), emptyList(), ahora, madrid)
        assertEquals(listOf(Seccion.MANANA, Seccion.SEMANA, Seccion.HECHAS), hecha.map { it.seccion })
        assertTrue(hecha.last().hecha)
    }

    @Test
    fun lasHechasSeVanALaSemana() {
        val reciente = nota("Reciente", Entrada("", cuando = m("2026-09-27T10:00"), hecha = (ahora - 3600).toDouble()))
        val antigua = nota("Antigua", Entrada("", cuando = m("2026-09-01T10:00"), hecha = (ahora - 20 * 86_400).toDouble()))
        val sinFecha = nota("Sin fecha", Entrada("", tipo = Entrada.Tipo.TAREA, hecha = (ahora - 60).toDouble()))
        assertEquals(
            listOf(Seccion.HECHAS to "Reciente", Seccion.HECHAS to "Sin fecha"),
            secciones(listOf(reciente, antigua, sinFecha)).sortedBy { it.second },
        )
        assertEquals(3, secciones(listOf(reciente, antigua, sinFecha), todas = true).size)
    }

    @Test
    fun losRecordatoriosYLosEnviosProgramadosSeMezclan() {
        val sueltos = listOf(
            Suelto("r1", "alicia", "mirar esto", en("2026-09-28T13:00").toDouble(), Clase.RECORDATORIO),
            Suelto("p1", "berta", "feliz cumple", en("2026-11-03T09:00").toDouble(), Clase.PROGRAMADO),
        )
        val filas = VistaAgenda.lista(listOf(nota("Dentista", Entrada("", cuando = m("2026-09-28T17:30")))), sueltos, ahora, madrid)
        assertEquals(listOf("mirar esto", "Dentista", "feliz cumple"), filas.map { it.texto })
        assertEquals("alicia", filas.first().chatId)
        assertNull("lo de Mis notas no lleva chat", filas[1].chatId)
        assertEquals(Seccion.DESPUES, filas.last().seccion)
    }

    @Test
    fun laVistaDeMesMarcaLosDiasYEnsenaElDiaTocado() {
        val notas = listOf(
            nota("Pastilla", Entrada("", cuando = m("2026-01-01T09:00"), regla = Regla.deTexto("S;1;LJ"), etiqueta = 4)),
            nota("Dentista", Entrada("", cuando = m("2026-10-14T10:30"), etiqueta = 2)),
            nota("Hecha", Entrada("", cuando = m("2026-10-14T08:00"), hecha = 1.0)),
        )
        val sueltos = listOf(Suelto("r1", "alicia", "mirar", en("2026-10-14T20:00").toDouble(), Clase.RECORDATORIO))
        val marcas = VistaAgenda.marcas(notas, sueltos, f("2026-10-01"), f("2026-10-31"), madrid)
        assertEquals(listOf(4), marcas[f("2026-10-01")])
        assertEquals(3, marcas[f("2026-10-14")]?.size)
        assertNull(marcas[f("2026-10-02")])
        assertTrue(marcas.keys.all { it >= f("2026-10-01") && it <= f("2026-10-31") })
        val dia = VistaAgenda.delDia(notas, sueltos, f("2026-10-14"), ahora, madrid)
        assertEquals(listOf("Hecha", "Dentista", "mirar"), dia.map { it.texto })
        assertTrue(dia.first().hecha)
        assertEquals(listOf("Pastilla"), VistaAgenda.delDia(notas, sueltos, f("2026-10-15"), ahora, madrid).map { it.texto })
    }

    @Test
    fun unaEntradaAncladaSePintaEnLaHoraDelAparato() {
        // Las 23:30 de Lima del 28 son las 06:30 del 29 en Madrid.
        val reunion = nota("Reunion", Entrada("", cuando = m("2026-09-28T23:30"), zona = "America/Lima"))
        val fila = VistaAgenda.lista(listOf(reunion), emptyList(), ahora, madrid).single()
        assertEquals(Seccion.MANANA, fila.seccion)
        assertEquals(m("2026-09-29T06:30"), fila.momento)
        assertEquals(listOf("Reunion"), VistaAgenda.delDia(listOf(reunion), emptyList(), f("2026-09-29"), ahora, madrid).map { it.texto })
        assertTrue(VistaAgenda.delDia(listOf(reunion), emptyList(), f("2026-09-28"), ahora, madrid).isEmpty())
    }

    @Test
    fun loProximoParaLaFilaDeMisNotas() {
        val notas = listOf(
            nota("Desayuno", Entrada("", cuando = m("2026-09-28T08:00"))),
            nota("Dentista", Entrada("", cuando = m("2026-09-28T17:30"))),
            nota("Informe", Entrada("", cuando = m("2026-09-29T09:00"))),
        )
        assertEquals("Dentista", VistaAgenda.proximo(notas, ahora, madrid)?.texto)
        assertNull(VistaAgenda.proximo(listOf(nota("Viaje", Entrada("", cuando = m("2026-11-20T09:00")))), ahora, madrid))
    }

    @Test
    fun lasCasillasSonTextoPlano() {
        val lista = "La compra\n[ ] pan\n[x] leche\n[X] huevos\nfin"
        assertTrue(Casillas.tiene(lista))
        assertFalse(Casillas.tiene("sin [ ] casillas al principio"))
        val lineas = Casillas.lineas(lista)
        assertEquals(listOf(false, true, true, true, false), lineas.map { it.casilla })
        assertEquals(listOf(false, false, true, true, false), lineas.map { it.hecha })
        assertEquals("pan", lineas[1].texto)
        assertEquals("La compra\n[x] pan\n[x] leche\n[X] huevos\nfin", Casillas.alternar(lista, 1))
        assertEquals("La compra\n[ ] pan\n[ ] leche\n[X] huevos\nfin", Casillas.alternar(lista, 2))
        assertEquals("una linea que no es casilla no cambia", lista, Casillas.alternar(lista, 0))
        assertEquals(lista, Casillas.alternar(lista, 99))
        assertEquals("[ ] ", Casillas.empezar(""))
        assertEquals("La compra\n[ ] ", Casillas.empezar("La compra"))
        assertEquals("[ ] pan\n[ ] ", Casillas.empezar("[ ] pan\n"))
    }
}
