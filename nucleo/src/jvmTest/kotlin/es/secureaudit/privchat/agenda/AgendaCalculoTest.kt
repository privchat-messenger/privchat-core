package es.secureaudit.privchat.agenda

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.ZoneId
import java.util.Random

/**
 * El calculo de la agenda (docs/diseno-calendario-notas.md §5, §6 y §15.1):
 * fechas civiles, repeticiones, cambios de horario y zonas. Todo puro: el
 * «ahora» y la zona entran por parametro, asi que aqui pasa un año entero sin
 * esperar a que pase.
 */
class AgendaCalculoTest {

    /** Las zonas de `java.time`, con la del aparato a eleccion de la prueba. */
    private class ZonasDePrueba(var aparato: String) : Zonas {
        override fun delAparato(): String = aparato
        override fun desfase(zona: String, instante: Long): Int = desfaseDeZona(zona, instante)
    }

    private val madrid = ZonasDePrueba("Europe/Madrid")

    private fun f(texto: String) = Fecha.deTexto(texto)!!
    private fun m(texto: String) = Momento.deTexto(texto)!!
    private fun instante(local: String, zona: String): Long =
        LocalDateTime.parse(local).atZone(ZoneId.of(zona)).toEpochSecond()

    // ---------------- Fechas civiles ----------------

    @Test
    fun lasFechasCoincidenConJavaTimeDiaADia() {
        var dia = LocalDate.of(1970, 1, 1)
        val fin = LocalDate.of(2101, 1, 1)
        while (dia < fin) {
            val nuestra = Fecha(dia.year, dia.monthValue, dia.dayOfMonth)
            assertEquals("dias de $dia", dia.toEpochDay(), nuestra.aDias())
            assertEquals("vuelta de $dia", nuestra, Fecha.deDias(dia.toEpochDay()))
            assertEquals("dia de la semana de $dia", dia.dayOfWeek.value, nuestra.diaDeLaSemana())
            dia = dia.plusDays(1)
        }
    }

    @Test
    fun elTextoDeUnaFechaSoloAceptaFechasQueExisten() {
        assertEquals(Fecha(2026, 10, 14), Fecha.deTexto("2026-10-14"))
        assertEquals("2026-10-14", Fecha(2026, 10, 14).aTexto())
        assertNull(Fecha.deTexto("2026-02-30"))
        assertNull(Fecha.deTexto("2027-02-29"))
        assertNotNull(Fecha.deTexto("2028-02-29"))
        assertNull("2100 no es bisiesto", Fecha.deTexto("2100-02-29"))
        assertNull(Fecha.deTexto("2026-13-01"))
        assertNull(Fecha.deTexto("2026-1-01"))
        assertNull(Fecha.deTexto("+026-01-01"))
        assertNull(Fecha.deTexto("٢٠٢٦-01-01"))
        assertEquals(m("2026-10-14T10:30"), Momento(Fecha(2026, 10, 14), 630))
        assertNull(Momento.deTexto("2026-10-14T24:00"))
        assertNull(Momento.deTexto("2026-10-14 10:30"))
    }

    // ---------------- Repeticiones ----------------

    @Test
    fun unAnioEnteroDeCadaRepeticion() {
        val inicio = f("2026-01-05") // lunes
        val fin = f("2026-12-31")
        fun cuenta(regla: String) = Regla.deTexto(regla)!!.ocurrencias(inicio, inicio, 1000, fin).size
        assertEquals("diaria", 361, cuenta("D;1"))
        assertEquals("cada 3 dias", 121, cuenta("D;3"))
        assertEquals("semanal", 52, cuenta("S;1"))
        assertEquals("lunes y jueves", 104, cuenta("S;1;LJ"))
        assertEquals("cada dos semanas, el viernes", 26, cuenta("S;2;V"))
        assertEquals("mensual", 12, cuenta("M;1"))
        assertEquals("anual", 1, cuenta("A;1"))
    }

    @Test
    fun laSemanalEmpiezaEnElDiaDelInicioYNoAntes() {
        // Empieza un miercoles con «lunes y jueves»: la primera es el jueves.
        val inicio = f("2026-01-07")
        val regla = Regla.deTexto("S;1;LJ")!!
        assertEquals(
            listOf(f("2026-01-08"), f("2026-01-12"), f("2026-01-15")),
            regla.ocurrencias(inicio, inicio, 3),
        )
        // Y «3 veces» cuenta desde esa primera.
        assertEquals(
            listOf(f("2026-01-08"), f("2026-01-12"), f("2026-01-15")),
            Regla.deTexto("S;1;LJ;N=3")!!.ocurrencias(inicio, inicio, 50),
        )
    }

    @Test
    fun elTreintaYUnoCaeEnElUltimoDiaDelMes() {
        val todas = Regla.deTexto("M;1")!!.ocurrencias(f("2026-01-31"), f("2026-01-31"), 12)
        assertEquals(
            listOf(
                "2026-01-31", "2026-02-28", "2026-03-31", "2026-04-30", "2026-05-31", "2026-06-30",
                "2026-07-31", "2026-08-31", "2026-09-30", "2026-10-31", "2026-11-30", "2026-12-31",
            ),
            todas.map { it.aTexto() },
        )
    }

    @Test
    fun elVeintinueveDeFebreroCaeEnElVeintiochoLosAniosQueNoLoTienen() {
        val regla = Regla.deTexto("A;1")!!
        val inicio = f("2024-02-29")
        assertEquals(f("2027-02-28"), regla.ocurrencias(inicio, f("2027-01-01"), 1).single())
        assertEquals(f("2028-02-29"), regla.ocurrencias(inicio, f("2028-01-01"), 1).single())
        assertEquals("2100 no es bisiesto", f("2100-02-28"), regla.ocurrencias(inicio, f("2100-01-01"), 1).single())
    }

    @Test
    fun finPorFechaYPorVeces() {
        val inicio = f("2026-03-01")
        assertEquals(10, Regla.deTexto("D;1;N=10")!!.ocurrencias(inicio, inicio, 100).size)
        assertEquals(f("2026-03-10"), Regla.deTexto("D;1;N=10")!!.ocurrencias(inicio, inicio, 100).last())
        assertTrue("pasadas las diez veces no queda nada", Regla.deTexto("D;1;N=10")!!.ocurrencias(inicio, f("2026-03-11"), 5).isEmpty())
        assertEquals(f("2026-03-07"), Regla.deTexto("D;2;H=2026-03-08")!!.ocurrencias(inicio, inicio, 100).last())
        assertTrue("un fin anterior al inicio no da nada", Regla.deTexto("D;1;H=2026-02-01")!!.ocurrencias(inicio, inicio, 5).isEmpty())
    }

    @Test
    fun unaRepeticionDeHaceDiezAniosCuestaLoMismoQueUnaDeAyer() {
        val inicio = f("2016-01-01")
        val desde = f("2026-09-30")
        assertEquals(desde, Regla.deTexto("D;1")!!.ocurrencias(inicio, desde, 1).single())
        assertEquals(f("2026-10-02"), Regla.deTexto("S;1")!!.ocurrencias(inicio, desde, 1).single())
        assertEquals(f("2026-10-01"), Regla.deTexto("M;1")!!.ocurrencias(inicio, desde, 1).single())
        assertEquals(f("2027-01-01"), Regla.deTexto("A;1")!!.ocurrencias(inicio, desde, 1).single())
        // Contra java.time, con intervalos raros y desde fechas al azar.
        val azar = Random(74)
        repeat(2000) {
            val n = 1 + azar.nextInt(40)
            val salto = azar.nextInt(4000).toLong()
            val d = inicio.masDias(salto)
            val esperada = generateSequence(LocalDate.of(2016, 1, 1)) { it.plusDays(n.toLong()) }
                .first { !it.isBefore(LocalDate.ofEpochDay(d.aDias())) }
            assertEquals("cada $n dias desde $d", esperada.toEpochDay(), Regla.deTexto("D;$n")!!.ocurrencias(inicio, d, 1).single().aDias())
        }
    }

    @Test
    fun elTextoDeUnaReglaVaYVuelve() {
        for (texto in listOf("D;1", "D;3", "S;1;LJ", "S;2;V", "M;1", "A;1", "S;1;LMXJVSD;H=2026-12-31", "M;2;N=10", "D;1;H=2027-01-01;N=5")) {
            assertEquals(texto, Regla.deTexto(texto)!!.aTexto())
        }
        for (mala in listOf("", "D", "D;0", "D;1000", "X;1", "D;1;LJ", "S;1;LL", "S;1;Z", "D;1;N=0", "D;1;N=1;N=2", "D;1;H=2026-02-30", "D;-1", "D;1;", "DD;1")) {
            assertNull("«$mala» no es una regla", Regla.deTexto(mala))
        }
    }

    @Test
    fun ningunTextoHaceLanzarNiColgar() {
        val azar = Random(2026)
        val alfabeto = "DSMA;=HN0123456789LMXJVSD-T:,\u0000ñ٣ "
        repeat(20_000) {
            val largo = azar.nextInt(40)
            val texto = String(CharArray(largo) { alfabeto[azar.nextInt(alfabeto.length)] })
            val regla = Regla.deTexto(texto)
            // La que salga bien formada tiene que terminar, con el inicio que sea.
            regla?.ocurrencias(f("2026-01-31"), f("2030-06-15"), 20)
            Entrada.avisosDeTexto(texto)
            Entrada.excepcionesDeTexto(texto)
            Entrada.cuandoDeTexto(texto)
            Fecha.deTexto(texto)
            Momento.deTexto(texto)
        }
    }

    // ---------------- El reloj ----------------

    @Test
    fun deHoraDeParedAInstanteCoincideConJavaTime() {
        for (zona in listOf("Europe/Madrid", "America/Lima", "Asia/Shanghai", "America/New_York", "Australia/Lord_Howe", "UTC")) {
            var hora = LocalDateTime.of(2026, 1, 1, 0, 0)
            val fin = LocalDateTime.of(2028, 1, 1, 0, 0)
            while (hora < fin) {
                val z = ZoneId.of(zona)
                if (z.rules.getValidOffsets(hora).size == 1) {
                    val esperado = hora.atZone(z).toEpochSecond()
                    val nuestro = madrid.aInstante(m(hora.toString().take(16)), zona)
                    assertEquals("$hora en $zona", esperado, nuestro)
                    assertEquals("vuelta de $hora en $zona", m(hora.toString().take(16)), madrid.aLocal(nuestro, zona))
                }
                hora = hora.plusMinutes(97)
            }
        }
    }

    @Test
    fun laHoraQueNoExisteEsElPrimerInstanteValidoDespues() {
        // 29-03-2026 en Madrid: a las 02:00 son las 03:00.
        val cambio = instante("2026-03-29T03:00", "Europe/Madrid")
        assertEquals(cambio, madrid.aInstante(m("2026-03-29T02:30")))
        assertEquals(cambio, madrid.aInstante(m("2026-03-29T02:00")))
        assertEquals(m("2026-03-29T03:00"), madrid.aLocal(cambio))
        assertEquals(cambio - 60, madrid.aInstante(m("2026-03-29T01:59")))
    }

    @Test
    fun laHoraQueExisteDosVecesEsLaPrimera() {
        // 25-10-2026 en Madrid: a las 03:00 vuelven a ser las 02:00.
        val primera = madrid.aInstante(m("2026-10-25T02:30"))
        assertEquals(m("2026-10-25T02:30"), madrid.aLocal(primera))
        assertEquals("la segunda es una hora despues", m("2026-10-25T02:30"), madrid.aLocal(primera + 3600))
        assertEquals("y una hora antes era la 01:30", m("2026-10-25T01:30"), madrid.aLocal(primera - 3600))
    }

    @Test
    fun unaZonaDesconocidaNoLanza() {
        assertEquals(0, desfaseDeZona("No/Existe", 0))
        assertEquals(m("2026-01-01T09:00").comoSiFueraUtc(), madrid.aInstante(m("2026-01-01T09:00"), "No/Existe"))
    }

    // ---------------- Avisos ----------------

    private fun pastilla(zona: String? = null) = Entrada(
        msgId = "pastilla", cuando = m("2026-01-01T09:00"), zona = zona, regla = Regla.deTexto("D;1"),
    )

    @Test
    fun laPastillaDeLasNueveSigueALasNueveTrasLosDosCambiosDeHorario() {
        var desde = instante("2026-01-01T00:00", "Europe/Madrid")
        var avisos = 0
        while (true) {
            val aviso = pastilla().proximoAviso(desde, madrid) ?: break
            if (aviso.ocurrencia > f("2027-12-31")) break
            val local = madrid.aLocal(aviso.instante)
            assertEquals("el ${aviso.ocurrencia}", Momento(aviso.ocurrencia, 9 * 60), local)
            desde = aviso.instante
            avisos++
        }
        assertEquals("dos años, un aviso al dia", 730, avisos)
    }

    @Test
    fun unaEntradaALasDosYMediaAvisaUnaVezCadaDiaTambienLosDiasDeCambio() {
        val e = Entrada(msgId = "x", cuando = m("2026-03-27T02:30"), regla = Regla.deTexto("D;1"))
        val avisos = e.proximosAvisos(instante("2026-03-27T00:00", "Europe/Madrid"), 5, madrid)
        assertEquals(
            listOf("2026-03-27T02:30", "2026-03-28T02:30", "2026-03-29T03:00", "2026-03-30T02:30", "2026-03-31T02:30"),
            avisos.map { madrid.aLocal(it.instante).aTexto() },
        )
        val otono = Entrada(msgId = "x", cuando = m("2026-10-24T02:30"), regla = Regla.deTexto("D;1"))
            .proximosAvisos(instante("2026-10-24T00:00", "Europe/Madrid"), 3, madrid)
        assertEquals(listOf(f("2026-10-24"), f("2026-10-25"), f("2026-10-26")), otono.map { it.ocurrencia })
        assertEquals("el dia del cambio tiene 25 horas", 25 * 3600L, otono[2].instante - otono[1].instante)
    }

    @Test
    fun laQueViajaCambiaDeInstanteYLaAncladaNo() {
        val desde = instante("2026-06-01T00:00", "UTC")
        val enLima = ZonasDePrueba("America/Lima")
        val enShanghai = ZonasDePrueba("Asia/Shanghai")
        val flotante = pastilla()
        assertEquals(instante("2026-06-01T09:00", "America/Lima"), flotante.proximoAviso(desde, enLima)!!.instante)
        assertEquals(instante("2026-06-01T09:00", "Asia/Shanghai"), flotante.proximoAviso(desde, enShanghai)!!.instante)
        val anclada = pastilla("Europe/Madrid")
        assertEquals(instante("2026-06-01T09:00", "Europe/Madrid"), anclada.proximoAviso(desde, enLima)!!.instante)
        assertEquals(instante("2026-06-01T09:00", "Europe/Madrid"), anclada.proximoAviso(desde, enShanghai)!!.instante)
    }

    @Test
    fun conVariosAvisosGanaElQueTocaAntesAunqueSeaDeOtraOcurrencia() {
        // Diaria a las 10:00, con aviso a la hora y un dia antes.
        val e = Entrada(msgId = "x", cuando = m("2026-05-01T10:00"), regla = Regla.deTexto("D;1"), avisos = listOf(0, 1440))
        val desde = instante("2026-05-10T09:00", "Europe/Madrid")
        val avisos = e.proximosAvisos(desde, 3, madrid)
        // A las 10:00 tocan a la vez el «a la hora» del 10 y el «un dia antes» del 11.
        assertEquals(instante("2026-05-10T10:00", "Europe/Madrid"), avisos[0].instante)
        assertEquals(instante("2026-05-11T10:00", "Europe/Madrid"), avisos[1].instante)
        // Una cita suelta: el dia antes y una hora antes.
        val dentista = Entrada(msgId = "d", cuando = m("2026-10-14T10:30"), avisos = listOf(60, 1440))
        val suyos = dentista.proximosAvisos(instante("2026-10-01T00:00", "Europe/Madrid"), 5, madrid)
        assertEquals(
            listOf("2026-10-13T10:30", "2026-10-14T09:30"),
            suyos.map { madrid.aLocal(it.instante).aTexto() },
        )
        assertNull("pasada la cita no queda nada", dentista.proximoAviso(instante("2026-10-14T09:30", "Europe/Madrid"), madrid))
    }

    @Test
    fun elDiaEnteroAvisaALasNueve() {
        val cumple = Entrada(msgId = "c", diaEntero = true, cuando = Momento(f("2026-07-04"), 0), regla = Regla.deTexto("A;1"), avisos = listOf(0, 1440))
        val avisos = cumple.proximosAvisos(instante("2026-07-01T00:00", "Europe/Madrid"), 2, madrid)
        assertEquals(listOf("2026-07-03T09:00", "2026-07-04T09:00"), avisos.map { madrid.aLocal(it.instante).aTexto() })
    }

    @Test
    fun loHechoYLoSaltadoNoAvisan() {
        val desde = instante("2026-02-01T00:00", "Europe/Madrid")
        val hechaHoy = pastilla().copy(hechaHasta = f("2026-02-01"))
        assertEquals(f("2026-02-02"), hechaHoy.proximoAviso(desde, madrid)!!.ocurrencia)
        val saltada = pastilla().copy(excepciones = setOf(f("2026-02-01"), f("2026-02-02")))
        assertEquals(f("2026-02-03"), saltada.proximoAviso(desde, madrid)!!.ocurrencia)
        assertEquals(f("2026-02-03"), saltada.siguienteOcurrencia(f("2026-02-01")))
        val suelta = Entrada(msgId = "s", cuando = m("2026-02-05T12:00"), hecha = 1.0)
        assertNull(suelta.proximoAviso(desde, madrid))
        assertNull("una tarea sin fecha no avisa", Entrada(msgId = "t", tipo = Entrada.Tipo.TAREA).proximoAviso(desde, madrid))
    }

    @Test
    fun laVistaDeMesExpandeSoloSuVentana() {
        val e = pastilla().copy(regla = Regla.deTexto("S;1;LJ"), excepciones = setOf(f("2026-10-05")))
        val octubre = e.ocurrenciasEntre(f("2026-10-01"), f("2026-10-31"))
        assertEquals(
            listOf("2026-10-01", "2026-10-08", "2026-10-12", "2026-10-15", "2026-10-19", "2026-10-22", "2026-10-26", "2026-10-29"),
            octubre.map { it.aTexto() },
        )
        assertTrue(pastilla().ocurrenciasEntre(f("2025-01-01"), f("2025-12-31")).isEmpty())
        assertEquals(Entrada.OCURRENCIAS_POR_VENTANA, pastilla().ocurrenciasEntre(f("2026-01-01"), f("2036-01-01")).size)
    }

    @Test
    fun quinientasEntradasSeCalculanEnUnSuspiro() {
        val reglas = listOf("D;1", "D;3", "S;1;LJ", "S;2;V", "M;1", "A;1", null)
        val entradas = (0 until 500).map { i ->
            Entrada(
                msgId = "e$i",
                cuando = Momento(f("2020-01-01").masDias(i * 7L), (i * 37) % 1440),
                regla = reglas[i % reglas.size]?.let { Regla.deTexto(it) },
                avisos = listOf(0, 60, 1440),
            )
        }
        val desde = instante("2026-09-30T00:00", "Europe/Madrid")
        val inicio = System.nanoTime()
        for (e in entradas) {
            e.proximoAviso(desde, madrid)
            e.ocurrenciasEntre(f("2026-10-01"), f("2026-10-31"))
        }
        val ms = (System.nanoTime() - inicio) / 1_000_000
        assertTrue("500 entradas tardaron $ms ms", ms < 2_000)
    }
}
