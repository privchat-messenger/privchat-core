package es.secureaudit.privchat.agenda

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.chat.ChatEngine
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.time.LocalDateTime
import java.time.ZoneId

/**
 * La agenda de Mis notas con un motor de verdad
 * (docs/diseno-calendario-notas.md §15.1): poner fecha, avisar, hecha,
 * saltar, posponer, borrar y vaciar en sus dos variantes; los recordatorios
 * del lote A mezclados; y que nada de esto entra en la cola de salida.
 */
class AgendaEngineJvmTest {

    private class ZonasDePrueba(var aparato: String) : Zonas {
        override fun delAparato(): String = aparato
        override fun desfase(zona: String, instante: Long): Int = desfaseDeZona(zona, instante)
    }

    private lateinit var raiz: File
    private lateinit var storage: SecureStorage
    private lateinit var motor: ChatEngine
    private val zonas = ZonasDePrueba("Europe/Madrid")
    private val avisos = mutableListOf<List<AvisoVencido>>()
    private var cambios = 0

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-agenda").toFile()
        val identity = IdentityKeyPair.generate()
        storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "yo.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        motor = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att"),
            contentKey = ByteArray(32) { 1 },
        ).also {
            it.zonasAgenda = zonas
            it.onAvisos = { lista -> avisos.add(lista) }
            it.onAgendaCambia = { cambios++ }
            it.start()
        }
    }

    @After
    fun limpiar() {
        runCatching { motor.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun m(texto: String) = Momento.deTexto(texto)!!
    private fun f(texto: String) = Fecha.deTexto(texto)!!
    private fun en(local: String, zona: String = "Europe/Madrid"): Double =
        LocalDateTime.parse(local).atZone(ZoneId.of(zona)).toEpochSecond().toDouble()

    private fun notas() = motor.state.value.messages(motor.peerId)

    /** Una nota con fecha, puesta como si fuera [ahora]. */
    private fun nota(texto: String, datos: DatosEntrada, ahora: Double): String {
        motor.sendText(motor.peerId, texto)
        val id = notas().last { it.body == texto }.id
        motor.agenda.poner(id, datos, ahora)
        motor.refresh()
        return id
    }

    @Test
    fun unaCitaAvisaElDiaAntesYUnaHoraAntesYNadaMas() {
        val ahora = en("2026-10-01T12:00")
        val id = nota("Dentista", DatosEntrada(cuando = m("2026-10-14T10:30"), avisos = listOf(60, 1440)), ahora)
        val enPantalla = notas().single()
        assertEquals("la burbuja lleva su entrada", m("2026-10-14T10:30"), enPantalla.agenda?.cuando)
        assertEquals(en("2026-10-13T10:30"), motor.agenda.entrada(id)?.proximo)

        motor.dispararAvisos(en("2026-10-13T10:29"))
        assertTrue("antes de su hora, nada", avisos.isEmpty())

        motor.dispararAvisos(en("2026-10-13T10:30"))
        assertEquals("Dentista", avisos.single().single().texto)
        assertTrue(avisos.single().single().deAgenda)
        assertEquals(id, avisos.single().single().msgId)
        assertEquals("y queda apuntando al siguiente", en("2026-10-14T09:30"), motor.agenda.entrada(id)?.proximo)

        motor.dispararAvisos(en("2026-10-13T10:31"))
        assertEquals("no avisa dos veces", 1, avisos.size)

        motor.dispararAvisos(en("2026-10-14T09:30"))
        assertEquals(2, avisos.size)
        assertNull("ya no queda ninguno", motor.agenda.entrada(id)?.proximo)
        motor.dispararAvisos(en("2026-10-20T00:00"))
        assertEquals(2, avisos.size)
        assertTrue("nada en la cola de salida", storage.pendingOutgoingIds(motor.peerId, incluirEnviados = true).isEmpty())
    }

    @Test
    fun laPastillaDeTresDiasSinAbrirAvisaUnaVez() {
        val id = nota("Pastilla", DatosEntrada(cuando = m("2026-05-01T09:00"), regla = Regla.deTexto("D;1")), en("2026-05-01T08:00"))
        motor.dispararAvisos(en("2026-05-04T12:00"))
        assertEquals("una entrada, un aviso", 1, avisos.single().size)
        assertEquals(en("2026-05-05T09:00"), motor.agenda.entrada(id)?.proximo)
        motor.dispararAvisos(en("2026-05-04T12:01"))
        assertEquals(1, avisos.size)
    }

    @Test
    fun loQueVencioHaceMasDeUnaSemanaNoAvisaPeroAvanza() {
        val id = nota("Pastilla", DatosEntrada(cuando = m("2026-05-01T09:00")), en("2026-05-01T08:00"))
        motor.dispararAvisos(en("2026-05-20T12:00"))
        assertTrue(avisos.isEmpty())
        assertNull(motor.agenda.entrada(id)?.proximo)
        assertNotNull("la entrada sigue ahi, atrasada", motor.agenda.entrada(id))
    }

    @Test
    fun hechaSaltarYPosponer() {
        val ahora = en("2026-05-01T08:00")
        val id = nota("Pastilla", DatosEntrada(tipo = Entrada.Tipo.TAREA, cuando = m("2026-05-01T09:00"), regla = Regla.deTexto("D;1")), ahora)

        motor.agenda.marcarHecha(id, true, f("2026-05-01"), ahora)
        assertEquals("la de hoy hecha no quita la de mañana", en("2026-05-02T09:00"), motor.agenda.entrada(id)?.proximo)
        assertTrue(motor.agenda.entrada(id)!!.estaHecha(f("2026-05-01")))
        assertFalse(motor.agenda.entrada(id)!!.estaHecha(f("2026-05-02")))

        motor.agenda.marcarHecha(id, false, f("2026-05-01"), ahora)
        assertEquals("deshacer la devuelve", en("2026-05-01T09:00"), motor.agenda.entrada(id)?.proximo)

        motor.agenda.saltar(id, f("2026-05-01"), ahora)
        assertEquals(en("2026-05-02T09:00"), motor.agenda.entrada(id)?.proximo)

        motor.dispararAvisos(en("2026-05-02T09:00"))
        assertEquals(1, avisos.size)
        motor.agenda.posponer(id, en("2026-05-02T09:10"), en("2026-05-02T09:01"))
        assertEquals("posponer manda", en("2026-05-02T09:10"), motor.agenda.entrada(id)?.tocaEn)
        motor.dispararAvisos(en("2026-05-02T09:09"))
        assertEquals(1, avisos.size)
        motor.dispararAvisos(en("2026-05-02T09:10"))
        assertEquals(2, avisos.size)
        assertNull("y se gasta", motor.agenda.entrada(id)?.pospuesto)
        assertEquals("sin mover la cita", en("2026-05-03T09:00"), motor.agenda.entrada(id)?.proximo)

        // Una suelta: hecha es hecha.
        val suelta = nota("Llamar", DatosEntrada(tipo = Entrada.Tipo.TAREA, cuando = m("2026-06-01T10:00")), ahora)
        motor.agenda.marcarHecha(suelta, true, null, ahora)
        assertNull(motor.agenda.entrada(suelta)?.proximo)
        motor.dispararAvisos(en("2026-06-01T10:00"))
        assertTrue("solo avisa la pastilla", avisos.last().all { it.msgId == id })
    }

    @Test
    fun elRelojHaciaAtrasNoRepiteYHaciaDelanteNoHaceRafaga() {
        val id = nota("Pastilla", DatosEntrada(cuando = m("2026-05-01T09:00"), regla = Regla.deTexto("D;1")), en("2026-05-01T08:00"))
        motor.dispararAvisos(en("2026-05-01T09:00"))
        assertEquals(1, avisos.size)
        // El usuario atrasa el reloj dos horas: son las 07:00 otra vez.
        motor.agenda.recalcular(en("2026-05-01T07:00"))
        assertEquals("el aviso de las 9 ya se dio", en("2026-05-02T09:00"), motor.agenda.entrada(id)?.proximo)
        motor.dispararAvisos(en("2026-05-01T09:00"))
        assertEquals(1, avisos.size)
        // Y luego lo adelanta cinco dias: un aviso, no cinco.
        motor.dispararAvisos(en("2026-05-06T12:00"))
        assertEquals(2, avisos.size)
        assertEquals(1, avisos.last().size)
        // Un mes: lo que tocaba hace mas de una semana ya no avisa, pero avanza.
        motor.dispararAvisos(en("2026-07-01T12:00"))
        assertEquals(2, avisos.size)
        assertEquals(en("2026-07-02T09:00"), motor.agenda.entrada(id)?.proximo)
    }

    @Test
    fun alCambiarDeZonaLaQueViajaSeMueveYLaAncladaNo() {
        val ahora = en("2026-06-01T00:00")
        val flotante = nota("Pastilla", DatosEntrada(cuando = m("2026-06-01T09:00"), regla = Regla.deTexto("D;1")), ahora)
        val anclada = nota("Reunion", DatosEntrada(cuando = m("2026-06-01T16:00"), zona = "Europe/Madrid"), ahora)
        motor.dispararAvisos(ahora)
        zonas.aparato = "America/Lima"
        motor.dispararAvisos(ahora + 1)
        assertEquals(en("2026-06-01T09:00", "America/Lima"), motor.agenda.entrada(flotante)?.proximo)
        assertEquals(en("2026-06-01T16:00", "Europe/Madrid"), motor.agenda.entrada(anclada)?.proximo)
        assertTrue("y se avisa a quien programa la alarma", cambios > 0)
    }

    @Test
    fun losRecordatoriosDelLoteASiguenYSeMezclan() {
        val ahora = en("2026-05-01T08:00")
        motor.sendText(motor.peerId, "mirar esto")
        val suelto = notas().last().id
        motor.setRecordatorio(suelto, en("2026-05-01T08:30"))
        val cita = nota("Dentista", DatosEntrada(cuando = m("2026-05-01T10:00")), ahora)

        assertEquals(
            "solo horas, las dos fuentes juntas y en orden",
            listOf(en("2026-05-01T08:30").toLong(), en("2026-05-01T10:00").toLong()),
            motor.agenda.proximosInstantes(8, ahora),
        )
        motor.dispararAvisos(en("2026-05-01T10:00"))
        val juntos = avisos.single()
        assertEquals(setOf(suelto, cita), juntos.map { it.msgId }.toSet())
        assertFalse(juntos.first { it.msgId == suelto }.deAgenda)
        assertNull("el del lote A se quita al avisar, como siempre", notas().first { it.id == suelto }.recordatorio)
        assertTrue(motor.agenda.proximosInstantes(8, en("2026-05-01T10:00")).isEmpty())
    }

    @Test
    fun sinOnAvisosCadaUnoVaPorOnRecordatorio() {
        val viejos = mutableListOf<Pair<String, String>>()
        motor.onAvisos = null
        motor.onRecordatorio = { chat, texto -> viejos.add(chat to texto) }
        nota("Dentista", DatosEntrada(cuando = m("2026-05-01T10:00")), en("2026-05-01T08:00"))
        motor.dispararAvisos(en("2026-05-01T10:00"))
        assertEquals(listOf(motor.peerId to "Dentista"), viejos)
    }

    @Test
    fun losProximosInstantesSonSoloHorasRedondeadasAlMinuto() {
        val ahora = en("2026-05-01T08:00") + 17
        nota("Pastilla", DatosEntrada(cuando = m("2026-05-01T09:00"), regla = Regla.deTexto("D;1"), avisos = listOf(0, 10)), ahora)
        val horas = motor.agenda.proximosInstantes(8, ahora)
        assertEquals(8, horas.size)
        assertTrue(horas.all { it % 60 == 0L })
        assertEquals(horas.sorted(), horas)
        assertEquals(en("2026-05-01T08:50").toLong(), horas.first())
        assertEquals(en("2026-05-01T08:50").toLong(), motor.agenda.proximoInstante(ahora))
    }

    @Test
    fun soloUnaNotaPuedeTenerFecha() {
        val otro = IdentityKeyPair.generate().peerId
        storage.enqueueMessage(
            msgId = "ajeno", peerId = otro, direction = "incoming", ciphertextBlob = ByteArray(0),
            bucketSize = "TEXT", body = "hola", msgType = "text", initialState = "acked",
        )
        assertTrue(runCatching { motor.agenda.poner("ajeno", DatosEntrada(cuando = m("2026-05-01T10:00")), 0.0) }.isFailure)
        assertTrue(runCatching { motor.agenda.poner("no-existe", DatosEntrada(), 0.0) }.isFailure)
        assertNull(motor.agenda.entrada("ajeno"))
    }

    @Test
    fun loQueEntraSeSanea() {
        val id = nota(
            "Rara",
            DatosEntrada(
                cuando = m("2026-05-01T10:00"), avisos = listOf(5, 5, -1, 10, 20, 30, 999_999),
                etiqueta = 9, duracionMin = -4, zona = "  ",
            ),
            en("2026-05-01T08:00"),
        )
        val e = motor.agenda.entrada(id)!!
        assertEquals(listOf(5, 10, 20), e.avisos)
        assertEquals(0, e.etiqueta)
        assertNull(e.duracionMin)
        assertNull(e.zona)
        // Una tarea sin fecha no tiene avisos ni regla.
        val sinFecha = nota("Mirar el coche", DatosEntrada(tipo = Entrada.Tipo.TAREA, regla = Regla.deTexto("D;1")), en("2026-05-01T08:00"))
        val t = motor.agenda.entrada(sinFecha)!!
        assertTrue(t.tipo == Entrada.Tipo.TAREA && t.cuando == null && t.regla == null && t.proximo == null)
    }

    @Test
    fun borrarYVaciarEnSusDosVariantes() {
        val ahora = en("2026-05-01T08:00")
        motor.sendText(motor.peerId, "una nota cualquiera")
        val cita = nota("Dentista", DatosEntrada(cuando = m("2026-05-01T10:00")), ahora)
        motor.sendAttachment(motor.peerId, "volante.jpg", ByteArray(500) { it.toByte() }, "el volante")
        val adjunto = notas().last().id
        motor.agenda.poner(adjunto, DatosEntrada(cuando = m("2026-05-02T10:00")), ahora)
        motor.sendAttachment(motor.peerId, "otra.jpg", ByteArray(500) { 7 }, "")
        val suelto = notas().last().id

        motor.clearConversation(motor.peerId, conservarAgenda = true)
        assertEquals("se quedan las que tienen fecha", setOf(cita, adjunto), notas().map { it.id }.toSet())
        assertTrue("con su fichero", File(File(raiz, "att"), adjunto).exists())
        assertFalse("y el otro se va", File(File(raiz, "att"), suelto).exists())
        assertEquals(2, motor.agenda.entradas().size)

        motor.deleteMessage(cita)
        assertNull("borrar la nota borra su entrada", motor.agenda.entrada(cita))

        motor.clearConversation(motor.peerId)
        assertTrue(notas().isEmpty())
        assertTrue(motor.agenda.entradas().isEmpty())
        assertFalse(File(File(raiz, "att"), adjunto).exists())
        assertTrue(motor.agenda.proximosInstantes(8, ahora).isEmpty())
    }

    @Test
    fun laFilaHuerfanaDeUnaVersionAnteriorSeLimpia() {
        val id = nota("Dentista", DatosEntrada(cuando = m("2026-05-01T10:00")), en("2026-05-01T08:00"))
        // Una version anterior no conoce la tabla: borra la fila del mensaje y nada mas.
        storage.deleteMessageRow(id)
        assertNotNull(storage.agenda(id))
        motor.recalcularAgenda()
        assertNull(storage.agenda(id))
    }

    @Test
    fun cambiarLaFechaOlvidaLoSaltadoYQuitarlaDejaLaNota() {
        val ahora = en("2026-05-01T08:00")
        val id = nota("Pastilla", DatosEntrada(cuando = m("2026-05-01T09:00"), regla = Regla.deTexto("D;1")), ahora)
        motor.agenda.saltar(id, f("2026-05-01"), ahora)
        motor.agenda.poner(id, DatosEntrada(cuando = m("2026-05-01T09:00"), regla = Regla.deTexto("D;1"), etiqueta = 2), ahora)
        assertEquals("cambiar solo la etiqueta conserva lo saltado", setOf(f("2026-05-01")), motor.agenda.entrada(id)?.excepciones)
        motor.agenda.poner(id, DatosEntrada(cuando = m("2026-05-01T10:00"), regla = Regla.deTexto("D;1")), ahora)
        assertTrue(motor.agenda.entrada(id)!!.excepciones.isEmpty())
        motor.quitarFecha(id)
        assertNull(motor.agenda.entrada(id))
        assertEquals("la nota se queda", "Pastilla", notas().single().body)
        assertNull(notas().single().agenda)
    }

    @Test
    fun unaNotaQueNaceConFecha() {
        val id = motor.guardarNotaConFecha("  Dentista  ", DatosEntrada(cuando = m("2099-10-14T10:30")))!!
        val nota = notas().single()
        assertEquals(id, nota.id)
        assertEquals("Dentista", nota.body)
        assertEquals(m("2099-10-14T10:30"), nota.agenda?.cuando)
        assertNull(motor.guardarNotaConFecha("   ", DatosEntrada()))
    }
}
