package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.protocol.PagoPayload
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * La línea de la lista de chats (18-11-2026): cada tipo de mensaje con su
 * icono y su nombre. Antes un lugar salía como `geo:…` en crudo, una foto
 * como «Adjunto: x.jpg» y un pago, una llamada o un mensaje eliminado, en
 * blanco. Sin traductor, los textos son los de reserva en español.
 */
class PreviaListaTest {

    @BeforeTest
    fun sinTraductor() {
        TextosMotor.traductor = null
    }

    private fun msg(
        body: String = "",
        adjunto: AttachmentUi? = null,
        saliente: Boolean = false,
        pago: PagoPayload.Enviado? = null,
        llamada: LlamadaUi? = null,
        borrado: Boolean = false,
    ) = MessageUi(
        id = "m", outgoing = saliente, body = body, attachment = adjunto,
        state = MessageState.ACKED, attemptCount = 0, createdAt = 0.0, time = "12:00",
        borradoRemoto = borrado, pago = pago, llamada = llamada,
    )

    private fun adj(nombre: String, pie: String = "") = AttachmentUi(id = "a", name = nombre, sizeBytes = 1000, pie = pie)

    @Test
    fun textoNormalTalCual() {
        assertEquals("Te llamo mañana", msg("Te llamo mañana").preview())
        // Un geo: dentro de una frase no es «solo un lugar»: se queda como está.
        assertEquals("quedamos en geo:40.4168,-3.7038", msg("quedamos en geo:40.4168,-3.7038").preview())
    }

    @Test
    fun lugarSinNombreYConNombre() {
        assertEquals("📍 Lugar", msg("geo:40.4168,-3.7038?z=15").preview())
        assertEquals("📍 Plaza Mayor", msg("Plaza Mayor\ngeo:40.4155,-3.7074?z=17").preview())
    }

    @Test
    fun adjuntosPorClase() {
        assertEquals("📷 Foto", msg(adjunto = adj("IMG_2041.jpg")).preview())
        assertEquals("📷 Atardecer en el puerto", msg(adjunto = adj("IMG_2041.jpg", pie = "Atardecer en el puerto")).preview())
        assertEquals("🎬 Vídeo", msg(adjunto = adj("video-1.mp4")).preview())
        assertEquals("🎤 Nota de voz", msg(adjunto = adj("nota-voz-123.opus")).preview())
        assertEquals("🎵 cancion.mp3", msg(adjunto = adj("cancion.mp3")).preview())
        assertEquals("✨ Pegatina", msg(adjunto = adj("pegatina-gato.webp")).preview())
        assertEquals("🎞️ GIF", msg(adjunto = adj("gif-baile.gif")).preview())
        assertEquals("📄 factura.pdf", msg(adjunto = adj("factura.pdf")).preview())
        assertEquals("📎 mapas-de-europa.mbtiles", msg(adjunto = adj("mapas-de-europa.mbtiles")).preview())
    }

    /** O217: la línea de una llamada de grupo dice si es una videollamada; la de un directo, que es un directo. */
    @Test
    fun llamadasDeGrupo() {
        fun sala(conVideo: Boolean, directo: Boolean = false) = MessageUi(
            id = "m", outgoing = false, body = "", attachment = null,
            state = MessageState.ACKED, attemptCount = 0, createdAt = 0.0, time = "12:00",
            sala = SalaUi("00112233445566778899aabbccddeeff", "autor", 1, 0, conVideo = conVideo, directo = directo),
        )
        assertEquals("📞 Llamada de grupo", sala(conVideo = false).preview())
        assertEquals("📹 Videollamada de grupo", sala(conVideo = true).preview())
        assertEquals("🔴 Directo", sala(conVideo = true, directo = true).preview())
        // Y el aviso (la notificación), lo mismo.
        assertEquals("📞 Llamada de grupo", TextoAviso.deSala())
        assertEquals("📹 Videollamada de grupo", TextoAviso.deSala(conVideo = true))
    }

    @Test
    fun llamadas() {
        assertEquals("📞 Llamada de voz", msg(llamada = LlamadaUi(true, "hecha", 75, false)).preview())
        assertEquals("📹 Videollamada", msg(llamada = LlamadaUi(false, "hecha", 75, true)).preview())
        assertEquals("📞 Llamada perdida", msg(llamada = LlamadaUi(false, "perdida", 0, false)).preview())
        assertEquals("📹 Llamada perdida", msg(llamada = LlamadaUi(false, "perdida", 0, true)).preview())
    }

    @Test
    fun pagos() {
        val p = PagoPayload.Enviado(ByteArray(16), 250_000_000_000L, ByteArray(32), emptyList())
        assertEquals("💰 Monero enviado: 0.25 XMR", msg(saliente = true, pago = p).preview())
        assertEquals("💰 Monero recibido: 0.25 XMR", msg(saliente = false, pago = p).preview())
    }

    @Test
    fun importesDeMonero() {
        assertEquals("1.5", textoXmr(1_500_000_000_000L))
        assertEquals("2", textoXmr(2_000_000_000_000L))
        assertEquals("0.000000000001", textoXmr(1L))
        assertEquals("12.3456", textoXmr(12_345_600_000_000L))
    }

    @Test
    fun avisosComoLaLista() {
        assertEquals("📍 Plaza Mayor", TextoAviso.deTexto("Plaza Mayor\ngeo:40.4155,-3.7074?z=17"))
        assertEquals("Hola", TextoAviso.deTexto("Hola"))
        assertEquals("📷 Foto", TextoAviso.deAdjunto("IMG_2041.jpg", "", unaVez = false))
        assertEquals("📷 Atardecer", TextoAviso.deAdjunto("IMG_2041.jpg", "Atardecer", unaVez = false))
        // Una foto de un solo uso nunca enseña su pie en el aviso.
        assertEquals("📷 Foto de un solo uso", TextoAviso.deAdjunto("IMG_2041.jpg", "secreto", unaVez = true))
        assertEquals("📄 factura.pdf", TextoAviso.deAdjunto("factura.pdf", "", unaVez = false))
        assertEquals("💰 Monero recibido: 0.25 XMR", TextoAviso.dePagoRecibido(250_000_000_000L))
        assertEquals("📞 Llamada perdida", TextoAviso.deLlamadaPerdida(conVideo = false))
        assertEquals("📹 Llamada perdida", TextoAviso.deLlamadaPerdida(conVideo = true))
        assertEquals("📊 ¿Cenamos el viernes?", TextoAviso.deEncuesta("¿Cenamos el viernes?"))
    }

    @Test
    fun mensajeEliminado() {
        assertEquals("🚫 Mensaje eliminado", msg(borrado = true).preview())
    }
}
