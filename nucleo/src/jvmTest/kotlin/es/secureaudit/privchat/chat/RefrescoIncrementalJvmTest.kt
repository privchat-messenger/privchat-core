package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.agenda.DatosEntrada
import es.secureaudit.privchat.agenda.Fecha
import es.secureaudit.privchat.agenda.Momento
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.random.Random

/**
 * El refresco incremental (2.24.0, docs/diagnostico-fluidez-calculadora.md
 * §3.4 y acta §7.8): **lo que publica `refresh()` reutilizando lo que no ha
 * cambiado tiene que ser idéntico a lo que publicaría releyéndolo todo**.
 *
 * Tres motores reales (Ana, Bea y Carlos) por el bus local, SQLCipher de
 * verdad, con un grupo de los tres. Miles de eventos al azar con semilla
 * fija: textos en los dos sentidos, citas, reacciones, ediciones, borrados,
 * efímeros, grupos y sus copias, encuestas, Mis notas con agenda, adjuntos,
 * fijar, pendiente, recordatorios, renombrar, bloquear, fondo, leer,
 * rellenos (señal de vida, curación), «Arreglar la conversación», vaciar y
 * ticks de la cola. Tras cada evento, en Ana y en Bea: un `refresh()` normal
 * y otro con [ChatEngine.refrescoSinCache], y los dos `ChatState` iguales.
 *
 * Los motores siguen trabajando en sus hilos (entregas, ACK, tick), así que
 * entre los dos refrescos puede colarse una escritura: la comparación se
 * repite unas veces antes de darla por mala. Un fallo de la caché no se
 * arregla solo (nada vuelve a invalidar esa conversación), así que sigue
 * fallando en todos los intentos.
 */
class RefrescoIncrementalJvmTest {

    private class Motor(val nombre: String, val engine: ChatEngine) {
        val peerId: String get() = engine.peerId
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<Motor>()

    private fun crearMotor(etiqueta: String): Motor {
        val identity = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val engine = ChatEngine(
            identity = identity,
            prekeys = prekeys,
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = etiqueta,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        )
        engine.direccionesLocalesPermitidas = true
        engine.start()
        return Motor(etiqueta, engine).also { motores.add(it) }
    }

    private lateinit var ana: Motor
    private lateinit var bea: Motor
    private lateinit var carlos: Motor
    private var grupo: String? = null

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-refresco").toFile()
        ana = crearMotor("Ana")
        bea = crearMotor("Bea")
        carlos = crearMotor("Carlos")
        ana.engine.addContactFromInvitation(bea.engine.createInvitation("Ana"), "Bea")
        ana.engine.addContactFromInvitation(carlos.engine.createInvitation("Ana"), "Carlos")
        espera("sesiones con Bea y Carlos") {
            ana.engine.state.value.contacts.count { it.tieneSesion } >= 2
        }
        // Bea y Carlos se conocen por el grupo (presentación del admin).
        val g = ana.engine.createGroup("Los tres", listOf(bea.peerId, carlos.peerId))
        espera("invitación del grupo en Bea y Carlos") {
            bea.engine.state.value.grupo(g)?.pendienteAceptar == true &&
                carlos.engine.state.value.grupo(g)?.pendienteAceptar == true
        }
        bea.engine.acceptGroupInvitation(g)
        carlos.engine.acceptGroupInvitation(g)
        espera("lista de los tres en todos") {
            listOf(ana, bea, carlos).all { it.engine.state.value.grupo(g)?.miembrosActivos == 3 }
        }
        grupo = g
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.engine.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, ms: Long = 60_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(50)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    // ---------------- La comparación ----------------

    /** Null si los dos refrescos coinciden; si no, dónde difieren. */
    private fun diferencia(a: ChatState, b: ChatState): String? {
        if (a == b) return null
        if (a.conversations.keys != b.conversations.keys) {
            return "conversaciones distintas: ${a.conversations.keys - b.conversations.keys} / ${b.conversations.keys - a.conversations.keys}"
        }
        for ((chat, lista) in a.conversations) {
            val otra = b.conversations.getValue(chat)
            if (lista == otra) continue
            if (lista.size != otra.size) return "chat ${chat.take(8)}: ${lista.size} mensajes con caché, ${otra.size} sin ella"
            val i = lista.indices.first { lista[it] != otra[it] }
            return "chat ${chat.take(8)}, mensaje $i:\n  con caché: ${lista[i]}\n  sin caché: ${otra[i]}"
        }
        if (a.contacts != b.contacts) {
            val i = a.contacts.indices.firstOrNull { it >= b.contacts.size || a.contacts[it] != b.contacts[it] }
            return "contactos (índice $i):\n  con caché: ${i?.let { a.contacts.getOrNull(it) }}\n  sin caché: ${i?.let { b.contacts.getOrNull(it) }}"
        }
        if (a.grupos != b.grupos) return "grupos:\n  con caché: ${a.grupos}\n  sin caché: ${b.grupos}"
        if (a.notas != b.notas) return "notas:\n  con caché: ${a.notas}\n  sin caché: ${b.notas}"
        return "otra parte del estado (historias, invitaciones, restauración)"
    }

    /** Compara el refresco normal con el completo; reintenta por si una escritura se coló entre los dos. */
    private fun comparar(m: Motor, evento: Int, descripcion: String, semilla: Int) {
        var ultima: String? = null
        repeat(40) {
            m.engine.refresh()
            val conCache = m.engine.state.value
            m.engine.refrescoSinCache = true
            try {
                m.engine.refresh()
            } finally {
                m.engine.refrescoSinCache = false
            }
            val sinCache = m.engine.state.value
            ultima = diferencia(conCache, sinCache) ?: return
            Thread.sleep(25)
        }
        fail("semilla $semilla, evento $evento ($descripcion), en ${m.nombre}: el refresco incremental difiere del completo\n$ultima")
    }

    // ---------------- Los eventos ----------------

    private val emojis = listOf("👍", "❤️", "😂", "")

    private fun algunMensaje(r: Random, m: Motor, chat: String, propio: Boolean? = null): MessageUi? {
        val lista = m.engine.state.value.messages(chat)
            .filter { it.attachment?.enCurso != true }
            .filter { propio == null || it.outgoing == propio }
        return if (lista.isEmpty()) null else lista[r.nextInt(lista.size)]
    }

    private fun evento(r: Random, n: Int): String {
        val g = grupo!!
        val par = listOf(ana to bea, bea to ana, ana to carlos, carlos to ana).let { it[r.nextInt(it.size)] }
        val (de, a) = par
        return when (r.nextInt(100)) {
            in 0..21 -> {
                val cita = if (r.nextInt(4) == 0) algunMensaje(r, de, a.peerId)?.id else null
                de.engine.sendText(a.peerId, "texto $n de ${de.nombre}", replyTo = cita)
                "texto ${de.nombre}→${a.nombre}${if (cita != null) " con cita" else ""}"
            }
            in 22..31 -> {
                val quien = listOf(ana, bea, carlos)[r.nextInt(3)]
                val cita = if (r.nextInt(4) == 0) algunMensaje(r, quien, g)?.id else null
                quien.engine.sendGroupText(g, "grupo $n de ${quien.nombre}", replyTo = cita)
                "texto de grupo de ${quien.nombre}${if (cita != null) " con cita" else ""}"
            }
            in 32..38 -> {
                val msg = algunMensaje(r, de, a.peerId) ?: return "reacción sin mensajes"
                de.engine.reaccionar(a.peerId, msg.id, emojis[r.nextInt(emojis.size)])
                "reacción ${de.nombre} en el chat con ${a.nombre}"
            }
            in 39..41 -> {
                val quien = listOf(ana, bea)[r.nextInt(2)]
                val msg = algunMensaje(r, quien, g) ?: return "reacción de grupo sin mensajes"
                quien.engine.reaccionarEnGrupo(g, msg.id, emojis[r.nextInt(emojis.size)])
                "reacción de grupo de ${quien.nombre}"
            }
            in 42..45 -> {
                val msg = algunMensaje(r, de, a.peerId, propio = true)?.takeIf { it.attachment == null } ?: return "edición sin mensajes propios"
                de.engine.editarMensaje(a.peerId, msg.id, "editado $n")
                "edición de ${de.nombre} en el chat con ${a.nombre}"
            }
            in 46..48 -> {
                val msg = algunMensaje(r, de, a.peerId) ?: return "borrado sin mensajes"
                de.engine.deleteMessage(msg.id)
                "borrado local de ${de.nombre}"
            }
            in 49..55 -> {
                val texto = "nota $n"
                if (r.nextBoolean()) {
                    ana.engine.sendText(ana.peerId, texto)
                    "nota de Ana"
                } else {
                    ana.engine.guardarNotaConFecha(
                        texto,
                        DatosEntrada(cuando = Momento(Fecha(2027, 1 + r.nextInt(12), 1 + r.nextInt(28)), r.nextInt(1440))),
                    )
                    "nota con fecha de Ana"
                }
            }
            in 56..58 -> {
                val nota = algunMensaje(r, ana, ana.peerId) ?: return "agenda sin notas"
                when (r.nextInt(3)) {
                    0 -> ana.engine.marcarHecha(nota.id, r.nextBoolean())
                    1 -> ana.engine.setRecordatorio(nota.id, if (r.nextBoolean()) 1_900_000_000.0 + r.nextInt(1000) else null)
                    else -> ana.engine.setMensajeFijado(nota.id, r.nextBoolean())
                }
                "agenda o fijado en Mis notas"
            }
            in 59..63 -> {
                val tam = if (r.nextInt(5) == 0) 300_000 else 2_000 + r.nextInt(5_000)
                de.engine.sendAttachment(a.peerId, "f$n.bin", ByteArray(tam) { (it * 31 + n).toByte() })
                "adjunto de $tam B ${de.nombre}→${a.nombre}"
            }
            in 64..66 -> {
                val msg = algunMensaje(r, de, a.peerId) ?: return "fijar sin mensajes"
                if (r.nextBoolean()) de.engine.setMensajeFijado(msg.id, r.nextBoolean()) else de.engine.setMensajePendiente(msg.id, r.nextBoolean())
                "fijar o pendiente en ${de.nombre}"
            }
            in 67..68 -> {
                de.engine.renameContact(a.peerId, "${a.nombre} ${r.nextInt(5)}")
                "renombrar ${a.nombre} en ${de.nombre}"
            }
            in 69..69 -> {
                val bloquear = r.nextInt(3) == 0
                de.engine.setBloqueado(a.peerId, bloquear)
                if (bloquear) de.engine.setBloqueado(a.peerId, false)
                "bloquear y desbloquear a ${a.nombre} en ${de.nombre}"
            }
            in 70..71 -> {
                de.engine.setChatBackground(a.peerId, if (r.nextBoolean()) "fondo${r.nextInt(3)}" else null)
                "fondo del chat en ${de.nombre}"
            }
            in 72..75 -> {
                de.engine.markRead(a.peerId)
                "leer el chat con ${a.nombre} en ${de.nombre}"
            }
            in 76..83 -> {
                de.engine.sendDummy(a.peerId)
                "relleno ${de.nombre}→${a.nombre}"
            }
            in 84..85 -> {
                de.engine.arreglarConversacion(a.peerId)
                "«Arreglar la conversación» de ${de.nombre} con ${a.nombre}"
            }
            in 86..87 -> {
                if (r.nextInt(2) == 0) {
                    ana.engine.crearEncuesta(g, "¿encuesta $n?", listOf("sí", "no", "quizá"), r.nextBoolean())
                    "encuesta de Ana"
                } else {
                    val enc = ana.engine.state.value.messages(g).filter { it.encuesta != null }.let { if (it.isEmpty()) null else it[r.nextInt(it.size)] }
                        ?: return "voto sin encuestas"
                    val quien = listOf(ana, bea)[r.nextInt(2)]
                    quien.engine.votar(g, enc.id, listOf(r.nextInt(3)))
                    "voto de ${quien.nombre}"
                }
            }
            in 88..89 -> {
                val segundos = if (r.nextBoolean()) 3_600 else null
                de.engine.setEphemeralTtl(a.peerId, segundos)
                "efímeros ${if (segundos != null) "puestos" else "quitados"} en ${de.nombre} con ${a.nombre}"
            }
            in 90..90 -> {
                if (r.nextInt(4) == 0) {
                    de.engine.clearConversation(a.peerId)
                    "vaciar el chat con ${a.nombre} en ${de.nombre}"
                } else {
                    "vaciar (saltado)"
                }
            }
            in 91..92 -> {
                de.engine.setGroupEphemeralTtl(g, if (r.nextBoolean()) 3_600 else null)
                "efímeros del grupo"
            }
            in 93..94 -> {
                ana.engine.renameGroupLocal(g, "Los tres ${r.nextInt(4)}")
                "renombrar el grupo en Ana"
            }
            else -> {
                de.engine.processRetryTick()
                "tick de la cola de ${de.nombre}"
            }
        }
    }

    private fun recorrer(semilla: Int, eventos: Int) {
        val r = Random(semilla)
        for (n in 1..eventos) {
            val descripcion = runCatching { evento(r, n) }.getOrElse { "evento que lanzó ${it::class.simpleName}" }
            // Lo que el evento dispara en los hilos del motor (entrega, ACK, refresco diferido).
            Thread.sleep(if (n % 10 == 0) 150 else 20)
            comparar(ana, n, descripcion, semilla)
            comparar(bea, n, descripcion, semilla)
            if (n % 50 == 0) comparar(carlos, n, descripcion, semilla)
        }
        val aciertos = ana.engine.aciertosCache + bea.engine.aciertosCache
        System.err.println("RESULTADO refresco incremental: semilla $semilla, $eventos eventos, igual en todos; conversaciones reutilizadas: $aciertos")
        // Si la caché no se usara, la igualdad no demostraría nada.
        assertTrue("la caché no se reutilizó nunca", aciertos > eventos)
    }

    @Test fun semilla1() = recorrer(1, EVENTOS)
    @Test fun semilla2() = recorrer(2, EVENTOS)
    @Test fun semilla3() = recorrer(3, EVENTOS)

    private companion object {
        const val EVENTOS = 2_000
    }
}
