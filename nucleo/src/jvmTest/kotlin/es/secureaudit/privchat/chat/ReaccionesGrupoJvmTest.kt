package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Reacciones en grupo (docs/diseno-reacciones.md §6).
 *
 * Dos cosas, en este orden:
 *
 * 1. **Medir el coste.** Un grupo va por abanico: una copia cifrada por
 *    miembro. La pregunta era si una reaccion cuesta lo mismo que un mensaje,
 *    y aqui se mide de verdad contra `bytes_enviados`, el contador que el
 *    propio grupo ya lleva.
 * 2. **Que se sumen.** En un grupo la reaccion de un miembro **no puede
 *    borrar** la de otro. Solo sustituye la suya.
 */
class ReaccionesGrupoJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        return ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-reac-grupo").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    /** Admin con dos miembros dentro y la lista ya repartida. */
    private fun grupoDeTres(): Triple<ChatEngine, ChatEngine, ChatEngine> {
        val admin = motor("admin")
        val ana = motor("ana")
        val bruno = motor("bruno")
        for (m in listOf(ana, bruno)) {
            m.addContactFromInvitation(admin.createInvitation("m"), "Admin")
            m.sendText(admin.peerId, "hola")
        }
        espera("el admin conoce a los dos") { admin.state.value.contacts.size == 2 }
        val ids = admin.state.value.contacts.map { it.peerId }
        admin.createGroup("Grupo", ids)
        espera("los dos tienen el grupo") {
            ana.state.value.grupos.isNotEmpty() && bruno.state.value.grupos.isNotEmpty()
        }
        val gid = admin.state.value.grupos.first().groupId
        ana.acceptGroupInvitation(gid)
        bruno.acceptGroupInvitation(gid)
        espera("los dos activos en la lista del admin") {
            admin.state.value.grupo(gid)?.miembrosActivos == 3
        }
        return Triple(admin, ana, bruno)
    }

    @Test
    fun elCosteDeUnaReaccionEsElMismoQueElDeUnMensaje() {
        val (admin, _, _) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId

        fun bytes() = admin.state.value.grupo(gid)!!.bytesEnviados

        // Esperar a que el contador SE ESTABILICE, no a que suba: el abanico
        // encola una copia por miembro y leer tras la primera daria la mitad
        // del coste. La primera version de esta prueba tenia justo ese fallo.
        fun bytesEstables(): Long {
            var ultimo = bytes()
            var iguales = 0
            val limite = System.currentTimeMillis() + 30_000
            while (System.currentTimeMillis() < limite) {
                Thread.sleep(150)
                val ahora = bytes()
                if (ahora == ultimo) {
                    if (++iguales >= 6) return ahora
                } else {
                    ultimo = ahora
                    iguales = 0
                }
            }
            return ultimo
        }

        val base = bytesEstables()
        admin.sendGroupText(gid, "un mensaje cualquiera")
        espera("el texto empieza a salir") { bytes() > base }
        val costeTexto = bytesEstables() - base

        val msgId = admin.state.value.messages(gid).first { it.body == "un mensaje cualquiera" }.id
        val antesReaccion = bytesEstables()
        admin.reaccionarEnGrupo(gid, msgId, "👍")
        espera("la reaccion empieza a salir") { bytes() > antesReaccion }
        val costeReaccion = bytesEstables() - antesReaccion

        println("COSTE MEDIDO en un grupo de 3 (dos copias por envio):")
        println("  un mensaje de texto : $costeTexto bytes")
        println("  una reaccion        : $costeReaccion bytes")

        // Los buckets son de tamaño fijo, asi que una reaccion pesa
        // exactamente lo que un mensaje corto: ni mas, ni menos.
        assertEquals(
            "una reaccion tiene que costar lo mismo que un mensaje",
            costeTexto,
            costeReaccion,
        )
    }

    @Test
    fun enUnGrupoLasReaccionesSeSumanYNoSePisan() {
        val (admin, ana, bruno) = grupoDeTres()
        val gid = admin.state.value.grupos.first().groupId
        admin.sendGroupText(gid, "quedamos el jueves")
        espera("les llega a los dos") {
            ana.state.value.messages(gid).any { it.body == "quedamos el jueves" } &&
                bruno.state.value.messages(gid).any { it.body == "quedamos el jueves" }
        }
        val idEnAna = ana.state.value.messages(gid).first { it.body == "quedamos el jueves" }.id
        val idEnBruno = bruno.state.value.messages(gid).first { it.body == "quedamos el jueves" }.id

        fun fichasEnAdmin() = admin.state.value.messages(gid)
            .firstOrNull { it.body == "quedamos el jueves" }?.reacciones.orEmpty()

        // Ana pone el pulgar.
        ana.reaccionarEnGrupo(gid, idEnAna, "👍")
        espera("el admin ve el pulgar de Ana") { fichasEnAdmin().any { it.emoji == "👍" } }

        // Y Bruno pone otro DISTINTO: tiene que SUMARSE, no sustituir al de Ana.
        bruno.reaccionarEnGrupo(gid, idEnBruno, "😂")
        espera("el admin ve las dos") { fichasEnAdmin().size == 2 }
        val emojis = fichasEnAdmin().map { it.emoji }.toSet()
        assertEquals(
            "la de Bruno no puede borrar la de Ana",
            setOf("👍", "😂"),
            emojis,
        )

        // Y si los dos ponen el MISMO, cuenta dos, no una.
        bruno.reaccionarEnGrupo(gid, idEnBruno, "👍")
        espera("las dos son ya el mismo emoji") { fichasEnAdmin().size == 1 }
        assertEquals(
            "dos personas con el mismo emoji cuentan dos",
            2,
            fichasEnAdmin().single().cuantas,
        )
    }
}
