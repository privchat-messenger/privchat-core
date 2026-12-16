package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Paquete
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * El paquete (docs/diseno-sin-internet.md §11): crear, importar, importar
 * dos veces, caducar a las épocas, anular a mano, y el primer contacto solo
 * con paquetes. Todo con el bus en memoria apagado para el que «está lejos».
 */
class PaqueteJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        return ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = etiqueta,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-paquete").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, ms: Long = 20_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, peer: String) = m.state.value.messages(peer)
    private fun lejos(m: ChatEngine) = LoopbackNetwork.unregister(m.address)
    private fun vuelve(m: ChatEngine) = LoopbackNetwork.register(m.address) { m.onWire(it) }

    /**
     * Espera a que los dos se hayan cruzado el mapa de capacidades (fase 1 de
     * las llamadas en grupo): es un sobre mas en cada sentido justo despues
     * del primer saludo, y para el otro cuenta como señal de vida, que reaviva
     * su cola. Lo que esta clase mide despues (los sobres de la cola y la
     * epoca de un paquete) parte de una conversacion ya en calma: sin esto,
     * el mapa hace avanzar la conversacion y el paquete caduca. No es por O179.
     */
    private fun asentarCapacidades(a: ChatEngine, b: ChatEngine) {
        espera("los mapas de capacidades se cruzan") { a.oyeNotaVozGrupo(b.peerId) && b.oyeNotaVozGrupo(a.peerId) }
        // Y sus confirmaciones, que van detras.
        Thread.sleep(700)
    }

    private fun emparejados(): Pair<ChatEngine, ChatEngine> {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        asentarCapacidades(ana, bruno)
        ana.sendText(bruno.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        espera("todo confirmado") {
            mensajes(ana, bruno.peerId).all { !it.outgoing || it.state == MessageState.ACKED } &&
                mensajes(bruno, ana.peerId).all { !it.outgoing || it.state == MessageState.ACKED }
        }
        return ana to bruno
    }

    @Test
    fun elFormatoNoSeDistingueDeAleatorioYSoloAbreLaClaveBuena() {
        val clave = CryptoPrimitives.randomBytes(32)
        val sobres = listOf(CryptoPrimitives.randomBytes(1201), CryptoPrimitives.randomBytes(16_561), ByteArray(0))
        val fichero = Paquete.crear(clave, sobres, epoca = 7)
        assertEquals(Paquete.CABECERA_BYTES + Paquete.NONCE_BYTES + 16 + sobres.sumOf { 4 + it.size }, fichero.size)
        // Sin magia: ningún byte fijo al principio. Dos paquetes iguales no se parecen.
        val otro = Paquete.crear(clave, sobres, epoca = 7)
        assertFalse(fichero.copyOfRange(0, 8).contentEquals(otro.copyOfRange(0, 8)))
        assertNull(Paquete.leerCabecera(CryptoPrimitives.randomBytes(32), fichero))
        val cabecera = Paquete.leerCabecera(clave, fichero)!!
        assertEquals(3, cabecera.n)
        assertEquals(7, cabecera.epoca)
        val abierto = Paquete.abrir(cabecera, fichero)
        assertEquals(3, abierto.sobres.size)
        sobres.zip(abierto.sobres).forEach { (a, b) -> assertArrayEquals(a, b) }
        // Un byte tocado en el cuerpo lo tira entero.
        val roto = fichero.copyOf().also { it[it.size - 3] = (it[it.size - 3] + 1).toByte() }
        assertTrue(runCatching { Paquete.abrir(cabecera, roto) }.isFailure)
    }

    @Test
    fun crearImportarYVerloEntregado() {
        val (ana, bruno) = emparejados()
        lejos(bruno)
        ana.sendText(bruno.peerId, "uno")
        ana.sendText(bruno.peerId, "dos")
        ana.sendText(bruno.peerId, "tres")
        val clip = ByteArray(13_000) { (it * 3).toByte() }
        ana.sendAttachment(bruno.peerId, "voz.opus", clip)
        Thread.sleep(500)
        assertFalse(mensajes(bruno, ana.peerId).any { it.body == "uno" })

        val creado = ana.crearPaquete(bruno.peerId)!!
        assertEquals(4, creado.nSobres)
        espera("Ana ve los cuatro congelados") {
            mensajes(ana, bruno.peerId).filter { it.outgoing && it.state != MessageState.ACKED }.let { it.size == 4 && it.all { m -> m.state == MessageState.EN_PAQUETE } }
        }
        assertEquals("activo", ana.paquetesDe(bruno.peerId).single().estado)
        // Nada de eso sale por la cola aunque vuelva el internet y se pulse «Ahora».
        vuelve(bruno)
        ana.retryNow(bruno.peerId, todo = true)
        ana.processRetryTick()
        Thread.sleep(800)
        assertFalse(mensajes(bruno, ana.peerId).any { it.body == "uno" })

        // El fichero llega a mano y se importa.
        val importado = bruno.importarPaquete(creado.fichero)!!
        assertEquals(ana.peerId, importado.peerId)
        assertEquals(4, importado.nSobres)
        assertEquals(4, importado.abiertos)
        espera("Bruno tiene los tres textos y el clip") {
            val ms = mensajes(bruno, ana.peerId)
            ms.map { it.body }.containsAll(listOf("uno", "dos", "tres")) && ms.any { it.attachment?.name == "voz.opus" }
        }
        assertArrayEquals(clip, bruno.readAttachment(mensajes(bruno, ana.peerId).first { it.attachment != null }.attachment!!.id))
        // Los ACK vuelven por el bus (hay internet en ese lado) y el paquete queda entregado.
        espera("Ana ve todo confirmado") { mensajes(ana, bruno.peerId).filter { it.outgoing }.all { it.state == MessageState.ACKED } }
        ana.processRetryTick()
        assertEquals("entregado", ana.paquetesDe(bruno.peerId).single().estado)

        // Importarlo otra vez no hace nada.
        val antes = mensajes(bruno, ana.peerId).size
        val otraVez = bruno.importarPaquete(creado.fichero)!!
        assertEquals(4, otraVez.abiertos)
        assertEquals(antes, mensajes(bruno, ana.peerId).size)
        // Y un fichero cualquiera no es un paquete.
        assertNull(bruno.importarPaquete(CryptoPrimitives.randomBytes(5_000)))
    }

    @Test
    fun siLaConversacionAvanzaPorOtraViaElPaqueteCaducaYNadaSePierde() {
        val (ana, bruno) = emparejados()
        lejos(bruno)
        ana.sendText(bruno.peerId, "para llevar")
        val creado = ana.crearPaquete(bruno.peerId)!!
        assertEquals(1, creado.nSobres)
        vuelve(bruno)
        // Idas y vueltas por el «internet»: cada una es una época. Con tres,
        // el paquete sigue valiendo y lo suyo sigue congelado.
        fun idaYVuelta(i: Int) {
            bruno.sendText(ana.peerId, "ida $i")
            espera("ida $i") { mensajes(ana, bruno.peerId).any { it.body == "ida $i" } }
            ana.sendText(bruno.peerId, "vuelta $i")
            espera("vuelta $i") { mensajes(bruno, ana.peerId).any { it.body == "vuelta $i" } }
        }
        for (i in 1..3) idaYVuelta(i)
        ana.processRetryTick()
        assertEquals("activo", ana.paquetesDe(bruno.peerId).single().estado)
        assertFalse("lo del paquete sigue congelado", mensajes(bruno, ana.peerId).any { it.body == "para llevar" })
        // Con la cuarta y la quinta, el receptor ya no tendría las claves omitidas: el motor lo ve en el tick y lo recifra.
        for (i in 4..5) idaYVuelta(i)
        ana.processRetryTick()
        assertEquals("caducado", ana.paquetesDe(bruno.peerId).single().estado)
        // Recifrado con la sesión de ahora, sale por el bus y llega.
        espera("el texto del paquete llega por el otro camino") { mensajes(bruno, ana.peerId).any { it.body == "para llevar" } }
        espera("y Ana lo ve confirmado") { mensajes(ana, bruno.peerId).first { it.body == "para llevar" }.state == MessageState.ACKED }
        // El fichero viejo, importado tarde, no abre nada y no cuenta como sesión rota.
        // (Ana recifró a las cuatro épocas por margen; el receptor guarda las
        // claves omitidas cinco. Tres idas y vueltas más y ya no las tiene.)
        for (i in 6..8) idaYVuelta(i)
        val tarde = bruno.importarPaquete(creado.fichero)!!
        assertEquals(0, tarde.abiertos)
        assertEquals(1, mensajes(bruno, ana.peerId).count { it.body == "para llevar" })
        assertFalse(bruno.state.value.contacts.first { it.peerId == ana.peerId }.sesionRota)
        // Y la conversación sigue viva después.
        ana.sendText(bruno.peerId, "seguimos")
        espera("seguimos") { mensajes(bruno, ana.peerId).any { it.body == "seguimos" } }
    }

    @Test
    fun anularUnPaqueteLoDevuelveALaCola() {
        val (ana, bruno) = emparejados()
        lejos(bruno)
        ana.sendText(bruno.peerId, "cambio de idea")
        val creado = ana.crearPaquete(bruno.peerId)!!
        assertNotNull(creado)
        vuelve(bruno)
        ana.anularPaquete(creado.id)
        assertEquals("anulado", ana.paquetesDe(bruno.peerId).single().estado)
        espera("llega por el bus") { mensajes(bruno, ana.peerId).any { it.body == "cambio de idea" } }
    }

    @Test
    fun dosPersonasQueNuncaCoincidenSeEmparejanYHablanSoloConPaquetes() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        // Bruno escribe su invitación completa en un papel; Ana la teclea. Nunca hay internet.
        val invitacion = bruno.createInvitation("para ana")
        lejos(ana)
        lejos(bruno)
        ana.addContactFromInvitation(invitacion, "Bruno")
        ana.sendText(bruno.peerId, "primer contacto")
        val primero = ana.crearPaquete(bruno.peerId)!!
        assertEquals(1, primero.nSobres)
        // Bruno aún no conoce a Ana: el paquete abre con la clave de su propia invitación.
        val importado = bruno.importarPaquete(primero.fichero)!!
        assertEquals(ana.peerId, importado.peerId)
        assertEquals(1, importado.abiertos)
        espera("Bruno tiene el primer texto y a Ana como contacto") {
            mensajes(bruno, ana.peerId).any { it.body == "primer contacto" } &&
                bruno.state.value.contacts.any { it.peerId == ana.peerId }
        }
        // La respuesta de Bruno (con su ACK dentro) vuelve en otro paquete.
        bruno.sendText(ana.peerId, "recibido, aquí Bruno")
        Thread.sleep(300)
        val vuelta = bruno.crearPaquete(ana.peerId)!!
        assertTrue("texto y ACK, al menos", vuelta.nSobres >= 2)
        val importado2 = ana.importarPaquete(vuelta.fichero)!!
        assertEquals(bruno.peerId, importado2.peerId)
        espera("Ana lee la respuesta y ve su primer texto confirmado") {
            mensajes(ana, bruno.peerId).any { it.body == "recibido, aquí Bruno" } &&
                mensajes(ana, bruno.peerId).first { it.body == "primer contacto" }.state == MessageState.ACKED
        }
        // A partir de aquí ya se conocen: el siguiente paquete va con la clave del par.
        ana.sendText(bruno.peerId, "segundo")
        val segundo = ana.crearPaquete(bruno.peerId)!!
        // Dos sobres: el texto y el ACK de «recibido, aquí Bruno», que no pudo salir por ningún sitio.
        assertEquals(2, segundo.nSobres)
        assertEquals(2, bruno.importarPaquete(segundo.fichero)!!.abiertos)
        espera("Bruno ve su respuesta confirmada") { mensajes(bruno, ana.peerId).first { it.body == "recibido, aquí Bruno" }.state == MessageState.ACKED }
        espera("segundo") { mensajes(bruno, ana.peerId).any { it.body == "segundo" } }
    }
}
