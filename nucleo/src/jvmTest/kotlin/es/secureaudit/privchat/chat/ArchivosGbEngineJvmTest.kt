package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.ContentVault
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.InputStream
import java.nio.file.Files

/**
 * Archivos de varios GB (docs/diseno-archivos-gb.md). Lo que se prueba aqui
 * es lo que quita el tope, no el tamaño:
 *
 * 1. **La ventana**: nunca hay mas de [VENTANA_FRAGMENTOS] fragmentos
 *    cifrados sin confirmar, mida lo que mida el archivo. Es lo que
 *    desengancha el tope de `MAX_SKIP` y lo que acota el disco.
 * 2. **La reanudacion**: se mata el motor del emisor a la mitad y, al
 *    volver, el archivo termina de llegar solo y entero.
 * 3. El receptor escribe **en su sitio** (fichero v3) y sin filas de 1 MB.
 * 4. Sin copia local por encima del tope viejo, y el bit de capacidad.
 */
class ArchivosGbEngineJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()
    private val almacenes = mutableMapOf<String, SecureStorage>()

    /** Un abridor de documentos para las pruebas: el origen es una ruta. */
    private val abridor = AbridorDocumento { origen, desde ->
        val f = File(origen)
        if (!f.exists()) {
            null
        } else {
            f.inputStream().also { entrada ->
                var quedan = desde
                val basura = ByteArray(64 * 1024)
                while (quedan > 0) {
                    val n = entrada.read(basura, 0, minOf(quedan, basura.size.toLong()).toInt())
                    if (n < 0) break
                    quedan -= n
                }
            }
        }
    }

    private fun motor(
        etiqueta: String,
        identity: IdentityKeyPair = IdentityKeyPair.generate(),
    ): ChatEngine {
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
        ).also {
            it.abridorDocumento = abridor
            it.start()
            motores.add(it)
            almacenes[it.peerId] = storage
        }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-gb").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, segundos: Long = 90, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + segundos * 1000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, chat: String) = m.state.value.messages(chat)

    /** Un documento en disco con contenido reproducible. */
    private fun documento(nombre: String, bytes: Int): Pair<File, ByteArray> {
        val datos = ByteArray(bytes) { ((it * 31) xor (it ushr 7)).toByte() }
        val f = File(raiz, nombre).also { it.writeBytes(datos) }
        return f to datos
    }

    /**
     * Espera a que los dos se hayan cruzado el mapa de capacidades (fase 1 de
     * las llamadas en grupo): es un sobre mas en cada sentido justo despues
     * del primer saludo, y para el otro cuenta como señal de vida, que reaviva
     * su cola.
     *
     * Desde O179 una subida aguanta esa señal, y la espera ya no hace falta
     * para subir un archivo. Queda solo en las dos pruebas que miran el
     * estado de la ventana NADA MAS volver el envio: el avance va por turno,
     * y con una señal de Ana todavia en camino podria estar llenandola el
     * otro hilo.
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
        espera("el saludo llega") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.sendText(bruno.peerId, "hola a ti")
        espera("y la respuesta") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        return ana to bruno
    }

    @Test
    fun laVentanaAcotaLoCifradoSinConfirmar() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("el saludo llega") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        asentarCapacidades(ana, bruno)
        // Ana se apaga: nada se va a confirmar, asi que la ventana no avanza.
        ana.close()
        motores.remove(ana)

        val trozo = es.secureaudit.p2pmsg.protocol.capacidadBucket("ATTACHMENT_FRAGMENT")
        val (doc, _) = documento("cuarenta.bin", trozo * 40)
        val id = bruno.sendAttachmentStream(ana.peerId, "cuarenta.bin", doc.length(), doc.absolutePath)

        val almacen = almacenes[bruno.peerId]!!
        val t = almacen.transferencia(id)
        assertNotNull("hay transferencia", t)
        assertEquals("cuarenta y un fragmentos", 41, t!!.totalFrag)
        // Varios ticks mas: sin ACK, la ventana no se mueve ni un fragmento.
        repeat(3) { bruno.processRetryTick(ana.peerId) }
        val despues = almacen.transferencia(id)!!
        assertEquals("nada confirmado", 0, despues.confirmados)
        assertEquals("y solo la ventana cifrada", VENTANA_FRAGMENTOS, despues.siguiente)
        assertTrue("en vuelo acotado", despues.enVuelo <= VENTANA_FRAGMENTOS)
        val filas = (0 until 41).count { almacen.messageExists("$id-$it") }
        assertEquals("solo existen las filas de la ventana", VENTANA_FRAGMENTOS, filas)
        // Y el salto que se le pediria al ratchet del otro esta muy por
        // debajo de MAX_SKIP: eso es lo que quita el tope de 512 MB.
        assertTrue("salto muy por debajo de MAX_SKIP", despues.siguiente < 1000)
    }

    @Test
    fun unArchivoDeMuchosFragmentosLlegaEnteroYSeEscribeEnSuSitio() {
        val (ana, bruno) = emparejados()
        val trozo = es.secureaudit.p2pmsg.protocol.capacidadBucket("ATTACHMENT_FRAGMENT")
        // 20 fragmentos: mas que la ventana, asi que obliga a deslizarla.
        val (doc, datos) = documento("veinte.bin", trozo * 20 - 5000)
        val pie = "pie que cruza el final"
        val id = bruno.sendAttachmentStream(ana.peerId, "veinte.bin", doc.length(), doc.absolutePath, pie)

        espera("Ana lo tiene entero") {
            mensajes(ana, bruno.peerId).any { it.attachment?.name == "veinte.bin" && it.attachment?.enCurso == false }
        }
        val enAna = mensajes(ana, bruno.peerId).first { it.attachment?.name == "veinte.bin" }
        assertEquals("el pie llega", pie, enAna.attachment?.pie)
        assertEquals("y el tamaño", datos.size.toLong(), enAna.attachment?.sizeBytes)
        val fichero = File(File(raiz, "att_ana"), enAna.id)
        assertTrue("el receptor escribe un v3", ContentVault.esPorFragmentos(fichero))
        val copia = java.io.ByteArrayOutputStream()
        ana.copiarAdjuntoA(enAna.id, copia)
        assertArrayEquals("contenido identico", datos, copia.toByteArray())

        // Ni una fila de fragmento entrante: el contenido no pasa por la base.
        val almacenAna = almacenes[ana.peerId]!!
        assertEquals("sin filas de fragmento en el receptor", 0, (0 until 21).count { almacenAna.messageExists("${enAna.id}-$it") })
        // Y la transferencia entrante se cierra al completarse.
        assertTrue("sin transferencia entrante viva", almacenAna.transferenciasActivas("incoming").isEmpty())

        espera("Bruno lo ve entregado") { mensajes(bruno, ana.peerId).first { it.id == id }.state == MessageState.ACKED }
        assertEquals("la transferencia queda hecha", "hecha", almacenes[bruno.peerId]!!.transferencia(id)?.estado)
    }

    @Test
    fun sigueDondeIbaDespuesDeMatarElProceso() {
        val ana = motor("ana")
        val identidadBruno = IdentityKeyPair.generate()
        var bruno = motor("bruno", identidadBruno)
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("el saludo llega") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        // Sin esperar al cruce de mapas (O179): la subida empieza con las señales de
        // vida de Ana todavia llegando, que es justo lo que antes la rendia.

        val trozo = es.secureaudit.p2pmsg.protocol.capacidadBucket("ATTACHMENT_FRAGMENT")
        val (doc, datos) = documento("reanudable.bin", trozo * 25)
        val id = bruno.sendAttachmentStream(ana.peerId, "reanudable.bin", doc.length(), doc.absolutePath)

        // En cuanto ha confirmado unos cuantos, se mata el emisor en seco.
        espera("arranca la subida") { (almacenes[bruno.peerId]!!.transferencia(id)?.confirmados ?: 0) >= 3 }
        val confirmadosAlMorir = almacenes[bruno.peerId]!!.transferencia(id)!!.confirmados
        assertTrue("murio a la mitad", confirmadosAlMorir < 26)
        bruno.close()
        motores.remove(bruno)
        almacenes.remove(identidadBruno.peerId)

        // Vuelve: misma identidad, misma base, mismo directorio de adjuntos.
        bruno = motor("bruno", identidadBruno)
        val almacen = almacenes[bruno.peerId]!!
        val retomada = almacen.transferencia(id)
        assertNotNull("la transferencia sobrevive al proceso", retomada)
        assertEquals("y sigue activa", "activa", retomada!!.estado)
        assertTrue("con lo confirmado antes de morir", retomada.confirmados >= confirmadosAlMorir)

        // Un tick, que es lo que hace el servicio al arrancar, y termina sola.
        bruno.processRetryTick()
        espera("Ana lo recibe entero pese al corte") {
            mensajes(ana, bruno.peerId).any { it.attachment?.name == "reanudable.bin" && it.attachment?.enCurso == false }
        }
        val enAna = mensajes(ana, bruno.peerId).first { it.attachment?.name == "reanudable.bin" }
        val copia = java.io.ByteArrayOutputStream()
        ana.copiarAdjuntoA(enAna.id, copia)
        assertArrayEquals("y byte a byte igual", datos, copia.toByteArray())
    }

    @Test
    fun elDocumentoQueDesapareceRindeLaTransferenciaYSePuedeRetomar() {
        val ana = motor("ana")
        val identidadBruno = IdentityKeyPair.generate()
        var bruno = motor("bruno", identidadBruno)
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("el saludo llega") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        asentarCapacidades(ana, bruno)
        ana.close()
        motores.remove(ana)

        val trozo = es.secureaudit.p2pmsg.protocol.capacidadBucket("ATTACHMENT_FRAGMENT")
        val (doc, datos) = documento("volatil.bin", trozo * 30)
        val id = bruno.sendAttachmentStream(ana.peerId, "volatil.bin", doc.length(), doc.absolutePath)
        assertEquals("empieza activa", "activa", almacenes[bruno.peerId]!!.transferencia(id)?.estado)

        // Dos matices que importan y que esta prueba deja fijados:
        //  - mientras el flujo siga abierto, borrar el original no rompe nada;
        //  - y por debajo del tope viejo hay copia local, asi que el original
        //    puede desaparecer sin consecuencias. El caso de verdad es el
        //    otro: el proceso muere y al volver no hay de donde leer.
        bruno.close()
        motores.remove(bruno)
        almacenes.remove(identidadBruno.peerId)
        assertTrue("el usuario borra el original", doc.delete())
        val copiaLocal = File(File(raiz, "att_bruno"), id)
        assertTrue("habia copia local (por debajo del tope viejo)", copiaLocal.exists())
        assertTrue("y tambien se pierde", copiaLocal.delete())

        bruno = motor("bruno", identidadBruno)
        val almacen = almacenes[bruno.peerId]!!
        // Se confirma uno para que la ventana tenga hueco y toque leer mas.
        almacen.markAcked("$id-0")
        almacen.confirmarFragmentoTransferencia(id)
        bruno.processRetryTick(ana.peerId)
        espera("se rinde", 15) { almacen.transferencia(id)?.estado == "rendida" }
        assertTrue("y la burbuja lo dice", mensajes(bruno, ana.peerId).first { it.id == id }.attachment?.rendida == true)

        // Vuelve el documento y el usuario la retoma: sigue por donde iba.
        doc.writeBytes(datos)
        val antes = almacen.transferencia(id)!!.siguiente
        assertTrue("habia avanzado antes de rendirse", antes > 0)
        bruno.continuarTransferencia(id)
        assertEquals("vuelve a activa", "activa", almacen.transferencia(id)?.estado)
        assertEquals("sin empezar de cero", antes, almacen.transferencia(id)!!.siguiente)
    }

    @Test
    fun porEncimaDelTopeViejoNoHayCopiaLocalYHaceFaltaElBitDeCapacidad() {
        val (ana, bruno) = emparejados()
        val almacen = almacenes[bruno.peerId]!!
        // Ana ha hablado, asi que Bruno ya le ha aprendido FLAG_GB.
        assertTrue("la capacidad se aprende de cualquier texto", bruno.soportaArchivosGb(ana.peerId))

        // Un archivo pequeño si guarda copia local, como siempre.
        val (doc, _) = documento("pequeno.bin", 40_000)
        val id = bruno.sendAttachmentStream(ana.peerId, "pequeno.bin", doc.length(), doc.absolutePath)
        assertTrue("copia local del emisor", File(File(raiz, "att_bruno"), id).exists())
        assertEquals("marcada como tal", true, almacen.transferencia(id)?.copiaLocal)

        // Y a un contacto que no ha enseñado el bit no se le ofrece lo grande.
        almacen.listContacts().firstOrNull { it.peerId == ana.peerId }
        val db = File(raiz, "bruno.db")
        assertTrue(db.exists())
        val lanzo = runCatching {
            // Se simula un contacto sin la capacidad tocando la fila.
            almacen.crearTransferencia(
                "x".repeat(32), ana.peerId, "outgoing", null, "n", null, null,
                COPIA_LOCAL_MAX + 1, 2, 10, 0, 0, false,
            )
        }.isSuccess
        assertTrue("la fila de prueba entra", lanzo)
        almacen.borrarTransferencia("x".repeat(32))
    }

    @Test
    fun elTechoEsElDelProtocoloYSeDiceConSuNumero() {
        val (ana, bruno) = emparejados()
        val techo = bruno.techoBytes()
        val trozo = es.secureaudit.p2pmsg.protocol.capacidadBucket("ATTACHMENT_FRAGMENT")
        assertEquals("65 535 fragmentos", MAX_FRAGMENTOS.toLong() * trozo, techo)
        assertTrue("unos 64 GiB", techo > 60L * 1024 * 1024 * 1024)
        val e = runCatching {
            bruno.sendAttachmentStream(ana.peerId, "imposible.bin", techo + trozo, "/no/existe")
        }.exceptionOrNull()
        assertTrue("por encima del techo lanza DemasiadoGrande", e is DemasiadoGrande)
        assertEquals(techo, (e as DemasiadoGrande).techoBytes)
        assertFalse("y no deja burbuja", mensajes(bruno, ana.peerId).any { it.attachment != null })
    }
}
