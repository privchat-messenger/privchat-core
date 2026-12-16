package es.secureaudit.privchat.buzon

import es.secureaudit.p2pmsg.comun.EscritorBytes

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.MedioTcpPrueba
import es.secureaudit.p2pmsg.transport.RedDePrueba
import es.secureaudit.p2pmsg.transport.RoutingTransport
import es.secureaudit.p2pmsg.transport.TransporteCerca
import es.secureaudit.privchat.chat.ChatEngine
import es.secureaudit.privchat.chat.MessageState
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * El Buzón de punta a punta (docs/diseno-buzon.md §10): Berta empareja su
 * Buzón, le deja algo para Ana y se va; Ana pasa por casa de Berta sin
 * internet, recoge lo suyo y deja lo de Berta; Berta vuelve y lo recoge. Y
 * los límites: quien no está en la lista no ve el Buzón, y un teléfono que
 * no sabe qué es un Buzón deja igual.
 */
class BuzonJvmTest {

    private class Extremo(
        val engine: ChatEngine,
        val loopback: LoopbackTransport,
        val cerca: TransporteCerca,
        val storage: SecureStorage,
    ) {
        val direccion: String get() = loopback.myAddress()
        val peerId: String get() = engine.peerId
    }

    private lateinit var raiz: File
    private val extremos = mutableListOf<Extremo>()

    private fun extremo(etiqueta: String): Extremo {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val loopback = LoopbackTransport("loopback://${identity.peerId}")
        val cerca = TransporteCerca(identity.peerId)
        cerca.anadirMedio(MedioTcpPrueba(etiqueta))
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = RoutingTransport(loopback, null, cerca),
            displayName = etiqueta,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start() }
        return Extremo(engine, loopback, cerca, storage).also { extremos.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-buzon").toFile()
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
    }

    @After
    fun limpiar() {
        for (e in extremos) runCatching { e.cerca.parar() }
        for (e in extremos) runCatching { e.engine.close() }
        RedDePrueba.limpiar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, ms: Long = 30_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(e: Extremo, peer: String) = e.engine.state.value.messages(peer)

    /** Dos contactos por el «internet», con la clave del par ya renovada (hace falta para el Buzón, §3). */
    private fun emparejados(a: Extremo, b: Extremo) {
        b.engine.addContactFromInvitation(a.engine.createInvitation(a.engine.peerId.take(4)), "a")
        b.engine.sendText(a.peerId, "hola")
        espera("el saludo") { mensajes(a, b.peerId).any { it.body == "hola" } }
        a.engine.sendText(b.peerId, "hola a ti")
        espera("la respuesta") { mensajes(b, a.peerId).any { it.body == "hola a ti" } }
        espera("la clave del par renovada en los dos") {
            a.engine.sendDummy(b.peerId)
            b.engine.sendDummy(a.peerId)
            Thread.sleep(150)
            a.engine.clavesCercaRenovadasCon(b.peerId) != null && b.engine.clavesCercaRenovadasCon(a.peerId) != null &&
                a.engine.claveCercaCon(b.peerId)!!.contentEquals(b.engine.claveCercaCon(a.peerId)!!)
        }
    }

    private fun sinInternet(vararg es: Extremo) = es.forEach { LoopbackNetwork.unregister(it.direccion) }

    private data class Casa(val ana: Extremo, val berta: Extremo, val buzon: Extremo, val servidor: ServidorBuzon, val cliente: ClienteBuzon)

    /** Berta con su Buzón emparejado y Ana en su lista; todo aún con «internet». */
    private fun casa(anaSabeDeBuzones: Boolean = true): Casa {
        val ana = extremo("ana")
        val berta = extremo("berta")
        val buzon = extremo("buzon")
        emparejados(ana, berta)
        val servidor = ServidorBuzon(buzon.storage, buzon.engine, buzon.cerca).also { it.arrancar() }
        val texto = servidor.invitacion()
        val peerBuzon = berta.engine.addContactFromInvitation(texto, "Mi Buzón")
        berta.engine.sendDummy(peerBuzon)
        espera("el Buzón reconoce a su dueño") { servidor.dueno() == berta.peerId }
        val cliente = ClienteBuzon(berta.storage, berta.engine, berta.cerca).also { it.arrancar() }
        cliente.emparejar(peerBuzon)
        cliente.setPermitido(ana.peerId, true)
        if (anaSabeDeBuzones) Buzon.depositante(ana.engine, ana.cerca)
        return Casa(ana, berta, buzon, servidor, cliente)
    }

    @Test
    fun anaRecogeLoDeBertaYDejaLoSuyoYBertaLoRecogeAlVolver() {
        val (ana, berta, _, servidor, cliente) = casa()
        sinInternet(ana, berta)
        // Berta, en casa y sin internet, escribe a Ana: queda pendiente y su Buzón se lo lleva en copia.
        berta.engine.sendText(ana.peerId, "te lo dejo en el buzon")
        espera("el Buzón guarda lo de Berta para Ana") {
            cliente.sincronizar()
            Thread.sleep(300)
            servidor.guardados().second >= 1
        }
        // Berta se va de casa.
        berta.cerca.parar()

        // Ana pasa por casa de Berta y enciende «En persona» con ella.
        ana.cerca.activarContacto(berta.peerId, berta.direccion, { ana.engine.clavesCercaCon(berta.peerId) }, System.currentTimeMillis() + 600_000)
        espera("Ana da con el Buzón y sabe que lo es") { berta.direccion in ana.cerca.estado.value.buzones }
        espera("Ana recoge lo de Berta") { mensajes(ana, berta.peerId).any { it.body == "te lo dejo en el buzon" } }
        ana.engine.sendText(berta.peerId, "y yo te dejo esto")
        espera("el Buzón guarda lo de Ana para Berta") { servidor.guardados().first >= 2 } // el texto y el ACK del de Berta
        espera("Ana lo ve «en el Buzón de Berta»") {
            mensajes(ana, berta.peerId).firstOrNull { it.body == "y yo te dejo esto" }?.state == MessageState.EN_BUZON
        }
        // Ana se va.
        ana.cerca.parar()

        // Berta vuelve: su teléfono y su Buzón se encuentran y lo recoge todo.
        cliente.mantener(System.currentTimeMillis() + 600_000)
        espera("Berta recoge lo de Ana") { mensajes(berta, ana.peerId).any { it.body == "y yo te dejo esto" } }
        espera("y ve entregado lo que dejó para Ana") {
            mensajes(berta, ana.peerId).first { it.body == "te lo dejo en el buzon" }.state == MessageState.ACKED
        }
        espera("el Buzón se vacía de lo que ya recogió") { servidor.guardados().first == 0 }
    }

    /** Fallo 89: desemparejar y volver a emparejar el mismo Buzón con su invitación. */
    @Test
    fun desemparejarYVolverAEmparejarElMismoBuzon() {
        val ana = extremo("ana")
        val berta = extremo("berta")
        val buzon = extremo("buzon")
        emparejados(ana, berta)
        val servidor = ServidorBuzon(buzon.storage, buzon.engine, buzon.cerca).also { it.arrancar() }
        val texto = servidor.invitacion()
        val cliente = ClienteBuzon(berta.storage, berta.engine, berta.cerca).also { it.arrancar() }
        val (peer, nuevo) = cliente.contactoDelBuzon(texto)
        assertTrue("la primera vez es nuevo", nuevo)
        cliente.emparejar(peer)
        berta.engine.sendDummy(peer)
        espera("el Buzón reconoce a su dueña") { servidor.dueno() == berta.peerId }

        cliente.desemparejar()
        assertEquals(null, cliente.buzon())
        // Antes: «ya existe» y la pantalla decía que la invitación no valía.
        val (otraVez, nuevoOtraVez) = cliente.contactoDelBuzon(texto)
        assertEquals(peer, otraVez)
        assertFalse("se reutiliza el contacto", nuevoOtraVez)
        cliente.emparejar(otraVez)
        cliente.setPermitido(ana.peerId, true)
        Buzon.depositante(ana.engine, ana.cerca)

        // Y el Buzón sigue sirviendo: Berta, sin internet, le deja algo a Ana.
        sinInternet(ana, berta)
        berta.engine.sendText(ana.peerId, "despues de volver a emparejar")
        espera("el Buzón guarda lo de Berta") {
            cliente.sincronizar()
            Thread.sleep(300)
            servidor.guardados().second >= 1
        }
    }

    @Test
    fun quienNoEstaEnLaListaNoVeElBuzon() {
        val (ana, berta, _, servidor, cliente) = casa()
        cliente.setPermitido(ana.peerId, false)
        sinInternet(ana, berta)
        cliente.sincronizar()
        Thread.sleep(500)
        berta.cerca.parar()
        ana.cerca.activarContacto(berta.peerId, berta.direccion, { ana.engine.clavesCercaCon(berta.peerId) }, System.currentTimeMillis() + 600_000)
        Thread.sleep(3_000)
        assertFalse("el Buzón no anuncia a quien el dueño quitó", ana.cerca.enlaceVivo(berta.direccion))
        assertEquals(0, servidor.guardados().first)
    }

    @Test
    fun unTelefonoQueNoSabeDeBuzonesDejaIgual() {
        val (ana, berta, _, servidor, cliente) = casa(anaSabeDeBuzones = false)
        sinInternet(ana, berta)
        cliente.sincronizar()
        Thread.sleep(500)
        berta.cerca.parar()
        ana.cerca.activarContacto(berta.peerId, berta.direccion, { ana.engine.clavesCercaCon(berta.peerId) }, System.currentTimeMillis() + 600_000)
        espera("enlace con el Buzón") { ana.cerca.enlaceVivo(berta.direccion) }
        ana.engine.sendText(berta.peerId, "sin saber que es un buzon")
        espera("el Buzón lo guarda igual") { servidor.guardados().first >= 1 }
        ana.cerca.parar()
        cliente.mantener(System.currentTimeMillis() + 600_000)
        espera("y Berta lo recoge") { mensajes(berta, ana.peerId).any { it.body == "sin saber que es un buzon" } }
    }

    @Test
    fun conInternetAnaDejaPorTorEnElBuzonYBertaLoRecibeAlVolver() {
        val (ana, berta, buzon, servidor, cliente) = casa()
        cliente.setInternet(true)
        // Ana aprende la dirección del Buzón de Berta por la cola del relleno.
        espera("Ana sabe dónde está el Buzón de Berta") {
            berta.engine.sendDummy(ana.peerId)
            Thread.sleep(150)
            ana.storage.buzonDeContacto(berta.peerId) == buzon.direccion
        }
        // El teléfono de Berta se apaga.
        LoopbackNetwork.unregister(berta.direccion)
        berta.cerca.parar()
        ana.engine.sendText(berta.peerId, "por tor a tu buzon")
        espera("el Buzón lo guarda") { servidor.guardados().first >= 1 }
        espera("Ana lo ve «en su Buzón»") {
            mensajes(ana, berta.peerId).firstOrNull { it.body == "por tor a tu buzon" }?.state == MessageState.EN_BUZON
        }
        // Berta vuelve a tener internet (lejos de casa) y pide lo suyo.
        berta.loopback.listen { berta.engine.onWire(it) }
        cliente.sincronizarPorTor()
        espera("Berta lo recibe por Tor") { mensajes(berta, ana.peerId).any { it.body == "por tor a tu buzon" } }
        espera("y Ana lo ve entregado") {
            mensajes(ana, berta.peerId).first { it.body == "por tor a tu buzon" }.state == MessageState.ACKED
        }
        espera("el Buzón se vacía") { servidor.guardados().first == 0 }
    }

    // ---- 2.21.0: la purga con cabeza (docs/diseno-purga-buzon-y-reintentos-malla.md §1) ----

    private fun alias(n: Int) = ByteArray(Buzon.ALIAS_BYTES) { n.toByte() }

    /** Un contacto (por su alias) deja un sobre por la red de casa: el camino que antes no tenía tope. */
    private fun deja(buzon: Extremo, alias: ByteArray, bytes: Int, semilla: Int): Boolean =
        buzon.cerca.alSobreDe!!.invoke(Buzon.direccionDe(alias), ByteArray(bytes) { ((it + semilla) % 251).toByte() })

    @Test
    fun alLlenarseCaeLoGrandeYViejoDelQueMasOcupaYSeLoCuentaAlDueno() {
        val (_, berta, buzon, servidor, cliente) = casa()
        servidor.setTope(1_000_000)
        // Berta se va de casa y se queda sin internet: si no, su teléfono recoge (por la red de casa o por Tor, que el
        // Buzón le empuja lo que le dejan) y el FIN pone los contadores a cero a mitad de la cuenta.
        berta.cerca.parar()
        LoopbackNetwork.unregister(berta.direccion)
        val hace3dias = System.currentTimeMillis() / 1000.0 - 3 * 86400
        // El alias 1 es el que más ocupa: un «adjunto» viejo de 600 KB y un texto de hoy.
        val adjuntoViejo = ByteArray(600_000) { 1 }
        buzon.storage.guardarSobreBuzon(Buzon.huella(adjuntoViejo), alias(1), ServidorBuzon.ENTRANTE, adjuntoViejo, creadoEnS = hace3dias)
        assertTrue(deja(buzon, alias(1), 2_000, 11))
        // Los alias 2 y 3 solo tienen textos recientes.
        assertTrue(deja(buzon, alias(2), 1_500, 22))
        assertTrue(deja(buzon, alias(3), 1_200, 33))
        assertEquals(4, servidor.guardados().first)
        // Llega uno de 500 KB del alias 2: no cabe (604,7 KB + 500 KB > 1 MB); cae el adjunto viejo del alias 1, no los textos.
        assertTrue(deja(buzon, alias(2), 500_000, 44))
        val quedan = buzon.storage.sobresBuzon(ServidorBuzon.ENTRANTE)
        assertEquals(4, quedan.size)
        assertTrue("el adjunto viejo del alias 1 ya no está", quedan.none { it.third.size == 600_000 })
        assertTrue("los textos de todos siguen", quedan.count { it.third.size in 1_000..2_500 } == 3)
        assertEquals(1 to 1, servidor.descartados())
        // Un sobre mayor que el tope entero se rechaza sin tocar lo guardado, y se cuenta.
        assertFalse(deja(buzon, alias(3), 1_200_000, 55))
        assertEquals(4, buzon.storage.sobresBuzon(ServidorBuzon.ENTRANTE).size)
        assertEquals(2 to 2, servidor.descartados())
        // En la sincronización (por Tor, que Berta está fuera) el FIN se lo cuenta al dueño: contador para la pantalla y un mensaje en el chat del Buzón.
        berta.loopback.listen { berta.engine.onWire(it) }
        cliente.setInternet(true)
        cliente.sincronizarPorTor()
        espera("el aviso llega al dueño") { cliente.descartados()?.let { it.first == 2 && it.second == 2 } == true }
        espera("y el chat con el Buzón lo dice") { mensajes(berta, cliente.buzon()!!).any { it.body.contains("2 mensaje") && !it.outgoing } }
        assertEquals("el Buzón pone el contador a cero", 0 to 0, servidor.descartados())
        cliente.descartadosVistos()
        assertNull(cliente.descartados())
    }

    @Test
    fun losDosCaminosCompartenElTopeYElFinCortoDeUnBuzonViejoSeEntiende() {
        val (ana, berta, buzon, servidor, cliente) = casa()
        servidor.setTope(100_000)
        cliente.setInternet(true)
        // Berta se va de casa y de la red ANTES de dejarle nada: si no, recoge
        // (por un enlace «en persona» que aún negociaba, o porque el Buzón le
        // reenvía por Tor lo que le dejan en cuanto llega) y el Buzón borra lo
        // depositado. Las dos cosas se vieron el 29-10, cada una en alguna
        // vuelta de la clase. Enviar no exige estar en la red: sus rellenos
        // siguen llegando a Ana.
        berta.cerca.parar()
        LoopbackNetwork.unregister(berta.direccion)
        espera("Berta sin enlaces en persona") { berta.cerca.parar(); Thread.sleep(200); berta.cerca.enlacesVivos().isEmpty() }
        assertTrue(deja(buzon, alias(7), 60_000, 1))
        // Por Tor (sin que el teléfono esté): el sobre de Ana cuenta contra el mismo tope.
        espera("Ana sabe dónde está el Buzón de Berta") {
            berta.engine.sendDummy(ana.peerId); Thread.sleep(150)
            ana.storage.buzonDeContacto(berta.peerId) == buzon.direccion
        }
        ana.engine.sendText(berta.peerId, "por tor con tope")
        espera("el Buzón lo guarda") { servidor.guardados().first >= 2 }
        val (n, bytes) = buzon.storage.tamanoBuzon(ServidorBuzon.ENTRANTE)
        assertTrue("$n sobres, $bytes B ≤ tope", bytes <= 100_000)
        // El tope por defecto, sin poder medir el disco, es el de siempre; y el automático nunca pasa de 2 GB.
        servidor.setTope(0)
        assertEquals(ServidorBuzon.MAX_BYTES, servidor.topeBytes())
        // Un FIN de 4 B (Buzón anterior) se lee sin descartados; uno de 12 B, con ellos.
        val privado = ClienteBuzon::class.java.getDeclaredMethod("atender", ByteArray::class.java).also { it.isAccessible = true }
        privado.invoke(cliente, byteArrayOf(Buzon.FIN) + EscritorBytes(4).putInt(3).array())
        assertNull(cliente.descartados())
        privado.invoke(cliente, byteArrayOf(Buzon.FIN) + EscritorBytes(12).putInt(3).putInt(5).putInt(2).array())
        assertEquals(5, cliente.descartados()!!.first)
        assertEquals(2, cliente.descartados()!!.second)
    }

    @Test
    fun sinInternetElBuzonNoSeAnuncia() {
        val (ana, berta, _, _, cliente) = casa()
        cliente.setInternet(true)
        espera("Ana lo aprende") {
            berta.engine.sendDummy(ana.peerId)
            Thread.sleep(150)
            ana.storage.buzonDeContacto(berta.peerId) != null
        }
        cliente.setInternet(false)
        espera("y lo olvida cuando Berta lo apaga") {
            berta.engine.sendDummy(ana.peerId)
            Thread.sleep(150)
            ana.storage.buzonDeContacto(berta.peerId) == null
        }
    }
}
