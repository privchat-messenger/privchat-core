package es.secureaudit.privchat.malla

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/** Las piezas de la malla una a una (docs/diseno-meshtastic.md §4, §6, §10, §13). */
class MallaUnidadTest {

    private val azar = Random(7)
    private fun bytes(n: Int) = ByteArray(n) { azar.nextInt().toByte() }

    // ------------------------------------------------------------ GF(256) y Reed-Solomon

    @Test
    fun gf256MultiplicaEInvierte() {
        for (a in 1..255) {
            assertEquals(1, GF256.mul(a, GF256.inv(a)))
            assertEquals(a, GF256.mul(a, 1))
            assertEquals(0, GF256.mul(a, 0))
        }
        assertEquals(GF256.mul(GF256.mul(37, 91), 200), GF256.mul(37, GF256.mul(91, 200)))
    }

    @Test
    fun conCualesquieraSeisDeOchoSeRecuperaElSobre() {
        val rs = ReedSolomon(6, 2)
        val datos = (0 until 6).map { bytes(201) }
        val todos = datos + rs.paridad(datos)
        assertEquals(8, todos.size)
        // Todas las parejas de trozos perdidos.
        for (i in 0 until 8) for (j in i + 1 until 8) {
            val presentes = todos.mapIndexed { k, b -> if (k == i || k == j) null else b }
            val rec = rs.recuperar(presentes)
            for (d in 0 until 6) assertArrayEquals("perdidos $i y $j, bloque $d", datos[d], rec[d])
        }
    }

    @Test
    fun conSoloCincoNoSePuede() {
        val rs = ReedSolomon(6, 2)
        val datos = (0 until 6).map { bytes(10) }
        val todos = datos + rs.paridad(datos)
        val presentes = todos.mapIndexed { k, b -> if (k < 3) null else b }
        assertTrue(runCatching { rs.recuperar(presentes) }.isFailure)
    }

    @Test
    fun reedSolomonGrande() {
        val rs = ReedSolomon(20, 7)
        val datos = (0 until 20).map { bytes(214) }
        val todos = datos + rs.paridad(datos)
        val perdidos = setOf(0, 5, 9, 13, 19, 21, 26)
        val rec = rs.recuperar(todos.mapIndexed { k, b -> if (k in perdidos) null else b })
        for (d in 0 until 20) assertArrayEquals(datos[d], rec[d])
    }

    // ------------------------------------------------------------ la trama

    @Test
    fun laTramaVaYVuelve() {
        val t = TramaMalla.Trama(TramaMalla.TROZO, bytes(8), 0x7ABCDEF1.toInt(), 1201, 8, 6, 7, bytes(201))
        val b = TramaMalla.codificar(t)
        assertEquals(TramaMalla.CABECERA + 201, b.size)
        assertTrue(b.size <= Meshtastic.CARGA_MAXIMA)
        val d = TramaMalla.decodificar(b)!!
        assertEquals(t.tipo, d.tipo); assertArrayEquals(t.sello, d.sello); assertEquals(t.id, d.id)
        assertEquals(1201, d.largo); assertEquals(8, d.total); assertEquals(6, d.necesarios); assertEquals(7, d.indice)
        assertArrayEquals(t.datos, d.datos)
    }

    @Test
    fun loQueNoEsNuestroSeIgnora() {
        assertNull(TramaMalla.decodificar(ByteArray(5)))
        assertNull(TramaMalla.decodificar(byteArrayOf(2) + ByteArray(30)))   // versión que no es
        assertNull(TramaMalla.decodificar(byteArrayOf(1, 9) + ByteArray(30))) // tipo que no es
        assertNull(TramaMalla.decodificar(byteArrayOf(1, 1) + ByteArray(17)))  // total 0
    }

    @Test
    fun unSobreDeTextoSonOchoTrozosQueCabenEnUnPaquete() {
        val sobre = bytes(1201)
        val sello = bytes(8)
        val tr = TramaMalla.trocear(sobre, sello)
        assertEquals(8, tr.total); assertEquals(6, tr.necesarios)
        tr.tramas.forEach { assertTrue("${it.size} B", it.size <= Meshtastic.CARGA_MAXIMA) }
        // Con cualesquiera 6 se rehace, con 5 no.
        for (perdido1 in 0 until 8) for (perdido2 in perdido1 + 1 until 8) {
            val r = TramaMalla.Rehaciendo(tr.id, 8, 6, 1201, 0)
            var entero = false
            tr.tramas.forEachIndexed { i, b -> if (i != perdido1 && i != perdido2) entero = r.poner(TramaMalla.decodificar(b)!!, 1) || entero }
            assertTrue("sin $perdido1 y $perdido2", entero)
            assertArrayEquals(sobre, r.sobre)
        }
        val r = TramaMalla.Rehaciendo(tr.id, 8, 6, 1201, 0)
        tr.tramas.take(5).forEach { r.poner(TramaMalla.decodificar(it)!!, 1) }
        assertNull(r.sobre)
        assertEquals(listOf(5, 6, 7), r.faltantes())
    }

    @Test
    fun unSobreGrandeSaleEnMasTrozos() {
        val sobre = bytes(5_506)   // el primer sobre híbrido: no se manda, pero el troceo lo aguanta
        val tr = TramaMalla.trocear(sobre, bytes(8))
        assertEquals(27, tr.necesarios)           // ceil(5506/205)
        assertEquals(27 + 9, tr.total)            // paridad: (27 + 2) / 3 = 9
        val r = TramaMalla.Rehaciendo(tr.id, tr.total, tr.necesarios, sobre.size, 0)
        tr.tramas.drop(9).forEach { r.poner(TramaMalla.decodificar(it)!!, 1) }   // sin los 9 primeros de datos
        assertArrayEquals(sobre, r.sobre)
    }

    @Test
    fun elSelloCambiaConElPeriodoYSeReconocenTres() {
        val clave = bytes(32)
        val ahora = 1_700_000_000_000L
        val s = TramaMalla.sello8Actual(clave, ahora)
        assertEquals(8, s.size)
        assertFalse(s.contentEquals(TramaMalla.sello8Actual(clave, ahora + 10 * 60_000L)))
        assertTrue(TramaMalla.sellos8Esperados(clave, ahora + 10 * 60_000L).any { it.contentEquals(s) })
        assertFalse(TramaMalla.sellos8Esperados(clave, ahora + 25 * 60_000L).any { it.contentEquals(s) })
    }

    // ------------------------------------------------------------ el protocolo del nodo

    @Test
    fun quieroConfigSonLosBytesQueEsperaElNodo() {
        // ToRadio { want_config_id (3) = 0x1234 }: etiqueta 0x18, varint 0xB4 0x24
        assertArrayEquals(byteArrayOf(0x18, 0xB4.toByte(), 0x24), Meshtastic.aRadioQuieroConfig(0x1234))
    }

    @Test
    fun unPaqueteEmitidoSeLeeComoLoLeeriaElNodo() {
        val carga = bytes(Meshtastic.CARGA_MAXIMA)
        val b = Meshtastic.aRadioPaquete(Meshtastic.DIFUSION, 0, 0xDEADBEEFL, carga, saltos = 3, prioridad = 64)
        // ToRadio { packet (1) }: se saca el MeshPacket y se lee con el mismo lector.
        val l = LectorProto(b)
        assertTrue(l.siguiente()); assertEquals(1, l.campo)
        val fr = EscritorProto().apply { mensaje(2, l.bytes()) }.resultado()   // como FromRadio.packet
        val p = (Meshtastic.deRadio(fr) as Meshtastic.DelNodo.Paq).paquete
        assertEquals(Meshtastic.DIFUSION, p.a); assertEquals(0xDEADBEEFL, p.id); assertEquals(3, p.saltos)
        assertEquals(Meshtastic.PUERTO_PRIVADO, p.datos!!.puerto)
        assertArrayEquals(carga, p.datos!!.carga)
        assertEquals(64, p.prioridad)
    }

    @Test
    fun laConfigLoraYElInfoSeLeen() {
        val lora = EscritorProto().apply { uint32(1, 1); uint32(2, 0); uint32(7, 3); uint32(8, 3); bool(9, true); uint32(10, 27) }.resultado()
        val config = EscritorProto().apply { mensaje(6, lora) }.resultado()
        val fr = EscritorProto().apply { mensaje(5, config) }.resultado()
        val c = (Meshtastic.deRadio(fr) as Meshtastic.DelNodo.Lora).lora
        assertTrue(c.usaPreajuste); assertEquals(0, c.preajuste); assertEquals(3, c.region); assertEquals(3, c.saltos); assertTrue(c.emisionActiva)
        val info = EscritorProto().apply { uint32(1, 2404128136L); uint32(11, 30200) }.resultado()
        val i = (Meshtastic.deRadio(EscritorProto().apply { mensaje(3, info) }.resultado()) as Meshtastic.DelNodo.Info).info
        assertEquals(2404128136L, i.miNodo)
        val fin = Meshtastic.deRadio(EscritorProto().apply { uint32(7, 77) }.resultado())
        assertEquals(77L, (fin as Meshtastic.DelNodo.ConfigCompleta).id)
    }

    @Test
    fun unNakDeEnrutadoTraeSuRazon() {
        val routing = EscritorProto().apply { uint32(3, 9) }.resultado()
        val datos = EscritorProto().apply { uint32(1, 5); bytes(2, routing); fixed32(6, 0x11223344) }.resultado()
        val paquete = EscritorProto().apply { fixed32(1, 7); fixed32(2, 8); mensaje(4, datos); fixed32(6, 9) }.resultado()
        val p = (Meshtastic.deRadio(EscritorProto().apply { mensaje(2, paquete) }.resultado()) as Meshtastic.DelNodo.Paq).paquete
        assertEquals(Meshtastic.PUERTO_ENRUTADO, p.datos!!.puerto)
        assertEquals(Meshtastic.ERROR_LIMITE_EMISION, p.datos!!.razonError)
        assertEquals(0x11223344L, p.datos!!.idPeticion)
    }

    @Test
    fun losCamposDesconocidosSeSaltan() {
        val raro = EscritorProto().apply { uint32(99, 5); bytes(98, bytes(20)); fixed32(97, 1); uint32(7, 5) }.resultado()
        assertEquals(5L, (Meshtastic.deRadio(raro) as Meshtastic.DelNodo.ConfigCompleta).id)
    }

    @Test
    fun elCableSeDesenvuelveATrozosYSaltaLaBasura() {
        val m1 = bytes(100); val m2 = bytes(512)
        val flujo = bytes(3) + Meshtastic.Cable.envolver(m1) + byteArrayOf(0x94.toByte()) + Meshtastic.Cable.envolver(m2)
        val salida = mutableListOf<ByteArray>()
        val d = Meshtastic.Cable.Desenvolvedor { salida.add(it) }
        var i = 0
        while (i < flujo.size) { val n = minOf(7, flujo.size - i); d.recibir(flujo.copyOfRange(i, i + n)); i += n }
        assertEquals(2, salida.size)
        assertArrayEquals(m1, salida[0]); assertArrayEquals(m2, salida[1])
    }

    // ------------------------------------------------------------ tiempo de aire

    @Test
    fun unaTramaLlenaEnLongFastRondaLosDosSegundos() {
        val ms = TiempoDeAire.msDeTrama(Meshtastic.CARGA_MAXIMA, TiempoDeAire.modemDePreajuste(0))
        assertTrue("$ms ms", ms in 1_800.0..2_600.0)
        // y en ShortFast, unas 20 veces menos
        assertTrue(TiempoDeAire.msDeTrama(Meshtastic.CARGA_MAXIMA, TiempoDeAire.modemDePreajuste(6)) < ms / 10)
    }

    @Test
    fun elLimiteDeEmisionEsElDeLaRegionYNuncaMasDelDiezPorCiento() {
        assertEquals(100, Meshtastic.limiteDeEmisionPorMil(Meshtastic.REGION_EU_868))
        assertEquals(1000, Meshtastic.limiteDeEmisionPorMil(1)) // US
        assertNotNull(TiempoDeAire.modemDePreajuste(42))        // desconocido → LongFast
    }

    // ------------------------------------------------------------ administración del nodo (fase 2, §8)

    @Test
    fun reescribirVarintCambiaSoloEseCampoYConservaLosDesconocidos() {
        // Una LoRaConfig como la del XIAO: use_preset, region EU_868 (7), hop_limit 3,
        // tx_enabled, tx_power 27, y dos campos que no conocemos (13 bool, 14 float).
        val original = EscritorProto().apply {
            bool(1, true); uint32(7, 3); uint32(8, 3); bool(9, true); int32(10, 27)
            bool(13, true); float(14, 868.5f)
        }.resultado()
        val cambiado = reescribirVarint(original, 7, 1)   // → US
        val esperado = EscritorProto().apply {
            bool(1, true); uint32(7, 1); uint32(8, 3); bool(9, true); int32(10, 27)
            bool(13, true); float(14, 868.5f)
        }.resultado()
        assertArrayEquals(esperado, cambiado)
        // Un campo que no estaba se añade; uno que se pone a 0 desaparece.
        val conNuevo = reescribirVarint(original, 12, 1)
        assertArrayEquals(original + EscritorProto().apply { bool(12, true) }.resultado(), conNuevo)
        val sinRegion = reescribirVarint(original, 7, 0)
        val l = LectorProto(sinRegion)
        val campos = mutableListOf<Int>()
        while (l.siguiente()) { campos += l.campo; l.saltar() }
        assertEquals(listOf(1, 8, 9, 10, 13, 14), campos)
    }

    @Test
    fun adminPedirYPonerConfigVanBienFormados() {
        // get_config_request = LORA_CONFIG (5) dentro de un paquete al propio nodo, con respuesta pedida.
        val pedir = Meshtastic.aRadioAdmin(0x8f4c1588L, 0x1234L, Meshtastic.adminPedirConfig(Meshtastic.SECCION_LORA))
        val paquete = run {
            val l = LectorProto(pedir); assertTrue(l.siguiente()); assertEquals(1, l.campo); l.bytes()
        }
        val p = Meshtastic.deRadio(EscritorProto().apply { mensaje(2, paquete) }.resultado())
        assertTrue(p is Meshtastic.DelNodo.Paq)
        val d = (p as Meshtastic.DelNodo.Paq).paquete
        assertEquals(0x8f4c1588L, d.a)
        assertEquals(Meshtastic.PUERTO_ADMIN, d.datos!!.puerto)
        assertTrue(d.datos!!.quiereRespuesta)
        assertArrayEquals(byteArrayOf(0x28, 0x05), d.datos!!.carga)   // campo 5 varint = 5
        // Fallo 100: pedir la sección 1 (DEVICE_CONFIG = 0) tiene que escribir el 0, no un mensaje vacío.
        assertArrayEquals(byteArrayOf(0x28, 0x00), Meshtastic.adminPedirConfig(Meshtastic.SECCION_DISPOSITIVO))
        // set_config(34) { lora(6) = crudo } + session_passkey(101)
        val crudo = byteArrayOf(0x38, 0x03)
        val poner = Meshtastic.adminPonerConfig(Meshtastic.SECCION_LORA, crudo, byteArrayOf(9, 8, 7))
        val esperado = EscritorProto().apply {
            mensaje(34, EscritorProto().apply { mensaje(6, crudo) }.resultado())
            bytes(101, byteArrayOf(9, 8, 7))
        }.resultado()
        assertArrayEquals(esperado, poner)
        // Y la respuesta del nodo se entiende: la sección, sus bytes y la clave de sesión.
        val respuesta = EscritorProto().apply {
            mensaje(6, EscritorProto().apply { mensaje(6, crudo) }.resultado())
            bytes(101, byteArrayOf(1, 2, 3, 4))
        }.resultado()
        val r = Meshtastic.adminDeCarga(respuesta)
        assertEquals(Meshtastic.SECCION_LORA, r.seccion)
        assertArrayEquals(crudo, r.configCrudo)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), r.passkey)
    }

    @Test
    fun clienteCambiaLaRegionEnDosPasosConLaClaveDeSesion() {
        // Un nodo falso: contesta a get_config con la LoRa de fábrica y una passkey, y se queda con el set_config.
        val enviados = mutableListOf<ByteArray>()
        lateinit var c: ClienteMalla
        val lora = EscritorProto().apply { bool(1, true); uint32(8, 3); bool(9, true) }.resultado()
        val tubo = object : TuboMalla {
            override val activo = true
            override fun enviar(mensaje: ByteArray): Boolean {
                enviados += mensaje
                val l = LectorProto(mensaje)
                if (!l.siguiente() || l.campo != 1) return true   // want_config
                val paq = Meshtastic.deRadio(EscritorProto().apply { mensaje(2, l.bytes()) }.resultado()) as Meshtastic.DelNodo.Paq
                val d = paq.paquete.datos!!
                if (d.puerto == Meshtastic.PUERTO_ADMIN && d.carga.contentEquals(byteArrayOf(0x28, 0x05))) {
                    val respuesta = EscritorProto().apply {
                        mensaje(6, EscritorProto().apply { mensaje(6, lora) }.resultado()); bytes(101, byteArrayOf(5, 5))
                    }.resultado()
                    val datos = EscritorProto().apply { uint32(1, 6); bytes(2, respuesta); fixed32(6, paq.paquete.id) }.resultado()
                    val p = EscritorProto().apply { fixed32(1, 7); fixed32(2, 7); mensaje(4, datos); fixed32(6, 99) }.resultado()
                    c.recibir(EscritorProto().apply { mensaje(2, p) }.resultado())
                }
                return true
            }
            override fun cerrar() {}
        }
        c = ClienteMalla(tubo)
        c.arrancar()
        c.recibir(EscritorProto().apply { mensaje(3, EscritorProto().apply { uint32(1, 7) }.resultado()) }.resultado())
        c.recibir(EscritorProto().apply { mensaje(5, EscritorProto().apply { mensaje(6, lora) }.resultado()) }.resultado())
        val idConfig = LectorProto(enviados[0]).let { it.siguiente(); it.varint() }
        c.recibir(EscritorProto().apply { uint32(7, idConfig) }.resultado())
        assertTrue(c.listo)
        assertFalse(c.puedeEmitir)   // sin región
        var resultado: Boolean? = null
        c.cambiarRegion(Meshtastic.REGION_EU_868) { resultado = it }
        assertEquals(true, resultado)
        // El último enviado es el set_config con la región puesta, la passkey y lo demás intacto.
        val ultimo = Meshtastic.deRadio(EscritorProto().apply { mensaje(2, LectorProto(enviados.last()).let { it.siguiente(); it.bytes() }) }.resultado()) as Meshtastic.DelNodo.Paq
        val admin = ultimo.paquete.datos!!.carga
        val esperado = Meshtastic.adminPonerConfig(Meshtastic.SECCION_LORA, reescribirVarint(lora, 7, 3), byteArrayOf(5, 5))
        assertArrayEquals(esperado, admin)
        val campos = mutableListOf<Pair<Int, Long>>()
        LectorProto(reescribirVarint(lora, 7, 3)).let { l -> while (l.siguiente()) campos += l.campo to l.varint() }
        assertEquals(listOf(1 to 1L, 8 to 3L, 9 to 1L, 7 to 3L), campos)
    }

    @Test
    fun fichaConBateriaYLicenciaYRegionPorPais() {
        val ficha = EscritorProto().apply {
            uint32(1, 7)
            mensaje(2, EscritorProto().apply { texto(1, "!00000007"); texto(2, "nodo-a"); texto(3, "NA"); bool(6, true) }.resultado())
            mensaje(6, EscritorProto().apply { uint32(1, 101); float(2, 4.1f) }.resultado())
        }.resultado()
        val f = (Meshtastic.deRadio(EscritorProto().apply { mensaje(4, ficha) }.resultado()) as Meshtastic.DelNodo.FichaNodo).ficha
        assertEquals("nodo-a", f.nombreLargo); assertTrue(f.licenciado); assertEquals(101, f.bateria)
        assertEquals(3, Meshtastic.regionDelPais("es")); assertEquals(1, Meshtastic.regionDelPais("US"))
        assertNull(Meshtastic.regionDelPais("AQ"))
        assertEquals("EU_868", Meshtastic.nombreDeRegion(3)); assertEquals("", Meshtastic.nombreDeRegion(0))
        assertEquals(5, Meshtastic.tipoDeSeccion(Meshtastic.SECCION_LORA))
    }

    // ------------------------------------------------------------ mallas propias (§21)

    @Test
    fun elEnlaceDeUnaMallaPropiaVaYVuelve() {
        val m = MallaPropia.nueva("Los dos", aparte = false)
        val enlace = m.enlace()
        assertTrue(enlace.startsWith("privchat-malla:1:p:"))
        assertTrue(MallaPropia.esEnlace(enlace))
        val leida = MallaPropia.deEnlace("Usa esta malla conmigo: $enlace gracias")
        assertNotNull(leida)
        assertEquals(m, leida)
        assertEquals("Los dos", leida!!.nombre)
        assertFalse(leida.aparte)
        assertTrue(MallaPropia.deEnlace(MallaPropia.nueva("Aparte", aparte = true).enlace())!!.aparte)
        // Basura: no es un enlace.
        assertNull(MallaPropia.deEnlace("privchat-malla:1:x:00:00"))
        assertNull(MallaPropia.deEnlace("privchat-malla:2:p:41:" + "00".repeat(32)))
        assertNull(MallaPropia.deEnlace("hola"))
        // Nombre demasiado largo para Meshtastic.
        assertTrue(runCatching { MallaPropia("un nombre demasiado largo", ByteArray(32), false) }.isFailure)
    }

    @Test
    fun setChannelVaBienFormadoYElTransporteEmitePorElCanalDelContacto() {
        val clave = ByteArray(32) { it.toByte() }
        val admin = Meshtastic.adminPonerCanal(3, "Los dos", clave, Meshtastic.CANAL_SECUNDARIO, byteArrayOf(7))
        val l = LectorProto(admin)
        assertTrue(l.siguiente()); assertEquals(33, l.campo)
        val canal = LectorProto(l.bytes())
        val campos = mutableMapOf<Int, Any>()
        while (canal.siguiente()) when (canal.campo) {
            1 -> campos[1] = canal.varint()
            2 -> {
                val a = LectorProto(canal.bytes())
                while (a.siguiente()) when (a.campo) { 2 -> campos[20] = a.bytes(); 3 -> campos[30] = a.texto(); else -> a.saltar() }
            }
            3 -> campos[3] = canal.varint()
            else -> canal.saltar()
        }
        assertEquals(3L, campos[1]); assertEquals(2L, campos[3]); assertEquals("Los dos", campos[30])
        assertArrayEquals(clave, campos[20] as ByteArray)
        assertTrue(l.siguiente()); assertEquals(101, l.campo); assertArrayEquals(byteArrayOf(7), l.bytes())
        // Quitar: sin ajustes y papel DESACTIVADO.
        val quitar = LectorProto(Meshtastic.adminPonerCanal(3, "", ByteArray(0), Meshtastic.CANAL_DESACTIVADO, byteArrayOf(7)))
        assertTrue(quitar.siguiente()); val c2 = LectorProto(quitar.bytes()); val vistos = mutableListOf<Int>()
        while (c2.siguiente()) { vistos += c2.campo; c2.saltar() }
        assertEquals(listOf(1), vistos)   // índice 3 y papel 0 (que no se escribe): solo el índice

        // El transporte emite por el canal del contacto: un tubo falso que mira el campo `channel` del paquete.
        val canales = mutableListOf<Int>()
        lateinit var cliente: ClienteMalla
        val tubo = object : TuboMalla {
            override val activo = true
            override fun enviar(mensaje: ByteArray): Boolean {
                val lm = LectorProto(mensaje)
                if (!lm.siguiente()) return true
                if (lm.campo == 3) {
                    val id = lm.varint()
                    cliente.recibir(EscritorProto().apply { mensaje(3, EscritorProto().apply { uint32(1, 9) }.resultado()) }.resultado())
                    val lora = EscritorProto().apply { bool(1, true); uint32(7, 3); uint32(8, 3); bool(9, true) }.resultado()
                    cliente.recibir(EscritorProto().apply { mensaje(5, EscritorProto().apply { mensaje(6, lora) }.resultado()) }.resultado())
                    cliente.recibir(EscritorProto().apply { uint32(7, id) }.resultado())
                } else if (lm.campo == 1) {
                    val p = (Meshtastic.deRadio(EscritorProto().apply { mensaje(2, lm.bytes()) }.resultado()) as Meshtastic.DelNodo.Paq).paquete
                    canales += p.canal
                    cliente.recibir(EscritorProto().apply { mensaje(11, EscritorProto().apply { uint32(2, 15); uint32(3, 16); uint32(4, p.id) }.resultado()) }.resultado())
                }
                return true
            }
            override fun cerrar() {}
        }
        cliente = ClienteMalla(tubo)
        val t = TransporteMalla("ana")
        t.conectar(cliente); cliente.arrancar()
        t.encendido = true
        val claveDelPar = ByteArray(32) { 5 }
        t.contactos = { listOf(TransporteMalla.Contacto("berta", "berta.onion", { es.secureaudit.p2pmsg.transport.Cerca.ClavesDelPar.solo(claveDelPar) }, canal = 3)) }
        assertTrue(t.send("berta.onion", ByteArray(1201) { 1 }))
        val fin = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < fin && canales.size < 8) Thread.sleep(50)
        assertEquals(8, canales.size)
        assertTrue("todas por el canal 3: $canales", canales.all { it == 3 })
        t.parar()
    }
}
