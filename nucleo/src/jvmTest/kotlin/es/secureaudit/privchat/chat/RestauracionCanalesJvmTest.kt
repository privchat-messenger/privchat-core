package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.protocol.Canal
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.TransporteCanales
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Canales propios al restaurar una copia (docs/diseno-copia-periodica.md
 * §2.5 y §10.4): corte automatico con aviso, el lector de siempre ve «clave
 * caducada», el que viene con la invitacion nueva lee desde el corte y **no**
 * lo anterior, y una copia anterior a un corte **no readmite al expulsado**.
 */
class RestauracionCanalesJvmTest {

    private class BusCanales : TransporteCanales {
        var servidor: ((String, ByteArray) -> ByteArray?)? = null
        override fun addChannelService(seed: ByteArray): String = "canal" + seed.take(8).joinToString("") { "%02x".format(it) } + ".onion"
        override fun removeChannelService(onion: String): Boolean = true
        override fun channelFetch(onion: String, request: ByteArray): ByteArray? = servidor?.invoke(onion, request)
    }

    private lateinit var raiz: File
    private lateinit var bus: BusCanales
    private val almacenes = mutableListOf<SecureStorage>()
    private val CLAVE_PUB = ByteArray(32) { 1 }

    private fun almacen(etiqueta: String): SecureStorage =
        SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray())).also { almacenes.add(it) }

    private fun gestor(etiqueta: String, storage: SecureStorage, clave: ByteArray): Canales =
        Canales(File(raiz, "canales_$etiqueta"), storage, bus, clave)

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-rest-canales").toFile()
        bus = BusCanales()
    }

    @After
    fun limpiar() {
        for (a in almacenes) runCatching { a.close() }
        raiz.deleteRecursively()
    }

    private fun invitacion(pub: Canales, canalId: String): String = Canal.encodeInvitacion(pub.invitacionDe(canalId)!!)
    private fun textos(g: Canales, canalId: String): List<String> = g.state.value.suscrito(canalId)!!.posts.map { it.texto }

    /**
     * La «copia» de un publicador son su base y sus ficheros de `canales/`;
     * restaurarla es volver a abrir un gestor sobre esas copias.
     */
    private inner class Publicador(val etiqueta: String) {
        var storage = almacen(etiqueta)
        var canales = gestor(etiqueta, storage, CLAVE_PUB)
        private val dirCanales = File(raiz, "canales_$etiqueta")

        fun copia(): File {
            val dir = File(raiz, "copia_$etiqueta").also { it.mkdirs() }
            storage.instantaneaEn(File(dir, "privchat.db"))
            dirCanales.copyRecursively(File(dir, "canales"), overwrite = true)
            return dir
        }

        fun restaurarDesde(copia: File) {
            storage.close()
            almacenes.remove(storage)
            for (s in listOf("", "-wal", "-shm")) File(raiz, "$etiqueta.db$s").delete()
            File(copia, "privchat.db").copyTo(File(raiz, "$etiqueta.db"))
            dirCanales.deleteRecursively()
            File(copia, "canales").copyRecursively(dirCanales)
            storage = almacen(etiqueta)
            canales = gestor(etiqueta, storage, CLAVE_PUB)
            bus.servidor = canales::servir
        }
    }

    @Test
    fun alRestaurarCadaCanalPropioCortaYAvisa() {
        val ana = Publicador("ana")
        bus.servidor = ana.canales::servir
        val canalId = ana.canales.crearCanal("Boletin", "avisos")
        ana.canales.publicar(canalId, "uno")
        val bruno = gestor("bruno", almacen("bruno"), ByteArray(32) { 2 })
        bruno.suscribirse(invitacion(ana.canales, canalId))
        bruno.sondear(canalId)
        assertEquals(listOf("uno"), textos(bruno, canalId))

        val copia = ana.copia()
        ana.canales.publicar(canalId, "dos, despues de la copia")
        bruno.sondear(canalId)
        assertEquals(listOf("uno", "dos, despues de la copia"), textos(bruno, canalId))

        ana.restaurarDesde(copia)
        // Sin cortar, publicaria con seq repetido: el corte va antes que nada.
        assertEquals(1, ana.canales.cortarTrasRestaurar("Restaurado de una copia del 14 de octubre; lo publicado después puede faltar"))
        assertEquals(1, ana.canales.state.value.propios.size)

        // El lector de siempre: clave caducada, y lo que ya leyo se queda.
        assertEquals(0, bruno.sondear(canalId))
        assertTrue(bruno.state.value.suscrito(canalId)!!.claveCaducada)
        assertEquals(listOf("uno", "dos, despues de la copia"), textos(bruno, canalId))

        // Con la invitacion nueva vuelve, lee el aviso y lo que venga, y nada de antes del corte.
        val carla = gestor("carla", almacen("carla"), ByteArray(32) { 3 })
        carla.suscribirse(invitacion(ana.canales, canalId))
        ana.canales.publicar(canalId, "tres")
        carla.sondear(canalId)
        assertEquals(listOf("Restaurado de una copia del 14 de octubre; lo publicado después puede faltar", "tres"), textos(carla, canalId))
        assertFalse(textos(carla, canalId).contains("uno"))

        // Bruno con la invitacion nueva: sigue desde el corte, con su memoria intacta.
        bruno.suscribirse(invitacion(ana.canales, canalId))
        bruno.sondear(canalId)
        assertFalse(bruno.state.value.suscrito(canalId)!!.claveCaducada)
        assertTrue(textos(bruno, canalId).contains("tres"))
    }

    /** La copia es de ANTES de expulsar a alguien: restaurarla no lo readmite. */
    @Test
    fun unaCopiaAnteriorAUnCorteNoReadmiteAlExpulsado() {
        val ana = Publicador("ana")
        bus.servidor = ana.canales::servir
        val canalId = ana.canales.crearCanal("Boletin", "avisos")
        ana.canales.publicar(canalId, "uno")
        val invitacionDeLaCopia = invitacion(ana.canales, canalId)
        val expulsado = gestor("expulsado", almacen("expulsado"), ByteArray(32) { 4 })
        expulsado.suscribirse(invitacionDeLaCopia)
        expulsado.sondear(canalId)
        assertEquals(listOf("uno"), textos(expulsado, canalId))

        val copia = ana.copia()
        // En el hueco, Ana corta para expulsarlo y sigue publicando.
        assertTrue(ana.canales.cortarCanal(canalId))
        ana.canales.publicar(canalId, "sin el expulsado")
        assertEquals(0, expulsado.sondear(canalId))
        assertTrue(expulsado.state.value.suscrito(canalId)!!.claveCaducada)

        // Se restaura la copia de ANTES del corte. Afirmado: trae exactamente
        // la clave que el expulsado tiene (la misma invitacion). Publicar con
        // ella lo readmitiria; por eso el corte es automatico y sin opcion.
        ana.restaurarDesde(copia)
        assertEquals(invitacionDeLaCopia, invitacion(ana.canales, canalId))
        assertEquals(1, ana.canales.cortarTrasRestaurar("aviso"))
        ana.canales.publicar(canalId, "secreto nuevo")

        // El expulsado sigue fuera: ni con la clave de la copia ni con la del hueco.
        assertEquals(0, expulsado.sondear(canalId))
        assertTrue(expulsado.state.value.suscrito(canalId)!!.claveCaducada)
        assertFalse(textos(expulsado, canalId).contains("secreto nuevo"))
        // Y la invitacion que reparte ahora ya no es la de la copia.
        assertFalse(invitacionDeLaCopia == invitacion(ana.canales, canalId))
    }
}
