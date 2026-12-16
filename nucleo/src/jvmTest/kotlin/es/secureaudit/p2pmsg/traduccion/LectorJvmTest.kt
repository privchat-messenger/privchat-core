package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Before
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Lo que «Escuchar la traducción» decide sin motor de verdad
 * (docs/diseno-traduccion-chats.md §4.3 y §9.1): sin motor no existe, con un
 * motor de paquete y sin paquete no carga nada, con el del sistema no hay nada
 * que descargar, y lo que se lee va limpio y con tope.
 */
class LectorJvmTest {

    private lateinit var dir: File
    private lateinit var storage: SecureStorage

    private class Falso(override val conPaquete: Boolean, private val idiomas: Set<String> = setOf("es", "en", "ru", "zh")) : MotorHabla {
        var puestos = 0
        var cargas = 0
        var sueltas = 0
        var dicho: String? = null
        var fallar = false
        override fun admite(idioma: String) = idioma in idiomas
        override fun poner(nombre: String, bytes: ByteArray): Boolean { puestos++; return true }
        override fun cargar(hilos: Int): Long { cargas++; return 7 }
        override fun sintetizar(id: Long, texto: String, idioma: String): MotorHabla.Audio? {
            dicho = texto
            return if (fallar) null else MotorHabla.Audio(FloatArray(2205) { 0.1f }, 22_050)
        }
        override fun cancelar() {}
        override fun soltar(id: Long) { sueltas++ }
    }

    private fun modelos(indice: IndiceTraduccion) =
        GestorModelos(Fichero(File(dir, GestorModelos.CARPETA).absolutePath), indice, { ByteArray(32) { 7 } }, DescargadorModelos { _, _ -> null }, { false }, Dispatchers.IO)

    @Before fun preparar() {
        dir = File.createTempFile("privchat-habla", "").also { it.delete(); it.mkdirs() }
        storage = SecureStorage(AlmacenJdbc.abrir(File(dir, "a.db").absolutePath, "clave".toCharArray()))
    }

    @After fun limpiar() {
        storage.close()
        dir.deleteRecursively()
    }

    @Test fun sinMotorNoHayFuncion() = runBlocking<Unit> {
        val indice = IndiceTraduccion(storage)
        val m = modelos(indice)
        val l = Lector(null, m, Dispatchers.IO)
        assertFalse(l.disponible)
        assertFalse(l.admite("es"))
        assertEquals(Lector.Resultado.NoDisponible, l.sintetizar("hola", "es"))
        val sin = ServicioTraduccion(storage, indice, m, Traductor(null, m, Dispatchers.IO)) { "es" }
        assertFalse(sin.hablaDisponible)
        assertEquals(ServicioTraduccion.ResultadoHabla.NoDisponible, sin.sintetizar("hola", "es"))
        val con = ServicioTraduccion(storage, indice, m, Traductor(null, m, Dispatchers.IO), null, Lector(Falso(false), m, Dispatchers.IO)) { "es" }
        assertTrue(con.hablaDisponible)
        assertFalse(con.hablaConPaquete)
        assertIs<ServicioTraduccion.ResultadoHabla.Hecha>(con.sintetizar("hola", "es"))
    }

    @Test fun conPaqueteYSinDescargarNoSeCargaNada() = runBlocking {
        val motor = Falso(true)
        val l = Lector(motor, modelos(IndiceTraduccion(storage)), Dispatchers.IO)
        assertTrue(l.disponible)
        assertTrue(l.conPaquete)
        assertFalse(l.listo())
        assertEquals(Lector.Resultado.FaltaPaquete, l.sintetizar("hola", "es"))
        assertEquals(0, motor.puestos)
        assertEquals(0, motor.cargas)
    }

    @Test fun conPaqueteSoloLosIdiomasDelModelo() {
        val l = Lector(Falso(true), modelos(IndiceTraduccion(storage)), Dispatchers.IO)
        assertTrue(l.admite("es"))
        assertTrue(l.admite("ru"))
        // El motor falso dice que sí; el modelo de verdad no sabe chino ni persa.
        assertFalse(l.admite("zh"))
        assertFalse(l.admite("fa"))
    }

    @Test fun laVozDelSistemaNoDescargaNiPoneNada() = runBlocking {
        val motor = Falso(false, setOf("es"))
        val l = Lector(motor, modelos(IndiceTraduccion(storage)), Dispatchers.IO)
        assertTrue(l.listo())
        var soltados = 0
        val r = l.sintetizar("  Hola,\n\tmundo  ", "es") { soltados++ }
        assertIs<Lector.Resultado.Hecho>(r)
        assertEquals(22_050, r.audio.frecuencia)
        assertEquals("Hola, mundo", motor.dicho)
        assertEquals(0, motor.puestos)
        assertEquals(1, motor.cargas)
        assertEquals(1, soltados)
        // La segunda no vuelve a cargar ni a pedir que se suelten los otros.
        assertIs<Lector.Resultado.Hecho>(l.sintetizar("otra", "es") { soltados++ })
        assertEquals(1, motor.cargas)
        assertEquals(1, soltados)
        // Sin voz instalada para ese idioma: no disponible, sin tocar el motor.
        assertEquals(Lector.Resultado.NoDisponible, l.sintetizar("привет", "ru"))
        l.soltar()
        assertEquals(1, motor.sueltas)
    }

    @Test fun unFalloDelMotorNoRevienta() = runBlocking {
        val motor = Falso(false).also { it.fallar = true }
        val l = Lector(motor, modelos(IndiceTraduccion(storage)), Dispatchers.IO)
        assertEquals(Lector.Resultado.Fallo, l.sintetizar("hola", "es"))
        assertEquals(Lector.Resultado.Fallo, l.sintetizar("  \n ", "es"))
    }

    @Test fun elTextoVaLimpioYConTope() {
        assertEquals("a b c", Lector.preparar(" a\u0000 \n b\tc "))
        val largo = Lector.preparar("palabra ".repeat(1000))
        assertTrue(largo.length <= Lector.MAX_LETRAS)
        assertTrue(largo.endsWith("palabra"))
        assertEquals(Lector.MAX_LETRAS, Lector.preparar("x".repeat(5000)).length)
    }

    @Test fun elPaqueteDeLaVozSinteticaEsUnoYNoEsUnIdioma() {
        val habla = assertNotNull(ModelosConocidos.habla())
        assertEquals(ModelosConocidos.ID_HABLA, habla.id)
        assertEquals(ModelosConocidos.TROZOS_HABLA, habla.trozos)
        assertFalse(ModelosConocidos.idiomas().contains(habla.idioma))
        assertEquals(7, ModelosConocidos.HABLA_FICHEROS.size)
    }
}
