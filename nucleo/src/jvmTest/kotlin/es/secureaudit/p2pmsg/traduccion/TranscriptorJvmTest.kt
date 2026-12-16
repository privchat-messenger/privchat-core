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
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Lo que el transcriptor decide sin motor de verdad (docs/diseno-traduccion-chats.md
 * §9): sin paquete no carga nada, y sin motor la función no existe.
 */
class TranscriptorJvmTest {

    private lateinit var dir: File
    private lateinit var storage: SecureStorage

    private class Falso : MotorVoz {
        var cargas = 0
        override fun cargar(modelo: ByteArray, detector: ByteArray): Long { cargas++; return 1 }
        override fun transcribir(id: Long, pcm: FloatArray, idioma: String?, hilos: Int) = MotorVoz.Transcrito("hola", "es")
        override fun avance() = 0
        override fun cancelar() {}
        override fun soltar(id: Long) {}
    }

    private fun modelos(indice: IndiceTraduccion) =
        GestorModelos(Fichero(File(dir, GestorModelos.CARPETA).absolutePath), indice, { ByteArray(32) { 7 } }, DescargadorModelos { _, _ -> null }, { false }, Dispatchers.IO)

    @Before fun preparar() {
        dir = File.createTempFile("privchat-voz", "").also { it.delete(); it.mkdirs() }
        storage = SecureStorage(AlmacenJdbc.abrir(File(dir, "a.db").absolutePath, "clave".toCharArray()))
    }

    @After fun limpiar() {
        storage.close()
        dir.deleteRecursively()
    }

    @Test fun sinPaqueteNoSeCargaNada() = runBlocking {
        val motor = Falso()
        val t = Transcriptor(motor, modelos(IndiceTraduccion(storage)), Dispatchers.IO)
        assertTrue(t.disponible)
        assertFalse(t.listo())
        assertEquals(Transcriptor.Resultado.FaltaPaquete, t.transcribir(FloatArray(32_000)))
        assertEquals(0, motor.cargas)
    }

    @Test fun sinMotorNoHayFuncion() = runBlocking {
        val indice = IndiceTraduccion(storage)
        val m = modelos(indice)
        val t = Transcriptor(null, m, Dispatchers.IO)
        assertFalse(t.disponible)
        assertEquals(Transcriptor.Resultado.NoDisponible, t.transcribir(FloatArray(32_000)))
        val sin = ServicioTraduccion(storage, indice, m, Traductor(null, m, Dispatchers.IO)) { "es" }
        assertFalse(sin.vozDisponible)
        val con = ServicioTraduccion(storage, indice, m, Traductor(null, m, Dispatchers.IO), Transcriptor(Falso(), m, Dispatchers.IO)) { "es" }
        assertTrue(con.vozDisponible)
    }

    @Test fun elPaqueteDeVozEsUnoYNoEsUnIdioma() {
        val voz = assertNotNull(ModelosConocidos.voz())
        assertEquals(ModelosConocidos.ID_VOZ, voz.id)
        assertEquals(ModelosConocidos.TROZOS_VOZ, voz.trozos)
        assertFalse(ModelosConocidos.idiomas().contains(voz.idioma))
    }
}
