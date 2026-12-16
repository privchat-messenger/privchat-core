package es.secureaudit.p2pmsg.comun

import es.secureaudit.p2pmsg.storage.SecureDelete
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Ficheros, acceso posicional, borrado seguro, JSON y `Datos` con los `actual` de cada plataforma. */
class FicherosComunTest {

    private fun <T> conDirectorio(f: (Fichero) -> T): T {
        val dir = directorioTemporal("privchat-comun")
        try {
            return f(dir)
        } finally {
            dir.borrarRecursivo()
        }
    }

    @Test
    fun escribir_leer_listar_y_borrar() = conDirectorio { dir ->
        val sub = Fichero(dir, "a/b")
        assertTrue(sub.mkdirs())
        assertTrue(sub.isDirectory())
        val f = Fichero(sub, "datos.bin")
        assertFalse(f.exists())
        val datos = ByteArray(100_000) { (it * 7).toByte() }
        f.escribirBytes(datos)
        assertTrue(f.isFile())
        assertEquals(datos.size.toLong(), f.length())
        assertContentEquals(datos, f.leerBytes())
        assertEquals("datos.bin", f.name)
        assertEquals(sub, f.parentFile)
        assertEquals(listOf(f), sub.hijos())
        assertNull(f.hijos())
        assertTrue(f.usableSpace > 0)
        val g = Fichero(sub, "otro.bin")
        assertTrue(f.renameTo(g))
        assertFalse(f.exists())
        assertContentEquals(datos, g.leerBytes())
        assertTrue(Fichero(dir, "a").borrarRecursivo())
        assertFalse(sub.exists())
    }

    @Test
    fun flujos_por_trozos_y_por_bytes() = conDirectorio { dir ->
        val f = Fichero(dir, "flujo")
        f.abrirEscritura().enBufer().use { out ->
            out.write(1)
            out.write(byteArrayOf(2, 3, 4, 5), 1, 2)
            out.write(ByteArray(70_000) { 9 })
            out.flush()
        }
        assertEquals(70_003L, f.length())
        f.abrirLectura().enBufer().use { inp ->
            assertEquals(1, inp.read())
            val dos = ByteArray(2)
            assertEquals(2, inp.read(dos))
            assertContentEquals(byteArrayOf(3, 4), dos)
            val resto = inp.leerTodo()
            assertEquals(70_000, resto.size)
            assertTrue(resto.all { it == 9.toByte() })
            assertEquals(-1, inp.read())
        }
    }

    @Test
    fun acceso_aleatorio_como_random_access_file() = conDirectorio { dir ->
        val f = Fichero(dir, "ra")
        AccesoAleatorio(f, "rw").use { ra ->
            ra.write(ByteArray(10) { it.toByte() }, 0, 10)
            assertEquals(10L, ra.length())
            ra.seek(4)
            ra.write(byteArrayOf(99), 0, 1)
            ra.setLength(8)
            ra.sincronizar()
        }
        assertEquals(8L, f.length())
        AccesoAleatorio(f, "r").use { ra ->
            val todo = ByteArray(8)
            ra.readFully(todo)
            assertContentEquals(byteArrayOf(0, 1, 2, 3, 99, 5, 6, 7), todo)
            ra.seek(6)
            val dos = ByteArray(4)
            assertEquals(2, ra.read(dos, 0, 4))
            assertEquals(-1, ra.read(dos, 0, 4))
            ra.seek(0)
            assertTrue(runCatching { ra.readFully(ByteArray(9)) }.exceptionOrNull() is FinDeDatos)
        }
    }

    @Test
    fun borrado_seguro() = conDirectorio { dir ->
        val f = Fichero(dir, "secreto")
        f.escribirBytes(ByteArray(5000) { 0x41 })
        SecureDelete.wipe(f)
        assertFalse(f.exists())
        val d = Fichero(dir, "carpeta")
        Fichero(d, "x").also { it.parentFile!!.mkdirs(); it.escribirBytes(byteArrayOf(1)) }
        SecureDelete.wipeDirectory(d)
        assertFalse(d.exists())
    }

    @Test
    fun json_va_y_vuelve() {
        val o = ObjetoJson().put("n", 7).put("l", 1L shl 40).put("b", true).put("s", "áé «x»").put("nulo", null)
            .put("o", ObjetoJson().put("k", "v"))
            .put("a", ArrayJson().put(1).put(ObjetoJson().put("z", 0)).put(ArrayJson().put(5)))
        val texto = o.toString()
        val p = ObjetoJson(texto)
        assertEquals(7, p.getInt("n"))
        assertEquals(1L shl 40, p.getLong("l"))
        assertTrue(p.getBoolean("b"))
        assertEquals("áé «x»", p.getString("s"))
        assertTrue(p.has("nulo") && p.isNull("nulo"))
        assertFalse(p.has("no"))
        assertEquals("v", p.getObjeto("o").getString("k"))
        val a = p.getArray("a")
        assertEquals(3, a.length())
        assertEquals(1, a.getInt(0))
        assertEquals(0, a.getObjeto(1).getInt("z"))
        assertEquals(5, a.getArray(2).getInt(0))
        assertEquals(3, p.optInt("no", 3))
        assertEquals(4L, p.optLong("no", 4L))
        assertTrue(p.optBoolean("no", true))
        assertTrue(runCatching { p.getString("no") }.isFailure)
        assertTrue(runCatching { ObjetoJson("[1]") }.isFailure)
    }

    @Test
    fun datos_utf8_modificado_y_enteros() {
        val bytes = EscritorDatos().writeInt(-5).writeLong(Long.MIN_VALUE).writeBoolean(true).writeUTF("ñ€0000").toByteArray()
        val l = LectorDatos(bytes)
        assertEquals(-5, l.readInt())
        assertEquals(Long.MIN_VALUE, l.readLong())
        assertTrue(l.readBoolean())
        assertEquals("ñ€0000", l.readUTF())
    }

    @Test
    fun cerrojo_reentrante_y_hilo_unico() {
        val c = Cerrojo()
        val v = bloqueado(c) { bloqueado(c) { 5 } }
        assertEquals(5, v)
        val hilo = HiloUnico("prueba")
        val pestillo = Pestillo(2)
        var cuenta = 0
        val mapa = mapaConcurrente<String, Int>()
        repeat(2) { hilo.ejecutar { cuenta++; mapa["k$it"] = it; pestillo.abrir() } }
        assertTrue(pestillo.esperar(5_000))
        assertEquals(2, cuenta)
        assertEquals(2, mapa.size)
        hilo.apagar()
        assertFalse(hilo.ejecutar { })
        assertTrue(ahoraNanos() > 0 && ahoraMs() > 1_700_000_000_000L)
        assertTrue(formatearDecimales(1.5, 1).let { it == "1.5" || it == "1,5" })
        assertTrue(formatearHoraDeMensaje(ahoraMs() / 1000.0).matches(Regex("\\d{2}:\\d{2}")))
    }
}
