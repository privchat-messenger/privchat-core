package es.secureaudit.p2pmsg.monero

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Los textos que van entre la pieza nativa y Kotlin, y el de los estados de las
 * burbujas (§19), sin biblioteca nativa.
 */
class MoneroFormatosTest {

    private val txid = "ab".repeat(32)

    @Test
    fun el_historial_de_antes_de_la_2_26_se_sigue_leyendo() {
        val viejo = """[{"txid":"$txid","sentido":"sale","importe":5,"comision":1,"altura":10,"fecha":20,"pendiente":false,"fallida":false,"subdireccion":0,"confirmaciones":3}]"""
        val m = leerHistorial(viejo).single()
        assertEquals("", m.destino)
        assertEquals("", m.nota)
        assertEquals(3L, m.confirmaciones)
    }

    @Test
    fun destino_y_nota_en_hexadecimal() {
        val nota = "Alquiler, \"noviembre\": {sí} 🏠"
        val hex = nota.encodeToByteArray().joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        val json = """[{"txid":"$txid","sentido":"sale","importe":5,"comision":1,"altura":10,"fecha":20,"pendiente":false,"fallida":false,"subdireccion":0,"confirmaciones":12,"destino":"8Abc 8Def","nota":"$hex"},""" +
            """{"txid":"$txid","sentido":"entra","importe":5,"comision":0,"altura":0,"fecha":20,"pendiente":true,"fallida":false,"subdireccion":2,"confirmaciones":0,"destino":"","nota":""}]"""
        val (sale, entra) = leerHistorial(json)
        assertEquals("8Abc 8Def", sale.destino)
        assertEquals(nota, sale.nota)
        assertTrue(sale.disponible)
        assertEquals("", entra.nota)
        assertFalse("pendiente no está disponible", entra.disponible)
    }

    @Test
    fun la_nota_mal_formada_no_rompe_el_historial() {
        val json = """[{"txid":"$txid","sentido":"sale","importe":5,"comision":1,"altura":10,"fecha":20,"pendiente":false,"fallida":false,"subdireccion":0,"confirmaciones":12,"destino":"","nota":"zz1"}]"""
        assertEquals("", leerHistorial(json).single().nota)
    }

    @Test
    fun estados_de_las_burbujas_ida_y_vuelta() {
        val e = linkedMapOf(
            txid to ServicioMonedero.EstadoPago(entra = true, pendiente = false, fallida = false, confirmaciones = 14),
            "cd".repeat(32) to ServicioMonedero.EstadoPago(entra = false, pendiente = true, fallida = false, confirmaciones = 0),
            "ef".repeat(32) to ServicioMonedero.EstadoPago(entra = false, pendiente = false, fallida = true, confirmaciones = 0),
        )
        val leidos = ServicioMonedero.leerEstados(ServicioMonedero.escribirEstados(e))
        assertEquals(e, leidos)
        assertTrue(leidos.getValue(txid).disponible)
        assertFalse(leidos.getValue("cd".repeat(32)).disponible)
        // Lo que no se entiende se salta, no tumba la app.
        assertEquals(emptyMap<String, ServicioMonedero.EstadoPago>(), ServicioMonedero.leerEstados(null))
        assertEquals(1, ServicioMonedero.leerEstados("basura;$txid,E,0,0,11;otra,X").size)
    }

    @Test
    fun nueve_confirmaciones_aun_no_es_disponible() {
        assertFalse(ServicioMonedero.EstadoPago(true, false, false, 9).disponible)
        assertTrue(ServicioMonedero.EstadoPago(true, false, false, 10).disponible)
    }
}
