package es.secureaudit.p2pmsg.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * El clasificador de puentes, probado **desde `:nucleo`**.
 *
 * La app ya tenía `PuentesTest`, pero esas pruebas solo corren en la
 * compilación de Android, y el árbol de PC no tiene SDK: sin esto, el parser
 * compartido viajaría al escritorio sin que nadie lo comprobara allí. Lo que se
 * fija aquí es lo que costó caro una vez, no la felicidad del caso normal.
 */
class PuentesTextoTest {

    private val huella = "0123456789ABCDEF0123456789ABCDEF01234567"

    /**
     * **Fallo 16**: al pegar desde un correo o desde la web de Tor se pierden
     * los saltos de línea. Si esto no se parte, el usuario ve «1 puente»
     * teniendo cuatro y tres se tragan sin decir nada.
     */
    @Test
    fun separaVariosPuentesPegadosEnUnaLinea() {
        val pegado = "obfs4 203.0.113.1:443 $huella cert=AAAA iat-mode=0 " +
            "obfs4 203.0.113.2:443 $huella cert=BBBB iat-mode=0"
        val c = PuentesTexto.clasifica(pegado)
        assertEquals("dos líneas obfs4, no una", 2, c.conTransporte)
        assertEquals(2, PuentesTexto.normaliza(pegado).lines().size)
    }

    /**
     * Un parámetro `clave=valor` con algo con pinta de puerto dentro **no**
     * abre puente: partir ahí rompía una línea webtunnel o snowflake por la
     * mitad.
     */
    @Test
    fun unParametroConPuertoDentroNoAbrePuente() {
        val linea = "webtunnel 203.0.113.9:443 $huella url=https://ejemplo.org:443/x ver=0.0.1"
        assertEquals(1, PuentesTexto.normaliza(linea).lines().size)
        assertEquals(1, PuentesTexto.clasifica(linea).conTransporte)
    }

    /**
     * Lo que de verdad entrega <https://bridges.torproject.org/> por defecto es
     * obfs4; pedir un transporte que lyrebird no trae tiene que **verse**, no
     * acabar en conexión directa sin avisar.
     */
    @Test
    fun unTransporteQueNoTenemosSeSenalaEnVezDeIgnorarse() {
        val c = PuentesTexto.clasifica("obfs3 203.0.113.4:443 $huella")
        assertEquals(0, c.utilizables)
        assertEquals(listOf("obfs3"), c.noSoportados)
    }

    /** Una errata —«obsf4» por «obfs4»— tampoco puede pasar por buena. */
    @Test
    fun unaErrataEnElNombreDelTransporteNoPasaPorBuena() {
        assertTrue(PuentesTexto.clasifica("obsf4 203.0.113.4:443 $huella").noSoportados.isNotEmpty())
    }

    /** El prefijo «Bridge» que traen muchas copias se admite, en cualquier caja. */
    @Test
    fun admiteElPrefijoBridge() {
        assertEquals(1, PuentesTexto.clasifica("Bridge 203.0.113.7:9001 $huella").directos)
        assertEquals(1, PuentesTexto.clasifica("bridge 203.0.113.7:9001 $huella").directos)
    }

    /** Una huella empieza por letra a veces: no puede confundirse con un transporte. */
    @Test
    fun unaHuellaNoSeConfundeConUnNombreDeTransporte() {
        val c = PuentesTexto.clasifica("obfs4 203.0.113.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=X")
        assertEquals(1, c.conTransporte)
    }

    /** Sin nada guardado se sale directo; con lo mismo que traemos, «incorporados». */
    @Test
    fun elModoSeDeduceDeLoGuardado() {
        val traidos = "obfs4 203.0.113.1:443 $huella cert=AAAA"
        assertEquals(PuentesTexto.Modo.DIRECTA, PuentesTexto.modoDe("", traidos))
        assertEquals(PuentesTexto.Modo.INCORPORADOS, PuentesTexto.modoDe(traidos, traidos))
        assertEquals(
            PuentesTexto.Modo.PROPIOS,
            PuentesTexto.modoDe("obfs4 198.51.100.2:443 $huella cert=ZZZZ", traidos),
        )
    }

    /** Los comentarios y las líneas vacías del fichero que traemos no son puentes. */
    @Test
    fun losComentariosNoCuentanComoPuentes() {
        val fichero = "# un comentario\n\nobfs4 203.0.113.1:443 $huella cert=AAAA\n"
        assertEquals(1, PuentesTexto.incorporadosDe(fichero).lines().size)
        assertEquals(0, PuentesTexto.clasifica("# solo un comentario").utilizables)
    }
}
