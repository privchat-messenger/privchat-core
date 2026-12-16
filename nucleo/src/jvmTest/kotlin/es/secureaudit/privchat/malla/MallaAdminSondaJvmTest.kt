package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.comun.aHex
import org.junit.Assume.assumeTrue
import org.junit.Test

/**
 * Sonda de la administración del nodo por USB: pide una sección de la
 * configuración y vuelca TODO lo que el nodo devuelve durante un rato, para
 * ver cómo contesta el firmware de verdad (puerto, remitente, `request_id`).
 *
 *     PRIVCHAT_MALLA_SERIE=COM4 gradlew :nucleo:jvmTest --tests '*MallaAdminSonda*'
 */
class MallaAdminSondaJvmTest {
    @Test
    fun pedirConfigYVolcarLoQueVuelve() {
        val puerto = System.getenv("PRIVCHAT_MALLA_SERIE")?.split(",")?.firstOrNull()?.trim()
        assumeTrue("solo con PRIVCHAT_MALLA_SERIE", puerto != null)
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
        lateinit var cliente: ClienteMalla
        val tubo = TuboSerie.abrir(puerto!!) { m ->
            val d = runCatching { Meshtastic.deRadio(m) }.getOrNull()
            when (d) {
                is Meshtastic.DelNodo.Paq -> {
                    val p = d.paquete
                    println(">>> PAQUETE de=${p.de.toString(16)} a=${p.a.toString(16)} canal=${p.canal} id=${p.id} puerto=${p.datos?.puerto} idPeticion=${p.datos?.idPeticion} carga=${p.datos?.carga?.size}B ${p.datos?.carga?.take(40)?.toByteArray()?.aHex()} opaco=${p.cifradoOpaco}")
                }
                is Meshtastic.DelNodo.Cola -> println(">>> COLA libres=${d.libres} res=${d.resultado} id=${d.idPaquete}")
                is Meshtastic.DelNodo.Otro -> println(">>> OTRO campo=${d.campo} ${m.take(40).toByteArray().aHex()}")
                else -> {}
            }
            cliente.recibir(m)
        } ?: error("sin nodo en $puerto")
        cliente = ClienteMalla(tubo)
        cliente.arrancar()
        val fin = System.currentTimeMillis() + 40_000
        while (System.currentTimeMillis() < fin && !cliente.listo) Thread.sleep(200)
        println(">>> listo=${cliente.listo} nodo=${cliente.miNodo.toString(16)}")
        cliente.pedirConfig(Meshtastic.SECCION_LORA, plazoMs = 100_000) { r ->
            println(">>> RESPUESTA ADMIN: ${if (r == null) "null" else "sección ${r.seccion}, ${r.configCrudo?.size} B, passkey ${r.passkey.aHex()}"}")
        }
        val t0 = System.currentTimeMillis()
        while (System.currentTimeMillis() - t0 < 100_000) { Thread.sleep(500); cliente.mantenimiento() }
        tubo.cerrar()
    }
}
