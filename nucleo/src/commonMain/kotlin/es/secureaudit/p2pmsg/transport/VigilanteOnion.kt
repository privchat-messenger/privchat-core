package es.secureaudit.p2pmsg.transport

/**
 * La cuenta del vigilante del servicio onion, igual en la app, el escritorio
 * y el bot: que hacer despues de cada autoprueba.
 *
 * - Una autoprueba fallida puede ser un circuito con mala suerte; dos seguidas
 *   no: se reinicia arti ([Accion.REINICIAR]). Ese reinicio ya pasa por
 *   [Guardianes]: rehabilita a los guardianes que arti hubiera deshabilitado.
 * - Si tras un reinicio vuelven a fallar dos seguidas, la muestra de
 *   guardianes o la cache de directorio estan mas alla de un saneado y se
 *   arranca **de cero** ([Accion.REINICIAR_DE_CERO]): lo mismo que hacia el
 *   usuario a mano forzando «sin puentes» y «Aplicar». Es lo ultimo que se
 *   prueba, y no lo primero, porque rotar guardianes tiene un coste de
 *   anonimato que un simple reinicio no tiene.
 * - Una autoprueba que vuelve pone la cuenta a cero.
 *
 * No toca nada: dice que hacer, y cada plataforma lo hace a su manera (hilo
 * propio, corrutina...). Sin estado compartido: una instancia por transporte.
 */
class VigilanteOnion {

    enum class Accion {
        /** Nada que hacer: o la autoprueba volvio, o solo ha fallado una vez. */
        NADA,

        /** Parar y arrancar arti (con el saneado de guardianes de cada arranque). */
        REINICIAR,

        /** Parar, tirar guardianes y cache de directorio, y arrancar. */
        REINICIAR_DE_CERO,
    }

    private var fallosSeguidos = 0
    private var reiniciosSinExito = 0

    /** Fallos seguidos que se necesitan para reiniciar. */
    val fallosParaReiniciar: Int get() = FALLOS_PARA_REINICIAR

    /** Anota el resultado de una autoprueba y dice que toca. */
    fun tras(ok: Boolean): Accion {
        if (ok) {
            fallosSeguidos = 0
            reiniciosSinExito = 0
            return Accion.NADA
        }
        fallosSeguidos++
        if (fallosSeguidos < FALLOS_PARA_REINICIAR) return Accion.NADA
        fallosSeguidos = 0
        reiniciosSinExito++
        if (reiniciosSinExito >= REINICIOS_ANTES_DE_CERO) {
            reiniciosSinExito = 0
            return Accion.REINICIAR_DE_CERO
        }
        return Accion.REINICIAR
    }

    /** Cuantas autopruebas seguidas han fallado desde la ultima buena o el ultimo reinicio. */
    val fallos: Int get() = fallosSeguidos

    private companion object {
        const val FALLOS_PARA_REINICIAR = 2
        const val REINICIOS_ANTES_DE_CERO = 2
    }
}
