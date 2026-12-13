package es.secureaudit.p2pmsg.protocol

/**
 * El mapa de capacidades de un cliente (docs/diseno-llamadas-grupo-y-directos.md
 * §13.2): 64 bits que dicen que sabe hacer, uno por funcion.
 *
 * ## Por que existe
 *
 * Hasta la 2.31 cada funcion nueva que habia que anunciar gastaba un bit de
 * `TextPayload`, y de los dieciseis quedaban cuatro. El ultimo que se gasta es
 * `FLAG_CAPACIDADES` (0x8000): quien lo enseña entiende el subtipo
 * [LlamadaPayload.CAPACIDADES], que lleva este mapa. Lo siguiente que haya que
 * anunciar es un bit de aqui y ya no toca `TextPayload`.
 *
 * ## Como viaja
 *
 * El mapa se manda **una vez a cada contacto que ha enseñado el bit**, y otra
 * cuando cambie (una version nueva sabe mas). Va dentro del ratchet, en el
 * cuanto de 1 KB: en el cable es un sobre mas. **Hasta recibir el mapa de un
 * contacto se le trata como antiguo**: no se le manda nada que dependa de el.
 *
 * Un bit que el receptor no conoce se guarda y se ignora: un cliente futuro
 * puede anunciar lo que quiera sin romper a uno de hoy.
 */
object Capacidades {

    /** Oye la nota de voz de grupo (`Grupo.Subtipo.VOZ`, §8.1). */
    const val NOTA_VOZ_GRUPO = 1L shl 0

    /**
     * Entiende las salas (§5.2): puede unirse a una llamada de grupo. Lo
     * anuncia la version que las trae (fase 2). Sirve para no mandar a ciegas
     * el timbre de una sala (`SALA_TIMBRE`, §6.2) a quien no lo entenderia.
     */
    const val SALAS = 1L shl 1

    /** Lo que sabe hacer este cliente: es el mapa que manda. */
    const val PROPIAS = NOTA_VOZ_GRUPO or SALAS

    fun tiene(mapa: Long?, capacidad: Long): Boolean = mapa != null && mapa and capacidad != 0L
}
