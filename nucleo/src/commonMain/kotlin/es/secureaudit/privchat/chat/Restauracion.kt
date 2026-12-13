package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.storage.SecureStorage

/**
 * El estado de una restauracion desde una copia (docs/diseno-copia-periodica.md
 * §2 y §5.1.7), en `settings` para que sobreviva a cerrar la app: la tarjeta
 * de la lista de chats lo enseña hasta que el usuario la cierra.
 *
 * Fases de [PENDIENTE]: [FASE_COLOCADA] la pone quien coloco los ficheros
 * (la app, el escritorio, el bot) antes de arrancar el motor; el motor, al
 * arrancar, hace la parte local (cuarentena, revocar, rotar) y pasa a
 * [FASE_LOCAL]; en cuanto hay red rehace donde tiene invitacion y toca donde
 * no, y pasa a [FASE_RED]. Las sesiones que esperan al otro lado siguen en
 * cuarentena hasta que llega su handshake, en cualquier fase.
 */
object Restauracion {
    const val PENDIENTE = "copia.rest.pendiente"
    const val FASE_COLOCADA = "1"
    const val FASE_LOCAL = "2"
    const val FASE_RED = "3"

    const val FECHA = "copia.rest.fecha"
    const val GENERACION = "copia.rest.generacion"
    const val EXCLUIDOS = "copia.rest.excluidos"
    const val EXCLUIDOS_BYTES = "copia.rest.excluidos_bytes"
    const val PLATAFORMA_ORIGEN = "copia.rest.origen"
    const val TOTAL = "copia.rest.total"
    const val REHECHAS = "copia.rest.rehechas"
    const val TOQUES = "copia.rest.toques"
    const val REVOCADAS = "copia.rest.revocadas"
    const val CANALES = "copia.rest.canales"
    const val VISTA = "copia.rest.vista"

    /** Prefijo de la marca «a este contacto ya se le toco» (epoch s), por contacto. */
    const val TOQUE_A = "copia.rest.toque."

    /** Entre contacto y contacto al rehacer en serie (§2.2): no abrir cien circuitos de Tor a la vez. */
    const val HUECO_ENTRE_CONTACTOS_MS = 2_000L

    /** Un toque por contacto como mucho cada tanto, aunque la red venga y vaya. */
    const val REPETIR_TOQUE_SEGUNDOS = 24L * 3600

    fun fase(storage: SecureStorage): String? = runCatching { storage.getSetting(PENDIENTE) }.getOrNull()

    /** Hay una restauracion de la que la tarjeta aun tiene que hablar. */
    fun activa(storage: SecureStorage): Boolean = fase(storage) != null && storage.getSetting(VISTA) == null

    /** El aviso que un canal propio publica como primera publicacion tras el corte (§2.5). */
    fun avisoDeCanal(plantilla: String, fecha: String): String = plantilla.replace("%1\$s", fecha)
}

/**
 * Lo que la tarjeta de restauracion enseña (§5.1.7): «Restaurado de una copia
 * del <fecha>. Sesiones rehechas: 37 de 52. Esperando a que 15 contactos
 * rehagan la suya desde su aparato: <nombres>. 3 canales propios necesitan
 * invitacion nueva. 41 adjuntos no estaban en la copia.»
 */
data class RestauracionUi(
    val fechaCopiaSegundos: Long,
    val generacion: Long,
    /** La parte de red (rehacer y tocar) esta en marcha ahora mismo. */
    val enCurso: Boolean,
    /** La parte de red ya paso al menos una vez. */
    val redHecha: Boolean,
    /** Sesiones que habia en la copia (puestas en cuarentena al restaurar). */
    val total: Int,
    /** Rehechas desde aqui (tenia su invitacion) o adoptadas de su handshake. */
    val rehechas: Int,
    /** Nombres de los contactos que siguen en cuarentena y solo ellos pueden rehacer. */
    val esperando: List<String>,
    /** En cuarentena con invitacion guardada que aun no se ha rehecho (sin red, o su onion no contesta). */
    val pendientesMias: Int,
    val canalesCortados: Int,
    val invitacionesRevocadas: Int,
    val adjuntosExcluidos: Int,
    val bytesExcluidos: Long,
)
