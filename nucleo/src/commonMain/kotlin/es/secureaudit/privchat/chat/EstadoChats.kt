package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.storage.SecureStorage
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Silenciar, fijar, archivar, la nota privada y el borrador de cada chat.
 *
 * Todo esto es **local y solo local**, igual que las pestañas y que el
 * contador de no leidos: silenciar no le dice nada al otro extremo, fijar es
 * un orden en tu pantalla, archivar es no verlo en la lista de siempre, y el
 * borrador es texto que todavia no has mandado. Por el cable no viaja ni un
 * byte nuevo, asi que no hay nada que un observador pueda deducir de esto.
 *
 * Vive en SQLCipher como el resto, nunca en SharedPreferences, y hereda PIN,
 * borrado seguro y borrado total (PIN de panico, «empezar de cero», intentos
 * agotados: todos destruyen la base entera).
 *
 * El borrador es el unico que escribe en disco algo que el usuario no ha
 * enviado. Se guarda cifrado como los mensajes, se borra al enviarlo, al
 * borrar el chat y al vaciar la conversacion, y **no viaja**: ni en la copia
 * periodica (`PurgaCopia`) ni en la mudanza ([borrarBorradores] antes de
 * exportar).
 *
 * Desde la 2.22.1 (docs/implementacion.md §4.125) vive en `:nucleo` para
 * que el escritorio y el iPhone lo compartan, y el borrador tiene dos
 * caminos: [ponerBorrador] lo deja **en memoria en el acto** (es lo que lee
 * la pantalla al volver a componerse tras girar el telefono, sin esperar a
 * la base), y [guardarBorrador] ademas lo escribe en la base, que es lo que
 * la interfaz hace al salir del chat, al irse al fondo y un poco despues de
 * dejar de escribir; nunca a cada tecla.
 */
class EstadoChats(private val storage: SecureStorage) {

    private val _state = MutableStateFlow<Map<String, SecureStorage.EstadoChat>>(emptyMap())
    val state: StateFlow<Map<String, SecureStorage.EstadoChat>> = _state.asStateFlow()

    /** Los cambios en memoria y las relecturas de la base, de uno en uno. */
    private val cerrojo = Cerrojo()

    fun de(chatId: String): SecureStorage.EstadoChat =
        _state.value[chatId] ?: SecureStorage.EstadoChat()

    fun silenciar(chatId: String, silenciado: Boolean) =
        cambiar(chatId) { it.copy(silenciado = silenciado) }

    fun fijar(chatId: String, fijado: Boolean) =
        cambiar(chatId) { it.copy(fijado = fijado) }

    /** Archivar y fijar a la vez no tiene sentido: archivar suelta el fijado. */
    fun archivar(chatId: String, archivado: Boolean) =
        cambiar(chatId) { it.copy(archivado = archivado, fijado = if (archivado) false else it.fijado) }

    /**
     * El borrador, solo en memoria y en el acto: barato, sin tocar la base,
     * apto para el hilo de la interfaz. Lo que la pantalla lee al volver a
     * componerse. Sin [guardarBorrador] detras no sobrevive a que el sistema
     * mate el proceso.
     */
    fun ponerBorrador(chatId: String, texto: String) {
        val limpio = limpiar(texto)
        bloqueado(cerrojo) {
            val actual = _state.value
            val viejo = actual[chatId] ?: SecureStorage.EstadoChat()
            if (viejo.borrador == limpio) return
            val nuevo = viejo.copy(borrador = limpio)
            _state.value = if (nuevo.vacio) actual - chatId else actual + (chatId to nuevo)
        }
    }

    /** El borrador en memoria y en la base cifrada. Toca la base: fuera del hilo de la interfaz. */
    fun guardarBorrador(chatId: String, texto: String) {
        ponerBorrador(chatId, texto)
        val limpio = limpiar(texto)
        storage.setEstadoChat(chatId) { it.copy(borrador = limpio) }
    }

    /** La nota privada del chat (1.14.0): local, cifrada, nunca viaja. */
    fun nota(chatId: String, texto: String) =
        cambiar(chatId) { it.copy(nota = texto.trim().take(2000)) }

    fun olvidar(chatId: String) {
        storage.borrarEstadoChat(chatId)
        refresh()
    }

    /** Todos los borradores fuera, en memoria y en la base: antes de exportar una mudanza. */
    fun borrarBorradores() {
        storage.borrarBorradores()
        refresh()
    }

    fun refresh() {
        bloqueado(cerrojo) { _state.value = storage.estadoDeChats() }
    }

    private fun cambiar(chatId: String, f: (SecureStorage.EstadoChat) -> SecureStorage.EstadoChat) {
        storage.setEstadoChat(chatId, f)
        refresh()
    }

    private companion object {
        /**
         * Lo que se guarda: sin espacios en blanco solo y con un tope, como
         * la nota. El tope es generoso (un texto largo de verdad cabe) y solo
         * existe para que un pegado accidental de megas no viva en la base.
         */
        const val MAX_BORRADOR = 20_000

        fun limpiar(texto: String): String = if (texto.isBlank()) "" else texto.take(MAX_BORRADOR)
    }
}
