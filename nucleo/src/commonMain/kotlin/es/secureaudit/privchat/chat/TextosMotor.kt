package es.secureaudit.privchat.chat

/**
 * Los textos que el motor pone en pantalla (2.22.1, docs/implementacion.md
 * §4.125): **ningún texto visible literal en el código**. El núcleo no tiene
 * recursos de idioma; cada plataforma (Android con `strings.xml`, el
 * escritorio y el iPhone con `composeResources`) instala un [traductor] al
 * arrancar y el motor pide cada texto por su [Clave]. Sin traductor sale en
 * español, que es lo que hacía hasta la 2.22.0, para el bot y las pruebas.
 *
 * Lo que se **guarda** en la base no es el texto traducido sino su forma
 * canónica (un «Miembro ab12cd34» como marca de nombre automático, por
 * ejemplo) y se traduce al pintar: así un cambio de idioma lo cambia todo.
 * Lo que **viaja** a otra persona (el aviso de pánico de fábrica) va en el
 * idioma de quien lo envía y no pasa por aquí.
 *
 * `TextosMotorTest` recorre todas las claves: cada una tiene su texto de
 * reserva y su número de argumentos, y las plataformas tienen una cadena para
 * cada una.
 */
object TextosMotor {

    /** Cada texto, con cuántos argumentos lleva (todos `String`). */
    enum class Clave(val argumentos: Int) {
        /** Vista previa de un adjunto que aún se está recibiendo: «Recibiendo: %1$s». */
        PREVIA_RECIBIENDO(1),

        /** Vista previa de una foto de un solo uso. */
        PREVIA_UNA_VEZ(0),

        /** Nombre de reserva de un archivo sin nombre. */
        ARCHIVO(0),

        /** Nombre automático de quien se conoce por un grupo: «Miembro %1$s» (los 8 primeros del peer_id). */
        MIEMBRO(1),

        /** Nombre automático de un contacto de QR compacto sin nombre: «Contacto %1$s». */
        CONTACTO_SIN_NOMBRE(1),

        /** El contacto que es tu Buzón. */
        MI_BUZON(0),

        /** El contacto de prueba (solo en las compilaciones de depuración de Android). */
        PEER_PRUEBA(0),

        /** Verificar en persona: el contacto ya no existe. */
        VERIFICAR_YA_NO_EXISTE(0),

        /** Verificar en persona: el contacto todavía no tiene claves. */
        VERIFICAR_SIN_CLAVES(0),

        /**
         * El aviso del Buzón que descartó sobres por falta de espacio: «Tu
         * Buzón descartó %1$d mensaje(s) de %2$d contacto(s)…». Los dos
         * argumentos son números (llegan como texto: «3», «2»).
         */
        BUZON_DESCARTADOS(2),

        /** Nombre de reserva de un canal suscrito que no trae nombre. */
        CANAL_SIN_NOMBRE(0),

        /** Etiqueta de la invitación que crea «Mi QR» de Mi perfil (2.30, §19.1). */
        INVITACION_MI_QR(0),

        /** Etiqueta de la invitación que crea «Compartir enlace» de Mi perfil (2.30, §19.1). */
        INVITACION_MI_ENLACE(0),

        // Vista previa de la lista de chats por tipo de mensaje (18-11-2026): sin
        // ellas salía el `geo:` en crudo, «Adjunto: x.jpg» o la línea en blanco.

        /** Un lugar compartido sin nombre. */
        PREVIA_UBICACION(0),

        /** Una foto sin pie. */
        PREVIA_FOTO(0),

        /** Un vídeo sin pie. */
        PREVIA_VIDEO(0),

        /** Una nota de voz. */
        PREVIA_NOTA_VOZ(0),

        /** Una pegatina. */
        PREVIA_PEGATINA(0),

        /** Una llamada de voz del historial. */
        PREVIA_LLAMADA(0),

        /** Una videollamada del historial. */
        PREVIA_VIDEOLLAMADA(0),

        /** Una llamada entrante que nadie cogió. */
        PREVIA_LLAMADA_PERDIDA(0),

        /** Un pago de Monero que salió de aquí: «Monero enviado: %1$s XMR». */
        PREVIA_PAGO_ENVIADO(1),

        /** Un pago de Monero que llegó: «Monero recibido: %1$s XMR». */
        PREVIA_PAGO_RECIBIDO(1),

        /** Un mensaje que su autor pidió quitar (la lápida). */
        PREVIA_ELIMINADO(0),

        /**
         * Lo que le llega, en lugar de una nota de voz de grupo, a un miembro
         * cuya versión no la oye (docs/diseno-llamadas-grupo-y-directos.md
         * §8.3 y §14.9). **Viaja**: sale en el idioma de quien la manda.
         */
        AVISO_NOTA_VOZ_GRUPO(0),

        /** La tarjeta de una llamada de grupo, en la lista de chats y en el aviso: «Llamada de grupo». */
        PREVIA_SALA(0),

        /** Lo mismo cuando la llamada de grupo lleva vídeo (O217): «Videollamada de grupo». */
        PREVIA_SALA_VIDEO(0),
        PREVIA_DIRECTO(0),
    }

    /** Lo instala la plataforma al arrancar: devuelve el texto de [Clave] en el idioma de la app. */
    @kotlin.concurrent.Volatile
    var traductor: ((Clave, List<String>) -> String)? = null

    fun texto(clave: Clave, vararg argumentos: String): String {
        val lista = argumentos.toList()
        return runCatching { traductor?.invoke(clave, lista) }.getOrNull() ?: reserva(clave, lista)
    }

    /** El español de siempre, para quien no instala traductor (el bot, las pruebas). */
    fun reserva(clave: Clave, a: List<String>): String = when (clave) {
        Clave.PREVIA_RECIBIENDO -> "Recibiendo: ${a.getOrElse(0) { "" }}"
        Clave.PREVIA_UNA_VEZ -> "Foto de un solo uso"
        Clave.ARCHIVO -> "archivo"
        Clave.MIEMBRO -> "Miembro ${a.getOrElse(0) { "" }}"
        Clave.CONTACTO_SIN_NOMBRE -> "Contacto ${a.getOrElse(0) { "" }}"
        Clave.MI_BUZON -> "Mi Buzón"
        Clave.PEER_PRUEBA -> "Peer de prueba"
        Clave.VERIFICAR_YA_NO_EXISTE -> "Ese contacto ya no existe"
        Clave.VERIFICAR_SIN_CLAVES -> "Ese contacto todavía no tiene claves"
        Clave.BUZON_DESCARTADOS -> "Tu Buzón descartó ${a.getOrElse(0) { "" }} mensaje(s) de ${a.getOrElse(1) { "" }} contacto(s) " +
            "por falta de espacio. Te llegarán por Tor cuando el contacto y tú estéis en línea, o cuando su app vuelva a dejarlos."
        Clave.CANAL_SIN_NOMBRE -> "Canal"
        Clave.INVITACION_MI_QR -> "Mi QR"
        Clave.INVITACION_MI_ENLACE -> "Mi enlace"
        Clave.PREVIA_UBICACION -> "Lugar"
        Clave.PREVIA_FOTO -> "Foto"
        Clave.PREVIA_VIDEO -> "Vídeo"
        Clave.PREVIA_NOTA_VOZ -> "Nota de voz"
        Clave.PREVIA_PEGATINA -> "Pegatina"
        Clave.PREVIA_LLAMADA -> "Llamada de voz"
        Clave.PREVIA_VIDEOLLAMADA -> "Videollamada"
        Clave.PREVIA_LLAMADA_PERDIDA -> "Llamada perdida"
        Clave.PREVIA_PAGO_ENVIADO -> "Monero enviado: ${a.getOrElse(0) { "" }} XMR"
        Clave.PREVIA_PAGO_RECIBIDO -> "Monero recibido: ${a.getOrElse(0) { "" }} XMR"
        Clave.PREVIA_ELIMINADO -> "Mensaje eliminado"
        Clave.AVISO_NOTA_VOZ_GRUPO -> "🎤 Nota de voz (hace falta una versión más nueva de PrivChat para oírla)"
        Clave.PREVIA_SALA -> "Llamada de grupo"
        Clave.PREVIA_SALA_VIDEO -> "Videollamada de grupo"
        Clave.PREVIA_DIRECTO -> "Directo"
    }

    // ---------------- Cuerpos de mensaje que genera el aparato ----------------

    /**
     * Un mensaje que el propio aparato escribe en una conversación (hoy solo
     * el aviso de descartados del Buzón) se guarda como esta marca y no como
     * texto: así se pinta en el idioma de la app de cada momento. Empieza por
     * un carácter de control que nadie teclea ni llega por el cable (un texto
     * recibido se guarda tal cual, pero esta marca solo la escribe
     * [marcaBuzonDescartados] en un mensaje local que nunca sale).
     */
    private const val PREFIJO_MARCA = "privchat:"

    fun marcaBuzonDescartados(sobres: Int, contactos: Int): String = "${PREFIJO_MARCA}buzon-descartados:$sobres:$contactos"

    /** El cuerpo guardado [cuerpo] tal como se pinta: las marcas, traducidas; lo demás, tal cual. */
    fun cuerpoParaPintar(cuerpo: String): String {
        if (!cuerpo.startsWith(PREFIJO_MARCA)) return cuerpo
        val partes = cuerpo.removePrefix(PREFIJO_MARCA).split(":")
        return when (partes.firstOrNull()) {
            "buzon-descartados" -> texto(Clave.BUZON_DESCARTADOS, partes.getOrElse(1) { "0" }, partes.getOrElse(2) { "0" })
            else -> cuerpo
        }
    }

    // ---------------- Nombres guardados en forma canónica ----------------

    /** La marca que se guarda (y que [nombreParaPintar] traduce): no cambiarla, la tienen las bases de 2.15 en adelante. */
    fun marcaMiembro(peerId: String): String = "Miembro ${peerId.take(8)}"

    /** La marca de un contacto de QR compacto sin nombre (desde 2.0). */
    fun marcaSinNombre(peerId: String): String = "Peer ${peerId.take(8)}"

    /**
     * Las marcas de las invitaciones de Mi perfil (2.30, §19.1): «Mi QR» y
     * «Compartir enlace» no preguntan a quién se invita, así que quien la use
     * entra con nombre automático ([marcaSinNombre]) y se le ve el nombre que
     * él eligió con «~», como a quien se conoce por un grupo.
     */
    const val MARCA_INVITACION_QR = "Mi QR"
    const val MARCA_INVITACION_ENLACE = "Mi enlace"

    /** La marca del contacto Buzón (desde 2.11). */
    const val MARCA_BUZON = "Mi Buzón"

    /** La marca de un canal suscrito sin nombre (desde 1.9.0). */
    const val MARCA_CANAL = "Canal"

    /** El nombre guardado de un canal tal como se pinta. */
    fun nombreCanalParaPintar(guardado: String): String = if (guardado == MARCA_CANAL) texto(Clave.CANAL_SIN_NOMBRE) else guardado

    /** La marca del contacto de prueba de Android (depuración). */
    const val MARCA_PEER_PRUEBA = "Peer de prueba"

    /**
     * El nombre guardado [guardado] de [peerId] tal como se pinta: las marcas
     * automáticas, en el idioma de la app; lo que escribió el usuario, tal cual.
     */
    fun nombreParaPintar(guardado: String, peerId: String): String = when (guardado) {
        marcaMiembro(peerId) -> texto(Clave.MIEMBRO, peerId.take(8))
        marcaSinNombre(peerId) -> texto(Clave.CONTACTO_SIN_NOMBRE, peerId.take(8))
        MARCA_BUZON -> texto(Clave.MI_BUZON)
        MARCA_PEER_PRUEBA -> texto(Clave.PEER_PRUEBA)
        else -> guardado
    }

    /**
     * Una etiqueta de invitación guardada (la de las presentaciones de grupo es
     * «Miembro ab12cd34» y la del Buzón «Mi Buzón»), sin el peer_id a mano.
     */
    fun etiquetaParaPintar(guardada: String): String {
        val m = Regex("^Miembro ([0-9a-f]{8})$").matchEntire(guardada)
        if (m != null) return texto(Clave.MIEMBRO, m.groupValues[1])
        val p = Regex("^Peer ([0-9a-f]{8})$").matchEntire(guardada)
        if (p != null) return texto(Clave.CONTACTO_SIN_NOMBRE, p.groupValues[1])
        return when (guardada) {
            MARCA_BUZON -> texto(Clave.MI_BUZON)
            MARCA_PEER_PRUEBA -> texto(Clave.PEER_PRUEBA)
            MARCA_INVITACION_QR -> texto(Clave.INVITACION_MI_QR)
            MARCA_INVITACION_ENLACE -> texto(Clave.INVITACION_MI_ENLACE)
            else -> guardada
        }
    }
}
