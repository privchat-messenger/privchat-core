package es.secureaudit.p2pmsg.protocol
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.aHex


/**
 * Contenido de un mensaje de texto: el texto y, si responde a otro, a cual.
 *
 * ```
 * version(1)=3 | flags(2) | [respuesta_a(16) si RESPUESTA] |
 * [n(1) | (peer_id(16) | inicio(2) | longitud(1))×n si MENCIONES] | texto UTF-8
 * ```
 *
 * ## Por que viaja el identificador y no el texto citado
 *
 * Es la decision con consecuencias de todo esto. Mandar el texto de la cita
 * seria mas facil —la cita se veria siempre, aunque el otro extremo ya no
 * tenga el original— y esta **mal**: permitiria que una cita **resucitara un
 * mensaje efimero** que ya deberia haberse borrado a las 24 horas. La promesa
 * de los efimeros se romperia por la puerta de atras, sin que nadie lo
 * decidiera.
 *
 * Enviando solo el identificador, la cita se resuelve **en local** contra la
 * conversacion de cada uno. Si el original ya no esta, se dice que no esta.
 * Ese es el precio, y es el correcto.
 *
 * ## Por que va dentro del payload y no en la cabecera de framing
 *
 * La cabecera de `Framing` la comparten todos los tipos de paquete —acks,
 * relleno, fragmentos de adjunto— y ninguno tiene cita. Meterla ahi seria
 * hacer pagar 16 bytes a cada paquete de relleno para nada. Aqui va solo
 * cuando hay algo que decir, y el relleno sigue sin enterarse.
 *
 * ## Version 3 (PrivChat 2.0, docs/diseno-firmas-postcuanticas.md §4.9)
 *
 * Dos bytes de flags en vez de uno. En la 1.x el byte se agoto: cuatro de sus
 * ocho bits eran **capacidades** (se recibir fotos de perfil, fotos de un solo
 * uso, menciones, archivos de varios GB) que cada cliente enseñaba en todo
 * texto para que el otro supiera que podia mandarle. Un 2.0 sabe todo eso, asi
 * que esos bits desaparecieron y la 2.0 dejo once libres (0x0020–0x0080 y
 * 0x0100–0x8000) para la siguiente funcion que necesitara anunciarse. El
 * mecanismo se conserva: un bit desconocido se ignora en silencio, como
 * siempre, y las menciones ya no son una version aparte sino un bit mas.
 *
 * **Hoy quedan tres: 0x0020, 0x0040 y 0x0080.** Los ocho de 0x0100 a 0x8000
 * estan gastados (abajo, cada uno con su version), y el ultimo, 0x8000, es
 * [FLAG_CAPACIDADES]: desde el, lo que haya que anunciar va en el mapa de 64
 * bits de [Capacidades] y no gasta ninguno mas de aqui.
 *
 * Todo esto viaja **dentro** del AEAD del mensaje, asi que no hay nada nuevo
 * visible para nadie: el tamaño del sobre no cambia, porque el bucket se
 * rellena igual.
 */
object TextPayload {

    private const val VERSION: Byte = 3

    private const val FLAG_RESPUESTA = 0x0001

    /**
     * Reaccion: el texto no es un mensaje, es el emoji con el que se responde
     * al mensaje que señala [FLAG_RESPUESTA]. Texto vacio = quitar la mia.
     * Es un bit y no una version a proposito: una reaccion es, en el fondo,
     * una respuesta citada cuyo texto es el emoji (diseno-reacciones.md §3.1).
     */
    private const val FLAG_REACCION = 0x0002

    /**
     * Lote B (1.15.0, docs/diseno-lote-b.md §1 y §2). Con FLAG_RESPUESTA:
     * EDICION = el texto sustituye al mensaje citado, si lo escribio quien
     * envia; BORRADO = peticion de dejar el citado como lapida (texto vacio).
     */
    private const val FLAG_EDICION = 0x0004
    private const val FLAG_BORRADO = 0x0008

    /** Lleva la lista de menciones delante del texto (1.19.0, antes «version 2»). */
    private const val FLAG_MENCIONES = 0x0010

    /**
     * Capacidad anunciada (2.9.0, docs/diseno-reels.md §5.1): quien lo pone
     * sabe recibir un clip de historia (cola v3 del adjunto). Es el primero
     * de los bits libres que dejo la 2.0, y funciona como los de 1.x:
     * un cliente que no lo conoce lo ignora, y a quien no lo ha enseñado no
     * se le manda nunca una historia. Cero bytes: el bucket se rellena igual.
     */
    private const val FLAG_REELS = 0x0100

    /**
     * Capacidad anunciada (2.15, docs/diseno-grupos-200.md §3.1): quien lo
     * pone lee los formatos v3 de grupo (LISTA3, ROLES3, PERMISOS3, MENSAJE2)
     * y el nombre visible del perfil. El admin de un grupo solo cruza de 16
     * miembros cuando TODOS lo han enseñado; a quien no lo ha enseñado no se
     * le manda el nombre. El segundo de los bits libres de la 2.0.
     */
    private const val FLAG_GRANDE = 0x0200

    /**
     * Capacidad anunciada (2.20, docs/diseno-codec2-voip.md §2): quien lo pone
     * entiende la nota de voz Codec2 por la malla. **A diferencia de las otras,
     * esta de verdad separa versiones**: la nota de voz por radio solo se envía
     * a quien lo ha enseñado; a un cliente anterior no le llega nunca (no sabría
     * descodificar Codec2). El tercero de los bits libres de la 2.0.
     */
    private const val FLAG_VOZ = 0x0400

    /**
     * Aviso de pánico (docs/diseno-panico-y-voz.md §3.7): el texto lo mandó
     * `ChatEngine.avisarPanico` justo antes de que su PrivChat se triturara.
     * **No es una capacidad**: es una marca del mensaje. Un receptor que lo
     * conoce pinta el texto como tarjeta de aviso, marca al contacto como
     * «se borró» y da por fallido lo que tuviera en cola hacia él; uno
     * anterior ve el texto a secas. Va dentro del AEAD: cero bytes en el cable
     * y nadie más que el destinatario lo ve. El cuarto de los bits libres.
     */
    private const val FLAG_PANICO = 0x0800

    /**
     * Capacidad anunciada (docs/diseno-monedero-monero.md §6.1): quien lo pone
     * tiene el monedero de Monero **encendido** y acepta `PAGO` en este chat.
     * A diferencia de las otras capacidades **no es pegajosa**: se pone solo
     * con el monedero encendido, y cada texto 1:1 que llega la vuelve a fijar,
     * así que apagarlo la retira. Las copias de Apple no la ponen nunca (allí
     * el monedero está oculto, D9). Sin el bit, la opción no sale. El quinto de
     * los bits libres.
     */
    private const val FLAG_MONERO = 0x1000

    /**
     * Capacidad anunciada (docs/diseno-videollamadas.md §15.2): quien lo pone
     * acepta `LLAMADA` **en este chat**. **No es pegajosa**, como
     * [FLAG_MONERO]: se pone solo con las llamadas activadas con ese contacto
     * y cada texto 1:1 que llega la vuelve a fijar. Desde la 2.28 quien manda
     * avisos (`LlamadaPayload.Aviso`) manda sobre esta bandera, que queda para
     * hablar con la 2.27.x. Nadie recibe una llamada que no ha aceptado
     * recibir (R3). El sexto de los bits libres.
     */
    private const val FLAG_LLAMADAS = 0x2000

    /**
     * Capacidad anunciada (2.30, docs/diseno-apariencia.md §19.4): quien lo pone
     * lee el perfil con la frase de estado y la portada (bit EXTRA de
     * [es.secureaudit.p2pmsg.protocol.PerfilPayload]). A quien no lo ha
     * enseñado se le manda el perfil de siempre: una 2.29 tiraria el perfil
     * entero, foto incluida, ante los bytes de mas. Pegajosa. El septimo de los
     * bits libres.
     */
    private const val FLAG_PERFIL2 = 0x4000

    /**
     * Capacidad anunciada (docs/diseno-llamadas-grupo-y-directos.md §13.2):
     * quien lo pone entiende el subtipo `CAPACIDADES` de `LLAMADA`, que lleva
     * el mapa de 64 bits de [Capacidades]. **Es el ultimo bit que hace falta
     * gastar aqui**: lo siguiente que haya que anunciar es un bit del mapa.
     * Pegajosa, y se aprende de cualquier texto o reaccion, en 1:1 y en grupo:
     * a quien lo enseña se le manda el mapa propio una vez, y otra cuando
     * cambie. El octavo y ultimo de los bits altos.
     */
    private const val FLAG_CAPACIDADES = 0x8000

    private const val ID_BYTES = 16

    /** Como mucho, el techo de miembros de un grupo. */
    const val MAX_MENCIONES = 16

    /**
     * Una mencion: a quien (peer_id) y el tramo del texto que la pinta,
     * [inicio] y [longitud] en unidades UTF-16 (lo que Kotlin y Compose
     * manejan). El receptor sustituye el tramo por «@» + su nombre local.
     */
    data class Mencion(val peerId: String, val inicio: Int, val longitud: Int)

    fun encode(
        texto: String,
        respuestaA: String? = null,
        esReaccion: Boolean = false,
        esEdicion: Boolean = false,
        esBorrado: Boolean = false,
        menciones: List<Mencion> = emptyList(),
        /** Todo cliente desde la 2.9.0 lo anuncia; las pruebas lo apagan para simular uno anterior. */
        anunciaReels: Boolean = true,
        /** Todo cliente desde la 2.15 lo anuncia; las pruebas lo apagan para simular uno anterior. */
        anunciaGrande: Boolean = true,
        /** Desde la 2.20: entiende la nota de voz Codec2 por la malla. Las pruebas lo apagan. */
        anunciaVoz: Boolean = true,
        /** Aviso de pánico (solo lo pone `avisarPanico`). */
        esPanico: Boolean = false,
        /** El monedero de Monero está encendido (no es pegajosa: por defecto, no). */
        anunciaMonero: Boolean = false,
        /** «Recibir llamadas» está encendido (no es pegajosa: por defecto, no). */
        anunciaLlamadas: Boolean = false,
        /** Desde la 2.30: lee la frase de estado y la portada del perfil. Las pruebas lo apagan. */
        anunciaPerfil2: Boolean = true,
        /** Entiende el mapa de [Capacidades] (`LLAMADA` 16). Las pruebas lo apagan para simular la 2.31. */
        anunciaCapacidades: Boolean = true,
    ): ByteArray {
        val cuerpo = texto.encodeToByteArray()
        val id = respuestaA?.let { hexABytes(it) }
        val conMenciones = menciones.isNotEmpty()
        require(menciones.size <= MAX_MENCIONES) { "Como mucho $MAX_MENCIONES menciones" }
        val buf = EscritorBytes(
            3 + (id?.size ?: 0) + (if (conMenciones) 1 + menciones.size * (ID_BYTES + 3) else 0) + cuerpo.size,
        )
        buf.put(VERSION)
        var flags = if (id != null) FLAG_RESPUESTA else 0
        // Una reaccion sin mensaje al que apuntar no significa nada.
        if (esReaccion && id != null) flags = flags or FLAG_REACCION
        if (esEdicion && id != null) flags = flags or FLAG_EDICION
        if (esBorrado && id != null) flags = flags or FLAG_BORRADO
        if (conMenciones) flags = flags or FLAG_MENCIONES
        if (anunciaReels) flags = flags or FLAG_REELS
        if (anunciaGrande) flags = flags or FLAG_GRANDE
        if (anunciaVoz) flags = flags or FLAG_VOZ
        if (esPanico) flags = flags or FLAG_PANICO
        if (anunciaMonero) flags = flags or FLAG_MONERO
        if (anunciaLlamadas) flags = flags or FLAG_LLAMADAS
        if (anunciaPerfil2) flags = flags or FLAG_PERFIL2
        if (anunciaCapacidades) flags = flags or FLAG_CAPACIDADES
        buf.putShort(flags.toShort())
        id?.let { buf.put(it) }
        if (conMenciones) {
            buf.put(menciones.size.toByte())
            for (m in menciones) {
                require(m.inicio in 0..0xFFFF && m.longitud in 1..0xFF && m.inicio + m.longitud <= texto.length) {
                    "Mencion fuera del texto"
                }
                buf.put(hexABytes(m.peerId))
                buf.putShort(m.inicio.toShort())
                buf.put(m.longitud.toByte())
            }
        }
        buf.put(cuerpo)
        return buf.array()
    }

    /**
     * El texto de la despedida de la migracion, en el formato de la 1.x
     * (`0x01 | flags(1)=0 | texto`), que es lo unico que un cliente 1.x sabe
     * leer (docs/diseno-firmas-postcuanticas.md §6.1). **Borrar en la 2.1.**
     */
    fun encodeDespedida1x(texto: String): ByteArray =
        byteArrayOf(0x01, 0x00) + texto.encodeToByteArray()

    data class Contenido(
        val texto: String,
        val respuestaA: String?,
        /** true si esto es una reaccion a [respuestaA], no un mensaje. */
        val esReaccion: Boolean = false,
        /** Edicion del mensaje [respuestaA] (lote B). */
        val esEdicion: Boolean = false,
        /** Peticion de dejar [respuestaA] como lapida (lote B). */
        val esBorrado: Boolean = false,
        /** Las menciones que caben en el texto; vacio si no lleva. */
        val menciones: List<Mencion> = emptyList(),
        /** El emisor sabe recibir historias (2.9.0). */
        val anunciaReels: Boolean = false,
        /** El emisor lee los formatos de grupo grande y el nombre visible (2.15). */
        val anunciaGrande: Boolean = false,
        /** El emisor entiende la nota de voz Codec2 por la malla (2.20). */
        val anunciaVoz: Boolean = false,
        /** Aviso de pánico (docs/diseno-panico-y-voz.md §3.7): el emisor se borró al mandarlo. */
        val esPanico: Boolean = false,
        /** El emisor tiene el monedero de Monero encendido (docs/diseno-monedero-monero.md §6.1). */
        val anunciaMonero: Boolean = false,
        /** El emisor acepta llamadas (docs/diseno-videollamadas.md §15.2). */
        val anunciaLlamadas: Boolean = false,
        /** El emisor lee la frase de estado y la portada del perfil (2.30). */
        val anunciaPerfil2: Boolean = false,
        /** El emisor entiende el mapa de [Capacidades] (docs/diseno-llamadas-grupo-y-directos.md §13.2). */
        val anunciaCapacidades: Boolean = false,
    )

    /**
     * Lo contrario de [encode].
     *
     * Va dentro del AEAD, asi que estos bytes ya estan autenticados y no puede
     * haberlos escrito un tercero. Aun asi no se da por hecho que esten bien:
     * un peer con una version distinta, o un fallo propio, no deben tirar la
     * recepcion. Ante cualquier cosa rara se devuelve el texto tal cual, que es
     * lo peor que puede pasar — un mensaje sin cita.
     */
    fun decode(bytes: ByteArray): Contenido {
        if (bytes.isEmpty()) return Contenido("", null)
        return try {
            val buf = LectorBytes(bytes)
            val version = buf.get()
            if (version != VERSION) return Contenido(bytes.decodeToString(), null)
            val flags = buf.short.toInt() and 0xFFFF
            val respuestaA = if (flags and FLAG_RESPUESTA != 0) {
                ByteArray(ID_BYTES).also { buf.get(it) }.aHex()
            } else {
                null
            }
            val menciones = if (flags and FLAG_MENCIONES != 0) {
                val n = buf.get().toInt() and 0xFF
                if (n > MAX_MENCIONES) return Contenido(bytes.decodeToString(), null)
                (1..n).map {
                    val peer = ByteArray(ID_BYTES).also { b -> buf.get(b) }.aHex()
                    val inicio = buf.short.toInt() and 0xFFFF
                    val longitud = buf.get().toInt() and 0xFF
                    Mencion(peer, inicio, longitud)
                }
            } else {
                emptyList()
            }
            val resto = ByteArray(buf.remaining()).also { buf.get(it) }
            val texto = resto.decodeToString()
            Contenido(
                texto = texto,
                respuestaA = respuestaA,
                // Una mencion que no cabe en el texto se descarta sola, sin
                // tirar el mensaje: lo peor que pasa es un tramo sin resaltar.
                menciones = menciones.filter { it.longitud >= 1 && it.inicio + it.longitud <= texto.length },
                // Sin destino no hay reaccion posible: se trata como texto.
                esReaccion = flags and FLAG_REACCION != 0 && respuestaA != null,
                esEdicion = flags and FLAG_EDICION != 0 && respuestaA != null,
                esBorrado = flags and FLAG_BORRADO != 0 && respuestaA != null,
                anunciaReels = flags and FLAG_REELS != 0,
                anunciaGrande = flags and FLAG_GRANDE != 0,
                anunciaVoz = flags and FLAG_VOZ != 0,
                // Un aviso de pánico es un texto suelto: una reacción, edición o
                // borrado con el bit no significa nada y se trata como lo que es.
                esPanico = flags and FLAG_PANICO != 0 && respuestaA == null,
                anunciaMonero = flags and FLAG_MONERO != 0,
                anunciaLlamadas = flags and FLAG_LLAMADAS != 0,
                anunciaPerfil2 = flags and FLAG_PERFIL2 != 0,
                anunciaCapacidades = flags and FLAG_CAPACIDADES != 0,
            )
        } catch (e: FaltanBytes) {
            Contenido(bytes.decodeToString(), null)
        }
    }

    /** Las menciones como texto para la base («peer:inicio:longitud;…»), o null sin ninguna. */
    fun mencionesATexto(menciones: List<Mencion>): String? =
        menciones.takeIf { it.isNotEmpty() }?.joinToString(";") { "${it.peerId}:${it.inicio}:${it.longitud}" }

    /** Lo contrario de [mencionesATexto]; una entrada rara se salta. */
    fun mencionesDeTexto(texto: String?): List<Mencion> {
        if (texto.isNullOrBlank()) return emptyList()
        return texto.split(';').mapNotNull { entrada ->
            val partes = entrada.split(':')
            if (partes.size != 3 || partes[0].length != ID_BYTES * 2) return@mapNotNull null
            val inicio = partes[1].toIntOrNull() ?: return@mapNotNull null
            val longitud = partes[2].toIntOrNull() ?: return@mapNotNull null
            Mencion(partes[0], inicio, longitud)
        }
    }

    private fun hexABytes(hex: String): ByteArray {
        require(hex.length == ID_BYTES * 2) { "El id de la cita debe tener ${ID_BYTES * 2} caracteres hex" }
        return ByteArray(ID_BYTES) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}
