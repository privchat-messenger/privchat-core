package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes

/**
 * La foto de perfil, tal como viaja (docs/diseno-foto-perfil.md §3.1):
 *
 *   version(1)=1 | flags(1) | contador(8) | foto_len(2) | foto JPEG
 *     [| nombre_len(1) | nombre UTF-8]   si flags bit 1 (2.15)
 *     [| estado_len(1) | estado UTF-8 | portada_len(1) | portada ASCII]
 *                                        si flags bit 2 (2.30), siempre con bit 1
 *     flags bit 0: SIN_FOTO (se ha quitado; foto_len = 0)
 *     flags bit 1: NOMBRE: detras de la foto va el nombre visible que el
 *       dueño eligio (docs/diseno-grupos-200.md §7). Nadie lo firma: llega
 *       autenticado por la sesion del propio dueño, como la foto, y cada
 *       receptor lo pinta con `~` hasta renombrar o verificar. Vacio =
 *       lo quito. Un 2.14 devuelve null ante los bytes de mas, asi que
 *       solo se manda a quien ha enseñado FLAG_GRANDE.
 *     flags bit 2: EXTRA (docs/diseno-apariencia.md §19.4): detras del nombre,
 *       la frase de estado y la portada (un nombre de fondo de chat, p. ej.
 *       «oceano»). Vacios = quitados. Una 2.29 devuelve null ante los bytes de
 *       mas y perderia la foto, asi que solo se manda a quien ha enseñado
 *       FLAG_PERFIL2.
 *
 * Va como cuerpo de un paquete [MsgType.PERFIL] en el 1:1 y como cuerpo del
 * subtipo FOTO de un grupo; en los dos casos dentro del AEAD del ratchet.
 * El **contador** es el instante (epoch ms) en que el dueño puso o quito la
 * foto: el receptor guarda el mayor y descarta lo que llegue por debajo, asi
 * que un reintento tardio nunca pisa una foto mas nueva.
 *
 * La foto es un JPEG cuadrado de 256 px y como mucho [MAX_FOTO_BYTES], que
 * cabe con margen en el bucket TEXT_LARGE (16 384 - 26 de cabecera). Nunca
 * lleva EXIF: la produce la app, no el usuario.
 *
 * [decode] **nunca lanza**: ante una carga que no cuadra devuelve null, y el
 * receptor la confirma y la ignora. Los bytes ya vienen autenticados por el
 * ratchet; lo que se defiende aqui es un cliente con otra version.
 */
object PerfilPayload {

    const val VERSION: Byte = 1
    private const val FLAG_SIN_FOTO = 0x01
    private const val FLAG_NOMBRE = 0x02
    private const val FLAG_EXTRA = 0x04

    /** Tope de la frase de estado en el cable: 70 caracteres en el peor caso de dos bytes. */
    const val MAX_ESTADO_BYTES = 140

    /** Tope del nombre de la portada (los de los fondos de chat son cortos). */
    const val MAX_PORTADA_BYTES = 16

    /** Tope del nombre visible en el cable (y en la pantalla). */
    const val MAX_NOMBRE_BYTES = 48

    /** Tope de la foto en el cable: cabe en TEXT_LARGE con 4 KB de margen. */
    const val MAX_FOTO_BYTES = 12_000

    /** Tope de lo que se acepta leer, por encima del anterior: la interfaz
     * de otro cliente podria acotar distinto; mas que esto no es una foto. */
    const val MAX_CARGA_BYTES = 16_000

    /**
     * [foto] null = «sin foto» (se quito). [nombre] null = no se dice nada
     * del nombre (el perfil de siempre, legible por un 2.14); "" = lo quito.
     * [estado] y [portada] (2.30) van juntos: null = el perfil no los lleva
     * (legible por una 2.29); "" = quitados. Con ellos el nombre va siempre.
     */
    fun encode(contador: Long, foto: ByteArray?, nombre: String? = null, estado: String? = null, portada: String? = null): ByteArray {
        require(contador > 0) { "contador de perfil invalido" }
        require(foto == null || foto.size in 1..MAX_FOTO_BYTES) { "foto de perfil fuera de limites" }
        val extra = estado != null || portada != null
        val nombreBytes = (nombre ?: if (extra) "" else null)?.encodeToByteArray()
        require(nombreBytes == null || nombreBytes.size <= MAX_NOMBRE_BYTES) { "nombre visible demasiado largo" }
        val estadoBytes = if (extra) estado.orEmpty().encodeToByteArray() else null
        val portadaBytes = if (extra) portada.orEmpty().encodeToByteArray() else null
        require(estadoBytes == null || estadoBytes.size <= MAX_ESTADO_BYTES) { "frase de estado demasiado larga" }
        require(portadaBytes == null || portadaBytes.size <= MAX_PORTADA_BYTES) { "portada demasiado larga" }
        val buf = EscritorBytes(
            1 + 1 + 8 + 2 + (foto?.size ?: 0) + (nombreBytes?.let { 1 + it.size } ?: 0) +
                (if (extra) 2 + estadoBytes!!.size + portadaBytes!!.size else 0),
        )
        buf.put(VERSION)
        var flags = if (foto == null) FLAG_SIN_FOTO else 0
        if (nombreBytes != null) flags = flags or FLAG_NOMBRE
        if (extra) flags = flags or FLAG_EXTRA
        buf.put(flags.toByte())
        buf.putLong(contador)
        buf.putShort((foto?.size ?: 0).toShort())
        foto?.let { buf.put(it) }
        nombreBytes?.let {
            buf.put(it.size.toByte())
            buf.put(it)
        }
        if (extra) {
            buf.put(estadoBytes!!.size.toByte())
            buf.put(estadoBytes)
            buf.put(portadaBytes!!.size.toByte())
            buf.put(portadaBytes)
        }
        return buf.array()
    }

    /**
     * [foto] null = el dueño no tiene foto (o la quito). [nombre] null = el
     * perfil no decia nada del nombre; "" = lo quito; otro = su nombre visible.
     * [estado] y [portada] igual (2.30): null = el perfil no los traia.
     */
    class Contenido(
        val contador: Long,
        val foto: ByteArray?,
        val nombre: String? = null,
        val estado: String? = null,
        val portada: String? = null,
    )

    fun decode(bytes: ByteArray): Contenido? {
        if (bytes.size < 12 || bytes.size > MAX_CARGA_BYTES + 12 + 1 + MAX_NOMBRE_BYTES + 2 + MAX_ESTADO_BYTES + MAX_PORTADA_BYTES) return null
        if (bytes[0] != VERSION) return null
        val buf = LectorBytes(bytes)
        buf.get()
        val flags = buf.get().toInt()
        val contador = buf.long
        val len = buf.short.toInt() and 0xFFFF
        if (contador <= 0 || len > buf.remaining()) return null
        val sinFoto = flags and FLAG_SIN_FOTO != 0
        if (sinFoto && len != 0) return null
        if (!sinFoto && len == 0) return null
        val foto = if (sinFoto) null else ByteArray(len).also { buf.get(it) }
        val extra = flags and FLAG_EXTRA != 0
        if (extra && flags and FLAG_NOMBRE == 0) return null
        val nombre = if (flags and FLAG_NOMBRE != 0) {
            if (!buf.hasRemaining()) return null
            val nl = buf.get().toInt() and 0xFF
            if (nl > MAX_NOMBRE_BYTES || nl > buf.remaining()) return null
            if (!extra && nl != buf.remaining()) return null
            ByteArray(nl).also { buf.get(it) }.decodeToString()
        } else {
            if (buf.hasRemaining()) return null
            null
        }
        if (!extra) return Contenido(contador, foto, nombre)
        if (!buf.hasRemaining()) return null
        val el = buf.get().toInt() and 0xFF
        if (el > MAX_ESTADO_BYTES || el + 1 > buf.remaining()) return null
        val estado = ByteArray(el).also { buf.get(it) }.decodeToString()
        val pl = buf.get().toInt() and 0xFF
        if (pl > MAX_PORTADA_BYTES || pl != buf.remaining()) return null
        val portada = ByteArray(pl).also { buf.get(it) }.decodeToString()
        return Contenido(contador, foto, nombre, estado, portada)
    }
}
