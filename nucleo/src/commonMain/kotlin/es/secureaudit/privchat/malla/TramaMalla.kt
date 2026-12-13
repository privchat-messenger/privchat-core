package es.secureaudit.privchat.malla

import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.transport.Cerca

/**
 * La trama de PrivChat dentro de un paquete de la malla
 * (docs/diseno-meshtastic.md §4). Es del transporte, como las tramas de
 * `EnlaceCerca`: lo que va en `datos` es el sobre de siempre, partido.
 *
 * ```
 * versión(1) ‖ tipo(1) ‖ sello(8) ‖ id(4) ‖ largo(2) ‖ total(1) ‖ necesarios(1) ‖ índice(1) ‖ datos(≤ 205)
 * ```
 *
 * - `sello`: los 8 primeros bytes del sello de «En persona» del par en este
 *   periodo de diez minutos ([Cerca.sello]); quien no tenga la clave ve
 *   bytes que no se repiten.
 * - `id`: el sobre dentro del par, al azar.
 * - `largo`: los bytes de verdad del sobre (el último bloque va relleno).
 * - `total` / `necesarios` / `índice`: cuántos trozos hay, con cuántos basta
 *   (los de datos) y cuál es este. Los trozos `necesarios..total-1` son la
 *   paridad ([ReedSolomon]).
 * - tipo `FALTAN`: `datos` son los índices que el receptor no tiene.
 */
object TramaMalla {
    const val VERSION: Byte = 1
    const val TROZO: Byte = 1
    const val FALTAN: Byte = 2

    const val SELLO_BYTES = 8
    const val CABECERA = 1 + 1 + SELLO_BYTES + 4 + 2 + 1 + 1 + 1
    const val DATOS_MAX = Meshtastic.CARGA_MAXIMA - CABECERA   // 205

    /** Trozos de datos por sobre y de paridad, para un sobre que quepa en 6 (los de texto: 1 201 B). */
    const val DATOS_POR_SOBRE = 6
    const val PARIDAD_POR_SOBRE = 2

    /** Hasta dónde llega un sobre troceado con el máximo de trozos (255): más no se manda. */
    const val SOBRE_MAX = DATOS_MAX * 200

    /** Los datos que caben en un trozo cuando la red lleva [cargaMaxima] por paquete (MeshCore: 163 → 145). */
    fun datosPorTrozo(cargaMaxima: Int): Int = minOf(DATOS_MAX, cargaMaxima - CABECERA)

    /** El sobre más grande que se trocea con trozos de [datosMax]. */
    fun sobreMax(datosMax: Int): Int = datosMax * 200

    class Trama(
        val tipo: Byte,
        val sello: ByteArray,
        val id: Int,
        val largo: Int,
        val total: Int,
        val necesarios: Int,
        val indice: Int,
        val datos: ByteArray,
    )

    fun codificar(t: Trama): ByteArray {
        require(t.sello.size == SELLO_BYTES && t.datos.size <= DATOS_MAX)
        val out = ByteArray(CABECERA + t.datos.size)
        var p = 0
        out[p++] = VERSION
        out[p++] = t.tipo
        t.sello.copyInto(out, p); p += SELLO_BYTES
        for (i in 3 downTo 0) out[p++] = (t.id ushr (8 * i)).toByte()
        out[p++] = (t.largo ushr 8).toByte(); out[p++] = t.largo.toByte()
        out[p++] = t.total.toByte(); out[p++] = t.necesarios.toByte(); out[p++] = t.indice.toByte()
        t.datos.copyInto(out, p)
        return out
    }

    /** Null si no es una trama nuestra (otra app en el mismo puerto, o basura). */
    fun decodificar(b: ByteArray): Trama? {
        if (b.size < CABECERA || b[0] != VERSION) return null
        val tipo = b[1]
        if (tipo != TROZO && tipo != FALTAN) return null
        var p = 2
        val sello = b.copyOfRange(p, p + SELLO_BYTES); p += SELLO_BYTES
        var id = 0
        for (i in 0 until 4) id = (id shl 8) or (b[p++].toInt() and 0xFF)
        val largo = ((b[p].toInt() and 0xFF) shl 8) or (b[p + 1].toInt() and 0xFF); p += 2
        val total = b[p++].toInt() and 0xFF
        val necesarios = b[p++].toInt() and 0xFF
        val indice = b[p++].toInt() and 0xFF
        if (total == 0 || necesarios == 0 || necesarios > total || indice >= total) return null
        return Trama(tipo, sello, id, largo, total, necesarios, indice, b.copyOfRange(p, b.size))
    }

    /** Los 8 bytes del sello del par con [clave] en el [periodo]. */
    fun sello8(clave: ByteArray, periodo: Long): ByteArray = Cerca.sello(clave, periodo).copyOf(SELLO_BYTES)

    fun sello8Actual(clave: ByteArray, ahora: Long = ahoraMs()): ByteArray = sello8(clave, Cerca.periodo(ahora))

    /** Anterior, actual y siguiente, como en «En persona». */
    fun sellos8Esperados(clave: ByteArray, ahora: Long = ahoraMs()): List<ByteArray> {
        val p = Cerca.periodo(ahora)
        return listOf(sello8(clave, p - 1), sello8(clave, p), sello8(clave, p + 1))
    }

    fun idAlAzar(): Int {
        val b = CryptoPrimitives.randomBytes(4)
        return ((b[0].toInt() and 0xFF) shl 24) or ((b[1].toInt() and 0xFF) shl 16) or ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
    }

    // ------------------------------------------------------------ trocear

    /** Un sobre troceado: sus tramas, en orden de índice. */
    class SobreTroceado(val id: Int, val tramas: List<ByteArray>, val necesarios: Int) {
        val total: Int get() = tramas.size
    }

    /**
     * Parte [sobre] en bloques de datos del mismo tamaño (el último, relleno
     * con ceros), les añade la paridad y envuelve cada uno en su trama con
     * [sello]. Un sobre de texto (1 201 B) sale en 6 + 2 trozos de 201 B por
     * Meshtastic, y en 9 + 3 de 134 B por MeshCore ([datosMax] = 145).
     */
    fun trocear(sobre: ByteArray, sello: ByteArray, id: Int = idAlAzar(), datosMax: Int = DATOS_MAX): SobreTroceado {
        require(datosMax in 1..DATOS_MAX)
        require(sobre.isNotEmpty() && sobre.size <= sobreMax(datosMax)) { "sobre de ${sobre.size} bytes" }
        val k = maxOf(DATOS_POR_SOBRE, (sobre.size + datosMax - 1) / datosMax)
        val m = maxOf(PARIDAD_POR_SOBRE, (k + 2) / 3)
        require(k + m <= 255)
        val bloque = (sobre.size + k - 1) / k
        val datos = (0 until k).map { i ->
            val desde = i * bloque
            val b = ByteArray(bloque)
            if (desde < sobre.size) sobre.copyInto(b, 0, desde, minOf(sobre.size, desde + bloque))
            b
        }
        val paridad = ReedSolomon(k, m).paridad(datos)
        val todos = datos + paridad
        val tramas = todos.mapIndexed { i, d -> codificar(Trama(TROZO, sello, id, sobre.size, k + m, k, i, d)) }
        return SobreTroceado(id, tramas, k)
    }

    fun faltan(sello: ByteArray, id: Int, indices: List<Int>): ByteArray =
        codificar(Trama(FALTAN, sello, id, 0, 1, 1, 0, ByteArray(indices.size) { indices[it].toByte() }))

    // ------------------------------------------------------------ rehacer

    /** Un sobre a medio llegar: los trozos que hay, y el sobre entero en cuanto bastan. */
    class Rehaciendo(val id: Int, val total: Int, val necesarios: Int, val largo: Int, val desdeMs: Long) {
        private val trozos = arrayOfNulls<ByteArray>(total)
        var ultimoMs: Long = desdeMs
            private set
        var sobre: ByteArray? = null
            private set
        var rondasPedidas = 0

        val recibidos: Int get() = trozos.count { it != null }

        fun faltantes(): List<Int> = trozos.indices.filter { trozos[it] == null }

        /** True si con este trozo el sobre ya está entero. */
        fun poner(t: Trama, ahora: Long): Boolean {
            if (sobre != null) return false
            if (t.total != total || t.necesarios != necesarios || t.largo != largo) return false
            if (trozos[t.indice] == null) trozos[t.indice] = t.datos
            ultimoMs = ahora
            if (recibidos < necesarios) return false
            val datos = ReedSolomon(necesarios, total - necesarios).recuperar(trozos.toList())
            val junto = ByteArray(datos.size * datos[0].size)
            datos.forEachIndexed { i, d -> d.copyInto(junto, i * d.size) }
            if (largo > junto.size) return false
            sobre = junto.copyOf(largo)
            return true
        }
    }
}
