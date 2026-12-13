package es.secureaudit.p2pmsg.mapa

/**
 * El mapa del mundo que viene **de serie** (2.22.0, decisión del usuario del
 * 25-10-2026): teselas de z0 a z5 dibujadas por nosotros con datos de Natural
 * Earth (dominio público) por `herramientas/mundo/generar-mundo.py`. Va
 * dentro de la app, de solo lectura, y está **debajo de todo**: si hay un
 * paquete importado o un servidor que tenga la tesela, mandan ellos. Sirve
 * para que al abrir un lugar se vea siempre al menos el país y la región, sin
 * red y sin pedir nada a nadie.
 *
 * Formato (big-endian): `"PCMUNDO1"`, `u8 zmax`, `u32 n`, n entradas de
 * `(u8 z, u16 x, u16 y, u32 desplazamiento, u32 largo)` y los PNG detrás
 * (los repetidos —mar o tierra lisos— una sola vez).
 */
class MundoDeSerie(private val datos: ByteArray) {

    val maxZoom: Int
    private val indice = HashMap<Long, Long>()
    private val base: Int

    init {
        require(datos.size >= 13 && datos.decodeToString(0, 8) == MAGIA) { "no es un mundo de serie" }
        maxZoom = datos[8].toInt() and 0xff
        val n = u32(9).toInt()
        require(n in 0..100_000 && maxZoom <= 8) { "índice inválido" }
        base = 13 + 13 * n
        require(base <= datos.size) { "índice cortado" }
        for (i in 0 until n) {
            val p = 13 + 13 * i
            val z = datos[p].toInt() and 0xff
            val x = u16(p + 1)
            val y = u16(p + 3)
            val off = u32(p + 5)
            val largo = u32(p + 9)
            require(base + off + largo <= datos.size) { "tesela fuera del fichero" }
            indice[clave(z, x, y)] = (off shl 24) or largo
        }
    }

    /** Los bytes PNG de [t], o null si no está (o es de más zoom que el que trae). */
    fun bytes(t: Tesela): ByteArray? {
        if (t.z > maxZoom) return null
        val v = indice[clave(t.z, t.x, t.y)] ?: return null
        val off = (v ushr 24).toInt() + base
        val largo = (v and 0xffffff).toInt()
        return datos.copyOfRange(off, off + largo)
    }

    /** La tesela del mundo que cubre [t]: ella misma hasta [maxZoom], su antepasada por encima. */
    fun cubre(t: Tesela): Tesela {
        var a = t
        while (a.z > maxZoom) a = Tesela(a.z - 1, a.x / 2, a.y / 2)
        return a
    }

    private fun clave(z: Int, x: Int, y: Int): Long = (z.toLong() shl 40) or (x.toLong() shl 20) or y.toLong()
    private fun u16(p: Int): Int = ((datos[p].toInt() and 0xff) shl 8) or (datos[p + 1].toInt() and 0xff)
    private fun u32(p: Int): Long =
        ((datos[p].toLong() and 0xff) shl 24) or ((datos[p + 1].toLong() and 0xff) shl 16) or
            ((datos[p + 2].toLong() and 0xff) shl 8) or (datos[p + 3].toLong() and 0xff)

    companion object {
        const val MAGIA = "PCMUNDO1"

        /** Dónde va dentro de cada app (Android: assets; escritorio e iPhone: recursos de Compose). */
        const val RECURSO = "mapas/mundo.pcm"

        /** La atribución que se enseña con el mundo de serie. */
        const val ATRIBUCION = "Natural Earth"
    }
}
