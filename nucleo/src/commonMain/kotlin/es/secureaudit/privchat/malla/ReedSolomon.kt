package es.secureaudit.privchat.malla

/**
 * Códigos de borrado Reed-Solomon sobre GF(256), sistemáticos
 * (docs/diseno-meshtastic.md §4, §6): de k bloques de datos salen k + m
 * bloques, y con **cualesquiera k** de ellos se recuperan los datos. Aquí
 * no hay que localizar errores: la radio o entrega un paquete entero (con
 * su CRC) o no lo entrega, así que siempre se sabe qué bloques faltan.
 *
 * La matriz de codificación es una de Vandermonde hecha sistemática
 * (multiplicada por la inversa de sus k primeras filas): las k primeras
 * filas son la identidad —los bloques de datos van tal cual— y las m
 * siguientes, la paridad.
 */
internal object GF256 {
    private val EXP = IntArray(512)
    private val LOG = IntArray(256)

    init {
        // Polinomio primitivo x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
        var x = 1
        for (i in 0 until 255) {
            EXP[i] = x
            LOG[x] = i
            x = x shl 1
            if (x and 0x100 != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) EXP[i] = EXP[i - 255]
    }

    fun mul(a: Int, b: Int): Int = if (a == 0 || b == 0) 0 else EXP[LOG[a] + LOG[b]]

    fun inv(a: Int): Int {
        require(a != 0) { "inverso de cero" }
        return EXP[255 - LOG[a]]
    }

    fun pow(a: Int, n: Int): Int = if (a == 0) (if (n == 0) 1 else 0) else EXP[(LOG[a] * n) % 255]
}

internal class ReedSolomon(val datos: Int, val paridad: Int) {
    private val total = datos + paridad
    private val matriz: Array<IntArray>

    init {
        require(datos in 1..254 && paridad in 1..254 && total <= 255)
        // Vandermonde (total × k): fila i = [i^0, i^1, ..., i^(k-1)], con i = 1..total
        // (se evita 0 para que no haya filas iguales).
        val vander = Array(total) { i -> IntArray(datos) { j -> GF256.pow(i + 1, j) } }
        val cuadrada = Array(datos) { vander[it].copyOf() }
        val inversa = invertir(cuadrada)
        matriz = Array(total) { i -> IntArray(datos) { j -> producto(vander[i], inversa, j) } }
    }

    private fun producto(fila: IntArray, m: Array<IntArray>, columna: Int): Int {
        var r = 0
        for (k in fila.indices) r = r xor GF256.mul(fila[k], m[k][columna])
        return r
    }

    /** Gauss-Jordan en GF(256). */
    private fun invertir(a: Array<IntArray>): Array<IntArray> {
        val n = a.size
        val m = Array(n) { i -> IntArray(2 * n).also { f -> a[i].copyInto(f); f[n + i] = 1 } }
        for (col in 0 until n) {
            var piv = col
            while (piv < n && m[piv][col] == 0) piv++
            require(piv < n) { "matriz singular" }
            if (piv != col) { val t = m[piv]; m[piv] = m[col]; m[col] = t }
            val inv = GF256.inv(m[col][col])
            for (j in 0 until 2 * n) m[col][j] = GF256.mul(m[col][j], inv)
            for (f in 0 until n) {
                if (f == col || m[f][col] == 0) continue
                val factor = m[f][col]
                for (j in 0 until 2 * n) m[f][j] = m[f][j] xor GF256.mul(factor, m[col][j])
            }
        }
        return Array(n) { i -> m[i].copyOfRange(n, 2 * n) }
    }

    /** Los [paridad] bloques de paridad de [bloques] (todos del mismo tamaño). */
    fun paridad(bloques: List<ByteArray>): List<ByteArray> {
        require(bloques.size == datos)
        val largo = bloques[0].size
        require(bloques.all { it.size == largo })
        return (datos until total).map { fila ->
            val salida = ByteArray(largo)
            for (b in 0 until datos) {
                val coef = matriz[fila][b]
                if (coef == 0) continue
                val bloque = bloques[b]
                for (i in 0 until largo) salida[i] = (salida[i].toInt() xor GF256.mul(coef, bloque[i].toInt() and 0xFF)).toByte()
            }
            salida
        }
    }

    /**
     * Los [datos] bloques originales a partir de cualesquiera [datos]
     * presentes: [presentes] va indexado por número de bloque (0 ≤ índice <
     * total), con null en los que faltan.
     */
    fun recuperar(presentes: List<ByteArray?>): List<ByteArray> {
        require(presentes.size == total)
        val indices = presentes.indices.filter { presentes[it] != null }.take(datos)
        require(indices.size == datos) { "faltan bloques: hay ${indices.size} de $datos" }
        if (indices.all { it < datos }) return indices.map { presentes[it]!! }
        val sub = Array(datos) { r -> matriz[indices[r]].copyOf() }
        val inv = invertir(sub)
        val largo = presentes[indices[0]]!!.size
        return (0 until datos).map { d ->
            val salida = ByteArray(largo)
            for (r in 0 until datos) {
                val coef = inv[d][r]
                if (coef == 0) continue
                val bloque = presentes[indices[r]]!!
                for (i in 0 until largo) salida[i] = (salida[i].toInt() xor GF256.mul(coef, bloque[i].toInt() and 0xFF)).toByte()
            }
            salida
        }
    }
}
