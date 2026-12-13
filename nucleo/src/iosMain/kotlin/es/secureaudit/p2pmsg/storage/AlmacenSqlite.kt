@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.storage

import es.secureaudit.cripto.pc_db_abrir
import es.secureaudit.cripto.pc_db_abrir_plano
import es.secureaudit.cripto.pc_db_cerrar
import es.secureaudit.cripto.pc_db_consultar
import es.secureaudit.cripto.pc_db_ejecutar
import es.secureaudit.cripto.pc_db_error
import es.secureaudit.cripto.pc_db_recifrar
import es.secureaudit.cripto.pc_db_resultado
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.crypto.enC
import es.secureaudit.p2pmsg.crypto.salida
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value

/**
 * [Almacen] de iOS: SQLCipher 4 dentro de la caja `cripto/` de Rust
 * (`db.rs`), detras de la frontera `pc_db_*`. Mismo formato de fichero que
 * la app y el escritorio (ver `AlmacenJdbc`), mismas convenciones de
 * `Cursor` con los NULL (texto → null, numeros → 0).
 *
 * Una consulta se materializa entera en memoria (las de `SecureStorage` son
 * de pocas filas; lo grande va en ContentVault, no en la base), asi que
 * [Filas] es una lista y `primera()` vale en cualquier momento.
 */
class AlmacenSqlite private constructor(private val handle: ULong) : Almacen {

    /** Fallo de la base. El mensaje de una clave mala contiene «file is not a database», como en la app. */
    class ErrorSqlite(mensaje: String) : Exception(mensaje)

    companion object {
        fun abrir(ruta: String, passphrase: CharArray): AlmacenSqlite {
            val clave = passphrase.concatToString().encodeToByteArray()
            try {
                return memScoped {
                    val h = alloc<ULongVar>()
                    val r = ruta.encodeToByteArray().enC { rr, nr -> clave.enC { cc, nc -> pc_db_abrir(rr, nr, cc, nc, h.ptr) } }
                    if (r < 0) {
                        // El mensaje de error de una apertura fallida se guarda en el identificador 0.
                        throw ErrorSqlite(mensajeDeError(0u).ifEmpty { "no se pudo abrir la base ($r)" })
                    }
                    AlmacenSqlite(h.value)
                }
            } finally {
                clave.fill(0)
            }
        }

        /**
         * Un SQLite **en claro y de solo lectura**: el MBTiles que se importa
         * (docs/diseno-lugar-en-mapa.md §7.1). No crea nada ni escribe nada.
         */
        fun abrirPlano(ruta: String): AlmacenSqlite = memScoped {
            val h = alloc<ULongVar>()
            val r = ruta.encodeToByteArray().enC { rr, nr -> pc_db_abrir_plano(rr, nr, h.ptr) }
            if (r < 0) throw ErrorSqlite(mensajeDeError(0u).ifEmpty { "no se pudo abrir el mapa ($r)" })
            AlmacenSqlite(h.value)
        }

        private fun mensajeDeError(h: ULong): String =
            runCatching { salida(4096) { o, c -> pc_db_error(h, o, c) }.decodeToString() }.getOrDefault("")

        /** Los argumentos al formato de `db.rs`: u32 n y cada valor con su etiqueta. */
        private fun serializar(args: Array<out Any?>): ByteArray {
            if (args.isEmpty()) return ByteArray(0)
            val w = EscritorBytes(64 + args.sumOf { a -> if (a is ByteArray) a.size + 5 else if (a is String) a.length * 3 + 5 else 9 })
            w.putInt(args.size)
            for (a in args) {
                when (a) {
                    null -> w.put(0)
                    is String -> w.put(1).also { val b = a.encodeToByteArray(); w.putInt(b.size); w.put(b) }
                    is ByteArray -> w.put(2).also { w.putInt(a.size); w.put(a) }
                    is Int -> w.put(3).also { w.putLong(a.toLong()) }
                    is Long -> w.put(3).also { w.putLong(a) }
                    is Double -> w.put(4).also { w.putLong(a.toBits()) }
                    is Float -> w.put(4).also { w.putLong(a.toDouble().toBits()) }
                    is Boolean -> w.put(3).also { w.putLong(if (a) 1L else 0L) }
                    else -> w.put(1).also { val b = a.toString().encodeToByteArray(); w.putInt(b.size); w.put(b) }
                }
            }
            return w.array().copyOf(w.posicion())
        }
    }

    private fun fallo(): Nothing = throw ErrorSqlite(mensajeDeError(handle).ifEmpty { "fallo en la base" })

    override fun ejecutar(sql: String, args: Array<out Any?>) {
        val r = sql.encodeToByteArray().enC { ss, ns -> serializar(args).enC { aa, na -> pc_db_ejecutar(handle, ss, ns, aa, na) } }
        if (r < 0) fallo()
    }

    override fun consultar(sql: String, args: Array<out Any?>): Filas {
        val n = sql.encodeToByteArray().enC { ss, ns -> serializar(args).enC { aa, na -> pc_db_consultar(handle, ss, ns, aa, na) } }
        if (n < 0) fallo()
        val bytes = salida(n) { o, c -> pc_db_resultado(handle, o, c) }
        return FilasEnMemoria(bytes)
    }

    override fun cambiarPassphrase(nueva: CharArray) {
        val clave = nueva.concatToString().encodeToByteArray()
        try {
            if (clave.enC { cc, nc -> pc_db_recifrar(handle, cc, nc) } < 0) fallo()
        } finally {
            clave.fill(0)
        }
    }

    override fun cerrar() {
        pc_db_cerrar(handle)
    }

    /** El resultado de `db.rs` ya leido: nombres de columna y filas de valores. */
    private class FilasEnMemoria(bytes: ByteArray) : Filas {
        private val columnas: List<String>
        private val filas: List<Array<Any?>>
        private var indice = -1

        init {
            val r = LectorBytes(bytes)
            val ncol = r.int
            columnas = List(ncol) { r.bytes(r.int).decodeToString() }
            val nfilas = r.int
            filas = List(nfilas) {
                Array(ncol) {
                    when (val tipo = r.get().toInt()) {
                        0 -> null
                        1 -> r.bytes(r.int).decodeToString()
                        2 -> r.bytes(r.int)
                        3 -> r.long
                        4 -> Double.fromBits(r.long)
                        else -> throw ErrorSqlite("tipo de columna desconocido: $tipo")
                    }
                }
            }
        }

        private fun valor(i: Int): Any? = filas[indice][i]

        override fun siguiente(): Boolean {
            if (indice + 1 >= filas.size) {
                indice = filas.size
                return false
            }
            indice++
            return true
        }

        override fun primera(): Boolean {
            indice = -1
            return siguiente()
        }

        override fun texto(i: Int): String? = when (val v = valor(i)) {
            null -> null
            is String -> v
            is ByteArray -> v.decodeToString()
            is Long -> v.toString()
            is Double -> v.toString()
            else -> v.toString()
        }

        override fun bytes(i: Int): ByteArray? = when (val v = valor(i)) {
            null -> null
            is ByteArray -> v
            is String -> v.encodeToByteArray()
            else -> v.toString().encodeToByteArray()
        }

        override fun largo(i: Int): Long = when (val v = valor(i)) {
            null -> 0L
            is Long -> v
            is Double -> v.toLong()
            is String -> v.toLongOrNull() ?: v.toDoubleOrNull()?.toLong() ?: 0L
            else -> 0L
        }

        override fun entero(i: Int): Int = largo(i).toInt()

        override fun real(i: Int): Double = when (val v = valor(i)) {
            null -> 0.0
            is Double -> v
            is Long -> v.toDouble()
            is String -> v.toDoubleOrNull() ?: 0.0
            else -> 0.0
        }

        override fun esNulo(i: Int): Boolean = valor(i) == null

        override fun columna(nombre: String): Int = columnas.indexOf(nombre)

        override fun close() {}
    }
}
