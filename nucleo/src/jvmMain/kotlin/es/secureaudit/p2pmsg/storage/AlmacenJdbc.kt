package es.secureaudit.p2pmsg.storage

import java.sql.Connection
import java.sql.DriverManager
import java.sql.PreparedStatement
import java.sql.ResultSet
import java.sql.SQLException
import java.sql.Statement
import java.sql.Types

/**
 * [Almacen] sobre JDBC, para la JVM de escritorio (el demonio de bots y los
 * tests del nucleo).
 *
 * Solo habla `java.sql`: el driver concreto —sqlite-jdbc con
 * SQLite3MultipleCiphers dentro— se registra solo por `ServiceLoader` cuando
 * esta en el classpath. Por eso este fichero puede vivir en el nucleo sin
 * arrastrar el driver al APK (Android trae `java.sql`, y R8 poda esta clase
 * en release porque nadie la llama desde la app).
 *
 * ## El formato tiene que ser EL MISMO que el de la app
 *
 * sqlcipher-android escribe SQLCipher 4: pagina de 4096, PBKDF2-HMAC-SHA512
 * con 256 000 iteraciones, HMAC-SHA512 por pagina. SQLite3MultipleCiphers lo
 * reproduce con `cipher = 'sqlcipher'` y `legacy = 4`, fijados ANTES de la
 * clave. Que sea el mismo formato no se supone: la fase 0 del diseño de
 * bots lo comprueba abriendo desde aqui una base creada por la app
 * (docs/diseno-bots.md §11, criterio 5).
 *
 * `secure_delete = ON` como en la app: las paginas liberadas se sobrescriben
 * con ceros, que es lo unico que puede hacer la base por el borrado seguro.
 */
class AlmacenJdbc private constructor(private val con: Connection) : Almacen {

    companion object {
        /**
         * Abre (o crea) la base en [ruta] con [passphrase].
         *
         * @throws SQLException con «file is not a database» si la passphrase
         *   no es la que la cifro — la misma firma que distingue la app
         *   (fallo 5 de implementacion.md), y por el mismo motivo: cualquier
         *   otra SQLException es otra cosa y no debe llamarse «PIN incorrecto».
         */
        fun abrir(ruta: String, passphrase: CharArray): AlmacenJdbc {
            // La clave y el formato van en las propiedades de conexion, no en
            // PRAGMAs posteriores: el driver ejecuta sus propios PRAGMA al
            // abrir, y sobre un fichero ya cifrado cualquiera de ellos revienta
            // con NOTADB antes de que llegue la clave. Asi el driver aplica
            // cipher, legacy y key en ese orden, que es para lo que existe.
            val props = java.util.Properties()
            props.setProperty("cipher", "sqlcipher")
            props.setProperty("legacy", "4")
            props.setProperty("key", String(passphrase))
            val con = DriverManager.getConnection("jdbc:sqlite:$ruta", props)
            try {
                con.autoCommit = true
                con.createStatement().use { st ->
                    st.execute("PRAGMA secure_delete = ON")
                    // Tocar el esquema es lo que hace saltar «file is not a
                    // database» con una clave mala: hasta entonces SQLite no
                    // ha leido ni una pagina.
                    st.executeQuery("SELECT count(*) FROM sqlite_master").use { it.next() }
                }
            } catch (e: SQLException) {
                runCatching { con.close() }
                throw e
            }
            return AlmacenJdbc(con)
        }

        /**
         * Un SQLite **en claro y de solo lectura**: el MBTiles que se importa
         * (docs/diseno-lugar-en-mapa.md §7.1). Sin clave (sin cifrado), con
         * `open_mode` = SQLITE_OPEN_READONLY (1): no crea el fichero si no
         * existe y no puede escribir en el. Un fichero que no es SQLite falla
         * al tocar el esquema.
         */
        fun abrirPlanoSoloLectura(ruta: String): AlmacenJdbc {
            if (!java.io.File(ruta).isFile) throw SQLException("no existe: el mapa no es un fichero")
            val props = java.util.Properties()
            props.setProperty("open_mode", "1")
            val con = DriverManager.getConnection("jdbc:sqlite:$ruta", props)
            try {
                con.createStatement().use { st -> st.executeQuery("SELECT count(*) FROM sqlite_master").use { it.next() } }
            } catch (e: SQLException) {
                runCatching { con.close() }
                throw e
            }
            return AlmacenJdbc(con)
        }

        /** Comillas simples dobladas: es lo unico que rompe un literal SQL. */
        private fun escapar(passphrase: CharArray): String = String(passphrase).replace("'", "''")
    }

    override fun ejecutar(sql: String, args: Array<out Any?>) {
        if (args.isEmpty()) {
            con.createStatement().use { it.execute(sql) }
            return
        }
        con.prepareStatement(sql).use { ps ->
            enlazar(ps, args)
            ps.executeUpdate()
        }
    }

    override fun consultar(sql: String, args: Array<out Any?>): Filas {
        val ps = con.prepareStatement(sql)
        try {
            enlazar(ps, args)
            return FilasJdbc(ps, ps.executeQuery())
        } catch (e: SQLException) {
            runCatching { ps.close() }
            throw e
        }
    }

    override fun cambiarPassphrase(nueva: CharArray) {
        con.createStatement().use { st ->
            st.execute("PRAGMA rekey = '${escapar(nueva)}'")
            // Sin VACUUM aqui (fallo 124): se compacta aparte, con
            // [compactar], una vez conmutado el material de clave.
        }
    }

    override fun compactar() {
        con.createStatement().use { st -> st.execute("VACUUM") }
    }

    override fun cerrar() = con.close()

    /**
     * Enlaza por tipo. La app pasa a las consultas solo cadenas (por eso el
     * `CAST(? AS REAL)` del fallo 3) y a las sentencias cadenas, enteros,
     * reales y blobs; aqui cada uno va con su tipo, que es lo que hace
     * sqlcipher-android con `execSQL(String, Object[])`.
     */
    private fun enlazar(ps: PreparedStatement, args: Array<out Any?>) {
        for ((i, a) in args.withIndex()) {
            val n = i + 1
            when (a) {
                null -> ps.setNull(n, Types.NULL)
                is String -> ps.setString(n, a)
                is ByteArray -> ps.setBytes(n, a)
                is Int -> ps.setInt(n, a)
                is Long -> ps.setLong(n, a)
                is Double -> ps.setDouble(n, a)
                is Float -> ps.setDouble(n, a.toDouble())
                is Boolean -> ps.setInt(n, if (a) 1 else 0)
                else -> ps.setString(n, a.toString())
            }
        }
    }

    private class FilasJdbc(private val ps: Statement, private val rs: ResultSet) : Filas {
        private var avanzado = false

        override fun siguiente(): Boolean {
            avanzado = true
            return rs.next()
        }

        /**
         * Un ResultSet de sqlite-jdbc es de solo avance, asi que «primera» solo
         * tiene sentido antes de haberse movido — que es como se usa siempre
         * (`.use { it.primera() }` para «¿hay alguna fila?»).
         */
        override fun primera(): Boolean {
            check(!avanzado) { "primera() solo vale antes de avanzar" }
            return siguiente()
        }

        override fun texto(i: Int): String? = rs.getString(i + 1)
        override fun bytes(i: Int): ByteArray? = rs.getBytes(i + 1)
        override fun entero(i: Int): Int = rs.getInt(i + 1)
        override fun largo(i: Int): Long = rs.getLong(i + 1)
        override fun real(i: Int): Double = rs.getDouble(i + 1)
        override fun esNulo(i: Int): Boolean {
            rs.getObject(i + 1)
            return rs.wasNull()
        }

        override fun columna(nombre: String): Int = try {
            rs.findColumn(nombre) - 1
        } catch (e: SQLException) {
            -1
        }

        override fun close() {
            runCatching { rs.close() }
            ps.close()
        }
    }
}
