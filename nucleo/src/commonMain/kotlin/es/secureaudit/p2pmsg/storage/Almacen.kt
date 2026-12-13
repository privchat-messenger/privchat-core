package es.secureaudit.p2pmsg.storage

/**
 * Lo que [SecureStorage] necesita de una base SQLCipher, y nada mas.
 *
 * Hasta la 1.9.0 `SecureStorage` hablaba directamente con
 * `net.zetetic.database.sqlcipher.SQLiteDatabase`, un AAR con `.so` por ABI
 * de Android y una API calcada de `android.database`. Era la unica pieza del
 * nucleo atada de verdad a Android (docs/diseno-bots.md §3.1). Esta
 * interfaz es la costura: la app la implementa sobre sqlcipher-android
 * (`AlmacenSqlcipherAndroid`) y el demonio sobre un driver JDBC con SQLCipher
 * dentro ([AlmacenJdbc]). El SQL, el esquema y la migracion son los mismos;
 * solo cambia quien ejecuta.
 *
 * La forma imita a proposito al subconjunto de `Cursor` que ya se usaba
 * (`siguiente` = `moveToNext`, `texto` = `getString`…), incluidas sus
 * convenciones con NULL: `texto`/`bytes` devuelven null, los numericos
 * devuelven 0. Asi las 118 funciones del almacen cambiaron de nombre de
 * metodo y de nada mas, y los dos almacenes tienen que dar lo mismo — lo
 * comprueban los mismos tests sobre los dos.
 */
interface Almacen {
    /** Una sentencia sin resultado (DDL, INSERT, UPDATE, DELETE, PRAGMA). */
    fun ejecutar(sql: String, args: Array<out Any?> = emptyArray())

    /** Una consulta. Quien llama cierra las [Filas] (patron `use`). */
    fun consultar(sql: String, args: Array<out Any?> = emptyArray()): Filas

    /**
     * Recifra la base entera con otra passphrase (cambio de PIN): solo el
     * `rekey`, **sin compactar**. Hasta la 2.23.1 llevaba el `VACUUM` detrás,
     * y ese `VACUUM` era un punto de corte propio después de un recifrado ya
     * hecho (fallo 124, revisión §2.1): se hace aparte, con [compactar], una
     * vez conmutado el material de clave.
     */
    fun cambiarPassphrase(nueva: CharArray)

    /**
     * `VACUUM`: reconstruye el fichero para que ninguna página libre conserve
     * texto cifrado con la clave anterior. Opcional y sin efecto por defecto;
     * las implementaciones con clave lo hacen. Puede tardar y necesita espacio
     * para una copia: quien lo llama lo trata como mejor esfuerzo.
     */
    fun compactar() {}

    fun cerrar()
}

/** Un cursor sobre el resultado de una consulta. Indices de columna desde 0. */
interface Filas : AutoCloseable {
    /** Avanza a la siguiente fila; false si no hay mas. */
    fun siguiente(): Boolean

    /** Se coloca en la primera fila; false si el resultado esta vacio. */
    fun primera(): Boolean

    fun texto(i: Int): String?
    fun bytes(i: Int): ByteArray?
    fun entero(i: Int): Int
    fun largo(i: Int): Long
    fun real(i: Int): Double
    fun esNulo(i: Int): Boolean

    /** Indice de la columna con ese nombre, o -1 si no existe. */
    fun columna(nombre: String): Int
}
