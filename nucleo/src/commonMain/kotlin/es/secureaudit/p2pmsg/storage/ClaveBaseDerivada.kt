package es.secureaudit.p2pmsg.storage

/**
 * La migración de B-6: pasar una base que está cifrada con el secreto de
 * dispositivo **en crudo** a la passphrase **derivada** de la 2.4
 * (`docs/diseno-clave-base-derivada.md` §2.2).
 *
 * Aquí solo vive la parte que es igual en todas partes; quién abre la base
 * —sqlcipher-android en la app, JDBC en el demonio— lo pone quien llama, que
 * es la misma costura de [Almacen] de siempre.
 *
 * ## Por qué se prueba una y luego la otra, y no se lleva la cuenta
 *
 * Porque **cada base dice por sí misma en cuál está**, y eso es lo que hace
 * que morir a media migración sea inocuo. Una marca de «migrando» en el
 * material mentiría en cuanto una base fuese por delante de la otra —en la
 * app hay dos, `privchat.db` y la del peer de prueba—, y habría que
 * mantenerla al día en cada camino. Es la misma regla que ya sigue el
 * recifrado del PIN con los ficheros de contenido: cada uno es
 * autodescriptivo, y lo único que no puede quedar a medias es el material,
 * que por eso se confirma al final ([DatabaseKey.commitDerivada]).
 */
object ClaveBaseDerivada {

    /**
     * true si [e] (o alguna de sus causas) es «esta clave no descifra esto».
     *
     * Solo esa firma cuenta. Tratar cualquier excepción como clave incorrecta
     * escondería el error de verdad —un disco lleno, un fichero corrupto— y
     * encima haría creer que la migración se hizo. Es el mismo criterio del
     * fallo 5 y el de `AlmacenJdbc.abrir`, que documenta esta misma cadena.
     */
    fun esClaveQueNoAbre(e: Throwable): Boolean {
        var actual: Throwable? = e
        var saltos = 0
        while (actual != null && saltos < 8) {
            if (actual.message?.contains("file is not a database", ignoreCase = true) == true) return true
            actual = actual.cause
            saltos++
        }
        return false
    }

    /**
     * Deja la base abierta con [derivada], recifrandola si todavia estaba con
     * [cruda]. Devuelve true si hubo recifrado.
     *
     * Quien llama **cierra** el almacen que devuelve. Si la base no abre con
     * ninguna de las dos, la excepcion original sube tal cual: eso no es una
     * migracion pendiente, es otro problema.
     *
     * **Se prueba primero la cruda**, y no al reves como decia el borrador
     * del diseno, por una razon que solo se ve en el dispositivo: aqui se
     * llega porque el material dice v2, o sea «esta base deberia seguir con
     * la cruda», asi que acertar a la primera es lo normal. Al reves,
     * SQLCipher escribe un `E SQLiteLog: file is not a database` en CADA
     * actualizacion — un error rojo en el registro de una app que acaba de
     * dejarlo limpio a proposito (M-2), y por algo que ha salido bien. Con
     * este orden ese ruido queda solo para el caso raro: haber muerto entre
     * el recifrado y la escritura del material.
     */
    fun abrirMigrando(
        derivada: CharArray,
        cruda: CharArray,
        abrir: (CharArray) -> Almacen,
    ): Pair<Almacen, Boolean> {
        try {
            val almacen = abrirYComprobar(abrir, cruda)
            // El mismo mecanismo que el PIN usa desde siempre: PRAGMA rekey (o
            // changePassword) y VACUUM detras, para que ninguna pagina libre
            // se quede con ciphertext de la clave anterior.
            almacen.cambiarPassphrase(derivada)
            // La compactacion va aparte desde la 2.24.0 (fallo 124): aqui es
            // mejor esfuerzo, el material se confirma igual sin ella.
            runCatching { almacen.compactar() }
            return almacen to true
        } catch (e: Exception) {
            // Con la cruda no abre: o ya esta migrada —morimos entre el rekey
            // y la escritura del material— o es otro problema, y entonces
            // sube tal cual en vez de acabar en un recifrado a ciegas.
            if (!esClaveQueNoAbre(e)) throw e
        }
        return abrirYComprobar(abrir, derivada) to false
    }

    private fun abrirYComprobar(abrir: (CharArray) -> Almacen, passphrase: CharArray): Almacen {
        val almacen = abrir(passphrase)
        try {
            tocarElEsquema(almacen)
        } catch (e: Exception) {
            runCatching { almacen.cerrar() }
            throw e
        }
        return almacen
    }

    /**
     * Lee el esquema, que es lo que obliga a SQLite a descifrar una página.
     * Sin esto, abrir con la clave equivocada puede no fallar hasta la
     * primera consulta de verdad — y para entonces ya nos habríamos creído
     * que la base estaba en la derivada.
     */
    private fun tocarElEsquema(almacen: Almacen) {
        almacen.consultar("SELECT count(*) FROM sqlite_master").use { it.primera() }
    }
}
