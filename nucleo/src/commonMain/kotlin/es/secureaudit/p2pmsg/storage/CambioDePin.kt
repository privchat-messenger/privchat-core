package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.parentFile
import es.secureaudit.p2pmsg.comun.renombrarEncima
import es.secureaudit.p2pmsg.comun.sincronizar

/** No cabe lo que hace falta para cambiar el PIN sin tocar nada vivo. */
class SinEspacioParaCambiarElPin(val faltanBytes: Long) : Exception("Faltan $faltanBytes bytes libres para cambiar el PIN")

/**
 * La identidad abre con el PIN pero la base no: el estado del fallo 124
 * (docs/diagnostico-fluidez-calculadora.md §1.5.f y §7.9). Se lanza SOLO
 * despues de agotar la recuperacion del diario y la derivada sin PIN.
 */
class BaseIlegibleException(val conPin: Boolean, cause: Throwable? = null) :
    Exception("La identidad abre pero la base de datos no descifra con la clave del material", cause)

/**
 * Poner o quitar el PIN **todo o nada** (fallo 124;
 * docs/diagnostico-fluidez-calculadora.md §1.5.b corregido por §7.1-7.6).
 *
 * El principio: hay un solo punto de no retorno, el renombrado del material
 * de clave ([DatabaseKey.conmutarCambio]). Antes de el, todo lo vivo se lee
 * con las claves viejas; despues, con las nuevas. Lo que se recifra antes de
 * conmutar se recifra **al lado** (los ficheros criticos a `.tmp`, la base en
 * sitio pero con copia `.antes`) o de forma que la recuperacion pueda
 * deshacerlo con las claves que tendra en el arranque; lo que se recifra
 * despues, la recuperacion puede terminarlo. El diario
 * (`pin_cambio.bin`) guarda las dos sales para que esa recuperacion derive
 * los dos lados.
 *
 * Por que los adjuntos van en momentos distintos segun la direccion:
 * - **Poner el PIN** (sin → con): los adjuntos se pasan DESPUES de conmutar.
 *   Si el proceso muere antes, el material sigue sin PIN, la app arranca
 *   sin pedirlo, y un adjunto ya pasado a la clave con PIN no se podria
 *   volver atras (la clave nueva necesita el PIN). Despues de conmutar, el
 *   arranque pide el PIN —claves nuevas— y las viejas (sin PIN) se derivan
 *   solas: cada adjunto se prueba con las dos.
 * - **Quitar el PIN** (con → sin): los adjuntos se pasan ANTES de conmutar.
 *   Mientras el material diga PIN, el arranque lo pide —claves viejas— y las
 *   nuevas (sin PIN) se derivan solas: todo se puede deshacer. Despues de
 *   conmutar, las viejas ya no se derivan, asi que no puede quedar ningun
 *   adjunto con ellas: los escritores del motor se paran para la ultima
 *   pasada y la conmutacion.
 *
 * Nada de esto toca Android: la app monta las listas de ficheros y las bases
 * y lo llama desde `PrivChatServices`; el escritorio podra usar lo mismo.
 */
class CambioDePin(
    private val material: DatabaseKey,
    /** Identidad y prekeys (y las del peer de prueba): se recifran al lado y se renombran al conmutar. */
    private val ficherosCriticos: List<Fichero>,
    /** Adjuntos, canales, mapas: fichero a fichero, probando las dos claves. */
    private val directorios: List<Fichero>,
    private val bases: List<Base>,
    /**
     * Ejecuta el bloque sin ningun escritor de ficheros criticos ni de adjuntos
     * dentro (el cerrojo de las prekeys y la puerta de ficheros del motor).
     */
    private val pararEscritores: (bloque: () -> Unit) -> Unit,
    /** Espacio libre del almacen, en bytes. */
    private val espacioLibre: () -> Long,
    private val registro: (String) -> Unit = {},
) {

    /** Una base cifrada viva: su fichero, el almacen abierto y como reabrirla con otra passphrase. */
    class Base(val ruta: Fichero, val storage: SecureStorage, val reabrir: (CharArray) -> Almacen)

    /**
     * Ganchos para las pruebas: cada uno puede lanzar [Muerte] para simular
     * que el proceso muere en ese punto (nada se deshace: eso lo hace la
     * recuperacion del siguiente arranque, que es lo que se mide).
     */
    interface Ganchos {
        fun trasDiario() {}
        fun trasAdjuntosPrevios() {}
        fun trasFicheroCritico(nombre: String) {}
        fun trasBases() {}
        fun antesDeConmutar() {}
        fun trasConmutar() {}
        fun trasAdjuntos() {}

        companion object {
            val NINGUNO: Ganchos = object : Ganchos {}
        }
    }

    /** El proceso muere aqui (solo pruebas): se relanza sin deshacer nada. */
    class Muerte(donde: String) : RuntimeException("El proceso muere: $donde")

    private val MARGEN = 64L * 1024 * 1024

    /** Lo que hace falta libre: el fichero mas grande (se recifra al lado), las bases (copia `.antes`) y un margen. */
    fun comprobarEspacio() {
        var mayor = 0L
        for (f in ficherosCriticos) if (f.exists()) mayor = maxOf(mayor, f.length())
        for (d in directorios) d.hijos()?.forEach { f -> if (f.isFile()) mayor = maxOf(mayor, f.length()) }
        var basesBytes = 0L
        for (b in bases) if (b.ruta.exists()) basesBytes += b.ruta.length()
        val necesario = mayor + basesBytes + MARGEN
        val libre = espacioLibre()
        if (libre in 1 until necesario) throw SinEspacioParaCambiarElPin(necesario - libre)
    }

    /**
     * Comprueba que TODO abre con [claves] antes de tocar nada: un fichero
     * ajeno o dañado hace saltar [WrongPinException] aqui, con el almacen
     * intacto, y no a mitad del cambio.
     */
    fun comprobarQueTodoAbre(claves: DatabaseKey.Keys) {
        for (f in ficherosCriticos) {
            if (f.exists() && !ContentVault.abreCon(claves.contentKey, f)) throw WrongPinException()
        }
        for (d in directorios) {
            d.hijos()?.forEach { f ->
                if (f.isFile() && !esTemporal(f) && !ContentVault.abreCon(claves.contentKey, f)) throw WrongPinException()
            }
        }
    }

    /**
     * Pone el PIN. [viejas] son las claves con las que esta abierto todo
     * ahora; devuelve las nuevas, ya asentadas. [trasConmutar] corre dentro
     * de la pausa de escritores, justo despues del punto de no retorno: es
     * donde la app cambia la clave de contenido del motor y asigna las nuevas.
     */
    fun poner(
        pin: String,
        viejas: DatabaseKey.Keys,
        progreso: (Int, Int) -> Unit = { _, _ -> },
        ganchos: Ganchos = Ganchos.NINGUNO,
        trasConmutar: (DatabaseKey.Keys) -> Unit = {},
    ): DatabaseKey.Keys = ejecutar(aPin = true, pin = pin, viejas = viejas, progreso = progreso, ganchos = ganchos, trasConmutar = trasConmutar)

    /** Quita el PIN. Las claves nuevas (sin PIN) salen del mismo material. */
    fun quitar(
        viejas: DatabaseKey.Keys,
        progreso: (Int, Int) -> Unit = { _, _ -> },
        ganchos: Ganchos = Ganchos.NINGUNO,
        trasConmutar: (DatabaseKey.Keys) -> Unit = {},
    ): DatabaseKey.Keys = ejecutar(aPin = false, pin = null, viejas = viejas, progreso = progreso, ganchos = ganchos, trasConmutar = trasConmutar)

    private fun ejecutar(
        aPin: Boolean,
        pin: String?,
        viejas: DatabaseKey.Keys,
        progreso: (Int, Int) -> Unit,
        ganchos: Ganchos,
        trasConmutar: (DatabaseKey.Keys) -> Unit,
    ): DatabaseKey.Keys {
        comprobarEspacio()
        comprobarQueTodoAbre(viejas)
        val total = ficherosCriticos.count { it.exists() } + directorios.sumOf { d -> d.hijos()?.count { it.isFile() } ?: 0 } + bases.size
        var hechos = 0
        fun avanzar() { hechos++; progreso(hechos, total) }

        val (cambio, nuevas) = material.empezarCambio(aPin, pin, ahoraMs())
        ganchos.trasDiario()
        var conmutado = false
        val basesHechas = mutableListOf<Base>()
        try {
            // Quitar el PIN: los adjuntos ANTES de conmutar (ver el KDoc de la clase).
            if (!aPin) {
                pasarDirectorios(listOf(viejas.contentKey), nuevas.contentKey, ::avanzar)
                ganchos.trasAdjuntosPrevios()
            }
            // Los ficheros criticos, al lado.
            for (f in ficherosCriticos) {
                if (!f.exists()) continue
                recifrarAlLado(f, viejas.contentKey, nuevas.contentKey)
                avanzar()
                ganchos.trasFicheroCritico(f.name)
            }
            // Las bases, en sitio con copia previa.
            for (b in bases) {
                if (!b.ruta.exists()) continue
                b.storage.recifrarEnSitio(viejas.databasePassphrase, nuevas.databasePassphrase, b.ruta, b.reabrir)
                basesHechas.add(b)
                avanzar()
            }
            ganchos.trasBases()
            // Nadie escribe: segunda pasada de lo critico (por si una rotacion
            // de prekeys escribio entre medias), lo que quede de adjuntos al
            // quitar, y el punto de no retorno.
            pararEscritores {
                for (f in ficherosCriticos) if (f.exists()) recifrarAlLado(f, viejas.contentKey, nuevas.contentKey)
                if (!aPin) pasarDirectorios(listOf(viejas.contentKey), nuevas.contentKey) { }
                ganchos.antesDeConmutar()
                material.conmutarCambio(cambio)
                conmutado = true
                ganchos.trasConmutar()
                for (f in ficherosCriticos) asentarAlLado(f)
                trasConmutar(nuevas)
            }
            for (b in basesHechas) b.storage.asentarRecifrado(b.ruta)
            // Poner el PIN: los adjuntos DESPUES de conmutar, probando las dos claves.
            if (aPin) pasarDirectorios(listOf(viejas.contentKey, nuevas.contentKey), nuevas.contentKey, ::avanzar)
            ganchos.trasAdjuntos()
            material.terminarCambio()
            registro(if (aPin) "PIN puesto: $hechos ficheros recifrados" else "PIN quitado: $hechos ficheros recifrados")
            return nuevas
        } catch (e: Muerte) {
            throw e
        } catch (e: Exception) {
            if (!conmutado) {
                // Vuelta atras completa: nada vivo cambio de clave.
                registro("Cambio de PIN deshecho: $e")
                runCatching { for (f in ficherosCriticos) temporalDe(f).let { if (it.exists()) it.delete() } }
                runCatching { for (b in basesHechas) b.storage.deshacerRecifrado(viejas.databasePassphrase, b.ruta, b.reabrir) }
                if (!aPin) runCatching { pasarDirectorios(listOf(nuevas.contentKey), viejas.contentKey) { } }
                runCatching { material.terminarCambio() }
                nuevas.borrar()
            } else {
                // Ya conmutado: lo que falte lo termina la recuperacion del
                // siguiente arranque (el diario sigue ahi).
                registro("Cambio de PIN conmutado pero no asentado del todo: $e")
            }
            throw e
        }
    }

    private fun pasarDirectorios(candidatas: List<ByteArray>, destino: ByteArray, avanzar: () -> Unit) {
        for (d in directorios) {
            d.hijos()?.forEach { f ->
                if (!f.isFile() || esTemporal(f)) return@forEach
                ContentVault.recifrarConCualquiera(f, candidatas, destino)
                avanzar()
            }
        }
    }

    companion object {
        private fun temporalDe(f: Fichero): Fichero = Fichero(f.parentFile, f.name + ".tmp")

        private fun esTemporal(f: Fichero): Boolean = f.name.endsWith(".tmp") || f.name.endsWith(".rewrap") || f.name.endsWith(".antes")

        /** El fichero recifrado con [nueva] queda en `<nombre>.tmp`; el original no se toca. */
        private fun recifrarAlLado(f: Fichero, vieja: ByteArray, nueva: ByteArray) {
            val tmp = temporalDe(f)
            if (tmp.exists()) tmp.delete()
            f.copiarAtomico(tmp)
            ContentVault.rewrite(tmp, vieja, nueva)
            tmp.sincronizar()
        }

        private fun Fichero.copiarAtomico(destino: Fichero) {
            destino.escribirBytes(leerBytes())
        }

        /** Renombra el `.tmp` sobre el original (idempotente: sin `.tmp`, nada). */
        private fun asentarAlLado(f: Fichero) {
            val tmp = temporalDe(f)
            if (tmp.exists()) renombrarEncima(tmp, f)
        }

        private fun abre(reabrir: (CharArray) -> Almacen, passphrase: CharArray): Boolean = try {
            val a = reabrir(passphrase)
            try {
                SecureStorage.tocarEsquema(a)
                true
            } finally {
                runCatching { a.cerrar() }
            }
        } catch (e: Exception) {
            if (ClaveBaseDerivada.esClaveQueNoAbre(e)) false else throw e
        }

        private fun recifrarCerrada(reabrir: (CharArray) -> Almacen, de: CharArray, a: CharArray) {
            val al = reabrir(de)
            try {
                al.cambiarPassphrase(a)
            } finally {
                al.cerrar()
            }
        }

        /**
         * La recuperacion del arranque: ANTES de abrir nada y con las claves
         * que haya ([pin] si el material lo pide). Si hay un diario:
         *
         * - material ya conmutado → se termina: `.tmp` encima de los criticos,
         *   bases en la passphrase nueva (desde `.antes` o con la vieja si se
         *   puede derivar), adjuntos que abran con la vieja pasados a la nueva;
         * - material sin conmutar → se deshace: fuera los `.tmp`, bases desde
         *   `.antes`, adjuntos que abran con la nueva (quitar) de vuelta a la
         *   vieja.
         *
         * Sin diario, solo se tiran los `.tmp`/`.rewrap`/`.antes` huerfanos.
         * Devuelve true si habia algo que recuperar.
         */
        fun recuperar(
            material: DatabaseKey,
            ficherosCriticos: List<Fichero>,
            directorios: List<Fichero>,
            bases: List<Pair<Fichero, (CharArray) -> Almacen>>,
            pin: String?,
            registro: (String) -> Unit = {},
        ): Boolean {
            val cambio = material.cambioEnCurso()
            if (cambio == null) {
                var huerfanos = 0
                for (f in ficherosCriticos) temporalDe(f).let { if (it.exists() && it.delete()) huerfanos++ }
                for (d in directorios) d.hijos()?.forEach { f ->
                    if (f.isFile() && (f.name.endsWith(".tmp") || f.name.endsWith(".rewrap")) && f.delete()) huerfanos++
                }
                for ((ruta, _) in bases) if (SecureStorage.restaurarAntesSiHay(ruta, restaurar = false)) huerfanos++
                if (huerfanos > 0) registro("Cambio de PIN: $huerfanos restos huerfanos borrados")
                return false
            }
            val conmutado = material.conmutado(cambio)
            val viejas = material.clavesViejas(cambio, pin)
            val nuevas = material.clavesNuevas(cambio, pin)
            // 29-10 (2.24.1): un PIN EQUIVOCADO no puede escribir nada. Las claves
            // que salen del PIN tecleado son el DESTINO al terminar un «poner»
            // conmutado y al deshacer un «quitar» sin conmutar; si el PIN era
            // otro, se recifraba la base hacia una clave que nadie sabe derivar
            // y despues el PIN bueno ya no la abria (el estado roto del fallo
            // 124). Antes de tocar nada, la clave del PIN tiene que abrir un
            // fichero critico que en esa fase va con ella: la identidad (o su
            // copia al lado, `.tmp`). Si no, «PIN incorrecto» y todo queda igual.
            val delPinEsDestino = if (cambio.aPin) conmutado else !conmutado
            val delPin = if (cambio.aPin) nuevas else viejas
            if (delPinEsDestino && delPin != null && pin != null) {
                val abreAlguno = ficherosCriticos.any { f ->
                    listOf(f, temporalDe(f)).any { it.exists() && ContentVault.abreCon(delPin.contentKey, it) }
                }
                if (!abreAlguno) {
                    viejas?.borrar()
                    nuevas?.borrar()
                    registro("Cambio de PIN a medias: el PIN tecleado no abre la identidad; no se toca nada")
                    throw WrongPinException()
                }
            }
            try {
                if (conmutado) {
                    val n = nuevas ?: error("El material conmutado necesita el PIN para recuperar el cambio")
                    registro("Cambio de PIN conmutado y sin asentar: se termina")
                    for (f in ficherosCriticos) {
                        val tmp = temporalDe(f)
                        if (tmp.exists()) renombrarEncima(tmp, f)
                        if (f.exists() && !ContentVault.abreCon(n.contentKey, f) && viejas != null && ContentVault.abreCon(viejas.contentKey, f)) {
                            ContentVault.rewrite(f, viejas.contentKey, n.contentKey)
                        }
                    }
                    for ((ruta, reabrir) in bases) {
                        if (!ruta.exists()) { SecureStorage.restaurarAntesSiHay(ruta, restaurar = false); continue }
                        if (!abre(reabrir, n.databasePassphrase)) {
                            val antes = SecureStorage.copiaAntes(ruta)
                            if (viejas != null) {
                                if (antes.exists() && !abre(reabrir, viejas.databasePassphrase)) SecureStorage.restaurarAntesSiHay(ruta, restaurar = true)
                                SecureStorage.borrarAuxiliares(ruta)
                                recifrarCerrada(reabrir, viejas.databasePassphrase, n.databasePassphrase)
                            }
                        }
                        SecureStorage.restaurarAntesSiHay(ruta, restaurar = false)
                    }
                    if (viejas != null) {
                        for (d in directorios) d.hijos()?.forEach { f ->
                            if (f.isFile() && !esTemporal(f)) runCatching { ContentVault.recifrarConCualquiera(f, listOf(viejas.contentKey), n.contentKey) }
                                .onFailure { registro("Adjunto ${f.name} no se pudo pasar a la clave nueva: $it") }
                        }
                    } else {
                        registro("Cambio de PIN: la clave vieja ya no se puede derivar; los adjuntos que quedaran con ella no se pasan")
                    }
                } else {
                    registro("Cambio de PIN sin conmutar: se deshace")
                    for (f in ficherosCriticos) temporalDe(f).let { if (it.exists()) it.delete() }
                    for ((ruta, reabrir) in bases) {
                        if (!SecureStorage.restaurarAntesSiHay(ruta, restaurar = true) && ruta.exists() && viejas != null && nuevas != null &&
                            !abre(reabrir, viejas.databasePassphrase) && abre(reabrir, nuevas.databasePassphrase)
                        ) {
                            recifrarCerrada(reabrir, nuevas.databasePassphrase, viejas.databasePassphrase)
                        }
                    }
                    if (!cambio.aPin && viejas != null && nuevas != null) {
                        for (d in directorios) d.hijos()?.forEach { f ->
                            if (f.isFile() && !esTemporal(f)) runCatching { ContentVault.recifrarConCualquiera(f, listOf(nuevas.contentKey), viejas.contentKey) }
                        }
                    }
                }
                for (d in directorios) d.hijos()?.forEach { f -> if (f.isFile() && f.name.endsWith(".rewrap")) f.delete() }
                material.terminarCambio()
            } finally {
                viejas?.borrar()
                nuevas?.borrar()
            }
            return true
        }
    }
}
