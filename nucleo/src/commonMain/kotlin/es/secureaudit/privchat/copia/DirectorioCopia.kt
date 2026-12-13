package es.secureaudit.privchat.copia

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.SumideroBytes
import es.secureaudit.p2pmsg.comun.abrirEscritura
import es.secureaudit.p2pmsg.comun.abrirLectura
import es.secureaudit.p2pmsg.comun.copiarA
import es.secureaudit.p2pmsg.comun.escribirAtomico
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.hijos
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.ultimaModificacion
import es.secureaudit.p2pmsg.comun.usableSpace
import es.secureaudit.p2pmsg.monero.AlmacenMonedero
import es.secureaudit.p2pmsg.storage.Almacen
import es.secureaudit.p2pmsg.storage.CambioDePin
import es.secureaudit.p2pmsg.storage.ContentVault
import es.secureaudit.p2pmsg.storage.Copia
import es.secureaudit.p2pmsg.storage.DatabaseKey
import es.secureaudit.p2pmsg.storage.PurgaCopia
import es.secureaudit.p2pmsg.storage.SecureDelete
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.storage.Sellado

/**
 * Las piezas comunes a quien guarda su perfil en **un directorio** con los
 * nombres de la casa (`identity.bin`, `prekeys.bin`, `db_key.bin`,
 * `tor_hsid.bin`, `privchat.db`, `canales/`, `attachments/`): el escritorio,
 * el iPhone y el bot. Android tiene su propia cara (`CopiaApp`) porque su
 * base vive en `databases/` y su carpeta de destino es un arbol SAF.
 *
 * Lo que cambia entre ellos es el [Sellado] que envuelve identidad, prekeys y
 * material: la frase en un PC o en el bot, el Llavero en un iPhone. Aqui se
 * recibe el que sea.
 */

/** La capa del aparato de `identity.bin` y `prekeys.bin`, con sus alias de siempre. */
val CON_SELLADO = listOf(
    Restaurador.IDENTIDAD to "privchat_identity_master_v1",
    Restaurador.PREKEYS to "privchat_prekeys_master_v1",
)

/** Lo que se mete en la copia, leido de un directorio de perfil. */
class FuentesCopiaDeDirectorio(
    private val dir: Fichero,
    private val sellado: Sellado,
    private val storage: SecureStorage,
    private val claves: () -> DatabaseKey.Keys,
    override val peerId: String,
    override val plataforma: String,
    override val versionApp: String,
    /** Abre la copia temporal de la base con [claves] para purgarla: cada plataforma trae su driver. */
    private val abrirAlmacen: (ruta: String, passphrase: CharArray) -> Almacen,
    private val peerDePrueba: () -> String? = { null },
    private val ajustesJson: () -> String = { "{}" },
) : FuentesCopia {

    private fun sinSellado(nombre: String, alias: String): ByteArray {
        val contentKey = claves().contentKey
        val interior = sellado.abrir(alias, ContentVault.unwrap(contentKey, Fichero(dir, nombre).leerBytes()))
        return ContentVault.wrap(contentKey, interior)
    }

    override fun identidadSinAparato(): ByteArray = sinSellado(CON_SELLADO[0].first, CON_SELLADO[0].second)
    override fun prekeysSinAparato(): ByteArray = sinSellado(CON_SELLADO[1].first, CON_SELLADO[1].second)
    override fun materialClave(): ByteArray = DatabaseKey(dir, sellado).exportarMaterial()
    override fun conPin(): Boolean = DatabaseKey(dir, sellado).pinEnabled()
    override val hsid: Fichero? get() = Fichero(dir, Restaurador.HSID).takeIf { it.isFile() }
    override val dirCanales: Fichero get() = Fichero(dir, "canales")
    override val dirAdjuntos: Fichero get() = Fichero(dir, "attachments")
    override val dirMonedero: Fichero get() = Fichero(dir, AlmacenMonedero.CARPETA)

    override fun instantaneaBase(destino: Fichero): Copia.Recuento {
        storage.instantaneaEn(destino)
        val temporal = abrirAlmacen(destino.getAbsolutePath(), claves().databasePassphrase)
        try {
            return PurgaCopia.aplicar(temporal, peerDePrueba()).recuento
        } finally {
            temporal.cerrar()
        }
    }

    override fun ajustesAparatoJson(): String = ajustesJson()

    override fun ultimaEscrituraMs(): Long {
        var m = maxOf(Fichero(dir, Restaurador.BASE).ultimaModificacion(), Fichero(dir, Restaurador.BASE + "-wal").ultimaModificacion())
        dirAdjuntos.hijos()?.forEach { m = maxOf(m, it.ultimaModificacion()) }
        dirCanales.hijos()?.forEach { m = maxOf(m, it.ultimaModificacion()) }
        return m
    }
}

/** La carpeta elegida, como un directorio del sistema de ficheros (PC, bot, iPhone con su marcador). */
class DestinoCarpeta(val dir: Fichero, private val nombre: String = dir.getPath()) : DestinoCopia {
    override fun disponible(): Boolean = dir.isDirectory()
    override fun descripcion(): String = nombre
    override fun abrir(nombre: String): SumideroBytes = Fichero(dir, nombre).abrirEscritura()
    override fun abrirLectura(nombre: String): FuenteBytes? = Fichero(dir, nombre).takeIf { it.isFile() }?.abrirLectura()
    override fun borrar(nombre: String): Boolean {
        val f = Fichero(dir, nombre)
        if (!f.exists()) return false
        // Un fichero que ya no vale se sobreescribe antes de desenlazarlo,
        // como todo lo cifrado de la casa; en un pendrive sigue siendo
        // recuperable, y la pantalla lo dice.
        return runCatching { SecureDelete.wipe(f); true }.getOrDefault(f.delete())
    }
    override fun listar(): List<String> = dir.hijos()?.filter { it.isFile() }?.map { it.name } ?: emptyList()
}

/**
 * Colocar una copia extraida en un directorio de perfil **limpio**
 * (docs/diseno-copia-periodica.md §5.1.6), con el [sellado] de este aparato
 * ya creado (la frase nueva en un PC, el Llavero en un iPhone, la passphrase
 * en el bot). Al acabar la base lleva la marca de «vengo de una copia».
 */
object ColocadorDeDirectorio {

    /**
     * Por qué no se pudo colocar la copia. El [motivo] es lo que pinta la
     * interfaz en su idioma (2.22.1, §4.125); el mensaje en español es para
     * el registro.
     */
    class CopiaImposible(val motivo: Motivo, mensaje: String, causa: Throwable? = null, val pieza: String? = null) :
        Exception(mensaje, causa)

    enum class Motivo { FALTA_MATERIAL, FALTA_PIEZA, FALTA_BASE, PIN_NO_ABRE, FALTA_PIN }

    fun colocar(
        dir: Fichero,
        temporal: Fichero,
        manifiesto: Copia.Manifiesto,
        sellado: Sellado,
        pin: String?,
        abrirAlmacen: (ruta: String, passphrase: CharArray) -> Almacen,
    ) {
        dir.mkdirs()
        val pieza = { nombre: String -> Restaurador.pieza(temporal, nombre) }
        val material = pieza(Restaurador.MATERIAL)
        if (!material.exists()) throw CopiaImposible(Motivo.FALTA_MATERIAL, "La copia no trae el material de la clave")
        val claves = DatabaseKey(dir, sellado)
        claves.importarMaterial(material.leerBytes())
        val keys = try {
            claves.derive(pin?.takeIf { it.isNotEmpty() })
        } catch (e: Exception) {
            throw CopiaImposible(Motivo.PIN_NO_ABRE, "El PIN no abre esta copia: es el del aparato de origen", e)
        }
        for ((nombre, alias) in CON_SELLADO) {
            val f = pieza(nombre)
            if (!f.exists()) throw CopiaImposible(Motivo.FALTA_PIEZA, "La copia no trae «$nombre»", pieza = nombre)
            val interior = try {
                ContentVault.unwrap(keys.contentKey, f.leerBytes())
            } catch (e: Exception) {
                throw CopiaImposible(Motivo.PIN_NO_ABRE, "El PIN no abre esta copia: es el del aparato de origen", e)
            }
            Fichero(dir, nombre).escribirBytes(ContentVault.wrap(keys.contentKey, sellado.sellar(alias, interior)))
        }
        fun copiar(origen: Fichero, destino: Fichero) {
            destino.getParentFile()?.mkdirs()
            origen.abrirLectura().use { e -> destino.abrirEscritura().use { s -> e.copiarA(s) } }
        }
        pieza(Restaurador.HSID).takeIf { it.exists() }?.let { copiar(it, Fichero(dir, Restaurador.HSID)) }
        val base = pieza(Restaurador.BASE)
        if (!base.exists()) throw CopiaImposible(Motivo.FALTA_BASE, "La copia no trae la base de datos")
        copiar(base, Fichero(dir, Restaurador.BASE))
        for (e in manifiesto.ficheros) {
            when {
                e.nombre.startsWith(Restaurador.CANALES) -> copiar(pieza(e.nombre), Fichero(Fichero(dir, "canales"), e.nombre.removePrefix(Restaurador.CANALES)))
                e.nombre.startsWith(Restaurador.ADJUNTOS) -> copiar(pieza(e.nombre), Fichero(Fichero(dir, "attachments"), e.nombre.removePrefix(Restaurador.ADJUNTOS)))
                e.nombre.startsWith(Restaurador.MONEDERO) -> copiar(pieza(e.nombre), Fichero(Fichero(dir, AlmacenMonedero.CARPETA), e.nombre.removePrefix(Restaurador.MONEDERO)))
            }
        }
        val storage = SecureStorage(abrirAlmacen(Fichero(dir, Restaurador.BASE).getAbsolutePath(), keys.databasePassphrase))
        try {
            Restaurador.marcarRestauracionPendiente(storage, manifiesto)
        } finally {
            storage.close()
        }
        Log.i("Copia", "Copia restaurada en $dir: ${manifiesto.ficheros.size} ficheros, generacion ${manifiesto.generacion}")
    }

    /**
     * Un PC no tiene modo PIN (lo que abre su perfil es la frase de
     * desbloqueo: `AlmacenEscritorio.abrir` deriva sin PIN). Una copia hecha en
     * un movil con PIN se coloca con ese PIN y despues se pasa el material a
     * modo sin PIN, igual que «Quitar el PIN» del telefono. No rebaja nada: en
     * el PC la proteccion es la frase de 13 palabras del sello, que se acaba de
     * crear.
     *
     * Desde la 2.24.1 con el molde del fallo 124 ([CambioDePin.quitar]): diario
     * con las dos sales, identidad y prekeys recifradas al lado, la base en
     * sitio con copia `.antes`, los adjuntos y los canales antes de conmutar, y
     * el material como unico punto de no retorno. Hasta la 2.24.0 era un
     * `cambiarPassphrase` + `rewrite` sin vuelta atras. Si el proceso muere a
     * mitad, quien restaura ha dejado la marca de [marcarRestaurando] y el
     * siguiente arranque deshace la restauracion entera ([restauracionCortada]):
     * un PC no sabe abrir un material que se quedo en modo PIN.
     */
    fun quitarPinTrasColocar(dir: Fichero, sellado: Sellado, pin: String, abrirAlmacen: (ruta: String, passphrase: CharArray) -> Almacen) =
        quitarPinTrasColocar(dir, sellado, pin, CambioDePin.Ganchos.NINGUNO, abrirAlmacen)

    /**
     * Lo mismo con [ganchos] para las pruebas (cortarlo a mitad). Una
     * sobrecarga y no un parametro por defecto al final: el bot la llama con
     * la lambda de `abrirAlmacen` detras de los parentesis.
     */
    fun quitarPinTrasColocar(
        dir: Fichero,
        sellado: Sellado,
        pin: String,
        ganchos: CambioDePin.Ganchos,
        abrirAlmacen: (ruta: String, passphrase: CharArray) -> Almacen,
    ) {
        val material = DatabaseKey(dir, sellado)
        if (!material.pinEnabled()) return
        val viejas = material.derive(pin)
        val ruta = Fichero(dir, Restaurador.BASE)
        val reabrir = { pass: CharArray -> abrirAlmacen(ruta.getAbsolutePath(), pass) }
        val storage = SecureStorage(reabrir(viejas.databasePassphrase))
        try {
            val cambio = CambioDePin(
                material = material,
                // La clave del monedero tambien: al quitar el PIN cambia la clave de
                // contenido y, sin esto, `monedero.clave` se quedaria con la vieja y
                // el monedero restaurado no abriria (docs/diseno-monedero-monero.md §16).
                ficherosCriticos = listOf(Restaurador.IDENTIDAD, Restaurador.PREKEYS, "${AlmacenMonedero.CARPETA}/${AlmacenMonedero.CLAVE}").map { Fichero(dir, it) }.filter { it.exists() },
                directorios = listOf("attachments", "canales").map { Fichero(dir, it) }.filter { it.isDirectory() },
                bases = listOf(CambioDePin.Base(ruta, storage, reabrir)),
                // Nadie mas escribe: el perfil todavia no esta abierto.
                pararEscritores = { bloque -> bloque() },
                espacioLibre = { runCatching { dir.usableSpace }.getOrDefault(0L) },
                registro = { Log.i("Copia", it) },
            )
            // El conmutador ya retira el PIN de panico al quitar el PIN.
            cambio.quitar(viejas, ganchos = ganchos).borrar()
        } finally {
            runCatching { storage.close() }
            viejas.borrar()
        }
        Log.i("Copia", "Copia de un aparato con PIN colocada en un perfil con frase: material pasado a modo sin PIN")
    }

    /**
     * La marca de «restauracion en curso» (2.24.1): un fichero vacio que quien
     * restaura pone ANTES de colocar nada y quita al terminar del todo. Si el
     * proceso muere entre medias (colocar a medias, o el paso a modo sin PIN
     * de un PC cortado), el perfil no es ni el de antes ni el de la copia, y
     * el siguiente arranque lo ve aqui y lo deshace entero ([deshacer]): media
     * identidad es peor que ninguna. El `catch` de quien restaura cubre las
     * excepciones; esto cubre la muerte del proceso.
     */
    const val MARCA_RESTAURANDO = "restaurando.marca"

    fun marcarRestaurando(dir: Fichero) {
        dir.mkdirs()
        Fichero(dir, MARCA_RESTAURANDO).escribirAtomico(byteArrayOf(1))
    }

    fun terminarRestauracion(dir: Fichero) {
        Fichero(dir, MARCA_RESTAURANDO).delete()
    }

    /** true si una restauracion se quedo a medias en [dir] (ver [MARCA_RESTAURANDO]). */
    fun restauracionCortada(dir: Fichero): Boolean = Fichero(dir, MARCA_RESTAURANDO).exists()

    /**
     * Deja el directorio sin identidad: media identidad es peor que ninguna.
     * Tambien los restos de un cambio de PIN cortado (el diario, los `.tmp`
     * de los ficheros criticos y la copia `.antes` de la base). La marca de
     * restauracion NO: la quita quien deshace cuando ha terminado de limpiar.
     */
    fun deshacer(dir: Fichero) {
        val nombres = listOf(Restaurador.IDENTIDAD, Restaurador.PREKEYS, "db_key.bin", Restaurador.HSID, "pin_cambio.bin") +
            listOf(Restaurador.IDENTIDAD, Restaurador.PREKEYS, "db_key.bin", "pin_cambio.bin").map { "$it.tmp" } +
            listOf(Restaurador.IDENTIDAD, Restaurador.PREKEYS).flatMap { listOf("$it.rewrap", "$it.tmp.rewrap") } +
            listOf("", "-wal", "-shm", "-journal", ".antes", ".antes.tmp").map { Restaurador.BASE + it }
        for (f in nombres) {
            val fichero = Fichero(dir, f)
            if (fichero.exists()) SecureDelete.wipe(fichero)
        }
        Fichero(dir, "canales").hijos()?.forEach { SecureDelete.wipe(it) }
        Fichero(dir, "attachments").hijos()?.forEach { SecureDelete.wipe(it) }
        Fichero(dir, AlmacenMonedero.CARPETA).hijos()?.forEach { SecureDelete.wipe(it) }
    }

    /** El sellado de la copia temporal del material en el modo «completar»: ninguno. */
    object SinSellado : Sellado {
        override fun sellar(alias: String, claro: ByteArray): ByteArray = claro
        override fun abrir(alias: String, sellado: ByteArray): ByteArray = sellado
        override fun existe(alias: String): Boolean = true
        override fun destruir(alias: String) {}
    }

    /**
     * «Completar desde una copia» sobre un directorio de perfil vivo (§5.2):
     * extrae a [temporal], abre la base de la copia con su propio material y
     * el PIN de origen, y trae lo que falte. Quien llama tiene el motor
     * abierto y hace `refresh()` y `rehacerSesion` de los contactos traidos.
     */
    fun completar(
        dir: Fichero,
        storage: SecureStorage,
        miPeerId: String,
        materialVivo: ByteArray,
        entrada: FuenteBytes,
        frase: String,
        pin: String?,
        temporal: Fichero,
        instantanea: Fichero,
        abrirAlmacen: (ruta: String, passphrase: CharArray) -> Almacen,
    ): Completar.Resumen {
        var copiaDb: Almacen? = null
        try {
            val manifiesto = entrada.use { Restaurador.extraer(it, frase, temporal) }
            if (manifiesto.peerId != miPeerId) throw Completar.IdentidadDistinta(miPeerId, manifiesto.peerId)
            if (manifiesto.conPin && pin.isNullOrEmpty()) throw CopiaImposible(Motivo.FALTA_PIN, "Esta copia necesita el PIN del aparato de origen")
            val materialCopia = Restaurador.pieza(temporal, Restaurador.MATERIAL).leerBytes()
            val dirClave = Fichero(temporal, "clave").also { it.mkdirs() }
            val clavesCopia = DatabaseKey(dirClave, SinSellado)
            clavesCopia.importarMaterial(materialCopia)
            val keysCopia = try {
                clavesCopia.derive(pin?.takeIf { it.isNotEmpty() })
            } catch (e: Exception) {
                throw CopiaImposible(Motivo.PIN_NO_ABRE, "El PIN no abre esta copia: es el del aparato de origen", e)
            }
            copiaDb = abrirAlmacen(Restaurador.pieza(temporal, Restaurador.BASE).getAbsolutePath(), keysCopia.databasePassphrase)
            val (resumen, _) = Completar.aplicar(
                viva = storage,
                copia = copiaDb,
                adjuntosCopia = Restaurador.pieza(temporal, Restaurador.ADJUNTOS.removeSuffix("/")),
                adjuntosVivos = Fichero(dir, "attachments"),
                mismaClaveDeContenido = materialVivo.contentEquals(materialCopia),
                instantanea = instantanea,
                miPeerId = miPeerId,
            )
            return resumen
        } finally {
            runCatching { copiaDb?.cerrar() }
            Restaurador.triturar(temporal)
        }
    }
}
