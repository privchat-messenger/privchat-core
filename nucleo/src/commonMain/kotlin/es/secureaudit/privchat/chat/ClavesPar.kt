package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.protocol.ColaCerca
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.Cerca

/**
 * La clave del par renovada (docs/diseno-sin-internet.md §6.5).
 *
 * La clave de «En persona» y del paquete deja de salir de las dos
 * identidades —fija para siempre y no post-cuántica— y pasa a salir de una
 * **semilla aleatoria que viaja dentro del ratchet**, en la cola del relleno
 * ([ColaCerca]), se cambia cada día y se borra.
 *
 * Propone el de `peer_id` menor (el **dueño**); el otro recibe, **ecoa** lo
 * que tiene y **sigue** al dueño: anuncia con la semilla que el dueño dice
 * usar. Los dos pasan así juntos de la v1 a la v2 y de una semilla a la
 * siguiente, y cada uno acepta lo que el otro puede estar usando mientras
 * tanto. Con un contacto que no manda cola (una versión anterior) todo se
 * queda en la v1, sin negociación.
 */
class ClavesPar(private val storage: SecureStorage, private val miPeerId: String) {

    companion object {
        private const val TAG = "ClavesPar"

        /** Cada cuánto propone el dueño una semilla nueva. */
        const val ROTAR_MS = 24 * 60 * 60 * 1000L

        /** El periodo de verdad; solo las pruebas lo acortan. */
        @kotlin.concurrent.Volatile
        internal var rotarMs: Long = ROTAR_MS

        /** Semillas confirmadas que guarda el dueño; las demás se borran. */
        const val GUARDO_PROPIAS = 2

        /** Semillas recibidas que guarda el otro. */
        const val GUARDO_RECIBIDAS = 3

        private const val PENDIENTE = "pendiente"
        private const val CONFIRMADA = "confirmada"
        private const val RECIBIDA = "recibida"
    }

    private fun soyDueno(peerId: String) = miPeerId < peerId

    /** La semilla con la que anuncio ahora a [peerId], o null = la v1. */
    private fun semillaDeAnuncio(peerId: String, semillas: List<SecureStorage.SemillaPar>, uso: Int, eco: Int): SecureStorage.SemillaPar? =
        if (soyDueno(peerId)) {
            // Solo si el otro dice tener alguna mía (su eco): si no, la perdió o no la sabe tratar.
            if (semillas.any { it.propia && it.id == eco }) semillas.firstOrNull { it.propia && it.estado == CONFIRMADA } else null
        } else {
            // Sigo al dueño: la que él dice usar, si la tengo.
            semillas.firstOrNull { !it.propia && it.id == uso }
        }

    /** La cola que va en el siguiente paquete a [peerId]. Genera la semilla nueva cuando toca. */
    fun colaPara(peerId: String): ByteArray = storage.locked {
        var semillas = storage.semillasPar(peerId)
        val (uso, eco) = storage.parEstado(peerId)
        if (soyDueno(peerId)) {
            val pendiente = semillas.firstOrNull { it.propia && it.estado == PENDIENTE }
            if (pendiente == null) {
                val confirmada = semillas.firstOrNull { it.propia && it.estado == CONFIRMADA }
                val vieja = confirmada != null && ahoraMs() - (confirmada.createdAt * 1000).toLong() > rotarMs
                val perdida = confirmada != null && semillas.none { it.propia && it.id == eco }
                if (confirmada == null || vieja || perdida) {
                    var id: Int
                    do {
                        id = (CryptoPrimitives.randomBytes(4).fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }) and 0x7FFFFFFF
                    } while (id == 0 || semillas.any { it.id == id })
                    storage.guardarSemillaPar(peerId, id, CryptoPrimitives.randomBytes(ColaCerca.SEMILLA_BYTES), propia = true, estado = PENDIENTE)
                    semillas = storage.semillasPar(peerId)
                    Log.i(TAG, "Semilla nueva para ${peerId.take(8)} (${if (confirmada == null) "primera" else if (perdida) "el otro perdió la suya" else "rotación"})")
                }
            }
            val propuesta = semillas.firstOrNull { it.propia && it.estado == PENDIENTE }
            val anuncio = semillaDeAnuncio(peerId, semillas, uso, eco)
            ColaCerca.codificar(ColaCerca.Cola(uso = anuncio?.id ?: 0, eco = 0, propuestaId = propuesta?.id ?: 0, semilla = propuesta?.semilla))
        } else {
            val anuncio = semillaDeAnuncio(peerId, semillas, uso, eco)
            val ultima = semillas.firstOrNull { !it.propia }
            ColaCerca.codificar(ColaCerca.Cola(uso = anuncio?.id ?: 0, eco = ultima?.id ?: 0))
        }
    }

    /** Lo que trajo la cola de un paquete de [peerId]. */
    fun colaRecibida(peerId: String, cola: ColaCerca.Cola) = storage.locked {
        storage.setParEstado(peerId, cola.uso, cola.eco)
        val semillas = storage.semillasPar(peerId)
        if (soyDueno(peerId)) {
            val ecoada = semillas.firstOrNull { it.propia && it.id == cola.eco }
            if (ecoada != null && ecoada.estado == PENDIENTE) {
                storage.setEstadoSemillaPar(peerId, ecoada.id, CONFIRMADA)
                Log.i(TAG, "Semilla confirmada por ${peerId.take(8)}")
                // Secreto hacia delante: fuera las confirmadas que sobran.
                storage.semillasPar(peerId).filter { it.propia && it.estado == CONFIRMADA }
                    .drop(GUARDO_PROPIAS).forEach { storage.borrarSemillaPar(peerId, it.id) }
            }
        } else if (cola.tienePropuesta && semillas.none { it.id == cola.propuestaId }) {
            storage.guardarSemillaPar(peerId, cola.propuestaId, cola.semilla!!, propia = false, estado = RECIBIDA)
            // Se guardan las últimas; la que el dueño usa ahora no se borra aunque sea vieja.
            storage.semillasPar(peerId).filter { !it.propia }.drop(GUARDO_RECIBIDAS)
                .filter { it.id != cola.uso }.forEach { storage.borrarSemillaPar(peerId, it.id) }
        }
    }

    /**
     * Las claves con [peerId] ahora: con la que se anuncia y se sella el
     * paquete, y las que se reconocen. [v1] es la de identidad (§6.1), que se
     * acepta mientras el otro diga que aún la usa.
     */
    fun claves(peerId: String, v1: ByteArray): Cerca.ClavesDelPar = storage.locked {
        val semillas = storage.semillasPar(peerId)
        val (uso, eco) = storage.parEstado(peerId)
        val anuncio = semillaDeAnuncio(peerId, semillas, uso, eco)?.let { v2(it, peerId) } ?: v1
        val mias = semillas.filter { if (soyDueno(peerId)) it.propia else !it.propia }
        val otroEnV1 = uso == 0 || mias.none { it.id == uso }
        Cerca.ClavesDelPar(anuncio, mias.map { v2(it, peerId) } + if (otroEnV1) listOf(v1) else emptyList())
    }

    /**
     * Solo las renovadas, para dárselas al Buzón (docs/diseno-buzon.md §3):
     * la de identidad **no** sale del teléfono, porque no caduca y un Buzón
     * robado reconocería a ese contacto para siempre. Null si con este
     * contacto aún no hay ninguna renovada en uso.
     */
    fun clavesRenovadas(peerId: String): Cerca.ClavesDelPar? = storage.locked {
        val semillas = storage.semillasPar(peerId)
        val (uso, eco) = storage.parEstado(peerId)
        val anuncio = semillaDeAnuncio(peerId, semillas, uso, eco) ?: return@locked null
        val mias = semillas.filter { if (soyDueno(peerId)) it.propia else !it.propia }
        Cerca.ClavesDelPar(v2(anuncio, peerId), mias.map { v2(it, peerId) })
    }

    /** Para abrir un paquete: todas las del par y siempre la v1 (uno sellado antes del cambio tiene que abrirse). */
    fun clavesDePaquete(peerId: String, v1: ByteArray): List<ByteArray> =
        (claves(peerId, v1).aceptadas + listOf(v1)).distinctBy { it.toList() }

    private fun v2(s: SecureStorage.SemillaPar, peerId: String): ByteArray = Cerca.claveDelParV2(s.semilla, miPeerId, peerId)
}
