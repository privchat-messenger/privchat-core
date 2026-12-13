package es.secureaudit.privchat.copia

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.abrirEscritura
import es.secureaudit.p2pmsg.comun.abrirLectura
import es.secureaudit.p2pmsg.comun.copiarA
import es.secureaudit.p2pmsg.comun.parentFile
import es.secureaudit.p2pmsg.storage.Almacen
import es.secureaudit.p2pmsg.storage.Filas
import es.secureaudit.p2pmsg.storage.SecureDelete
import es.secureaudit.p2pmsg.storage.SecureStorage

/**
 * **Completar desde una copia** sobre la misma identidad
 * (docs/diseno-copia-periodica.md §5.2): el aparato esta vivo y al dia, sus
 * sesiones son las buenas y las de la copia son las viejas. De la copia se
 * toman **solo** mensajes que no esten (con su conversacion y sus adjuntos),
 * entradas de agenda, fotos de contacto y de grupo que falten, y contactos
 * que no esten (con su invitacion guardada si la hay; **sin sesion**).
 *
 * **No se toca**: ninguna sesion viva, la identidad, las prekeys, las
 * invitaciones, los canales propios, la lista de ningun grupo, los ajustes.
 * Es la conclusion del punto 11 de `estado-del-proyecto.md`: sobre una
 * identidad viva, la copia trae mensajes y fichas, nunca sesiones.
 *
 * Vuelta atras (§3.4): antes de tocar nada, `VACUUM INTO` de la base viva a
 * una instantanea; todas las escrituras en la base van en **una
 * transaccion**, asi que un fallo a mitad deja la base como estaba; los
 * adjuntos añadidos se apuntan y se borran si algo falla despues. La
 * instantanea queda para el «deshacer» explicito ([deshacer]).
 */
object Completar {

    class Resumen(
        val mensajes: Int,
        val adjuntos: Int,
        /** Adjuntos de la copia que no se trajeron porque la clave de contenido cambio (PIN distinto) o no estaban. */
        val adjuntosNoTraidos: Int,
        val agenda: Int,
        val contactos: Int,
        /** Contactos añadidos que traen su invitacion: el motor puede rehacer su sesion. */
        val contactosConInvitacion: List<String>,
        val fotos: Int,
    )

    /** Lo que hace falta para deshacer: la instantanea previa y los ficheros nuevos. */
    class Deshacer(val instantanea: Fichero, val adjuntosAnadidos: List<String>)

    class IdentidadDistinta(val delAparato: String, val deLaCopia: String) :
        Exception("La copia es de otra identidad: este aparato ya tiene una, bórrala antes")

    private val TIPOS_MENSAJE = listOf("text", "attachment", "voz", "encuesta", "reaccion", "edicion", "borrado")

    /**
     * @param viva la base del aparato, abierta y con el motor parado o en
     *   pausa (se escribe dentro de una transaccion, pero el motor no debe
     *   estar cifrando a la vez).
     * @param copia la base extraida de la copia, abierta con su propia clave.
     * @param mismaClaveDeContenido los adjuntos de la copia estan cifrados con
     *   la clave de contenido de entonces; si el material o el PIN cambiaron
     *   no se pueden leer aqui y **no se traen** (se cuenta y se dice).
     */
    fun aplicar(
        viva: SecureStorage,
        copia: Almacen,
        adjuntosCopia: Fichero,
        adjuntosVivos: Fichero,
        mismaClaveDeContenido: Boolean,
        instantanea: Fichero,
        miPeerId: String,
    ): Pair<Resumen, Deshacer> = viva.exclusivo { aplicarExclusivo(viva, copia, adjuntosCopia, adjuntosVivos, mismaClaveDeContenido, instantanea, miPeerId) }

    private fun aplicarExclusivo(
        viva: SecureStorage,
        copia: Almacen,
        adjuntosCopia: Fichero,
        adjuntosVivos: Fichero,
        mismaClaveDeContenido: Boolean,
        instantanea: Fichero,
        miPeerId: String,
    ): Pair<Resumen, Deshacer> {
        instantanea.parentFile?.mkdirs()
        if (instantanea.exists()) instantanea.delete()
        viva.instantaneaEn(instantanea)

        val anadidos = mutableListOf<String>()
        var mensajes = 0
        var adjuntos = 0
        var adjuntosNo = 0
        var agenda = 0
        var contactos = 0
        var fotos = 0
        val conInvitacion = mutableListOf<String>()
        viva.ejecutarCrudo("BEGIN IMMEDIATE")
        try {
            val vivos = viva.peerIdsConocidos()

            // 1) Contactos que faltan: ficha e invitacion, sin nada de sesion.
            val colsContacto = columnasComunes(viva, copia, "contacts") - SESION_CONTACTO
            copia.consultar("SELECT * FROM contacts WHERE caducado = 0").use { c ->
                while (c.siguiente()) {
                    val peerId = c.texto(c.columna("peer_id")) ?: continue
                    if (peerId in vivos || peerId == miPeerId) continue
                    insertar(viva, "contacts", colsContacto, c, copia)
                    contactos++
                    val bundle = c.columna("peer_bundle").let { if (it >= 0 && !c.esNulo(it)) c.texto(it) else null }
                    if (bundle != null) conInvitacion.add(peerId)
                }
            }
            val conversaciones = viva.peerIdsConocidos() + viva.groupIds()

            // 2) Mensajes que no estan, de conversaciones que si.
            val colsMensaje = columnasComunes(viva, copia, "messages")
            val idsNuevos = mutableListOf<Pair<String, String>>()
            copia.consultar(
                "SELECT * FROM messages WHERE group_parent IS NULL AND ephemeral_ttl IS NULL AND msg_type IN (" +
                    TIPOS_MENSAJE.joinToString(",") { "'$it'" } + ")",
            ).use { c ->
                while (c.siguiente()) {
                    val id = c.texto(c.columna("id")) ?: continue
                    val peer = c.texto(c.columna("peer_id")) ?: continue
                    if (peer !in conversaciones || viva.messageExists(id)) continue
                    val saliente = c.texto(c.columna("direction")) == "outgoing"
                    val estado = c.texto(c.columna("state")) ?: "acked"
                    insertar(
                        viva, "messages", colsMensaje, c, copia,
                        sobrescribir = mapOf(
                            // Lo mio que no habia confirmado la copia salio con una
                            // sesion que ya no existe: perdido, no pendiente.
                            "state" to if (saliente && estado != "acked") "perdido" else estado,
                            "read" to 1L,
                            "attempt_count" to 0L,
                            "next_retry_at" to null,
                        ),
                    )
                    mensajes++
                    idsNuevos.add(id to (c.texto(c.columna("msg_type")) ?: ""))
                }
            }

            // 3) Sus adjuntos, si la clave de contenido es la misma.
            for ((id, tipo) in idsNuevos) {
                if (tipo != "attachment" && tipo != "voz") continue
                val origen = Fichero(adjuntosCopia, id)
                if (!mismaClaveDeContenido || !origen.isFile()) {
                    adjuntosNo++
                    continue
                }
                val destino = Fichero(adjuntosVivos, id)
                if (destino.exists()) continue
                adjuntosVivos.mkdirs()
                origen.abrirLectura().use { e -> destino.abrirEscritura().use { s -> e.copiarA(s) } }
                anadidos.add(id)
                adjuntos++
            }
            // Y lo que sus filas de fragmento dicen del fichero (cabecera y cola de un v3)
            // ya viajo en la fila del mensaje: no hay mas que traer.

            // 4) Agenda y notas de mensajes que ahora si estan.
            val colsAgenda = columnasComunes(viva, copia, "agenda")
            copia.consultar("SELECT * FROM agenda").use { c ->
                while (c.siguiente()) {
                    val msgId = c.texto(c.columna("msg_id")) ?: continue
                    if (!viva.messageExists(msgId) || viva.agenda(msgId) != null) continue
                    insertar(viva, "agenda", colsAgenda, c, copia)
                    agenda++
                }
            }

            // 5) Encuestas y votos de las encuestas traidas.
            val encuestasNuevas = idsNuevos.filter { it.second == "encuesta" }.map { it.first }.toSet()
            if (encuestasNuevas.isNotEmpty()) {
                val colsEnc = columnasComunes(viva, copia, "encuestas")
                val colsVoto = columnasComunes(viva, copia, "votos")
                copia.consultar("SELECT * FROM encuestas").use { c ->
                    while (c.siguiente()) {
                        val id = c.texto(c.columna("id")) ?: continue
                        if (id in encuestasNuevas) insertar(viva, "encuestas", colsEnc, c, copia)
                    }
                }
                copia.consultar("SELECT * FROM votos").use { c ->
                    while (c.siguiente()) {
                        val id = c.texto(c.columna("encuesta_id")) ?: continue
                        if (id in encuestasNuevas) insertar(viva, "votos", colsVoto, c, copia)
                    }
                }
            }

            // 6) Fotos de contacto y de grupo que la base viva no tenga.
            copia.consultar("SELECT peer_id, foto, foto_version FROM contacts WHERE foto IS NOT NULL").use { c ->
                while (c.siguiente()) {
                    val peer = c.texto(0) ?: continue
                    if (viva.fotoDeContacto(peer) != null || peer !in conversaciones) continue
                    viva.setContactFoto(peer, c.bytes(1), c.largo(2))
                    fotos++
                }
            }
            copia.consultar("SELECT group_id, foto, foto_version FROM groups WHERE foto IS NOT NULL").use { c ->
                while (c.siguiente()) {
                    val g = c.texto(0) ?: continue
                    val vivo = viva.group(g) ?: continue
                    if (vivo.foto != null) continue
                    viva.setGroupFoto(g, c.bytes(1), c.largo(2))
                    fotos++
                }
            }
            viva.ejecutarCrudo("COMMIT")
        } catch (e: Throwable) {
            runCatching { viva.ejecutarCrudo("ROLLBACK") }
            for (id in anadidos) runCatching { SecureDelete.wipe(Fichero(adjuntosVivos, id)) }
            Log.w(TAG, "Completar fallo a mitad: la base vuelve a estar como estaba", e)
            throw e
        }
        Log.i(TAG, "Completado desde la copia: $mensajes mensajes, $adjuntos adjuntos ($adjuntosNo no traidos), $agenda de agenda, $contactos contactos, $fotos fotos")
        return Resumen(mensajes, adjuntos, adjuntosNo, agenda, contactos, conInvitacion, fotos) to Deshacer(instantanea, anadidos)
    }

    /**
     * Vuelve a la instantanea previa: la base del aparato pasa a ser la de
     * antes de completar y los adjuntos añadidos se trituran. **Con el
     * almacen cerrado**: quien llama para el motor antes y lo vuelve a
     * arrancar despues.
     */
    fun deshacer(d: Deshacer, baseViva: Fichero, adjuntosVivos: Fichero) {
        require(d.instantanea.isFile()) { "No hay instantanea previa" }
        for (id in d.adjuntosAnadidos) runCatching { SecureDelete.wipe(Fichero(adjuntosVivos, id)) }
        for (sufijo in listOf("-wal", "-shm", "-journal")) {
            val f = Fichero(baseViva.parentFile, baseViva.getName() + sufijo)
            if (f.exists()) SecureDelete.wipe(f)
        }
        d.instantanea.abrirLectura().use { e -> baseViva.abrirEscritura().use { s -> e.copiarA(s) } }
        SecureDelete.wipe(d.instantanea)
    }

    // ---------------- Copia generica de filas ----------------

    /** Las columnas de sesion de un contacto, que **nunca** se traen de una copia. */
    private val SESION_CONTACTO = setOf(
        "ratchet_state", "pending_handshake", "claves_sobre", "fallos_sesion", "cuarentena",
        "panico_recibido", "pendiente_invite_id", "pendiente_hash", "pendiente_rechazada",
    )

    private class Columna(val nombre: String, val tipo: String)

    private fun columnas(db: SecureStorage, tabla: String): List<Columna> =
        db.consultarCrudo("PRAGMA table_info($tabla)").use { leerColumnas(it) }

    private fun columnas(db: Almacen, tabla: String): List<Columna> =
        db.consultar("PRAGMA table_info($tabla)").use { leerColumnas(it) }

    private fun leerColumnas(f: Filas): List<Columna> {
        val out = mutableListOf<Columna>()
        while (f.siguiente()) out.add(Columna(f.texto(1)!!, (f.texto(2) ?: "").uppercase()))
        return out
    }

    /** Las columnas que existen en las dos bases, con el tipo declarado en la copia. */
    private fun columnasComunes(viva: SecureStorage, copia: Almacen, tabla: String): List<Columna> {
        val vivas = columnas(viva, tabla).map { it.nombre }.toSet()
        return columnas(copia, tabla).filter { it.nombre in vivas }
    }

    private operator fun List<Columna>.minus(nombres: Set<String>): List<Columna> = filter { it.nombre !in nombres }

    private fun insertar(
        viva: SecureStorage,
        tabla: String,
        columnas: List<Columna>,
        fila: Filas,
        copia: Almacen,
        sobrescribir: Map<String, Any?> = emptyMap(),
    ) {
        val valores = columnas.map { col ->
            if (col.nombre in sobrescribir) return@map sobrescribir[col.nombre]
            val i = fila.columna(col.nombre)
            if (i < 0 || fila.esNulo(i)) return@map null
            when {
                col.tipo.contains("INT") -> fila.largo(i)
                col.tipo.contains("REAL") || col.tipo.contains("FLOA") || col.tipo.contains("DOUB") -> fila.real(i)
                col.tipo.contains("BLOB") -> fila.bytes(i)
                else -> fila.texto(i)
            }
        }
        viva.ejecutarCrudo(
            "INSERT OR IGNORE INTO $tabla (${columnas.joinToString(",") { it.nombre }}) VALUES (${columnas.joinToString(",") { "?" }})",
            valores.toTypedArray(),
        )
    }

    private const val TAG = "Completar"
}
