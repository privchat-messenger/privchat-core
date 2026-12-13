package es.secureaudit.p2pmsg.storage

/**
 * Lo que se quita de la **copia temporal** de la base antes de meterla en
 * una copia de seguridad (docs/diseno-copia-periodica.md §1.2). Corre sobre
 * la instantanea (`VACUUM INTO`), **nunca sobre la base viva**: aqui se borra
 * sin preguntar.
 *
 * - Los **efimeros** (`ephemeral_ttl`), las **historias** (`reel`,
 *   `reel_copia`) y las **lecturas efimeras** de canal: una copia que
 *   resucita un efimero rompe su promesa.
 * - `received_envelopes`: basura de deduplicacion que no sirve en otro aparato.
 * - El **peer de prueba** y su conversacion, si lo hubiera.
 * - Los **borradores** de cada chat (2.22.1): lo no enviado no viaja.
 * - Los ajustes **de este aparato** de la propia copia (`copia.aparato.*`:
 *   la carpeta, el indice, las fechas): no valen en otro aparato.
 *
 * Y un `VACUUM` al final para que lo borrado no quede en paginas libres.
 */
object PurgaCopia {

    /** Prefijo de los ajustes de la copia que son del aparato y no de la identidad. */
    const val PREFIJO_AJUSTES_APARATO = "copia.aparato."

    /**
     * Prefijo de lo que este aparato apunta de los directos de canal que guarda (O290, P2): la llave de cada uno
     * (`directo.llave.<id>`) y desde cuándo guarda con llave. Lo guardado no viaja en la copia, y sus llaves tampoco.
     */
    const val PREFIJO_AJUSTES_DIRECTO = "directo."

    class Resultado(val efimeros: Int, val historias: Int, val lecturas: Int, val recuento: Copia.Recuento)

    /**
     * Lo que hay en una base, para el manifiesto y la pantalla de «que hay
     * dentro». Se cuenta sobre la copia **ya purgada**: contar la base viva
     * metia al peer de prueba y a los efimeros, que no van (visto en el
     * emulador el 24-10: «1 contactos» en una copia sin ninguno).
     */
    fun recuento(db: Almacen): Copia.Recuento {
        fun n(sql: String): Int = db.consultar(sql).use { c -> if (c.siguiente()) c.entero(0) else 0 }
        return Copia.Recuento(
            contactos = n("SELECT count(*) FROM contacts WHERE caducado = 0"),
            grupos = n("SELECT count(*) FROM groups WHERE caducado = 0"),
            canalesPropios = n("SELECT count(*) FROM canales_propios"),
            canalesSuscritos = n("SELECT count(*) FROM suscripciones"),
            mensajes = n(
                "SELECT count(*) FROM messages WHERE group_parent IS NULL AND ephemeral_ttl IS NULL " +
                    "AND msg_type IN ('text', 'attachment', 'voz', 'encuesta', 'pago')",
            ),
            adjuntos = n("SELECT count(*) FROM messages WHERE ephemeral_ttl IS NULL AND msg_type IN ('attachment', 'voz')"),
        )
    }

    fun aplicar(db: Almacen, peerDePrueba: String? = null): Resultado {
        val efimeros = contar(db, "SELECT count(*) FROM messages WHERE ephemeral_ttl IS NOT NULL")
        db.ejecutar("DELETE FROM messages WHERE ephemeral_ttl IS NOT NULL")
        val historias = contar(db, "SELECT count(*) FROM messages WHERE msg_type IN ('reel', 'reel_copia')")
        db.ejecutar("DELETE FROM messages WHERE msg_type IN ('reel', 'reel_copia')")
        // Las copias de grupo y los fragmentos cuyo padre acaba de irse.
        db.ejecutar("DELETE FROM messages WHERE group_parent IS NOT NULL AND group_parent NOT IN (SELECT id FROM messages)")
        val lecturas = contar(
            db,
            "SELECT count(*) FROM lecturas WHERE canal_id IN (SELECT canal_id FROM suscripciones WHERE ephemeral_ttl IS NOT NULL)",
        )
        db.ejecutar("DELETE FROM lecturas WHERE canal_id IN (SELECT canal_id FROM suscripciones WHERE ephemeral_ttl IS NOT NULL)")
        db.ejecutar("DELETE FROM received_envelopes")
        // 2.22.2: las sesiones candidatas de la fecha de la copia no valen en el
        // aparato restaurado (va a cuarentena y se rehace). El registro de
        // apretones vistos SI se queda: es lo que impide que un apreton viejo
        // vuelva a entrar.
        db.ejecutar("DELETE FROM sesiones_candidatas")
        if (peerDePrueba != null) {
            db.ejecutar("DELETE FROM messages WHERE peer_id = ?", arrayOf(peerDePrueba))
            db.ejecutar("DELETE FROM contacts WHERE peer_id = ?", arrayOf(peerDePrueba))
            db.ejecutar("DELETE FROM chats_estado WHERE chat_id = ?", arrayOf(peerDePrueba))
        }
        db.ejecutar("DELETE FROM settings WHERE key LIKE ?", arrayOf("$PREFIJO_AJUSTES_APARATO%"))
        // Los borradores no viajan (2.22.1, §4.125): texto que la persona no
        // ha enviado y que solo tiene sentido en este aparato. Lo demas del
        // estado del chat (silenciado, fijado, archivado, la nota) si va.
        db.ejecutar("UPDATE chats_estado SET borrador = '' WHERE borrador IS NOT NULL AND borrador != ''")
        db.ejecutar(SQL_ESTADO_VACIO)
        // El apreton pendiente de una sesion rehecha (ChatEngine, 2.22.0): bytes
        // de una sesion que la restauracion pone en cuarentena; no valen.
        db.ejecutar("DELETE FROM settings WHERE key LIKE ?", arrayOf("apreton.%"))
        // 2.23.1: el sondeo a una candidata (que la copia ya no lleva) y su
        // respuesta, y una invitacion nueva a medio pedir: de este aparato.
        db.ejecutar("DELETE FROM settings WHERE key LIKE ?", arrayOf("sondeo.%"))
        db.ejecutar("DELETE FROM settings WHERE key LIKE ?", arrayOf("reemparejo.%"))
        // Los mapas no viajan (docs/diseno-lugar-en-mapa.md §7.3): ni el indice
        // de las teselas (que zonas se miraron), ni el servidor, ni el ultimo
        // centro del selector. Sus ficheros tampoco van en la copia.
        db.ejecutar("DELETE FROM mapa_tesela")
        db.ejecutar("DELETE FROM mapa_fuente")
        db.ejecutar("DELETE FROM settings WHERE key LIKE ?", arrayOf("mapas.%"))
        // Los idiomas descargados tampoco viajan (docs/diseno-traduccion-chats.md
        // §11.5): se vuelven a bajar. Las traducciones ya hechas sí van, en la base.
        db.ejecutar("DELETE FROM modelo")
        // Las llaves de los directos guardados en este aparato (O290, P2): sus segmentos no van en la copia.
        db.ejecutar("DELETE FROM settings WHERE key LIKE ?", arrayOf("$PREFIJO_AJUSTES_DIRECTO%"))
        db.ejecutar("VACUUM")
        return Resultado(efimeros, historias, lecturas, recuento(db))
    }

    private fun contar(db: Almacen, sql: String): Int =
        db.consultar(sql).use { if (it.siguiente()) it.entero(0) else 0 }
}
