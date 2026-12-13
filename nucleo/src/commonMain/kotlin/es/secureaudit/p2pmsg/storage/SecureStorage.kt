package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.parentFile
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.copiarA
import es.secureaudit.p2pmsg.comun.renombrarEncima
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.bloqueado

// La passphrase de la base la produce DatabaseKey: 32 bytes de SecureRandom
// sellados con la clave maestra del Android Keystore. Ver la nota alli sobre
// por que no se deriva de una contrasena de usuario (todavia no hay ninguna
// pantalla de bloqueo que pedirla, asi que Argon2 sobre nada no anadiria
// seguridad real, solo su apariencia).
private const val SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    id              TEXT PRIMARY KEY,
    peer_id         TEXT NOT NULL,
    direction       TEXT NOT NULL,
    ciphertext_blob BLOB NOT NULL,
    body            TEXT,
    msg_type        TEXT NOT NULL DEFAULT 'text',
    bucket_size     TEXT NOT NULL,
    fragment_index  INTEGER,
    total_fragments INTEGER,
    state           TEXT NOT NULL DEFAULT 'pending',
    reply_to        TEXT,
    attempt_count   INTEGER NOT NULL DEFAULT 0,
    next_retry_at   REAL,
    created_at      REAL NOT NULL,
    acked_at        REAL,
    ephemeral_ttl   INTEGER,
    read            INTEGER NOT NULL DEFAULT 1,
    remitente       TEXT,
    group_parent    TEXT,
    pie             TEXT
);

CREATE TABLE IF NOT EXISTS contacts (
    peer_id          TEXT PRIMARY KEY,
    display_name     TEXT NOT NULL DEFAULT '',
    onion_address    TEXT,
    identity_ed25519 BLOB,
    identity_x25519  BLOB,
    ratchet_state    TEXT,
    pending_handshake BLOB,
    peer_invite_id   TEXT,
    my_invite_id     TEXT,
    ephemeral_ttl    INTEGER,
    verified         INTEGER NOT NULL DEFAULT 0,
    via_group_id     TEXT,
    foto             BLOB,
    foto_version     INTEGER NOT NULL DEFAULT 0,
    soporta_perfil   INTEGER NOT NULL DEFAULT 0,
    perfil_enviado   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS invitations (
    invite_id   TEXT PRIMARY KEY,
    label       TEXT NOT NULL,
    created_at  REAL NOT NULL,
    used_by     TEXT,
    used_at     REAL,
    use_count   INTEGER NOT NULL DEFAULT 0,
    revoked     INTEGER NOT NULL DEFAULT 0,
    group_id    TEXT
);

-- Sobres entrantes ya procesados, por huella del cifrado tal cual llego.
--
-- Existe por un bloqueo real: el reintento retransmite EXACTAMENTE los mismos
-- bytes cifrados, y las claves de mensaje del ratchet son de un solo uso. Un
-- duplicado, por tanto, **no se puede descifrar** -- falla el MAC y el sobre se
-- descarta antes de llegar a la deduplicacion por msg_id. Resultado: si el ACK
-- se pierde, el emisor reintenta para siempre y el receptor tira todos los
-- reintentos sin volver a confirmar nunca.
--
-- Con esto el duplicado se reconoce ANTES de intentar descifrarlo, por la
-- huella del sobre, y se responde con un ACK nuevo.
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS received_envelopes (
    digest         TEXT PRIMARY KEY,
    peer_id        TEXT NOT NULL,
    msg_id         TEXT NOT NULL,
    fragment_index INTEGER,
    created_at     REAL NOT NULL
);

-- Grupos (docs/diseno-grupos.md §4). La autoridad sobre el grupo es la lista
-- firmada por el admin, no el estado mutable de la agenda: por eso las claves
-- del admin y de los miembros se guardan aqui, copiadas de la lista, y no se
-- releen de `contacts`. `lista_firmada` conserva los bytes tal cual llegaron:
-- es lo que se reenvia a quien vuelva tras semanas, sin re-firmar nada.
CREATE TABLE IF NOT EXISTS groups (
    group_id      TEXT PRIMARY KEY,
    nombre        TEXT NOT NULL,
    nombre_local  TEXT,
    admin_peer_id TEXT NOT NULL,
    admin_ed25519 BLOB NOT NULL,
    lista_version INTEGER NOT NULL DEFAULT 0,
    lista_firmada BLOB,
    soy_admin     INTEGER NOT NULL DEFAULT 0,
    estado        TEXT NOT NULL DEFAULT 'activo',
    ephemeral_ttl INTEGER,
    -- El coste del abanico, medido: suma de las copias cifradas encoladas.
    bytes_enviados INTEGER NOT NULL DEFAULT 0,
    foto          BLOB,
    foto_version  INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL
);

-- 2.0 (docs/diseno-firmas-postcuanticas.md §4.6): la lista firmada ya no
-- lleva claves por miembro, solo peer_id y onion — el peer_id ES el hash de
-- las tres claves. Una base de 1.x tenia aqui ed25519 y x25519 NOT NULL: se
-- reconstruye la tabla al migrar (rebuildTable), porque SQLite no quita un
-- NOT NULL a secas.
CREATE TABLE IF NOT EXISTS group_members (
    group_id   TEXT NOT NULL,
    peer_id    TEXT NOT NULL,
    onion     TEXT,
    estado     TEXT NOT NULL DEFAULT 'activo',
    presentado INTEGER NOT NULL DEFAULT 0,
    added_at   REAL NOT NULL,
    PRIMARY KEY (group_id, peer_id)
);

-- Transferencias de archivos grandes (docs/diseno-archivos-gb.md §2.1).
-- Es lo que permite continuar despues de que Android congele o mate el
-- proceso: por donde iba el envio, que fragmentos han llegado y de donde se
-- siguen leyendo los bytes. Sin esta fila, un archivo de 10 GB tendria que
-- empezar de cero cada vez que el telefono decide dormir la app.
CREATE TABLE IF NOT EXISTS transferencias (
    id             TEXT PRIMARY KEY,
    peer_id        TEXT NOT NULL,
    direccion      TEXT NOT NULL,
    -- URI del documento original, con permiso persistente (solo saliente).
    origen         TEXT,
    nombre         TEXT NOT NULL,
    pie            TEXT,
    ttl            INTEGER,
    total_bytes    INTEGER NOT NULL,
    total_frag     INTEGER NOT NULL,
    trozo          INTEGER NOT NULL,
    cabecera_bytes INTEGER NOT NULL DEFAULT 0,
    cola_bytes     INTEGER NOT NULL DEFAULT 0,
    -- Proximo fragmento a cifrar (saliente). Confirmados, los que volvieron.
    siguiente      INTEGER NOT NULL DEFAULT 0,
    confirmados    INTEGER NOT NULL DEFAULT 0,
    -- Mapa de bits de los fragmentos ya escritos (entrante): un bit por
    -- fragmento, 1 280 B para 10 GB.
    recibidos      BLOB,
    ultimo_ok      REAL NOT NULL,
    copia_local    INTEGER NOT NULL DEFAULT 0,
    estado         TEXT NOT NULL DEFAULT 'activa',
    created_at     REAL NOT NULL
);

-- 1.19.0: peticiones de un moderador al admin (expulsar, solo lectura) a la
-- espera de la lista o los roles nuevos. Solo local, caducan a las 24 h.
CREATE TABLE IF NOT EXISTS group_peticiones (
    group_id   TEXT NOT NULL,
    peer_id    TEXT NOT NULL,
    tipo       INTEGER NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (group_id, peer_id)
);

-- Canales (docs/diseno-canales.md §8). Las claves y la semilla onion de cada
-- canal propio NO estan aqui: van en ficheros sellados en files/canales/,
-- recifrados con el PIN como la identidad.
CREATE TABLE IF NOT EXISTS canales_propios (
    canal_id    TEXT PRIMARY KEY,
    nombre      TEXT NOT NULL,
    descripcion TEXT NOT NULL DEFAULT '',
    onion       TEXT,
    seq_actual  INTEGER NOT NULL DEFAULT 0,
    -- Sondeos atendidos: un contador y nada mas. Sin marcas de tiempo ni
    -- nada por peticion: los lectores son anonimos e indistinguibles y el
    -- contador no puede deshacer eso. bytes_servidos: la misma regla, en
    -- bytes — el medidor de coste del publicador (lote 2).
    sondeos     INTEGER NOT NULL DEFAULT 0,
    bytes_servidos INTEGER NOT NULL DEFAULT 0,
    foto        BLOB,
    foto_seq    INTEGER NOT NULL DEFAULT -1,
    created_at  REAL NOT NULL
);

-- El cuerpo se guarda en claro (dentro de SQLCipher) y se cifra AL SERVIR:
-- la firma en cambio se calcula una sola vez, al publicar, y se conserva.
-- hash_anterior hace falta para reconstruir el registro exacto que se firmo.
CREATE TABLE IF NOT EXISTS publicaciones (
    canal_id      TEXT NOT NULL,
    seq           INTEGER NOT NULL,
    fecha         REAL NOT NULL,
    hash          BLOB NOT NULL,
    hash_anterior BLOB NOT NULL,
    cuerpo        BLOB NOT NULL,
    firma         BLOB NOT NULL,
    PRIMARY KEY (canal_id, seq)
);

-- 2.0: la invitacion trae el hash de las claves del canal (canal_hash), y
-- las claves (ed25519, mldsa) se aprenden de la primera cabecera y se
-- guardan aqui. En una base de 1.x ed25519 era NOT NULL: se reconstruye.
CREATE TABLE IF NOT EXISTS suscripciones (
    canal_id      TEXT PRIMARY KEY,
    nombre        TEXT NOT NULL,
    nombre_local  TEXT,
    descripcion   TEXT NOT NULL DEFAULT '',
    onion         TEXT NOT NULL,
    ed25519       BLOB,
    mldsa         BLOB,
    canal_hash    BLOB,
    version_anterior INTEGER NOT NULL DEFAULT 0,
    clave_lectura BLOB NOT NULL,
    ultimo_seq    INTEGER NOT NULL DEFAULT -1,
    ultimo_hash   BLOB,
    sondeo_fondo  INTEGER NOT NULL DEFAULT 0,
    ephemeral_ttl INTEGER,
    leido_hasta   INTEGER NOT NULL DEFAULT 0,
    -- Medidor de coste del lector y fecha del ultimo sondeo con respuesta
    -- (para el «no responde desde…»). Local, nada viaja (lote 2).
    bytes_recibidos INTEGER NOT NULL DEFAULT 0,
    ultimo_ok     REAL,
    foto          BLOB,
    foto_seq      INTEGER NOT NULL DEFAULT -1,
    created_at    REAL NOT NULL
);

-- Pestañas de la lista principal (docs/diseno-pestanas.md): organizacion
-- puramente local. chat_id es un peer_id, group_id o canal_id. OJO: nada
-- de puntos y coma en estos comentarios — el esquema se parte por ellos.
CREATE TABLE IF NOT EXISTS pestanas (
    id         TEXT PRIMARY KEY,
    nombre     TEXT NOT NULL,
    orden      INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS pestana_chats (
    pestana_id TEXT NOT NULL,
    chat_id    TEXT NOT NULL,
    PRIMARY KEY (pestana_id, chat_id)
);

CREATE TABLE IF NOT EXISTS lecturas (
    canal_id TEXT NOT NULL,
    seq      INTEGER NOT NULL,
    fecha    REAL NOT NULL,
    cuerpo   BLOB NOT NULL,
    hash     BLOB NOT NULL,
    llegada  REAL NOT NULL,
    PRIMARY KEY (canal_id, seq)
);

-- Comodidad de la lista y de la conversacion: silenciar, fijar, archivar y el
-- borrador a medio escribir. Todo es LOCAL y no viaja: silenciar no le dice
-- nada al otro extremo, fijar es un orden en tu pantalla, y el borrador es
-- texto que todavia no has mandado. chat_id es un peer_id, group_id o
-- canal_id, igual que en pestana_chats. OJO: nada de puntos y coma en estos
-- comentarios — el esquema se parte por ellos.
-- Lote B (1.15.0): encuestas de grupo y sus votos. La encuesta es ademas
-- una fila de messages (msg_type encuesta) para ordenarse y contarse.
CREATE TABLE IF NOT EXISTS encuestas (
    id         TEXT PRIMARY KEY,
    group_id   TEXT NOT NULL,
    opciones   TEXT NOT NULL,
    multiple   INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS votos (
    encuesta_id TEXT NOT NULL,
    peer_id     TEXT NOT NULL,
    indices     TEXT NOT NULL,
    created_at  REAL NOT NULL,
    PRIMARY KEY (encuesta_id, peer_id)
);

CREATE TABLE IF NOT EXISTS chats_estado (
    chat_id    TEXT PRIMARY KEY,
    silenciado INTEGER NOT NULL DEFAULT 0,
    fijado     INTEGER NOT NULL DEFAULT 0,
    archivado  INTEGER NOT NULL DEFAULT 0,
    borrador   TEXT NOT NULL DEFAULT ''
);

-- La agenda de Mis notas (docs/diseno-calendario-notas.md §4): lo que es de
-- calendario de un mensaje con fecha. El texto y los adjuntos son los de su
-- fila de messages. Solo local, nada de esto viaja. cuando_local es hora de
-- pared (AAAA-MM-DD o AAAA-MM-DDTHH:MM) y proximo es una cache en epoch s que
-- se recalcula cuando cambia la entrada, la zona o el reloj.
CREATE TABLE IF NOT EXISTS agenda (
    msg_id       TEXT PRIMARY KEY,
    tipo         INTEGER NOT NULL DEFAULT 0,
    dia_entero   INTEGER NOT NULL DEFAULT 0,
    cuando_local TEXT,
    zona         TEXT,
    duracion_min INTEGER,
    regla        TEXT,
    excepciones  TEXT,
    avisos       TEXT NOT NULL DEFAULT '0',
    proximo      REAL,
    avisado      REAL,
    pospuesto    REAL,
    hecha        REAL,
    hecha_hasta  TEXT,
    etiqueta     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS agenda_proximo ON agenda(proximo);

-- Paquetes (docs/diseno-sin-internet.md §11): los sobres pendientes para
-- un contacto, congelados para Tor mientras alguien los lleva a mano. Se
-- guarda la epoca del ratchet al crearlo: cuando la conversacion avanza
-- varias epocas por otra via, el paquete ya no se podra abrir y sus sobres
-- se recifran (estado 'caducado'). 'entregado' cuando todo lo suyo tiene ACK.
-- ACK que no pudieron enviarse porque no habia por donde (sin internet):
-- se guardan tal cual (ya cifrados) para ir en el paquete de vuelta o en el
-- primer reintento hacia ese contacto. Sin esto, lo que llega por paquete
-- nunca se confirmaria al que lo mando.
CREATE TABLE IF NOT EXISTS acks_pendientes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    peer_id    TEXT NOT NULL,
    sobre      BLOB NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS paquetes (
    id         TEXT PRIMARY KEY,
    peer_id    TEXT NOT NULL,
    epoca      INTEGER NOT NULL,
    n_sobres   INTEGER NOT NULL,
    bytes      INTEGER NOT NULL,
    estado     TEXT NOT NULL DEFAULT 'activo',
    created_at REAL NOT NULL
);

-- La clave del par renovada (docs/diseno-sin-internet.md §6.5): las semillas
-- vivas de «En persona» con cada contacto. 'propia' = la genere yo (soy el de
-- peer_id menor), estado 'pendiente' (propuesta sin eco), 'confirmada' (el
-- otro la tiene) o 'recibida' (me la propuso el otro). Se guardan dos o tres
-- por contacto y las demas se borran: eso es el secreto hacia delante.
CREATE TABLE IF NOT EXISTS claves_par (
    peer_id    TEXT NOT NULL,
    id         INTEGER NOT NULL,
    semilla    BLOB NOT NULL,
    propia     INTEGER NOT NULL,
    estado     TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (peer_id, id)
);

-- Lo ultimo que el otro dijo en su cola: con que clave anuncia (uso) y cual
-- es la ultima semilla mia que tiene (eco). 0 = la v1 / ninguna.
CREATE TABLE IF NOT EXISTS par_estado (
    peer_id    TEXT PRIMARY KEY,
    uso_suyo   INTEGER NOT NULL DEFAULT 0,
    eco_suyo   INTEGER NOT NULL DEFAULT 0
);

-- El Buzón (docs/diseno-buzon.md). En el TELEFONO del dueño: el alias al azar
-- con que su Buzón conoce a cada contacto, y si ese contacto puede dejarle
-- mensajes (1) o no (0). Y los mensajes propios que recogió el Buzón de otro
-- y aun no ha confirmado su dueño (se pintan «en su Buzón»).
CREATE TABLE IF NOT EXISTS buzon_contactos (
    peer_id    TEXT PRIMARY KEY,
    alias      BLOB NOT NULL,
    permitido  INTEGER NOT NULL DEFAULT 1
);
-- La dirección del Buzón con internet de cada contacto (docs/diseno-buzon.md
-- §6), tal como la dice en la cola del relleno: si el contacto no contesta, se
-- le deja ahí.
CREATE TABLE IF NOT EXISTS buzon_de_contacto (
    peer_id    TEXT PRIMARY KEY,
    direccion  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS en_buzon (
    msg_id     TEXT PRIMARY KEY,
    created_at REAL NOT NULL
);
-- Lo que salió por la malla LoRa y aún no tiene ACK (docs/diseno-meshtastic.md §7).
CREATE TABLE IF NOT EXISTS por_radio (
    msg_id     TEXT PRIMARY KEY,
    created_at REAL NOT NULL
);

-- En el BUZON: a quien reconoce (alias, si le toca abrir, sus claves del par:
-- la de anunciar primero) y los sobres que guarda. 'entrante' = para su dueño,
-- dejado por el contacto del alias, y 'saliente' = del dueño para ese contacto.
CREATE TABLE IF NOT EXISTS buzon_objetivos (
    alias      BLOB PRIMARY KEY,
    inicia     INTEGER NOT NULL,
    claves     BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS buzon_sobres (
    huella     BLOB NOT NULL,
    alias      BLOB NOT NULL,
    sentido    TEXT NOT NULL,
    sobre      BLOB NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (huella, sentido)
);

-- Mapas (docs/diseno-lugar-en-mapa.md §7.3): solo el INDICE. Los bytes de
-- cada tesela van cifrados en el ContentVault, en mapas/<fuente>/<fichero>,
-- con un nombre al azar (nunca z/x/y: el nombre en disco no puede decir que
-- zona se miro). Nada de esto viaja: ni en la mudanza ni en la copia.
CREATE TABLE IF NOT EXISTS mapa_fuente (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    tipo       TEXT NOT NULL,
    nombre     TEXT NOT NULL,
    plantilla  TEXT,
    atribucion TEXT,
    oeste      REAL,
    sur        REAL,
    este       REAL,
    norte      REAL,
    centro_lat REAL,
    centro_lon REAL,
    centro_z   INTEGER,
    minzoom    INTEGER NOT NULL DEFAULT 0,
    maxzoom    INTEGER NOT NULL DEFAULT 19,
    teselas    INTEGER NOT NULL DEFAULT 0,
    bytes      INTEGER NOT NULL DEFAULT 0,
    creada     REAL NOT NULL,
    estado     TEXT NOT NULL DEFAULT 'lista'
);
CREATE TABLE IF NOT EXISTS mapa_tesela (
    fuente        INTEGER NOT NULL,
    z             INTEGER NOT NULL,
    x             INTEGER NOT NULL,
    y             INTEGER NOT NULL,
    fichero       TEXT,
    bytes         INTEGER NOT NULL DEFAULT 0,
    obtenida      REAL NOT NULL,
    usada         REAL NOT NULL,
    ausente_hasta REAL,
    PRIMARY KEY (fuente, z, x, y)
);
CREATE INDEX IF NOT EXISTS idx_mapa_tesela_usada ON mapa_tesela(fuente, usada);

-- 2.22.2 (docs/analisis-atribucion-sobres.md, docs/revision-atribucion-sobres.md).
-- Cada apretón PQXDH que se ha adoptado o rechazado, por su huella
-- (SHA-256 de la efímera y el encapsulado): uno visto no vuelve a crear ni
-- a sustituir ninguna sesión (H1). `spk` ata la entrada a la generación de
-- prekeys con la que derivó: se borra cuando se borra esa generación.
CREATE TABLE IF NOT EXISTS apretones_vistos (
    hash    TEXT PRIMARY KEY,
    peer_id TEXT NOT NULL,
    estado  TEXT NOT NULL,
    spk     TEXT,
    creado  REAL NOT NULL
);
-- Sesiones candidatas (H1): un apretón nuevo de un contacto con sesión no la
-- sustituye: queda aquí hasta que el contacto demuestra que la usa (un paso
-- DH contra una clave nuestra generada después de crearla). Como mucho dos.
CREATE TABLE IF NOT EXISTS sesiones_candidatas (
    hash           TEXT PRIMARY KEY,
    peer_id        TEXT NOT NULL,
    ratchet        TEXT NOT NULL,
    handshake      BLOB NOT NULL,
    epoca0         INTEGER NOT NULL,
    epoca0_vigente INTEGER NOT NULL,
    creada         REAL NOT NULL
);
-- Sobres que no descifraron, por su huella: cada uno cuenta UNA vez (H2).
CREATE TABLE IF NOT EXISTS sobres_fallidos (
    digest  TEXT PRIMARY KEY,
    peer_id TEXT NOT NULL,
    visto   REAL NOT NULL
);
-- Los nonces de los toques de sesión autenticados (C-1), 48 h: en la base y
-- no en memoria, para que un reinicio no abra la puerta a repetirlos.
CREATE TABLE IF NOT EXISTS toques_vistos (
    nonce   TEXT PRIMARY KEY,
    peer_id TEXT NOT NULL,
    visto   REAL NOT NULL
);
-- Bloquear sobrevive a borrar el contacto (R4).
CREATE TABLE IF NOT EXISTS identidades_bloqueadas (
    peer_id TEXT PRIMARY KEY,
    creado  REAL NOT NULL
);

-- Traduccion de los chats (docs/diseno-traduccion-chats.md §11.1). Lo que
-- este aparato tradujo, para no rehacerlo. `mensaje` es el id del mensaje, o
-- `c:<canal>:<seq>` para una publicacion de canal, o `e:<id>` para una
-- encuesta. `tipo`: texto, pie (y voz, mas adelante). Nada de esto sale del
-- aparato. Se borra con su mensaje y cuando el mensaje cambia: lo hacen
-- disparadores, no los metodos (DISPARADORES_TRADUCCION).
CREATE TABLE IF NOT EXISTS traduccion (
    mensaje TEXT NOT NULL,
    tipo    TEXT NOT NULL,
    idioma  TEXT NOT NULL,
    origen  TEXT NOT NULL,
    texto   TEXT NOT NULL,
    avisos  INTEGER NOT NULL DEFAULT 0,
    motor   TEXT NOT NULL,
    creada  REAL NOT NULL,
    PRIMARY KEY (mensaje, tipo, idioma)
);
-- Los paquetes de idioma descargados: solo el INDICE. Los bytes van cifrados
-- en el ContentVault, en modelos/<fichero>, con un nombre al azar (el nombre
-- en disco no dice que idioma es). No viaja: ni en la mudanza ni en la copia.
CREATE TABLE IF NOT EXISTS modelo (
    paquete TEXT PRIMARY KEY,
    huella  TEXT NOT NULL,
    fichero TEXT NOT NULL,
    estado  TEXT NOT NULL,
    creado  REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_state ON messages(state, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_messages_peer ON messages(peer_id, created_at);
CREATE INDEX IF NOT EXISTS idx_received_envelopes_age ON received_envelopes(created_at);
CREATE INDEX IF NOT EXISTS idx_buzon_sobres_alias ON buzon_sobres(sentido, alias);
"""

/**
 * Base local cifrada con SQLCipher.
 *
 * `body` guarda el texto en claro del mensaje: es la copia local con la que
 * se pinta la conversacion, protegida por el cifrado de la propia base (lo
 * mismo que hace cualquier mensajero). `ciphertext_blob` sigue siendo el
 * paquete tal cual viaja por la red, que es lo que hay que reintentar
 * mientras no llegue el ack.
 */
/** Columnas anadidas despues de la primera version del schema. */
private val ADDED_COLUMNS = listOf(
    // 2.22.2: entregas de verdad (el transporte llego al otro) y la primera,
    // aparte de los intentos (H5); para quien es una invitacion de
    // presentacion (R5) y la lapida de una invitacion borrada (H3).
    Triple("messages", "entregas", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "primera_entrega", "REAL"),
    Triple("invitations", "para_peer", "TEXT"),
    Triple("invitations", "borrada", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "pending_handshake", "BLOB"),
    Triple("contacts", "ephemeral_ttl", "INTEGER"),
    Triple("contacts", "peer_invite_id", "TEXT"),
    Triple("contacts", "my_invite_id", "TEXT"),
    Triple("messages", "body", "TEXT"),
    Triple("messages", "msg_type", "TEXT NOT NULL DEFAULT 'text'"),
    Triple("messages", "reply_to", "TEXT"),
    // Pie de una foto (1.12.1): viaja dentro del adjunto cifrado y se
    // guarda aparte del nombre para no tocar lo que ya hay en body.
    Triple("messages", "pie", "TEXT"),
    // Foto de perfil (1.13.0, docs/diseno-foto-perfil.md §4 y §11): la del
    // contacto, la del grupo y la del canal, con su version; y en el
    // contacto, si sabe recibir la mia y cual le mande.
    Triple("contacts", "foto", "BLOB"),
    Triple("contacts", "foto_version", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "soporta_perfil", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "perfil_enviado", "INTEGER NOT NULL DEFAULT 0"),
    Triple("groups", "foto", "BLOB"),
    Triple("groups", "foto_version", "INTEGER NOT NULL DEFAULT 0"),
    Triple("canales_propios", "foto", "BLOB"),
    Triple("canales_propios", "foto_seq", "INTEGER NOT NULL DEFAULT -1"),
    Triple("suscripciones", "foto", "BLOB"),
    Triple("suscripciones", "foto_seq", "INTEGER NOT NULL DEFAULT -1"),
    // Lote A (1.14.0, docs/ideas-clasificadas.md §18): todo local, nada viaja.
    // Bloqueo del contacto; fijado, pendiente, recordatorio y hora programada
    // de un mensaje; y la nota privada de cada chat.
    Triple("contacts", "bloqueado", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "fijado", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "pendiente", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "recordatorio", "REAL"),
    Triple("messages", "programado", "REAL"),
    Triple("chats_estado", "nota", "TEXT NOT NULL DEFAULT ''"),
    // Lote B (1.15.0): editado y lapida de un mensaje; rol del miembro y
    // los roles firmados del grupo (docs/diseno-lote-b.md §5).
    Triple("messages", "editado", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "borrado_remoto", "INTEGER NOT NULL DEFAULT 0"),
    // 1.16.0: foto de un solo uso (0 normal, 1 de un solo uso, 2 vista y
    // borrada) y la capacidad aprendida del contacto.
    Triple("messages", "una_vez", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "soporta_una_vez", "INTEGER NOT NULL DEFAULT 0"),
    Triple("group_members", "rol", "INTEGER NOT NULL DEFAULT 0"),
    Triple("groups", "roles_version", "INTEGER NOT NULL DEFAULT 0"),
    Triple("groups", "roles_firmados", "BLOB"),
    // 1.19.0 (docs/diseno-grupos-moderacion.md §4): las menciones de un
    // texto de grupo y si me mencionan; la capacidad aprendida del contacto;
    // los permisos firmados del grupo y si un miembro es moderador.
    Triple("messages", "menciones", "TEXT"),
    Triple("messages", "me_menciona", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "soporta_mencion", "INTEGER NOT NULL DEFAULT 0"),
    Triple("groups", "permisos_version", "INTEGER NOT NULL DEFAULT 0"),
    Triple("groups", "permisos_flags", "INTEGER NOT NULL DEFAULT 0"),
    Triple("groups", "permisos_firmados", "BLOB"),
    Triple("group_members", "moderador", "INTEGER NOT NULL DEFAULT 0"),
    // 1.21.0 (docs/diseno-grupos-cierre.md): por quien pasa la presentacion
    // de este miembro (el moderador que lo propuso), cuando se pidio por
    // ultima vez el estado del grupo, y el cierre de una encuesta con su
    // autor, que es quien ademas del admin puede cerrarla.
    Triple("group_members", "presentador", "TEXT"),
    Triple("groups", "solicitado", "REAL"),
    Triple("encuestas", "cerrada", "INTEGER NOT NULL DEFAULT 0"),
    Triple("encuestas", "autor", "TEXT"),
    // 1.20.0 (docs/diseno-archivos-gb.md): el nombre y el pie del adjunto
    // viajan DENTRO de los fragmentos, asi que para leer un fichero v3 hay
    // que saber cuantos bytes saltarse por delante y por detras. Y la
    // capacidad aprendida del contacto para los archivos de varios GB.
    Triple("messages", "cabecera_bytes", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "cola_bytes", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "soporta_gb", "INTEGER NOT NULL DEFAULT 0"),
    // read: DEFAULT 1 a proposito. Al actualizar, todo lo ya guardado cuenta
    // como leido — nadie quiere ver cientos de "sin leer" tras instalar. Solo
    // los mensajes entrantes nuevos entran con read=0 (ver enqueueMessage).
    Triple("messages", "read", "INTEGER NOT NULL DEFAULT 1"),
    // Grupos: quien escribio un mensaje entrante de grupo (la conversacion es
    // del grupo, no del autor), y de que fila logica cuelga cada copia
    // saliente (una por miembro, patron padre + copias — diseno-grupos §4).
    Triple("messages", "remitente", "TEXT"),
    Triple("messages", "group_parent", "TEXT"),
    // «En persona» (docs/diseno-sin-internet.md §11): de que paquete forma
    // parte un sobre saliente mientras espera a que alguien lo lleve.
    Triple("messages", "paquete_id", "TEXT"),
    // Procedencia real de un contacto llegado por presentacion de grupo: los
    // dos lados decian "le añadiste tu, con su invitacion", que era mentira —
    // nadie repartio nada, los presento el admin. Con esto la pantalla puede
    // decir "os conocisteis por el grupo X".
    Triple("contacts", "via_group_id", "TEXT"),
    Triple("invitations", "group_id", "TEXT"),
    // 1.25.0 (docs/diseno-recuperacion-sesion.md): la invitacion con la que
    // se añadio al contacto, para poder REHACER la sesion sin volver a
    // emparejarse, y cuantos sobres suyos seguidos no han descifrado. El
    // contenido de la invitacion es publico —lo lleva cualquiera que la haya
    // recibido— y aqui vive dentro de la base cifrada, como todo lo demas.
    Triple("contacts", "peer_bundle", "TEXT"),
    Triple("contacts", "fallos_sesion", "INTEGER NOT NULL DEFAULT 0"),
    // 2.2 (docs/diseno-cierre-criptografia.md §9): las claves de sobre con
    // las que se prueba a abrir lo que llega de cada contacto (cache de lo
    // que hay en ratchet_state, para no cargar ningun ratchet al abrir un
    // sobre); la clave KEM de prekey del peer y si su invitacion dijo que
    // abre el primer sobre hibrido (solo hacen falta mientras el handshake
    // esta pendiente).
    Triple("contacts", "claves_sobre", "BLOB"),
    Triple("contacts", "peer_kem", "BLOB"),
    Triple("contacts", "sobre_v4", "INTEGER NOT NULL DEFAULT 0"),
    // 1.22.0 (docs/diseno-canales-rotacion.md §7): rotacion de clave de
    // canal. En el publicador, en que etapa esta el canal, desde que seq, y
    // por debajo de que seq no se sirve nada (lo anterior a un corte solo lo
    // abren los expulsados). En cada publicacion, con que etapa se cifra al
    // servir. En el lector, la cache de la clave derivada, cuantas
    // derivaciones lleva, desde donde arranca su clave, y si el canal corto
    // y hace falta una invitacion nueva.
    Triple("canales_propios", "etapa", "INTEGER NOT NULL DEFAULT 0"),
    Triple("canales_propios", "etapa_seq", "INTEGER NOT NULL DEFAULT 0"),
    Triple("canales_propios", "corte_seq", "INTEGER NOT NULL DEFAULT 0"),
    Triple("publicaciones", "etapa", "INTEGER NOT NULL DEFAULT 0"),
    Triple("suscripciones", "etapas", "INTEGER NOT NULL DEFAULT 0"),
    Triple("suscripciones", "desde_seq", "INTEGER NOT NULL DEFAULT 0"),
    Triple("suscripciones", "caducada", "INTEGER NOT NULL DEFAULT 0"),
    // Canales: el contador de sondeos atendidos llego despues de crear la
    // tabla en los dispositivos de desarrollo de la 1.7.0.
    Triple("canales_propios", "sondeos", "INTEGER NOT NULL DEFAULT 0"),
    // Lote 2 (1.8.0): medidores de coste y el «no responde desde…».
    Triple("canales_propios", "bytes_servidos", "INTEGER NOT NULL DEFAULT 0"),
    Triple("suscripciones", "bytes_recibidos", "INTEGER NOT NULL DEFAULT 0"),
    Triple("suscripciones", "ultimo_ok", "REAL"),
    Triple("groups", "bytes_enviados", "INTEGER NOT NULL DEFAULT 0"),
    // 2.0 (docs/diseno-firmas-postcuanticas.md §5): la tercera clave de cada
    // contacto y del admin de cada grupo; `caducado` marca lo que es de la
    // identidad de 1.x (solo lectura); el QR compacto deja un contacto a la
    // espera de sus claves (pendiente_*); el sello ML-DSA de cada publicacion
    // propia; y en las suscripciones, las claves aprendidas de la cabecera y
    // el hash que la invitacion anclo.
    Triple("contacts", "identity_mldsa", "BLOB"),
    Triple("contacts", "caducado", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "pendiente_invite_id", "TEXT"),
    Triple("contacts", "pendiente_hash", "BLOB"),
    // El onion contesto que esa invitacion ya no vale (revocada, consumida
    // por otro, o no cuadra con el QR): el contacto se queda para decirlo.
    Triple("contacts", "pendiente_rechazada", "INTEGER NOT NULL DEFAULT 0"),
    Triple("groups", "admin_identidad", "BLOB"),
    Triple("groups", "caducado", "INTEGER NOT NULL DEFAULT 0"),
    Triple("publicaciones", "firma_pq", "BLOB"),
    Triple("suscripciones", "mldsa", "BLOB"),
    Triple("suscripciones", "canal_hash", "BLOB"),
    Triple("suscripciones", "version_anterior", "INTEGER NOT NULL DEFAULT 0"),
    // 2.9.0 (docs/diseno-reels.md §4-6): historias del perfil. En un clip
    // (msg_type 'reel', propio o recibido) y en cada copia por contacto
    // ('reel_copia'): la cadena, el orden, cuando se publico y cuando caduca
    // (epoch ms); `reel_visto` es local. En el contacto: si ha enseñado
    // FLAG_REELS, si lo excluyo de mi audiencia y si no quiero ver las suyas.
    Triple("messages", "reel_id", "TEXT"),
    Triple("messages", "reel_indice", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "reel_publicado", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "reel_caduca", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "reel_visto", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "soporta_reels", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "reels_excluido", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "reels_ocultos", "INTEGER NOT NULL DEFAULT 0"),
    // 2.15 (docs/diseno-grupos-200.md): el contacto ha enseñado FLAG_GRANDE y
    // el nombre visible que el mismo eligio (§7; null = nunca mando uno). En el
    // grupo, el formato de sus listas (2 = el de 2.0–2.14, 3 = regimen grande)
    // y el id del ultimo mensaje propio para la cadena por autor (§3.4). En el
    // miembro, cuando se le presento (para repetir la presentacion a las 48 h,
    // §5). En el mensaje: el anterior del mismo autor que declaro, si al
    // llegar faltaba ese anterior (`hueco`), y en la fila logica propia cuantas
    // copias ya confirmaron (las copias confirmadas se borran, §6).
    Triple("contacts", "soporta_grande", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "nombre_visible", "TEXT"),
    // 2.20 (docs/diseno-codec2-voip.md §2): ha enseñado FLAG_VOZ, entiende la
    // nota de voz Codec2 por la malla. A diferencia de soporta_gb y compañía
    // (que ya son universales en 2.x), esta SÍ varía: solo se le manda la nota
    // a quien la haya anunciado.
    Triple("contacts", "soporta_voz", "INTEGER NOT NULL DEFAULT 0"),
    // Contactos de pánico y voz distorsionada (docs/diseno-panico-y-voz.md §6):
    // si avisarle al usar el PIN de pánico, si mis notas de voz hacia él van
    // distorsionadas, y cuándo nos llegó SU aviso de pánico (epoch s; null =
    // nunca). En el mensaje: si es un aviso de pánico (el bit FLAG_PANICO).
    // Todo local y dentro de SQLCipher; nada de esto viaja como tal.
    Triple("contacts", "aviso_panico", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "voz_distorsionada", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "panico_recibido", "REAL"),
    // 2.30 (docs/diseno-apariencia.md §19.4): ha enseñado FLAG_PERFIL2 (lee la
    // frase de estado y la portada del perfil), y la frase y la portada que el
    // mismo puso y nos mando (null = nunca o quitadas).
    Triple("contacts", "soporta_perfil2", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "estado", "TEXT"),
    Triple("contacts", "portada", "TEXT"),
    Triple("messages", "panico", "INTEGER NOT NULL DEFAULT 0"),
    // Copia periodica (docs/diseno-copia-periodica.md §2.1): la sesion con
    // este contacto viene de una copia restaurada y esta en CUARENTENA:
    // descifra lo que llegue, no cifra nada, hasta que se rehaga por uno de
    // los dos lados. Local; nada viaja.
    Triple("contacts", "cuarentena", "INTEGER NOT NULL DEFAULT 0"),
    Triple("groups", "formato", "INTEGER NOT NULL DEFAULT 2"),
    Triple("groups", "ultimo_propio", "TEXT"),
    Triple("group_members", "presentado_en", "REAL"),
    Triple("group_members", "ultimo_visto", "TEXT"),
    Triple("messages", "anterior_autor", "TEXT"),
    Triple("messages", "hueco", "INTEGER NOT NULL DEFAULT 0"),
    Triple("messages", "entregadas", "INTEGER NOT NULL DEFAULT 0"),
    // 2.24.0, la recuperacion invisible (docs/diseno-recuperacion-invisible.md):
    // cuando se entrego por ultima vez un saliente (§4.8 regla 2), cuando lo
    // revivio una señal de vida (§2.8 con §10.3) y cuando lo recifro una cura;
    // las dos ultimas señales de vida autenticadas de cada contacto (§4.8
    // regla 1, y S1 redefinida en §10.4); el paquete de prekeys vigente que
    // el contacto mando por el ratchet (C-4, §3.2); y la marca de «sesion
    // anterior en lectura» en una candidata (§4.5).
    Triple("messages", "ultima_entrega", "REAL"),
    Triple("messages", "revivido_en", "REAL"),
    Triple("messages", "curado_en", "REAL"),
    Triple("contacts", "ultima_senal", "REAL"),
    Triple("contacts", "penultima_senal", "REAL"),
    Triple("contacts", "claves_vigentes", "BLOB"),
    Triple("contacts", "claves_vigentes_en", "REAL"),
    Triple("contacts", "claves_caduca", "INTEGER NOT NULL DEFAULT 0"),
    Triple("sesiones_candidatas", "anterior", "INTEGER NOT NULL DEFAULT 0"),
    // Monedero de Monero (docs/diseno-monedero-monero.md §6.1): el ultimo texto
    // 1:1 suyo traia FLAG_MONERO (su monedero esta encendido). No es pegajosa:
    // cada texto la vuelve a fijar.
    Triple("contacts", "soporta_monero", "INTEGER NOT NULL DEFAULT 0"),
    // Llamadas (docs/diseno-videollamadas.md §15.2): el ultimo texto 1:1 suyo
    // traia FLAG_LLAMADAS (tiene «Recibir llamadas» encendido). No es
    // pegajosa: cada texto la vuelve a fijar.
    Triple("contacts", "soporta_llamadas", "INTEGER NOT NULL DEFAULT 0"),
    // Disponibilidad por chat (docs/diseno-videollamadas.md): si YO las he
    // activado con este contacto, la marca del ultimo aviso suyo aplicado (0 =
    // nunca ha mandado ninguno, y entonces vale FLAG_LLAMADAS) y si he cerrado
    // su invitacion.
    Triple("contacts", "llamadas_activas", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "llamadas_aviso_ms", "INTEGER NOT NULL DEFAULT 0"),
    Triple("contacts", "llamadas_invitacion_oculta", "INTEGER NOT NULL DEFAULT 0"),
    // Capacidades (docs/diseno-llamadas-grupo-y-directos.md §13.2): el mapa de
    // 64 bits que el contacto nos mando (NULL = nunca: se le trata como
    // antiguo) y el que le mandamos nosotros (NULL = ninguno, o hay que
    // repetirlo). Sin valor por defecto a proposito: «no lo se» no es cero.
    Triple("contacts", "capacidades", "INTEGER"),
    Triple("contacts", "capacidades_enviadas", "INTEGER"),
    // Nota de voz de grupo (§8.1): lo que dura, que es lo que viaja en su
    // cabecera. Se guarda en la fila logica para que una copia que se cifra
    // mas tarde (miembro sin sesion, sesion rehecha) lleve la misma.
    Triple("messages", "duracion_ms", "INTEGER"),
)

/** Sube en uno el contador de la conversación que devuelva [chat] (una expresión SQL); nada si es null. */
private fun subirVersion(chat: String): String =
    "INSERT INTO version_chat(chat, v) SELECT $chat, 1 WHERE $chat IS NOT NULL " +
        "ON CONFLICT(chat) DO UPDATE SET v = v + 1;"

/** Lo que una fila de `messages` invalida: su conversación, la del padre de una copia y, si es historia, todas. */
private fun subirPorMensaje(fila: String): String =
    subirVersion("$fila.peer_id") +
        subirVersion("(SELECT p.peer_id FROM messages p WHERE p.id = $fila.group_parent)") +
        subirVersion("CASE WHEN $fila.msg_type IN ('reel', 'reel_copia') THEN '*' END")

/** De una tabla con una columna que dice el mensaje: la conversación de ese mensaje. */
private fun subirPorMensajeId(fila: String, columna: String): String =
    subirVersion("(SELECT m.peer_id FROM messages m WHERE m.id = $fila.$columna)")

/**
 * Los disparadores del refresco incremental ([SecureStorage.versionesDeChat]),
 * con su nombre. Se borran y se vuelven a crear en cada apertura.
 */
internal val DISPARADORES_VERSION: List<Pair<String, String>> = buildList {
    fun tres(tabla: String, cuerpo: (String) -> String) {
        add("ver_${tabla}_ins" to "CREATE TRIGGER ver_${tabla}_ins AFTER INSERT ON $tabla BEGIN ${cuerpo("NEW")} END")
        add("ver_${tabla}_upd" to "CREATE TRIGGER ver_${tabla}_upd AFTER UPDATE ON $tabla BEGIN ${cuerpo("NEW")} ${cuerpo("OLD")} END")
        add("ver_${tabla}_del" to "CREATE TRIGGER ver_${tabla}_del AFTER DELETE ON $tabla BEGIN ${cuerpo("OLD")} END")
    }
    tres("messages") { subirPorMensaje(it) }
    tres("transferencias") { subirVersion("$it.peer_id") }
    tres("en_buzon") { subirPorMensajeId(it, "msg_id") }
    tres("por_radio") { subirPorMensajeId(it, "msg_id") }
    tres("encuestas") { subirVersion("$it.group_id") }
    tres("votos") { subirVersion("(SELECT e.group_id FROM encuestas e WHERE e.id = $it.encuesta_id)") }
    // Guardar o perder una traducción repinta la conversación de su mensaje.
    tres("traduccion") { subirPorMensajeId(it, "mensaje") }
    // La agenda cuelga de una nota; si la nota ya no está, de todas.
    tres("agenda") { subirVersion("COALESCE((SELECT m.peer_id FROM messages m WHERE m.id = $it.msg_id), '*')") }
}

/**
 * Una traducción no sobrevive a su mensaje ni a un cambio de su texto
 * (docs/diseno-traduccion-chats.md §11.1 y §11.2): borrar, «eliminar para
 * todos» (que es un UPDATE), editar, efímeros, vaciar el chat, borrar el
 * contacto o el grupo, las publicaciones de un canal y las encuestas. Con
 * disparadores, como [DISPARADORES_VERSION]: ningún camino de borrado, de hoy
 * o de mañana, puede olvidarse. Se rehacen en cada apertura.
 */
internal val DISPARADORES_TRADUCCION: List<Pair<String, String>> = listOf(
    "trad_msg_del" to "CREATE TRIGGER trad_msg_del AFTER DELETE ON messages BEGIN " +
        "DELETE FROM traduccion WHERE mensaje = OLD.id; END",
    "trad_msg_upd" to "CREATE TRIGGER trad_msg_upd AFTER UPDATE OF body, pie ON messages " +
        "WHEN OLD.body IS NOT NEW.body OR OLD.pie IS NOT NEW.pie BEGIN " +
        "DELETE FROM traduccion WHERE mensaje = OLD.id; END",
    "trad_lec_del" to "CREATE TRIGGER trad_lec_del AFTER DELETE ON lecturas BEGIN " +
        "DELETE FROM traduccion WHERE mensaje = 'c:' || OLD.canal_id || ':' || OLD.seq; END",
    "trad_lec_upd" to "CREATE TRIGGER trad_lec_upd AFTER UPDATE OF cuerpo ON lecturas BEGIN " +
        "DELETE FROM traduccion WHERE mensaje = 'c:' || OLD.canal_id || ':' || OLD.seq; END",
    "trad_enc_del" to "CREATE TRIGGER trad_enc_del AFTER DELETE ON encuestas BEGIN " +
        "DELETE FROM traduccion WHERE mensaje = 'e:' || OLD.id; END",
)

/** Las filas de `chats_estado` que ya no guardan nada (la copia y la mudanza las quitan). */
internal const val SQL_ESTADO_VACIO =
    "DELETE FROM chats_estado WHERE silenciado = 0 AND fijado = 0 AND archivado = 0 " +
        "AND (borrador IS NULL OR borrador = '') AND (nota IS NULL OR nota = '')"

class SecureStorage(almacenInicial: Almacen) {

    /**
     * Mutable solo por [recifrarEnSitio] (fallo 124): el cambio de PIN cierra
     * la conexion, recifra el fichero y lo vuelve a abrir con la passphrase
     * nueva, todo bajo el cerrojo. Todo lo que guarda una referencia a este
     * `SecureStorage` (motor, canales, pestañas, copia…) sigue valiendo.
     */
    private var db: Almacen = almacenInicial

    // Justo (fallo 111): por orden de llegada, para que la consulta corta de
    // la interfaz no espere detras de un refresco entero de otro hilo.
    private val lock = Cerrojo(justo = true)

    init {
        // La base llega ya abierta y con la clave puesta: quien la abre es
        // quien sabe de que plataforma es (sqlcipher-android en la app, JDBC
        // en el demonio de bots). Aqui solo viven el esquema, la migracion y
        // las consultas, identicos en los dos (docs/diseno-bots.md §4.2).
        // Cada sentencia va sola: hay que trocear el schema.
        for (statement in SCHEMA.split(";")) {
            val trimmed = statement.trim()
            if (trimmed.isNotEmpty()) db.ejecutar(trimmed)
        }
        migrate()
        // Este indice usa una columna de ADDED_COLUMNS, asi que solo puede
        // crearse DESPUES de migrar: en una base actualizada la columna no
        // existe hasta ese momento y el CREATE INDEX del schema fallaria.
        db.ejecutar("CREATE INDEX IF NOT EXISTS idx_messages_group_parent ON messages(group_parent)")
        // El refresco incremental (2.24.0): lo que [refresh] pide en cada
        // pasada para TODOS los chats (sin leer, menciones sin leer,
        // pendientes, historias vivas) recorria la tabla entera, unos 30 ms
        // cada consulta con 10 000 mensajes. Indices parciales con las mismas
        // condiciones que esas consultas: solo visitan las filas que cuentan.
        db.ejecutar("CREATE INDEX IF NOT EXISTS idx_messages_sin_leer ON messages(peer_id) WHERE direction='incoming' AND read=0")
        db.ejecutar("CREATE INDEX IF NOT EXISTS idx_messages_pendiente ON messages(peer_id) WHERE pendiente = 1")
        db.ejecutar("CREATE INDEX IF NOT EXISTS idx_messages_reel_vivo ON messages(reel_caduca) WHERE msg_type='reel'")
        crearVersionesDeChat()
    }

    /**
     * El refresco incremental (2.24.0, docs/diagnostico-fluidez-calculadora.md
     * §3.4 y §7.8): un contador por conversación que sube con **cualquier**
     * escritura en lo que la pinta. Lo suben disparadores de SQLite, no los
     * métodos de esta clase: así ninguna escritura —venga del método que
     * venga, de hoy o de mañana— se olvida de invalidar su conversación, que
     * es el único riesgo de una caché así. El motor relee solo las
     * conversaciones cuyo contador cambió.
     *
     * - `messages`: la conversación de la fila (`peer_id`); la del mensaje
     *   padre de una copia de grupo (su «entregado a n de m»); y todas
     *   (`'*'`) si es una historia, porque una cita a un clip se resuelve
     *   contra él desde cualquier chat.
     * - `transferencias` (avance de un archivo grande), `en_buzon` y
     *   `por_radio` (estado de un saliente), `encuestas` y `votos`, y la
     *   `agenda` de Mis notas: la conversación de la que cuelgan.
     *
     * Los disparadores se rehacen en cada apertura: si su definición cambia
     * en una versión, la base la recoge sin migración.
     */
    private fun crearVersionesDeChat() {
        db.ejecutar("CREATE TABLE IF NOT EXISTS version_chat (chat TEXT PRIMARY KEY, v INTEGER NOT NULL)")
        for ((nombre, sql) in DISPARADORES_VERSION) {
            db.ejecutar("DROP TRIGGER IF EXISTS $nombre")
            db.ejecutar(sql)
        }
        for ((nombre, sql) in DISPARADORES_TRADUCCION) {
            db.ejecutar("DROP TRIGGER IF EXISTS $nombre")
            db.ejecutar(sql)
        }
    }

    /**
     * Los contadores de versión de cada conversación (más `'*'`, que vale
     * para todas). Una conversación que no aparece está en 0.
     */
    fun versionesDeChat(): Map<String, Long> = locked {
        val result = HashMap<String, Long>()
        db.consultar("SELECT chat, v FROM version_chat").use { c ->
            while (c.siguiente()) result[c.texto(0)!!] = c.largo(1)
        }
        result
    }

    /**
     * Anade las columnas que hayan aparecido despues de crear la base.
     *
     * `CREATE TABLE IF NOT EXISTS` no toca una tabla que ya existe, asi que en
     * un dispositivo actualizado las columnas nuevas del schema simplemente no
     * estarian y cualquier consulta que las use fallaria. Esto no es una
     * migracion con versiones porque todavia no hace falta una: son columnas
     * que se anaden, nunca se quitan ni cambian de tipo.
     */
    private fun migrate() {
        // 2.0: dos tablas cambian de forma y no solo de columnas. Antes de
        // añadir nada, para que las columnas nuevas ya esten en la tabla
        // reconstruida y el bucle de abajo las vea.
        if (hasColumn("group_members", "ed25519")) rebuildTable("group_members")
        if (columnaNotNull("suscripciones", "ed25519")) rebuildTable("suscripciones")
        for ((table, column, definition) in ADDED_COLUMNS) {
            if (!hasColumn(table, column)) {
                db.ejecutar("ALTER TABLE $table ADD COLUMN $column $definition")
            }
        }
    }

    /**
     * Vuelve a crear una tabla con la definicion actual del esquema
     * conservando las columnas que las dos versiones comparten. Es la unica
     * forma que SQLite ofrece de quitar una columna NOT NULL o una columna
     * entera: tabla nueva, copia, borrado y renombrado, todo en una
     * transaccion para que un proceso muerto a mitad no deje dos tablas.
     */
    private fun rebuildTable(table: String) {
        // Los comentarios «--» que preceden a un CREATE caen en su mismo trozo
        // al partir por «;»: hay que quitarlos antes de mirar con que empieza.
        // Sin esto, la migracion de una base de 1.x se detenia aqui (2.0.0,
        // visto por Tor real antes de firmar).
        val create = SCHEMA.split(";")
            .map { trozo -> trozo.lines().filterNot { it.trim().startsWith("--") }.joinToString("\n").trim() }
            .firstOrNull { it.startsWith("CREATE TABLE IF NOT EXISTS $table (") }
            ?: error("No hay definicion de $table en el esquema")
        val temporal = "${table}__v2"
        val viejas = columnas(table)
        db.ejecutar("DROP TABLE IF EXISTS $temporal")
        db.ejecutar(create.replace("CREATE TABLE IF NOT EXISTS $table (", "CREATE TABLE $temporal ("))
        val comunes = columnas(temporal).filter { it in viejas }
        db.ejecutar("BEGIN")
        try {
            val lista = comunes.joinToString(", ")
            db.ejecutar("INSERT INTO $temporal ($lista) SELECT $lista FROM $table")
            db.ejecutar("DROP TABLE $table")
            db.ejecutar("ALTER TABLE $temporal RENAME TO $table")
            db.ejecutar("COMMIT")
        } catch (e: Exception) {
            runCatching { db.ejecutar("ROLLBACK") }
            throw e
        }
    }

    private fun columnas(table: String): List<String> {
        val out = mutableListOf<String>()
        db.consultar("PRAGMA table_info($table)", emptyArray<String>()).use { c ->
            val nameIndex = c.columna("name")
            while (c.siguiente()) out.add(c.texto(nameIndex)!!)
        }
        return out
    }

    private fun columnaNotNull(table: String, column: String): Boolean {
        db.consultar("PRAGMA table_info($table)", emptyArray<String>()).use { c ->
            val nameIndex = c.columna("name")
            val notNullIndex = c.columna("notnull")
            while (c.siguiente()) {
                if (c.texto(nameIndex) == column) return c.entero(notNullIndex) != 0
            }
        }
        return false
    }

    private fun hasColumn(table: String, column: String): Boolean = column in columnas(table)

    fun <T> locked(block: () -> T): T = bloqueado(lock, block)

    /**
     * [bloque] en una transacción: todo o nada (2.24.0, fallo 124 regla 1 y
     * docs/diagnostico-fluidez-calculadora.md §7.7). Con el almacén cerrado a
     * los demás hilos mientras dura, para que nadie lea ni envíe filas que
     * todavía pueden deshacerse. El cerrojo es reentrante (JVM e iOS), así
     * que los métodos del almacén que llame el bloque entran sin esperar. En
     * Android la base no está en WAL y `SQLiteSession` lleva el BEGIN/COMMIT
     * ejecutados como su transacción del hilo, igual que [rebuildTable].
     * No se anida: un `enTransaccion` dentro de otro sería un BEGIN dentro de
     * una transacción, y SQLite lo rechaza.
     */
    fun <T> enTransaccion(bloque: () -> T): T = locked {
        db.ejecutar("BEGIN")
        val resultado = try {
            bloque()
        } catch (e: Throwable) {
            runCatching { db.ejecutar("ROLLBACK") }
            throw e
        }
        db.ejecutar("COMMIT")
        resultado
    }

    /**
     * Ningún mensaje ni fragmento usa ya [msgId] (2.24.0): para aceptar el id
     * que la interfaz eligió al pintar la burbuja provisional de un adjunto.
     * Los fragmentos salientes se guardan como `<id>-<índice>`.
     */
    fun idDeMensajeLibre(msgId: String): Boolean = locked {
        db.consultar(
            "SELECT 1 FROM messages WHERE id = ? OR id LIKE ? LIMIT 1",
            arrayOf(msgId, "$msgId-%"),
        ).use { !it.primera() }
    }

    /**
     * La base, con el cerrojo tomado, para el indice de los mapas
     * ([es.secureaudit.p2pmsg.mapa.IndiceMapas]): sus dos tablas viven aqui
     * para ir cifradas con todo lo demas, pero su codigo vive con el mapa.
     */
    internal fun <T> conAlmacen(block: (Almacen) -> T): T = locked { block(db) }

    // ---------------- Contactos ----------------

    data class StoredContact(
        val peerId: String,
        val displayName: String,
        val address: String?,
        val identityEd25519: ByteArray,
        val identityX25519: ByteArray,
        /** La tercera clave (2.0). Vacia en un contacto de 1.x o pendiente de sus claves. */
        val identityMlDsa: ByteArray = ByteArray(0),
        val verified: Boolean,
        /** Segundos hasta el autoborrado tras el ack; null = retencion indefinida. */
        val ephemeralTtl: Int?,
        /** group_id del grupo cuya presentacion creo este contacto, o null. */
        val viaGroupId: String? = null,
        /** Su foto de perfil (JPEG ≤ 12 000 B) y el contador con que llego. */
        val foto: ByteArray? = null,
        val fotoVersion: Long = 0,
        /** Ha enseñado el bit FLAG_PERFIL (o mandado foto): se le puede mandar la mia. */
        val soportaPerfil: Boolean = false,
        /** Contador de mi foto que ya le mande (0 = nunca). */
        val perfilEnviado: Long = 0,
        /** Bloqueado (1.14.0): sus sobres 1:1 se descartan sin confirmar y no se le escribe. */
        val bloqueado: Boolean = false,
        /** Ha enseñado FLAG_UNAVEZ (1.16.0): sabe abrir una foto de un solo uso. */
        val soportaUnaVez: Boolean = false,
        /**
         * Sobres suyos SEGUIDOS que no han descifrado (1.25.0). Cero en cuanto
         * llega uno que si. Por encima de [ChatEngine.FALLOS_SESION_ROTA] la
         * conversacion lo dice y ofrece rehacer la sesion.
         */
        val fallosSesion: Int = 0,
        /** La invitacion con la que se le añadio, para poder rehacer la sesion. */
        val peerBundle: String? = null,
        /** Ha enseñado FLAG_MENCION (1.19.0): se le manda el texto v2 con las menciones. */
        val soportaMencion: Boolean = false,
        /** Ha enseñado FLAG_GB (1.20.0): sabe recibir un archivo de varios GB sin ahogarse. */
        val soportaGb: Boolean = false,
        /**
         * Contacto de la identidad de 1.x (docs/diseno-firmas-postcuanticas.md
         * §6.2): se conserva de solo lectura y no sale de [listContacts].
         */
        val caducado: Boolean = false,
        /** Ha enseñado FLAG_GRANDE (2.15): lee los formatos v3 de grupo y el nombre visible. */
        val soportaGrande: Boolean = false,
        /** El nombre visible que el mismo eligio y nos mando (2.15, §7), o null si nunca. */
        val nombreVisible: String? = null,
        /** Ha enseñado FLAG_VOZ (2.20): entiende la nota de voz Codec2 por la malla. */
        val soportaVoz: Boolean = false,
        /**
         * QR compacto escaneado y claves todavia sin pedir (§4.2): el invite_id
         * con el que se piden y el hash que el QR anclo. Null cuando ya llegaron.
         */
        val pendienteInviteId: String? = null,
        val pendienteHash: ByteArray? = null,
        /** La peticion volvio con «no disponible» o con algo que no cuadra con el QR. */
        val pendienteRechazada: Boolean = false,
        /** Ha enseñado FLAG_REELS (2.9.0): se le puede mandar una historia. */
        val soportaReels: Boolean = false,
        /** Lo dejo fuera de la audiencia de mis historias (local). */
        val reelsExcluido: Boolean = false,
        /** No quiero ver las suyas en el carrusel (local; se siguen recibiendo). */
        val reelsOcultos: Boolean = false,
        /** Contacto de pánico (docs/diseno-panico-y-voz.md §3.1): le aviso si uso el PIN de pánico. */
        val avisoPanico: Boolean = false,
        /** Mis notas de voz hacia él salen distorsionadas (§4.6). */
        val vozDistorsionada: Boolean = false,
        /** Cuándo nos llegó su aviso de pánico (epoch s), o null (§3.7). */
        val panicoRecibido: Double? = null,
        /** Ha enseñado FLAG_PERFIL2 (2.30): se le manda la frase de estado y la portada. */
        val soportaPerfil2: Boolean = false,
        /** Su frase de estado y su portada (2.30), o null. */
        val estado: String? = null,
        val portada: String? = null,
    ) {
        /** Las tres claves, o null si aun no estan (pendiente) o son de 1.x. */
        val identidad: es.secureaudit.p2pmsg.crypto.PublicIdentity?
            get() = if (identityMlDsa.size == es.secureaudit.p2pmsg.crypto.MlDsa.PUBLIC_KEY_BYTES &&
                identityEd25519.size == 32 && identityX25519.size == 32
            ) {
                es.secureaudit.p2pmsg.crypto.PublicIdentity(identityEd25519, identityMlDsa, identityX25519)
            } else {
                null
            }

        val pendiente: Boolean get() = pendienteInviteId != null
    }

    /** Un contacto con sus tres claves. Si estaba pendiente de ellas, deja de estarlo. */
    fun upsertContact(
        peerId: String,
        displayName: String,
        address: String?,
        identidad: es.secureaudit.p2pmsg.crypto.PublicIdentity,
        verified: Boolean,
    ) = locked {
        db.ejecutar(
            """INSERT INTO contacts (peer_id, display_name, onion_address, identity_ed25519, identity_mldsa, identity_x25519, verified)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(peer_id) DO UPDATE SET
                 display_name=excluded.display_name,
                 onion_address=excluded.onion_address,
                 identity_ed25519=excluded.identity_ed25519,
                 identity_mldsa=excluded.identity_mldsa,
                 identity_x25519=excluded.identity_x25519,
                 verified=excluded.verified,
                 pendiente_invite_id=NULL,
                 pendiente_hash=NULL,
                 panico_recibido=NULL""",
            arrayOf(
                peerId, displayName, address, identidad.ed25519Public, identidad.mlDsaPublic,
                identidad.x25519Public, if (verified) 1 else 0,
            ),
        )
    }

    /**
     * Un contacto recien escaneado de un QR compacto (2.0, §4.2): se sabe su
     * peer_id, su direccion y el hash de su identidad, y falta pedir el
     * resto al onion. Sin claves no hay sesion, y la fila lo dice.
     */
    fun upsertContactPendiente(
        peerId: String,
        displayName: String,
        address: String,
        inviteId: String,
        idHash: ByteArray,
    ) = locked {
        db.ejecutar(
            """INSERT INTO contacts (peer_id, display_name, onion_address, pendiente_invite_id, pendiente_hash, verified)
               VALUES (?, ?, ?, ?, ?, 0)
               ON CONFLICT(peer_id) DO UPDATE SET
                 display_name=excluded.display_name,
                 onion_address=excluded.onion_address,
                 pendiente_invite_id=excluded.pendiente_invite_id,
                 pendiente_hash=excluded.pendiente_hash""",
            arrayOf(peerId, displayName, address, inviteId, idHash),
        )
    }

    /**
     * Los contactos vivos: los de esta identidad. Los de 1.x (`caducado`)
     * **no salen de aqui** a proposito: asi ningun camino del motor —relleno,
     * abanico de grupo, fotos, presentaciones— los toca. Solo la pantalla
     * los ve, por [listContactsCaducados].
     */
    fun listContacts(): List<StoredContact> = consultarContactos("caducado = 0")

    /** Los contactos de la identidad de 1.x, de solo lectura. */
    fun listContactsCaducados(): List<StoredContact> = consultarContactos("caducado <> 0")

    private fun consultarContactos(filtro: String): List<StoredContact> = locked {
        val result = mutableListOf<StoredContact>()
        db.consultar(
            "SELECT peer_id, display_name, onion_address, identity_ed25519, identity_x25519, verified, " +
                "ephemeral_ttl, via_group_id, foto, foto_version, soporta_perfil, perfil_enviado, bloqueado, " +
                "soporta_una_vez, soporta_mencion, soporta_gb, fallos_sesion, peer_bundle, " +
                "identity_mldsa, caducado, pendiente_invite_id, pendiente_hash, pendiente_rechazada, " +
                "soporta_reels, reels_excluido, reels_ocultos, soporta_grande, nombre_visible, " +
                "soporta_voz, aviso_panico, voz_distorsionada, panico_recibido, soporta_perfil2, estado, portada " +
                "FROM contacts WHERE $filtro ORDER BY display_name COLLATE NOCASE",
            emptyArray<String>(),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    StoredContact(
                        peerId = c.texto(0)!!,
                        displayName = c.texto(1)!!,
                        address = if (c.esNulo(2)) null else c.texto(2),
                        identityEd25519 = c.bytes(3) ?: ByteArray(0),
                        identityX25519 = c.bytes(4) ?: ByteArray(0),
                        verified = c.entero(5) != 0,
                        ephemeralTtl = if (c.esNulo(6)) null else c.entero(6),
                        viaGroupId = if (c.esNulo(7)) null else c.texto(7),
                        foto = if (c.esNulo(8)) null else c.bytes(8),
                        fotoVersion = c.largo(9),
                        // Todo 2.0 sabe recibir fotos de perfil, fotos de un
                        // solo uso, menciones y archivos grandes: los bits de
                        // capacidad de 1.x desaparecieron del cable (§4.9) y las
                        // columnas se quedan a la espera de la proxima funcion.
                        soportaPerfil = true,
                        perfilEnviado = c.largo(11),
                        bloqueado = c.entero(12) != 0,
                        soportaUnaVez = true,
                        soportaMencion = true,
                        soportaGb = true,
                        fallosSesion = c.entero(16),
                        peerBundle = if (c.esNulo(17)) null else c.texto(17),
                        identityMlDsa = c.bytes(18) ?: ByteArray(0),
                        caducado = c.entero(19) != 0,
                        pendienteInviteId = if (c.esNulo(20)) null else c.texto(20),
                        pendienteHash = if (c.esNulo(21)) null else c.bytes(21),
                        pendienteRechazada = c.entero(22) != 0,
                        soportaReels = c.entero(23) != 0,
                        reelsExcluido = c.entero(24) != 0,
                        reelsOcultos = c.entero(25) != 0,
                        soportaGrande = c.entero(26) != 0,
                        nombreVisible = if (c.esNulo(27)) null else c.texto(27),
                        soportaVoz = c.entero(28) != 0,
                        avisoPanico = c.entero(29) != 0,
                        vozDistorsionada = c.entero(30) != 0,
                        panicoRecibido = if (c.esNulo(31)) null else c.real(31),
                        soportaPerfil2 = c.entero(32) != 0,
                        estado = if (c.esNulo(33)) null else c.texto(33),
                        portada = if (c.esNulo(34)) null else c.texto(34),
                    ),
                )
            }
        }
        result
    }

    /** Solo el nombre local: vale para un contacto vivo, pendiente o de 1.x. */
    fun setDisplayName(peerId: String, displayName: String) = locked {
        db.ejecutar("UPDATE contacts SET display_name = ? WHERE peer_id = ?", arrayOf(displayName, peerId))
    }

    fun setPendienteRechazada(peerId: String) = locked {
        db.ejecutar("UPDATE contacts SET pendiente_rechazada = 1 WHERE peer_id = ?", arrayOf(peerId))
    }

    /** null = retencion indefinida; si no, segundos hasta el autoborrado tras el ack. */
    fun setEphemeralTtl(peerId: String, seconds: Int?) = locked {
        db.ejecutar("UPDATE contacts SET ephemeral_ttl = ? WHERE peer_id = ?", arrayOf<Any?>(seconds, peerId))
    }

    fun getEphemeralTtl(peerId: String): Int? = locked {
        db.consultar("SELECT ephemeral_ttl FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.entero(0) else null
        }
    }

    fun setVerified(peerId: String, verified: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET verified = ? WHERE peer_id = ?", arrayOf<Any>(if (verified) 1 else 0, peerId))
    }

    /** La foto de perfil que mando el contacto, con su contador; null = la quito. */
    fun setContactFoto(peerId: String, foto: ByteArray?, version: Long) = locked {
        db.ejecutar("UPDATE contacts SET foto = ?, foto_version = ? WHERE peer_id = ?", arrayOf<Any?>(foto, version, peerId))
    }

    /** 1.16.0: la foto de un solo uso ya se vio (2); su fichero lo borra el motor. */
    fun setUnaVez(msgId: String, valor: Int) = locked {
        db.ejecutar("UPDATE messages SET una_vez = ? WHERE id = ?", arrayOf(valor, msgId))
    }

    fun setSoportaUnaVez(peerId: String) = locked {
        db.ejecutar("UPDATE contacts SET soporta_una_vez = 1 WHERE peer_id = ?", arrayOf(peerId))
    }

    fun setSoportaMencion(peerId: String) = locked {
        db.ejecutar("UPDATE contacts SET soporta_mencion = 1 WHERE peer_id = ?", arrayOf(peerId))
    }

    fun setSoportaGb(peerId: String) = locked {
        db.ejecutar("UPDATE contacts SET soporta_gb = 1 WHERE peer_id = ?", arrayOf(peerId))
    }

    fun setSoportaPerfil(peerId: String) = locked {
        db.ejecutar("UPDATE contacts SET soporta_perfil = 1 WHERE peer_id = ?", arrayOf(peerId))
    }

    /** 2.9.0: el contacto ha enseñado FLAG_REELS en un texto o una reaccion. */
    fun setSoportaReels(peerId: String) = locked {
        db.ejecutar("UPDATE contacts SET soporta_reels = 1 WHERE peer_id = ?", arrayOf(peerId))
    }

    /** 2.15: ha enseñado FLAG_GRANDE. */
    fun setSoportaGrande(peerId: String) = locked {
        db.ejecutar("UPDATE contacts SET soporta_grande = 1 WHERE peer_id = ?", arrayOf(peerId))
    }

    /** 2.20: ha enseñado FLAG_VOZ (entiende la nota de voz Codec2 por la malla). */
    fun setSoportaVoz(peerId: String) = locked {
        db.ejecutar("UPDATE contacts SET soporta_voz = 1 WHERE peer_id = ?", arrayOf(peerId))
    }

    /** 2.30: ha enseñado FLAG_PERFIL2 (lee la frase de estado y la portada). */
    fun setSoportaPerfil2(peerId: String) = locked {
        db.ejecutar("UPDATE contacts SET soporta_perfil2 = 1 WHERE peer_id = ?", arrayOf(peerId))
    }

    /** 2.30: la frase de estado y la portada que nos mando ("" o null = quitadas). */
    fun setContactEstadoPortada(peerId: String, estado: String?, portada: String?) = locked {
        db.ejecutar(
            "UPDATE contacts SET estado = ?, portada = ? WHERE peer_id = ?",
            arrayOf<Any?>(estado?.takeIf { it.isNotBlank() }, portada?.takeIf { it.isNotBlank() }, peerId),
        )
    }

    /** 2.15: el nombre visible que nos mando (null = lo quito o nunca lo hubo). */
    fun setContactNombreVisible(peerId: String, nombre: String?) = locked {
        db.ejecutar("UPDATE contacts SET nombre_visible = ? WHERE peer_id = ?", arrayOf<Any?>(nombre?.takeIf { it.isNotBlank() }, peerId))
    }

    fun setReelsExcluido(peerId: String, excluido: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET reels_excluido = ? WHERE peer_id = ?", arrayOf<Any>(if (excluido) 1 else 0, peerId))
    }

    fun setReelsOcultos(peerId: String, ocultos: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET reels_ocultos = ? WHERE peer_id = ?", arrayOf<Any>(if (ocultos) 1 else 0, peerId))
    }

    // ---- Contactos de pánico y voz distorsionada (docs/diseno-panico-y-voz.md §6) ----

    fun setAvisoPanico(peerId: String, avisar: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET aviso_panico = ? WHERE peer_id = ?", arrayOf<Any>(if (avisar) 1 else 0, peerId))
    }

    /** Los contactos vivos marcados para el aviso de pánico, con sesión y sin bloquear. */
    fun contactosDePanico(): List<StoredContact> =
        listContacts().filter { it.avisoPanico && !it.bloqueado && !it.pendiente }

    fun setVozDistorsionada(peerId: String, activa: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET voz_distorsionada = ? WHERE peer_id = ?", arrayOf<Any>(if (activa) 1 else 0, peerId))
    }

    /** Cuándo nos llegó su aviso de pánico (epoch s); null lo quita («Ocultar»). */
    fun setPanicoRecibido(peerId: String, cuando: Double?) = locked {
        db.ejecutar("UPDATE contacts SET panico_recibido = ? WHERE peer_id = ?", arrayOf<Any?>(cuando, peerId))
    }

    /**
     * Da por fallido en el acto todo lo saliente hacia [peerId] que todavía
     * esperaba (§3.7): su PrivChat se borró, así que no hay a quién sondear
     * 24 h. Devuelve cuántas filas cambió.
     */
    fun marcarFallidosHacia(peerId: String): Int = locked {
        db.ejecutar(
            "UPDATE messages SET state = 'failed' WHERE peer_id = ? AND direction = 'outgoing' " +
                "AND state IN ('pending', 'sent_unconfirmed')",
            arrayOf(peerId),
        )
        db.consultar("SELECT changes()", emptyArray<String>()).use { c -> if (c.siguiente()) c.entero(0) else 0 }
    }

    fun setPerfilEnviado(peerId: String, version: Long) = locked {
        db.ejecutar("UPDATE contacts SET perfil_enviado = ? WHERE peer_id = ?", arrayOf<Any>(version, peerId))
    }

    fun setBloqueado(peerId: String, bloqueado: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET bloqueado = ? WHERE peer_id = ?", arrayOf<Any>(if (bloqueado) 1 else 0, peerId))
        // R4 (2.22.2): el bloqueo vive tambien fuera de la fila del contacto,
        // para que borrarlo no le deje volver.
        if (bloqueado) {
            db.ejecutar("INSERT OR IGNORE INTO identidades_bloqueadas (peer_id, creado) VALUES (?, ?)", arrayOf<Any>(peerId, ahoraMs() / 1000.0))
        } else {
            db.ejecutar("DELETE FROM identidades_bloqueadas WHERE peer_id = ?", arrayOf(peerId))
        }
    }

    fun isBloqueado(peerId: String): Boolean = locked {
        val enFila = db.consultar("SELECT bloqueado FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            c.primera() && c.entero(0) != 0
        }
        enFila || db.consultar("SELECT 1 FROM identidades_bloqueadas WHERE peer_id = ?", arrayOf(peerId)).use { c -> c.primera() }
    }

    /** Una sola foto en cola por contacto: la nueva retira la que esperaba. */
    fun deletePendingPerfil(peerId: String) = locked {
        db.ejecutar("DELETE FROM messages WHERE peer_id = ? AND msg_type = 'perfil' AND state <> 'acked'", arrayOf(peerId))
    }

    fun deleteContact(peerId: String) = locked {
        // R4 (2.22.2): borrarlo cierra las invitaciones que uso o que eran para
        // el; si vuelve, sera con una invitacion nueva que le des.
        db.ejecutar("UPDATE invitations SET revoked = 1 WHERE used_by = ? OR para_peer = ?", arrayOf(peerId, peerId))
        db.ejecutar(
            "UPDATE invitations SET revoked = 1 WHERE invite_id = (SELECT my_invite_id FROM contacts WHERE peer_id = ?)",
            arrayOf(peerId),
        )
        db.ejecutar("DELETE FROM sesiones_candidatas WHERE peer_id = ?", arrayOf(peerId))
        db.ejecutar("DELETE FROM messages WHERE peer_id = ?", arrayOf(peerId))
        db.ejecutar("DELETE FROM contacts WHERE peer_id = ?", arrayOf(peerId))
        db.ejecutar("DELETE FROM claves_par WHERE peer_id = ?", arrayOf(peerId))
        db.ejecutar("DELETE FROM par_estado WHERE peer_id = ?", arrayOf(peerId))
    }

    // `AND caducado = 0` como en [setPeerBundle]: un contacto archivado (1.x,
    // despues de [archivarTodoDe1x]) tiene el ratchet a NULL a proposito y el
    // motor no lo toca. Pero un descifrado en vuelo que empezo antes de la
    // migracion puede acabar despues y avanzar el ratchet (ChatEngine:726 y
    // :3272); sin el guardia, esa escritura tardia resucita un ratchet muerto
    // (lo destapaba Migracion2JvmTest de forma intermitente). La despedida de
    // la propia migracion guarda con caducado todavia 0, asi que no la afecta.
    fun saveRatchetState(peerId: String, ratchetStateJson: String) = locked {
        db.ejecutar("UPDATE contacts SET ratchet_state = ? WHERE peer_id = ? AND caducado = 0", arrayOf(ratchetStateJson, peerId))
    }

    /**
     * Los peer_id que tienen estado de ratchet guardado, en una consulta:
     * para el refresco de la interfaz, que antes leia el ratchet entero de
     * cada contacto y de cada miembro de cada grupo solo para saber si
     * existia (fallo 111).
     */
    fun peersConRatchet(): Set<String> = locked {
        val out = HashSet<String>()
        db.consultar("SELECT peer_id FROM contacts WHERE ratchet_state IS NOT NULL", emptyArray<String>()).use { c ->
            while (c.siguiente()) c.texto(0)?.let { out.add(it) }
        }
        out
    }

    fun loadRatchetStateJson(peerId: String): String? = locked {
        db.consultar("SELECT ratchet_state FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.texto(0) else null
        }
    }

    /**
     * Material publico del X3DH que hay que seguir adjuntando a cada sobre
     * hasta que el otro extremo conteste (lo que prueba que ya tiene sesion).
     * A null cuando deja de hacer falta.
     */
    fun setPendingHandshake(peerId: String, blob: ByteArray?) = locked {
        db.ejecutar("UPDATE contacts SET pending_handshake = ? WHERE peer_id = ?", arrayOf(blob, peerId))
    }

    fun getPendingHandshake(peerId: String): ByteArray? = locked {
        db.consultar("SELECT pending_handshake FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.bytes(0) else null
        }
    }

    /**
     * Clave publica X25519 de identidad del contacto. Es a quien va sellada
     * la cabecera del sobre, asi que sin ella no se le puede escribir.
     */
    fun identityX25519(peerId: String): ByteArray? = locked {
        db.consultar("SELECT identity_x25519 FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.bytes(0) else null
        }
    }

    fun getOnionAddress(peerId: String): String? = locked {
        db.consultar("SELECT onion_address FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.texto(0) else null
        }
    }

    // ---------------- Invitaciones emitidas ----------------

    data class StoredInvitation(
        val inviteId: String,
        val label: String,
        val createdAt: Double,
        val usedBy: String?,
        val useCount: Int,
        val revoked: Boolean,
        /** Grupo cuya presentacion genero esta invitacion, o null si es normal. */
        val groupId: String? = null,
        /** Para quien es una invitacion de presentacion (R5): solo el puede usarla. */
        val paraPeer: String? = null,
        /** Borrada por el usuario: queda como lapida revocada, sin salir en la lista (H3). */
        val borrada: Boolean = false,
    )

    /**
     * Borra las invitaciones sin usar cuyo group_id apunta a un grupo caducado
     * (2.0.1). Antes del arreglo, `revisarPresentaciones` fabricaba una por
     * tick sobre los grupos que la migracion dejo caducados pero con
     * estado='activo'. Solo toca las de grupos caducados y sin consumir, asi
     * que las presentaciones legitimas en vuelo de un grupo vivo no se tocan.
     * @return cuantas se borraron.
     */
    fun borrarInvitacionesDeGruposCaducados(): Int = locked {
        val antes = db.consultar(
            "SELECT COUNT(*) FROM invitations WHERE use_count = 0 AND revoked = 0 " +
                "AND group_id IN (SELECT group_id FROM groups WHERE caducado <> 0)",
        ).use { c -> if (c.primera()) c.entero(0) else 0 }
        if (antes > 0) {
            // Lapidas, no borrado (H3): sin fila no habria nada que comprobar.
            db.ejecutar(
                "UPDATE invitations SET revoked = 1, borrada = 1 WHERE use_count = 0 AND revoked = 0 " +
                    "AND group_id IN (SELECT group_id FROM groups WHERE caducado <> 0)",
            )
        }
        antes
    }

    fun createInvitation(inviteId: String, label: String, groupId: String? = null, paraPeer: String? = null) = locked {
        db.ejecutar(
            "INSERT INTO invitations (invite_id, label, created_at, group_id, para_peer) VALUES (?, ?, ?, ?, ?)",
            arrayOf<Any?>(inviteId, label, ahoraMs() / 1000.0, groupId, paraPeer),
        )
    }

    /** Las invitaciones que se ensenan: las borradas (lapidas) no. */
    fun listInvitations(): List<StoredInvitation> = todasLasInvitaciones().filter { !it.borrada }

    private fun todasLasInvitaciones(): List<StoredInvitation> = locked {
        val result = mutableListOf<StoredInvitation>()
        db.consultar(
            "SELECT invite_id, label, created_at, used_by, use_count, revoked, group_id, para_peer, borrada " +
                "FROM invitations ORDER BY created_at DESC",
            emptyArray<String>(),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    StoredInvitation(
                        inviteId = c.texto(0)!!,
                        label = c.texto(1)!!,
                        createdAt = c.real(2),
                        usedBy = if (c.esNulo(3)) null else c.texto(3),
                        useCount = c.entero(4),
                        revoked = c.entero(5) != 0,
                        groupId = if (c.esNulo(6)) null else c.texto(6),
                        paraPeer = if (c.esNulo(7)) null else c.texto(7),
                        borrada = c.entero(8) != 0,
                    ),
                )
            }
        }
        result
    }

    /** Marca de donde salio de verdad un contacto presentado por un grupo. */
    fun setViaGroup(peerId: String, groupId: String?) = locked {
        db.ejecutar("UPDATE contacts SET via_group_id = ? WHERE peer_id = ?", arrayOf(groupId, peerId))
    }

    /** La invitacion con ese id, tambien si es una lapida (borrada): es lo que se comprueba al recibir. */
    fun invitation(inviteId: String): StoredInvitation? =
        todasLasInvitaciones().firstOrNull { it.inviteId == inviteId }

    /** Anota que alguien la ha usado. El contador sube tambien en usos repetidos. */
    fun markInvitationUsed(inviteId: String, peerId: String) = locked {
        db.ejecutar(
            "UPDATE invitations SET used_by = COALESCE(used_by, ?), used_at = ?, " +
                "use_count = use_count + 1 WHERE invite_id = ?",
            arrayOf<Any>(peerId, ahoraMs() / 1000.0, inviteId),
        )
    }

    fun revokeInvitation(inviteId: String) = locked {
        db.ejecutar("UPDATE invitations SET revoked = 1 WHERE invite_id = ?", arrayOf(inviteId))
    }

    /**
     * Borrar una invitacion la deja como LAPIDA (2.22.2, H3): revocada y fuera
     * de la lista. Sin fila no habria nada que comprobar, y un apreton con ese
     * id entraria como si nunca hubiera existido.
     */
    fun deleteInvitation(inviteId: String) = locked {
        db.ejecutar("UPDATE invitations SET revoked = 1, borrada = 1 WHERE invite_id = ?", arrayOf(inviteId))
    }

    /** Invitacion del contacto que usamos nosotros para escribirle la primera vez. */
    /**
     * La invitacion con la que se añadio a este contacto
     * (docs/diseno-recuperacion-sesion.md §2). Guardarla es lo que permite
     * rehacer la sesion mas tarde sin volver a emparejarse: lleva el paquete
     * de prekeys firmado del peer, que es lo unico que falta para volver a
     * hacer X3DH contra la MISMA identidad ya verificada.
     */
    fun setPeerBundle(peerId: String, invitacion: String) = locked {
        // Nunca a un contacto caducado (identidad 1.x archivada): una
        // reconstrucción de sesión que empezó antes de la migración no debe
        // resucitar su invitación después (carrera vista el 14-10 con la nota
        // de voz: `invitationFetch` lee el contacto vivo, tarda, y la migración
        // lo archiva en medio). Un archivado está muerto: no tiene sesión que
        // rehacer.
        db.ejecutar("UPDATE contacts SET peer_bundle = ? WHERE peer_id = ? AND caducado = 0", arrayOf(invitacion, peerId))
    }

    // ---------------- 2.2: sobre de sesion y primer sobre hibrido ----------------

    /** Las claves de sobre de un contacto, concatenadas (32 B cada una); null si no tiene. */
    fun setClavesSobre(peerId: String, claves: ByteArray?) = locked {
        db.ejecutar("UPDATE contacts SET claves_sobre = ? WHERE peer_id = ?", arrayOf(claves, peerId))
    }

    /** Las de todos los contactos vivos, para la prueba al abrir un sobre. */
    fun clavesSobreDeTodos(): List<Pair<String, ByteArray>> = locked {
        val out = mutableListOf<Pair<String, ByteArray>>()
        db.consultar("SELECT peer_id, claves_sobre FROM contacts WHERE claves_sobre IS NOT NULL AND caducado = 0", emptyArray()).use { c ->
            while (c.siguiente()) {
                val claves = c.bytes(1) ?: continue
                out.add(c.texto(0)!! to claves)
            }
        }
        out
    }

    /** La clave KEM de prekey del peer, de su invitacion: con ella se sella el primer sobre hibrido. */
    fun setPeerKem(peerId: String, kem: ByteArray?) = locked {
        db.ejecutar("UPDATE contacts SET peer_kem = ? WHERE peer_id = ?", arrayOf(kem, peerId))
    }

    fun peerKem(peerId: String): ByteArray? = locked {
        db.consultar("SELECT peer_kem FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.bytes(0) else null
        }
    }

    /** Su invitacion (v5) dijo que abre el primer sobre hibrido (sobre v4). */
    fun setSobreV4(peerId: String, si: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET sobre_v4 = ? WHERE peer_id = ?", arrayOf(if (si) 1 else 0, peerId))
    }

    fun sobreV4(peerId: String): Boolean = locked {
        db.consultar("SELECT sobre_v4 FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            c.primera() && !c.esNulo(0) && c.entero(0) != 0
        }
    }

    fun peerBundle(peerId: String): String? = locked {
        db.consultar("SELECT peer_bundle FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.texto(0) else null
        }
    }

    /** Un sobre suyo mas que no ha descifrado. Devuelve el total seguido. */
    fun bumpFalloSesion(peerId: String): Int = locked {
        db.ejecutar(
            "UPDATE contacts SET fallos_sesion = fallos_sesion + 1 WHERE peer_id = ?",
            arrayOf(peerId),
        )
        db.consultar("SELECT fallos_sesion FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera()) c.entero(0) else 0
        }
    }

    /**
     * Hay un mensaje mio a ese contacto entregado al menos [minIntentos] veces
     * sin ACK y el contacto me ha escrito DESPUES de enviarlo: recibe lo que
     * le llega pero no lee lo mio. Es la senal simetrica de
     * [bumpFalloSesion] (auditoria 2026-09, C-1c).
     *
     * Lo que salio «por radio» no cuenta (fallo 103): por la malla el ACK
     * tarda minutos y los intentos se acumulan sin que eso diga nada de la
     * sesion; el cartel saltaba con la sesion sana.
     */
    /**
     * Lo que tiene que pasar entre la última entrega y su señal para que S1
     * cuente (ver [meEscribeSinLeerme]). Variable solo para las pruebas que no
     * miden el margen y no pueden esperar un minuto de reloj.
     */
    var s1MargenS: Double = 60.0

    @Suppress("UNUSED_PARAMETER")
    fun meEscribeSinLeerme(peerId: String, minIntentos: Int): Boolean = locked {
        // H5 (2.22.2): ENTREGAS, no intentos (un «Onion Service not found» no
        // dice nada de la sesion), y lo suyo tiene que haber llegado DESPUES
        // de la primera entrega de lo mio, no de que lo escribiera.
        //
        // 2.24.0 (docs/diseno-recuperacion-invisible.md §10.4, S1 redefinida):
        // ya no «tres entregas por reloj», porque a un contacto mudo no se le
        // repite nada (regla 2) y lo entregado solo vuelve a salir con una
        // señal de vida suya. S1 = dos señales de vida suyas sin que lea lo
        // mio: el mensaje se entrego al menos DOS veces (la segunda solo pudo
        // salir por una señal suya posterior a la primera entrega) y hay otra
        // señal suya POSTERIOR a la ultima entrega, y sigue sin ACK. Dos
        // entregas y no «dos señales» a secas: en una rafaga de textos, dos ACK
        // de los primeros son dos señales posteriores a la entrega del tercero
        // y encendian S1 con la sesion sana. `minIntentos` se conserva por la
        // firma; ya no se usa. El paquete de claves (C-4) no cuenta.
        //
        // Y dos condiciones más (29-10, vistas por Tor real): dos pendientes que
        // vuelven tras un silencio salen juntos, y el ACK del segundo llegaba
        // antes que el del primero; su señal encendía S1 para el primero y se
        // rehacía una sesión sana. (a) Un ACK suyo de cualquier cosa mía
        // llegado DESPUÉS de esa entrega prueba que me lee con esta sesión:
        // S1 no. (b) La señal tiene que llegar al menos [s1MargenS] después
        // de la entrega, para dar tiempo al ACK de ese mismo mensaje (por Tor
        // real tardó 4,7 s). Con relleno cada 20-90 s, solo retrasa S1 un relleno.
        db.consultar(
            "SELECT 1 FROM messages m JOIN contacts c ON c.peer_id = m.peer_id " +
                "WHERE m.peer_id = ? AND m.direction = 'outgoing' " +
                "AND m.state IN ('pending', 'sent_unconfirmed') AND m.msg_type <> 'claves' " +
                "AND m.primera_entrega IS NOT NULL AND m.entregas >= 2 " +
                "AND c.ultima_senal IS NOT NULL " +
                "AND c.ultima_senal > COALESCE(m.ultima_entrega, m.primera_entrega) + CAST(? AS REAL) " +
                "AND NOT EXISTS (SELECT 1 FROM messages a WHERE a.peer_id = m.peer_id AND a.direction = 'outgoing' " +
                "AND a.state = 'acked' AND a.acked_at IS NOT NULL " +
                "AND a.acked_at >= COALESCE(m.ultima_entrega, m.primera_entrega)) " +
                "AND NOT EXISTS (SELECT 1 FROM por_radio r WHERE r.msg_id = m.id) LIMIT 1",
            arrayOf(peerId, s1MargenS.toString()),
        ).use { c -> c.primera() }
    }

    /** Ha llegado algo suyo que SI descifra: la cuenta vuelve a cero. */
    fun resetFalloSesion(peerId: String) = locked {
        db.ejecutar(
            "UPDATE contacts SET fallos_sesion = 0 WHERE peer_id = ? AND fallos_sesion > 0",
            arrayOf(peerId),
        )
    }

    /** Un saliente hacia un contacto que todavia no ha confirmado (fallo 79). */
    data class SalienteEnCola(
        val id: String,
        val msgType: String,
        val body: String,
        val replyTo: String?,
        val state: String,
        val fragmentIndex: Int?,
        val groupParent: String?,
        /** El paquete al que pertenece si esta 'en_paquete'; null si no. */
        val paqueteId: String? = null,
    )

    /**
     * Lo mio hacia [peerId] que sigue sin ACK, en el orden en que se escribio:
     * en cola, entregado sin confirmar o rendido. Es lo que hay que volver a
     * cifrar cuando la sesion con ese contacto se rehace (fallo 79); lo
     * confirmado, lo programado, lo diferido sin sesion y lo ya perdido no.
     */
    fun salientesEnCola(peerId: String): List<SalienteEnCola> = locked {
        val result = mutableListOf<SalienteEnCola>()
        db.consultar(
            "SELECT id, msg_type, body, reply_to, state, fragment_index, group_parent, paquete_id FROM messages " +
                "WHERE peer_id = ? AND direction = 'outgoing' " +
                // Lo que va en un paquete tambien se recifra: con la sesion
                // nueva el paquete ya no vale, y el que lo creo lo vera caducado.
                "AND state IN ('pending', 'sent_unconfirmed', 'failed', 'en_paquete') ORDER BY created_at, id",
            arrayOf(peerId),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    SalienteEnCola(
                        id = c.texto(0)!!,
                        msgType = c.texto(1)!!,
                        body = if (c.esNulo(2)) "" else c.texto(2)!!,
                        replyTo = if (c.esNulo(3)) null else c.texto(3),
                        state = c.texto(4)!!,
                        fragmentIndex = if (c.esNulo(5)) null else c.entero(5),
                        groupParent = if (c.esNulo(6)) null else c.texto(6),
                        paqueteId = if (c.esNulo(7)) null else c.texto(7),
                    ),
                )
            }
        }
        result
    }

    /**
     * El mismo mensaje con otro sobre (fallo 79): cifrado con la sesion nueva,
     * la cuenta de intentos a cero y listo para salir ya. El id no cambia, asi
     * que el ACK del otro extremo lo confirma como si fuera el de siempre.
     */
    fun reemplazarSobre(msgId: String, blob: ByteArray) = locked {
        // `curado_en` (2.24.0, §10.3): una cura reinicia el horizonte y el
        // tope absoluto de 7 dias de ese mensaje.
        val ahora = ahoraMs() / 1000.0
        db.ejecutar(
            "UPDATE messages SET ciphertext_blob = ?, attempt_count = 0, entregas = 0, primera_entrega = NULL, state = 'pending', " +
                "next_retry_at = ?, curado_en = ? WHERE id = ?",
            arrayOf<Any?>(blob, ahora, ahora, msgId),
        )
    }

    fun setPeerInviteId(peerId: String, inviteId: String) = locked {
        db.ejecutar("UPDATE contacts SET peer_invite_id = ? WHERE peer_id = ?", arrayOf(inviteId, peerId))
    }

    fun peerInviteId(peerId: String): String? = locked {
        db.consultar("SELECT peer_invite_id FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.texto(0) else null
        }
    }

    /** Invitacion nuestra que uso el contacto para llegar hasta nosotros. */
    fun setMyInviteId(peerId: String, inviteId: String?) = locked {
        db.ejecutar("UPDATE contacts SET my_invite_id = ? WHERE peer_id = ?", arrayOf(inviteId, peerId))
    }

    fun myInviteId(peerId: String): String? = locked {
        db.consultar("SELECT my_invite_id FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.texto(0) else null
        }
    }

    // ---------------- Mensajes ----------------

    fun enqueueMessage(
        msgId: String,
        peerId: String,
        direction: String,
        ciphertextBlob: ByteArray,
        bucketSize: String,
        body: String? = null,
        msgType: String = "text",
        fragmentIndex: Int? = null,
        totalFragments: Int? = null,
        ephemeralTtl: Int? = null,
        /** Id del mensaje al que responde, o null. */
        replyTo: String? = null,
        /** Autor de un mensaje entrante de grupo; null fuera de grupos. */
        remitente: String? = null,
        /** Fila logica de la que cuelga una copia saliente de grupo. */
        groupParent: String? = null,
        /** Pie de un adjunto (cable v2, 1.12.1); null sin pie. */
        pie: String? = null,
        /**
         * Estado inicial explicito, o null para el normal (pending/acked).
         * Lo usa la copia de grupo sin sesion todavia ('sin_sesion'): no
         * puede entrar en la cola de reintentos porque no hay nada cifrado
         * que reintentar; se cifra cuando la sesion exista.
         */
        initialState: String? = null,
        /** 1.16.0: 1 = foto de un solo uso. */
        unaVez: Int = 0,
        /** 1.19.0: las menciones («peer:inicio:longitud;…») y si me mencionan. */
        menciones: String? = null,
        meMenciona: Int = 0,
        /** 1.20.0: bytes del nombre y del pie que hay que saltarse en un fichero v3. */
        cabeceraBytes: Int = 0,
        colaBytes: Int = 0,
        /** 2.9.0: el bloque de una historia (clip propio, recibido o copia por contacto). */
        reelId: String? = null,
        reelIndice: Int = 0,
        reelPublicado: Long = 0,
        reelCaduca: Long = 0,
        /** 2.15 (§3.4): el anterior del mismo autor que declaro un MENSAJE2 y si faltaba al llegar. */
        anteriorAutor: String? = null,
        hueco: Boolean = false,
        /** Aviso de pánico (docs/diseno-panico-y-voz.md §3.7). */
        panico: Boolean = false,
    ) = locked {
        val now = ahoraMs() / 1000.0
        val state = initialState ?: if (direction == "outgoing") "pending" else "acked"
        // Solo lo entrante llega "sin leer". Lo propio se cuenta leido siempre;
        // el conteo de la lista filtra ademas por tipo, asi que un fragmento
        // entrante con read=0 no suma (no es un mensaje para el usuario).
        val read = if (direction == "incoming") 0 else 1
        db.ejecutar(
            """INSERT OR IGNORE INTO messages
               (id, peer_id, direction, ciphertext_blob, body, msg_type, bucket_size, fragment_index,
                total_fragments, state, attempt_count, next_retry_at, created_at, ephemeral_ttl,
                reply_to, read, remitente, group_parent, pie, una_vez, menciones, me_menciona,
                cabecera_bytes, cola_bytes, reel_id, reel_indice, reel_publicado, reel_caduca, anterior_autor, hueco, panico)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            arrayOf(
                msgId, peerId, direction, ciphertextBlob, body, msgType, bucketSize,
                fragmentIndex, totalFragments, state, now, now, ephemeralTtl, replyTo, read,
                remitente, groupParent, pie, unaVez, menciones, meMenciona,
                cabeceraBytes, colaBytes, reelId, reelIndice, reelPublicado, reelCaduca, anteriorAutor, if (hueco) 1 else 0,
                if (panico) 1 else 0,
            ),
        )
    }

    /**
     * Cuántos mensajes entrantes sin leer tiene cada contacto. Solo cuenta
     * mensajes de usuario (texto y adjuntos ya reensamblados), no los
     * fragmentos internos. Es estado **local**: nunca sale del dispositivo,
     * al contrario que una confirmación de lectura.
     */
    fun unreadCounts(): Map<String, Int> = locked {
        val out = mutableMapOf<String, Int>()
        db.consultar(
            "SELECT peer_id, COUNT(*) FROM messages " +
                // 'sala': que alguien empiece una llamada en el grupo cuenta como un mensaje suyo.
                "WHERE direction='incoming' AND read=0 AND msg_type IN ('text','attachment','group_text','encuesta','pago','sala') " +
                "GROUP BY peer_id",
            emptyArray(),
        ).use { c ->
            while (c.siguiente()) out[c.texto(0)!!] = c.entero(1)
        }
        out
    }

    /** Sin leer que me mencionan (1.19.0), por grupo: la chapa «@» de la lista. */
    fun unreadMencionCounts(): Map<String, Int> = locked {
        val out = mutableMapOf<String, Int>()
        db.consultar(
            "SELECT peer_id, COUNT(*) FROM messages WHERE direction='incoming' AND read=0 AND me_menciona=1 " +
                "AND msg_type='group_text' GROUP BY peer_id",
            emptyArray(),
        ).use { c ->
            while (c.siguiente()) out[c.texto(0)!!] = c.entero(1)
        }
        out
    }

    /**
     * Marca leídos los mensajes entrantes de un contacto. Devuelve true si
     * había algo sin leer (cambió la base); false si ya estaba todo leído. Lo
     * usa quien llama para no refrescar la UI en balde y evitar un bucle al
     * llamarlo en cada recepción con el chat abierto.
     */
    fun markConversationRead(peerId: String): Boolean = locked {
        val hay = db.consultar(
            "SELECT 1 FROM messages WHERE peer_id=? AND direction='incoming' AND read=0 LIMIT 1",
            arrayOf(peerId),
        ).use { it.primera() }
        if (hay) {
            db.ejecutar(
                "UPDATE messages SET read=1 WHERE peer_id=? AND direction='incoming' AND read=0",
                arrayOf(peerId),
            )
        }
        hay
    }

    data class DueMessage(
        val id: String,
        val peerId: String,
        val attemptCount: Int,
        /** Epoch en segundos. Con esto la cola sabe cuando dejar de insistir. */
        val createdAt: Double,
        /** 2.15: el tipo, para que la cola trate distinto una copia de grupo (§4). */
        val msgType: String = "text",
        /** 2.24.0 (§2.8, §10.3): desde cuando se cuenta el horizonte, si una señal de vida o una cura lo movieron. */
        val revividoEn: Double? = null,
        val curadoEn: Double? = null,
    )

    /**
     * El sobre de UN mensaje, justo antes de enviarlo (1.18.0). Antes
     * dueForRetry traia todos los sobres pendientes de golpe: con un archivo
     * de cientos de fragmentos de 1 MB eso era tener el archivo entero en
     * memoria en cada tick.
     */
    fun blobOf(msgId: String): ByteArray? = locked {
        db.consultar("SELECT ciphertext_blob FROM messages WHERE id = ?", arrayOf(msgId)).use { c ->
            if (c.primera()) c.bytes(0) else null
        }
    }

    /** Mensajes 'pending' cuyo next_retry_at ya paso: listos para reenviar. */
    fun dueForRetry(peerId: String? = null): List<DueMessage> = locked {
        val now = ahoraMs() / 1000.0
        val query = buildString {
            // CAST(? AS REAL) no es adorno: rawQuery solo admite argumentos de
            // texto, y en SQLite cualquier numero es menor que cualquier texto,
            // asi que "next_retry_at <= ?" contra un parametro de texto seria
            // SIEMPRE cierto y el backoff no frenaria nada.
            append(
                "SELECT id, peer_id, attempt_count, created_at, msg_type, revivido_en, curado_en FROM messages " +
                    "WHERE direction='outgoing' AND state='pending' " +
                    "AND next_retry_at <= CAST(? AS REAL) " +
                    // 'reaccion' TIENE que estar: es el unico sitio donde
                    // olvidarlo rompe la funcion en silencio — la reaccion se
                    // guardaria y se pintaria, pero no saldria jamas del
                    // telefono (diseno-reacciones.md §4).
                    // 'buzon': lo que se dicen un teléfono y su Buzón por Tor (docs/diseno-buzon.md §6).
                    // 'voz': la nota de voz Codec2 por la malla, que sale como
                    // un solo sobre (docs/diseno-codec2-voip.md §2). Olvidarla
                    // aquí la dejaría guardada y nunca emitida, como la reacción.
                    // 'claves': el paquete de prekeys por el ratchet (2.24.0, C-4).
                    // 'pago', 'pago_control': Monero en el chat (docs/diseno-monedero-monero.md §6.1).
                    // 'llamada_control': la señalización de una llamada
                    // (docs/diseno-videollamadas.md §15.2), pero solo mientras
                    // la llamada puede seguir viva: una oferta que sale diez
                    // minutos tarde haría sonar un teléfono por nada.
                    "AND msg_type IN ('text', 'fragment', 'group_copy', 'group_ctrl', 'reaccion', 'perfil', 'edicion', 'borrado', 'buzon', 'voz', 'claves', 'pago', 'pago_control', 'llamada_control', 'llamada_aviso', '$TIPO_DESPEDIDA') " +
                    "AND (msg_type <> 'llamada_control' OR created_at >= CAST(? AS REAL))",
            )
            if (peerId != null) append(" AND peer_id = ?")
            // 2.15 (docs/diseno-grupos-200.md §4): lo que no es copia de grupo
            // va delante. Un texto a una persona no espera detras de 199 copias.
            append(" ORDER BY CASE WHEN msg_type='group_copy' THEN 1 ELSE 0 END, created_at")
        }
        val limiteLlamada = (now - VIDA_SENALIZACION_LLAMADA_S).toString()
        val args = if (peerId != null) arrayOf(now.toString(), limiteLlamada, peerId) else arrayOf(now.toString(), limiteLlamada)
        val result = mutableListOf<DueMessage>()
        db.consultar(query, args).use { c ->
            while (c.siguiente()) {
                result.add(
                    DueMessage(
                        c.texto(0)!!, c.texto(1)!!, c.entero(2), c.real(3), c.texto(4) ?: "text",
                        if (c.esNulo(5)) null else c.real(5), if (c.esNulo(6)) null else c.real(6),
                    ),
                )
            }
        }
        result
    }

    /**
     * Si un mensaje quedo en 'sent_unconfirmed' (salio a nivel de transporte)
     * pero no llego el ack de aplicacion antes de next_retry_at, vuelve a
     * 'pending' para el siguiente intento. Sin esto, un ack perdido en el
     * camino de vuelta congelaria el mensaje para siempre.
     *
     * 2.24.0 (docs/diseno-recuperacion-invisible.md §4.8 regla 2, §10.4): **a
     * un contacto mudo no se le repite nada**. Un sobre entregado solo vuelve
     * a salir cuando ese contacto ha dado una señal de vida autenticada
     * POSTERIOR a la ultima entrega, y una sola vez por señal (al salir, la
     * entrega vuelve a ser posterior a la señal). Un telefono con el PIN
     * puesto acepta el flujo y no contesta: antes cada plazo vencido le mandaba
     * otra copia (nueve del mismo texto en la prueba 7 del diseño) y cada copia
     * le llenaba el buzon retenido. El ACK perdido en un enlace vivo se cubre
     * igual: el siguiente relleno o ACK suyo llega en segundos.
     */
    fun requeueExpiredUnconfirmed(peerId: String? = null) = locked {
        val now = ahoraMs() / 1000.0
        val query = buildString {
            append(
                "UPDATE messages SET state='pending' WHERE state='sent_unconfirmed' AND next_retry_at <= ? " +
                    "AND EXISTS (SELECT 1 FROM contacts c WHERE c.peer_id = messages.peer_id " +
                    "AND c.ultima_senal IS NOT NULL AND c.ultima_senal > COALESCE(messages.ultima_entrega, 0))",
            )
            if (peerId != null) append(" AND peer_id = ?")
        }
        val args: Array<Any?> = if (peerId != null) arrayOf(now, peerId) else arrayOf(now)
        db.ejecutar(query, args)
    }

    /** El envio salio al transporte: se anota el intento y se programa el proximo. */
    fun markAttempt(msgId: String, backoffSeconds: Double) = locked {
        val ahora = ahoraMs() / 1000.0
        val next = ahora + backoffSeconds
        // H5 (2.22.2): una ENTREGA es un hecho del transporte (los bytes
        // llegaron a su onion), distinto de un intento: es lo unico que dice
        // algo de si el otro puede leerme.
        db.ejecutar(
            "UPDATE messages SET attempt_count = attempt_count + 1, next_retry_at = ?, " +
                "state='sent_unconfirmed', entregas = entregas + 1, " +
                "primera_entrega = COALESCE(primera_entrega, ?), ultima_entrega = ? WHERE id = ?",
            arrayOf<Any>(next, ahora, ahora, msgId),
        )
    }

    /** El transporte no pudo entregarlo: sigue 'pending', con el proximo intento programado. */
    fun rescheduleAsPending(msgId: String, backoffSeconds: Double) = locked {
        val next = ahoraMs() / 1000.0 + backoffSeconds
        db.ejecutar(
            // `AND state <> 'en_paquete'`: si mientras este intento salia se
            // metio la fila en un paquete, no hay que devolverla a la cola.
            "UPDATE messages SET attempt_count = attempt_count + 1, next_retry_at = ?, " +
                "state='pending' WHERE id = ? AND state <> 'en_paquete'",
            arrayOf<Any>(next, msgId),
        )
    }

    /**
     * Ajustes que **no** pueden ir en `SharedPreferences`.
     *
     * `Preferences` guarda en claro lo que hay que leer antes de desbloquear
     * nada, y su documentacion promete que ahi no hay nada del usuario. Las
     * lineas de puente si lo son: revelan que esta persona necesita esquivar
     * censura y por donde entra a Tor. Eso va cifrado, como los contactos.
     */
    fun getSetting(key: String): String? = locked {
        db.consultar("SELECT value FROM settings WHERE key = ?", arrayOf(key)).use { c ->
            if (c.siguiente()) c.texto(0) else null
        }
    }

    fun setSetting(key: String, value: String) = locked {
        db.ejecutar(
            "INSERT INTO settings (key, value) VALUES (?, ?) " +
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            arrayOf<Any>(key, value),
        )
    }

    data class StoredMessage(
        val id: String,
        val peerId: String,
        val outgoing: Boolean,
        val body: String,
        val msgType: String,
        val state: String,
        val attemptCount: Int,
        val createdAt: Double,
        /** Id del mensaje al que responde, o null. */
        val replyTo: String? = null,
        /** Autor de un mensaje entrante de grupo; null fuera de grupos. */
        val remitente: String? = null,
        /** Pie de un adjunto (1.12.1); null si no lleva. */
        val pie: String? = null,
        /** Lote A (1.14.0), todo local: fijado en el chat, marcado como
         * pendiente, recordatorio (epoch s) y hora programada de envio. */
        val fijado: Boolean = false,
        val pendiente: Boolean = false,
        val recordatorio: Double? = null,
        val programado: Double? = null,
        /** Lote B: el texto fue editado; el mensaje quedo como lapida a peticion del autor. */
        val editado: Boolean = false,
        val borradoRemoto: Boolean = false,
        /** 1.19.0: la lapida la pidio otro (el admin o un moderador) sobre un mensaje MIO. */
        val borradoPorOtro: Boolean = false,
        /** 1.16.0: 0 normal, 1 foto de un solo uso, 2 ya vista y borrada. */
        val unaVez: Int = 0,
        /** 1.19.0: menciones de un texto de grupo (ver TextPayload.mencionesDeTexto) y si me apuntan. */
        val menciones: String? = null,
        val meMenciona: Boolean = false,
        /** 1.20.0: bytes a saltarse por delante y por detras en un fichero v3. */
        val cabeceraBytes: Int = 0,
        val colaBytes: Int = 0,
        /** Aviso de pánico (docs/diseno-panico-y-voz.md §3.7): llevaba el bit FLAG_PANICO. */
        val panico: Boolean = false,
        /** 2.9.0: la historia a la que pertenece esta fila ('reel' o 'reel_copia'); null si no es una. */
        val reelId: String? = null,
        val reelIndice: Int = 0,
        val reelPublicado: Long = 0,
        val reelCaduca: Long = 0,
        val reelVisto: Boolean = false,
        /** 2.15 (§3.4): el anterior del mismo autor que declaro un MENSAJE2, o null. */
        val anteriorAutor: String? = null,
        /** 2.15: al llegar faltaba su anterior; se limpia cuando ese anterior aparece. */
        val hueco: Boolean = false,
        /** 2.15 (§6): en una fila logica propia de grupo, copias ya confirmadas (y borradas). */
        val entregadas: Int = 0,
    )

    /** Lo que se pinta en la conversacion: texto y adjuntos ya reensamblados.
     * Para un grupo, [peerId] es el group_id y salen sus filas logicas
     * ('group_text'); las copias por miembro no se pintan nunca. */
    /** Una reaccion guardada: a que mensaje apunta, quien y con que emoji. */
    data class ReaccionGuardada(
        val objetivo: String,
        val emoji: String,
        /** true si la puse yo. */
        val mia: Boolean,
        /**
         * peer_id de quien reacciono en un grupo; null en 1:1 y en las mias.
         *
         * Sin esto un grupo colapsaria: agrupar por «mia o no» mete a todos
         * los demas miembros en el mismo cubo y la reaccion de uno **borraria**
         * la de otro. En un grupo tienen que sumarse.
         */
        val autor: String?,
        val fecha: Double,
    )

    /**
     * Las reacciones de una conversacion, en orden. No salen por
     * [messagesFor] porque su `msg_type` no esta en su filtro: una reaccion no
     * es una burbuja, se dobla sobre el mensaje al que apunta.
     */
    fun reaccionesDe(peerId: String): List<ReaccionGuardada> = locked {
        val result = mutableListOf<ReaccionGuardada>()
        db.consultar(
            "SELECT reply_to, body, direction, created_at, remitente FROM messages " +
                "WHERE peer_id = ? AND msg_type IN ('reaccion', 'group_reaccion') " +
                "AND reply_to IS NOT NULL ORDER BY created_at, id",
            arrayOf(peerId),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    ReaccionGuardada(
                        objetivo = c.texto(0)!!,
                        emoji = c.texto(1).orEmpty(),
                        mia = c.texto(2) == "outgoing",
                        fecha = c.real(3),
                        autor = c.texto(4),
                    ),
                )
            }
        }
        result
    }

    fun messagesFor(peerId: String): List<StoredMessage> = locked {
        val result = mutableListOf<StoredMessage>()
        db.consultar(
            "SELECT id, peer_id, direction, body, msg_type, state, attempt_count, created_at, reply_to, " +
                "remitente, pie, fijado, pendiente, recordatorio, programado, editado, borrado_remoto, una_vez, " +
                "menciones, me_menciona, cabecera_bytes, cola_bytes, reel_id, reel_indice, reel_publicado, reel_caduca, reel_visto, " +
                "anterior_autor, hueco, entregadas, panico FROM messages " +
                // 'voz': la nota Codec2 propia por la malla (2.20.1; la 2.20.0 no la
                // listaba y el emisor no veía su propia nota, fallo 109).
                // 'pago': la burbuja de un pago de Monero (§6.1); su cuerpo es la carga en hex.
                // 'llamada': una llamada en el historial (docs/diseno-videollamadas.md §15.5).
                // 'sala': la tarjeta de una llamada de grupo (docs/diseno-llamadas-grupo-y-directos.md §14.3).
                "WHERE peer_id = ? AND msg_type IN ('text', 'attachment', 'voz', 'group_text', 'encuesta', 'pago', 'llamada', 'sala', '$TIPO_DESPEDIDA') ORDER BY created_at, id",
            arrayOf(peerId),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    StoredMessage(
                        id = c.texto(0)!!,
                        peerId = c.texto(1)!!,
                        outgoing = c.texto(2) == "outgoing",
                        body = if (c.esNulo(3)) "" else c.texto(3)!!,
                        msgType = c.texto(4)!!,
                        state = c.texto(5)!!,
                        attemptCount = c.entero(6),
                        createdAt = c.real(7),
                        replyTo = if (c.esNulo(8)) null else c.texto(8),
                        remitente = if (c.esNulo(9)) null else c.texto(9),
                        pie = if (c.esNulo(10)) null else c.texto(10),
                        fijado = c.entero(11) != 0,
                        pendiente = c.entero(12) != 0,
                        recordatorio = if (c.esNulo(13)) null else c.real(13),
                        programado = if (c.esNulo(14)) null else c.real(14),
                        editado = c.entero(15) != 0,
                        borradoRemoto = c.entero(16) != 0,
                        borradoPorOtro = c.entero(16) == 2,
                        unaVez = c.entero(17),
                        menciones = if (c.esNulo(18)) null else c.texto(18),
                        meMenciona = c.entero(19) != 0,
                        cabeceraBytes = c.entero(20),
                        colaBytes = c.entero(21),
                        reelId = if (c.esNulo(22)) null else c.texto(22),
                        reelIndice = c.entero(23),
                        reelPublicado = c.largo(24),
                        reelCaduca = c.largo(25),
                        reelVisto = c.entero(26) != 0,
                        anteriorAutor = if (c.esNulo(27)) null else c.texto(27),
                        hueco = c.entero(28) != 0,
                        entregadas = c.entero(29),
                        panico = c.entero(30) != 0,
                    ),
                )
            }
        }
        result
    }

    /** 2.15 (§3.4): ha llegado [grupoMsgId]; quien lo declaraba como su anterior ya no tiene hueco. */
    fun cerrarHueco(grupoMsgId: String) = locked {
        db.ejecutar("UPDATE messages SET hueco = 0 WHERE anterior_autor = ? AND hueco = 1", arrayOf(grupoMsgId))
    }

    /** 2.15: cuantos mensajes de un grupo siguen con hueco (para la pantalla). */
    fun huecosDe(groupId: String): Int = locked {
        db.consultar("SELECT COUNT(*) FROM messages WHERE peer_id = ? AND hueco = 1", arrayOf(groupId)).use { c ->
            if (c.primera()) c.entero(0) else 0
        }
    }

    /** Para deduplicacion por idempotencia al recibir un mensaje repetido. */
    fun messageExists(msgId: String): Boolean = locked {
        db.consultar("SELECT 1 FROM messages WHERE id = ?", arrayOf(msgId)).use { it.primera() }
    }

    /** Una fila concreta, del tipo que sea. Para el reenvio manual de una
     * copia de grupo hace falta el padre por su id, sin saber de que
     * conversacion cuelga. */
    fun storedMessage(id: String): StoredMessage? = locked {
        db.consultar(
            "SELECT id, peer_id, direction, body, msg_type, state, attempt_count, created_at, reply_to, " +
                "remitente, pie, fijado, pendiente, recordatorio, programado, editado, borrado_remoto, una_vez, " +
                "menciones, me_menciona, cabecera_bytes, cola_bytes, reel_id, reel_indice, reel_publicado, reel_caduca, reel_visto, " +
                "anterior_autor, hueco, entregadas " +
                "FROM messages WHERE id = ?",
            arrayOf(id),
        ).use { c ->
            if (!c.primera()) return@locked null
            StoredMessage(
                id = c.texto(0)!!,
                peerId = c.texto(1)!!,
                outgoing = c.texto(2) == "outgoing",
                body = if (c.esNulo(3)) "" else c.texto(3)!!,
                msgType = c.texto(4)!!,
                state = c.texto(5)!!,
                attemptCount = c.entero(6),
                createdAt = c.real(7),
                replyTo = if (c.esNulo(8)) null else c.texto(8),
                remitente = if (c.esNulo(9)) null else c.texto(9),
                pie = if (c.esNulo(10)) null else c.texto(10),
                fijado = c.entero(11) != 0,
                pendiente = c.entero(12) != 0,
                recordatorio = if (c.esNulo(13)) null else c.real(13),
                programado = if (c.esNulo(14)) null else c.real(14),
                editado = c.entero(15) != 0,
                borradoRemoto = c.entero(16) != 0,
                borradoPorOtro = c.entero(16) == 2,
                unaVez = c.entero(17),
                menciones = if (c.esNulo(18)) null else c.texto(18),
                meMenciona = c.entero(19) != 0,
                cabeceraBytes = c.entero(20),
                colaBytes = c.entero(21),
                reelId = if (c.esNulo(22)) null else c.texto(22),
                reelIndice = c.entero(23),
                reelPublicado = c.largo(24),
                reelCaduca = c.largo(25),
                reelVisto = c.entero(26) != 0,
                anteriorAutor = if (c.esNulo(27)) null else c.texto(27),
                hueco = c.entero(28) != 0,
                entregadas = c.entero(29),
            )
        }
    }

    /** El id de la copia de un mensaje de grupo dirigida a un miembro, si existe. */
    fun groupCopyFor(parentId: String, peerId: String): String? = locked {
        db.consultar(
            "SELECT id FROM messages WHERE group_parent = ? AND peer_id = ? AND msg_type='group_copy'",
            arrayOf(parentId, peerId),
        ).use { c -> if (c.primera()) c.texto(0) else null }
    }

    /** Quita del grupo a un invitado que nunca acepto: no esta en ninguna
     * lista firmada, asi que no hay nada que publicar. */
    fun deleteGroupMember(groupId: String, peerId: String) = locked {
        db.ejecutar(
            "DELETE FROM group_members WHERE group_id = ? AND peer_id = ?",
            arrayOf(groupId, peerId),
        )
    }

    data class ReceivedEnvelope(val peerId: String, val msgId: String, val fragmentIndex: Int?)

    /** Anota que este sobre ya se proceso, para poder re-confirmarlo sin descifrarlo. */
    fun rememberReceivedEnvelope(
        digest: String,
        peerId: String,
        msgId: String,
        fragmentIndex: Int?,
    ) = locked {
        db.ejecutar(
            """INSERT OR REPLACE INTO received_envelopes
               (digest, peer_id, msg_id, fragment_index, created_at) VALUES (?, ?, ?, ?, ?)""",
            arrayOf(digest, peerId, msgId, fragmentIndex, ahoraMs() / 1000.0),
        )
    }

    fun receivedEnvelope(digest: String): ReceivedEnvelope? = locked {
        db.consultar(
            "SELECT peer_id, msg_id, fragment_index FROM received_envelopes WHERE digest = ?",
            arrayOf(digest),
        ).use { c ->
            if (!c.primera()) null
            else ReceivedEnvelope(
                peerId = c.texto(0)!!,
                msgId = c.texto(1)!!,
                fragmentIndex = if (c.esNulo(2)) null else c.entero(2),
            )
        }
    }

    /**
     * Tira las huellas mas viejas que [maxAgeSeconds].
     *
     * Tienen fecha de caducidad porque el emisor tambien se rinde: pasado el
     * horizonte de reintentos, nadie va a retransmitir ese sobre, y guardar la
     * huella para siempre solo engorda la base.
     */
    fun pruneReceivedEnvelopes(maxAgeSeconds: Double) = locked {
        val limit = ahoraMs() / 1000.0 - maxAgeSeconds
        db.ejecutar(
            "DELETE FROM received_envelopes WHERE created_at < CAST(? AS REAL)",
            arrayOf(limit.toString()),
        )
    }

    fun messageState(msgId: String): String? = locked {
        db.consultar("SELECT state FROM messages WHERE id = ?", arrayOf(msgId)).use { c ->
            if (c.primera()) c.texto(0) else null
        }
    }

    /** El sobre tal cual salio a la red, para reintentar sin volver a cifrar. */
    fun envelopeOf(msgId: String): ByteArray? = locked {
        db.consultar("SELECT ciphertext_blob FROM messages WHERE id = ?", arrayOf(msgId)).use { c ->
            if (c.primera()) c.bytes(0) else null
        }
    }

    // ---------------- Paquetes (docs/diseno-sin-internet.md §11) ----------------

    /** Solo en memoria: el peer del ultimo sobre que abrio el motor. Lo lee la importacion de un paquete de primer contacto. */
    @kotlin.concurrent.Volatile
    var ultimoRemitenteAbierto: String? = null

    data class PaqueteGuardado(
        val id: String,
        val peerId: String,
        val epoca: Int,
        val nSobres: Int,
        val bytes: Long,
        /** 'activo', 'caducado' (recifrado y enviado por Tor), 'entregado' (todo con ACK) o 'anulado' (a mano). */
        val estado: String,
        val createdAt: Double,
    )

    data class SobreParaPaquete(val id: String, val blob: ByteArray)

    /**
     * Lo que iria a un paquete para [peerId]: todo lo saliente sin confirmar
     * que tenga sobre (los mismos tipos que reintenta la cola), en el orden
     * en que se escribio. Lo ya metido en otro paquete activo no se repite.
     */
    fun sobresParaPaquete(peerId: String): List<SobreParaPaquete> = locked {
        val result = mutableListOf<SobreParaPaquete>()
        db.consultar(
            "SELECT id, ciphertext_blob FROM messages WHERE peer_id = ? AND direction = 'outgoing' " +
                "AND state IN ('pending', 'sent_unconfirmed', 'failed') " +
                "AND msg_type IN ('text', 'fragment', 'group_copy', 'group_ctrl', 'reaccion', 'perfil', 'edicion', 'borrado') " +
                "AND length(ciphertext_blob) > 0 ORDER BY created_at, id",
            arrayOf(peerId),
        ).use { c ->
            while (c.siguiente()) {
                val blob = c.bytes(1) ?: continue
                result.add(SobreParaPaquete(c.texto(0)!!, blob))
            }
        }
        result
    }

    /** Crea la fila del paquete y congela sus sobres: estado 'en_paquete', que ni la cola ni «Ahora» tocan. */
    fun crearPaquete(id: String, peerId: String, epoca: Int, bytes: Long, msgIds: List<String>) = locked {
        db.ejecutar(
            "INSERT INTO paquetes (id, peer_id, epoca, n_sobres, bytes, estado, created_at) VALUES (?, ?, ?, ?, ?, 'activo', ?)",
            arrayOf<Any>(id, peerId, epoca, msgIds.size, bytes, ahoraMs() / 1000.0),
        )
        for (m in msgIds) {
            db.ejecutar("UPDATE messages SET state = 'en_paquete', paquete_id = ? WHERE id = ?", arrayOf(id, m))
        }
        // La fila del adjunto (la que pinta la interfaz) no lleva sobre: sigue
        // a sus fragmentos para que el usuario vea «en paquete».
        for (padre in padresDe(msgIds)) {
            db.ejecutar(
                "UPDATE messages SET state = 'en_paquete', paquete_id = ? WHERE id = ? AND state IN ('pending', 'sent_unconfirmed', 'failed')",
                arrayOf(id, padre),
            )
        }
    }

    private fun padresDe(msgIds: List<String>): Set<String> =
        msgIds.mapNotNull { m -> m.lastIndexOf('-').takeIf { it > 0 }?.let { m.substring(0, it) } }.toSet()

    /** Los padres de adjunto de un paquete vuelven a 'pending' cuando el paquete deja de valer. */
    fun descongelarPadresDePaquete(paqueteId: String) = locked {
        db.ejecutar(
            "UPDATE messages SET state = 'pending' WHERE paquete_id = ? AND state = 'en_paquete' AND msg_type NOT IN " +
                "('text', 'fragment', 'group_copy', 'group_ctrl', 'reaccion', 'perfil', 'edicion', 'borrado')",
            arrayOf(paqueteId),
        )
    }

    fun guardarAckPendiente(peerId: String, sobre: ByteArray) = locked {
        db.ejecutar(
            "INSERT INTO acks_pendientes (peer_id, sobre, created_at) VALUES (?, ?, ?)",
            arrayOf<Any>(peerId, sobre, ahoraMs() / 1000.0),
        )
    }

    fun acksPendientes(peerId: String): Int = locked {
        db.consultar("SELECT COUNT(*) FROM acks_pendientes WHERE peer_id = ?", arrayOf(peerId)).use { c -> if (c.siguiente()) c.entero(0) else 0 }
    }

    /** Los ACK pendientes hacia un contacto, en orden y con su fila: quien los reenvía borra cada uno cuando sale (O190). */
    fun acksPendientesConFila(peerId: String): List<Pair<Long, ByteArray>> = locked {
        val result = mutableListOf<Pair<Long, ByteArray>>()
        db.consultar("SELECT id, sobre FROM acks_pendientes WHERE peer_id = ? ORDER BY id", arrayOf(peerId)).use { c ->
            while (c.siguiente()) c.bytes(1)?.let { result.add(c.largo(0) to it) }
        }
        result
    }

    /** Un ACK pendiente que ya salió. Si la fila ya no está (se la llevó un paquete), no pasa nada. */
    fun borrarAckPendiente(fila: Long) = locked {
        db.ejecutar("DELETE FROM acks_pendientes WHERE id = ?", arrayOf<Any>(fila))
    }

    /**
     * Los contactos con algún ACK pendiente, y de cuándo es el **más nuevo** de cada uno (segundos). El más nuevo y
     * no el más antiguo: con el más antiguo, un ACK de hace más de un día atascado hacia un contacto dejaría sin
     * reintento a ciegas también al que acaba de fallar, que es justo el caso de O190.
     */
    fun contactosConAcksPendientes(): Map<String, Double> = locked {
        val out = LinkedHashMap<String, Double>()
        db.consultar("SELECT peer_id, MAX(created_at) FROM acks_pendientes GROUP BY peer_id ORDER BY MIN(id)", emptyArray()).use { c ->
            while (c.siguiente()) out[c.texto(0)!!] = c.real(1)
        }
        out
    }

    /** Saca (y borra) los ACK pendientes hacia un contacto, en orden. */
    fun sacarAcksPendientes(peerId: String): List<ByteArray> = locked {
        val result = mutableListOf<ByteArray>()
        db.consultar("SELECT sobre FROM acks_pendientes WHERE peer_id = ? ORDER BY id", arrayOf(peerId)).use { c ->
            while (c.siguiente()) c.bytes(0)?.let { result.add(it) }
        }
        db.ejecutar("DELETE FROM acks_pendientes WHERE peer_id = ?", arrayOf(peerId))
        result
    }

    fun paquete(id: String): PaqueteGuardado? = locked {
        db.consultar("SELECT id, peer_id, epoca, n_sobres, bytes, estado, created_at FROM paquetes WHERE id = ?", arrayOf(id)).use { c ->
            if (c.siguiente()) leerPaquete(c) else null
        }
    }

    fun paquetesDe(peerId: String): List<PaqueteGuardado> = locked {
        val result = mutableListOf<PaqueteGuardado>()
        db.consultar(
            "SELECT id, peer_id, epoca, n_sobres, bytes, estado, created_at FROM paquetes WHERE peer_id = ? ORDER BY created_at DESC",
            arrayOf(peerId),
        ).use { c -> while (c.siguiente()) result.add(leerPaquete(c)) }
        result
    }

    fun paquetesActivos(): List<PaqueteGuardado> = locked {
        val result = mutableListOf<PaqueteGuardado>()
        db.consultar(
            "SELECT id, peer_id, epoca, n_sobres, bytes, estado, created_at FROM paquetes WHERE estado = 'activo' ORDER BY created_at",
            emptyArray<String>(),
        ).use { c -> while (c.siguiente()) result.add(leerPaquete(c)) }
        result
    }

    /** Los sobres de un paquete que siguen congelados (sin ACK). */
    fun filasEnPaquete(paqueteId: String): List<String> = locked {
        val result = mutableListOf<String>()
        db.consultar("SELECT id FROM messages WHERE paquete_id = ? AND state = 'en_paquete' ORDER BY created_at, id", arrayOf(paqueteId))
            .use { c -> while (c.siguiente()) result.add(c.texto(0)!!) }
        result
    }

    fun setEstadoPaquete(id: String, estado: String) = locked {
        db.ejecutar("UPDATE paquetes SET estado = ? WHERE id = ?", arrayOf(estado, id))
    }

    /** Descongela lo de un paquete: vuelve a 'pending' con reintento inmediato, sin tocar el sobre (lo recifra el motor si hace falta). */
    fun descongelarPaquete(paqueteId: String) = locked {
        db.ejecutar(
            "UPDATE messages SET state = 'pending', attempt_count = 0, next_retry_at = ? WHERE paquete_id = ? AND state = 'en_paquete'",
            arrayOf<Any>(ahoraMs() / 1000.0, paqueteId),
        )
    }

    // ---------------- La clave del par renovada (docs/diseno-sin-internet.md §6.5) ----------------

    class SemillaPar(val id: Int, val semilla: ByteArray, val propia: Boolean, val estado: String, val createdAt: Double)

    /** Las semillas vivas con [peerId], la mas nueva primero. */
    fun semillasPar(peerId: String): List<SemillaPar> = locked {
        val result = mutableListOf<SemillaPar>()
        db.consultar(
            "SELECT id, semilla, propia, estado, created_at FROM claves_par WHERE peer_id = ? ORDER BY created_at DESC, rowid DESC",
            arrayOf(peerId),
        ).use { c -> while (c.siguiente()) result.add(SemillaPar(c.entero(0), c.bytes(1)!!, c.entero(2) != 0, c.texto(3)!!, c.real(4))) }
        result
    }

    fun guardarSemillaPar(peerId: String, id: Int, semilla: ByteArray, propia: Boolean, estado: String) = locked {
        db.ejecutar(
            "INSERT OR IGNORE INTO claves_par (peer_id, id, semilla, propia, estado, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            arrayOf<Any>(peerId, id, semilla, if (propia) 1 else 0, estado, ahoraMs() / 1000.0),
        )
    }

    fun setEstadoSemillaPar(peerId: String, id: Int, estado: String) = locked {
        db.ejecutar("UPDATE claves_par SET estado = ? WHERE peer_id = ? AND id = ?", arrayOf<Any>(estado, peerId, id))
    }

    /** Borra una semilla: sobrescribe antes el blob, que SQLCipher no garantiza nada de lo borrado en las paginas libres. */
    fun borrarSemillaPar(peerId: String, id: Int) = locked {
        db.ejecutar("UPDATE claves_par SET semilla = ? WHERE peer_id = ? AND id = ?", arrayOf<Any>(ByteArray(32), peerId, id))
        db.ejecutar("DELETE FROM claves_par WHERE peer_id = ? AND id = ?", arrayOf<Any>(peerId, id))
    }

    /** (uso, eco) que el otro dijo en su ultima cola; (0, 0) si nunca la ha mandado. */
    fun parEstado(peerId: String): Pair<Int, Int> = locked {
        db.consultar("SELECT uso_suyo, eco_suyo FROM par_estado WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.siguiente()) c.entero(0) to c.entero(1) else 0 to 0
        }
    }

    fun setParEstado(peerId: String, uso: Int, eco: Int) = locked {
        db.ejecutar(
            "INSERT INTO par_estado (peer_id, uso_suyo, eco_suyo) VALUES (?, ?, ?) " +
                "ON CONFLICT(peer_id) DO UPDATE SET uso_suyo = excluded.uso_suyo, eco_suyo = excluded.eco_suyo",
            arrayOf<Any>(peerId, uso, eco),
        )
    }

    // ---------------- El Buzón (docs/diseno-buzon.md) ----------------

    /** El alias de [peerId] ante mi Buzón; lo crea al azar la primera vez. */
    fun aliasBuzon(peerId: String, nuevo: () -> ByteArray): ByteArray = locked {
        db.consultar("SELECT alias FROM buzon_contactos WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.siguiente()) return@locked c.bytes(0)!!
        }
        val a = nuevo()
        db.ejecutar("INSERT INTO buzon_contactos (peer_id, alias, permitido) VALUES (?, ?, 1)", arrayOf<Any>(peerId, a))
        a
    }

    /** Si [peerId] puede dejarme mensajes en mi Buzón; null = no se ha decidido (se aplica el criterio por defecto). */
    fun buzonPermitido(peerId: String): Boolean? = locked {
        db.consultar("SELECT permitido FROM buzon_contactos WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.siguiente()) c.entero(0) != 0 else null
        }
    }

    fun setBuzonPermitido(peerId: String, permitido: Boolean, nuevoAlias: () -> ByteArray) = locked {
        aliasBuzon(peerId, nuevoAlias)
        db.ejecutar("UPDATE buzon_contactos SET permitido = ? WHERE peer_id = ?", arrayOf<Any>(if (permitido) 1 else 0, peerId))
    }

    /** El contacto de un alias de mi Buzón, o null. */
    fun peerDeAliasBuzon(alias: ByteArray): String? = locked {
        db.consultar("SELECT peer_id FROM buzon_contactos WHERE alias = ?", arrayOf<Any>(alias)).use { c ->
            if (c.siguiente()) c.texto(0) else null
        }
    }

    fun olvidarBuzonContactos() = locked { db.ejecutar("DELETE FROM buzon_contactos", emptyArray<String>()) }

    /** La dirección del Buzón con internet de [peerId], o null. */
    fun buzonDeContacto(peerId: String): String? = locked {
        db.consultar("SELECT direccion FROM buzon_de_contacto WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.siguiente()) c.texto(0) else null
        }
    }

    fun setBuzonDeContacto(peerId: String, direccion: String?) = locked {
        if (direccion == null) {
            db.ejecutar("DELETE FROM buzon_de_contacto WHERE peer_id = ?", arrayOf(peerId))
        } else {
            db.ejecutar(
                "INSERT INTO buzon_de_contacto (peer_id, direccion) VALUES (?, ?) " +
                    "ON CONFLICT(peer_id) DO UPDATE SET direccion = excluded.direccion",
                arrayOf<Any>(peerId, direccion),
            )
        }
    }

    /** Cuántos sobres guarda el Buzón y cuánto ocupan: para su tope. */
    fun tamanoBuzon(sentido: String): Pair<Int, Long> = locked {
        db.consultar("SELECT COUNT(*), COALESCE(SUM(length(sobre)), 0) FROM buzon_sobres WHERE sentido = ?", arrayOf(sentido)).use { c ->
            if (c.siguiente()) c.entero(0) to c.largo(1) else 0 to 0L
        }
    }

    /** Borra el sobre más viejo de un sentido (el tope del Buzón). */
    fun borrarSobreBuzonMasViejo(sentido: String) = locked {
        db.ejecutar(
            "DELETE FROM buzon_sobres WHERE rowid = (SELECT rowid FROM buzon_sobres WHERE sentido = ? ORDER BY created_at, rowid LIMIT 1)",
            arrayOf(sentido),
        )
    }

    /**
     * El alias que más bytes ocupa entre los sobres de [sentido], o null si no
     * hay ninguno. Es el primer paso de la purga del Buzón (2.21.0,
     * docs/diseno-purga-buzon-y-reintentos-malla.md §1.3): el reparto es por
     * contacto, y el alias no dice quién es.
     */
    fun aliasBuzonQueMasOcupa(sentido: String): ByteArray? = locked {
        db.consultar(
            "SELECT alias FROM buzon_sobres WHERE sentido = ? GROUP BY alias ORDER BY SUM(length(sobre)) DESC LIMIT 1",
            arrayOf(sentido),
        ).use { c -> if (c.siguiente()) c.bytes(0) else null }
    }

    /**
     * Borra, de los sobres de [alias] en [sentido], el de mayor
     * `edad × tamaño` (edad en días desde que se guardó, mínimo 1): lo grande y
     * viejo cae antes que un texto de ayer. Devuelve los bytes liberados (0 si
     * no había nada).
     */
    fun borrarSobreBuzonMasPesado(sentido: String, alias: ByteArray, ahoraS: Double): Long = locked {
        val fila = db.consultar(
            "SELECT rowid, length(sobre) FROM buzon_sobres WHERE sentido = ? AND alias = ? " +
                "ORDER BY max(1.0, (? - created_at) / 86400.0) * length(sobre) DESC, created_at LIMIT 1",
            arrayOf<Any>(sentido, alias, ahoraS),
        ).use { c -> if (c.siguiente()) c.largo(0) to c.largo(1) else null }
        if (fila == null) return@locked 0L
        db.ejecutar("DELETE FROM buzon_sobres WHERE rowid = ?", arrayOf<Any>(fila.first))
        fila.second
    }

    fun marcarEnBuzon(msgId: String) = locked {
        db.ejecutar("INSERT OR IGNORE INTO en_buzon (msg_id, created_at) VALUES (?, ?)", arrayOf<Any>(msgId, ahoraMs() / 1000.0))
    }

    fun estaEnBuzon(msgId: String): Boolean = locked {
        db.consultar("SELECT 1 FROM en_buzon WHERE msg_id = ?", arrayOf(msgId)).use { it.siguiente() }
    }

    fun marcarPorRadio(msgId: String) = locked {
        db.ejecutar("INSERT OR IGNORE INTO por_radio (msg_id, created_at) VALUES (?, ?)", arrayOf<Any>(msgId, ahoraMs() / 1000.0))
    }

    fun estaPorRadio(msgId: String): Boolean = locked {
        db.consultar("SELECT 1 FROM por_radio WHERE msg_id = ?", arrayOf(msgId)).use { it.siguiente() }
    }

    /** En el Buzón: sustituye a quién reconoce. */
    fun setBuzonObjetivos(objetivos: List<Triple<ByteArray, Boolean, ByteArray>>) = locked {
        db.ejecutar("DELETE FROM buzon_objetivos", emptyArray<String>())
        for ((alias, inicia, claves) in objetivos) {
            db.ejecutar(
                "INSERT OR REPLACE INTO buzon_objetivos (alias, inicia, claves) VALUES (?, ?, ?)",
                arrayOf<Any>(alias, if (inicia) 1 else 0, claves),
            )
        }
    }

    fun buzonObjetivos(): List<Triple<ByteArray, Boolean, ByteArray>> = locked {
        val r = mutableListOf<Triple<ByteArray, Boolean, ByteArray>>()
        db.consultar("SELECT alias, inicia, claves FROM buzon_objetivos", emptyArray<String>()).use { c ->
            while (c.siguiente()) r.add(Triple(c.bytes(0)!!, c.entero(1) != 0, c.bytes(2)!!))
        }
        r
    }

    fun guardarSobreBuzon(huella: ByteArray, alias: ByteArray, sentido: String, sobre: ByteArray, creadoEnS: Double? = null) = locked {
        db.ejecutar(
            "INSERT OR IGNORE INTO buzon_sobres (huella, alias, sentido, sobre, created_at) VALUES (?, ?, ?, ?, ?)",
            arrayOf<Any>(huella, alias, sentido, sobre, creadoEnS ?: (ahoraMs() / 1000.0)),
        )
    }

    /** (huella, alias, sobre) de un sentido, en orden de llegada. */
    fun sobresBuzon(sentido: String, alias: ByteArray? = null): List<Triple<ByteArray, ByteArray, ByteArray>> = locked {
        val r = mutableListOf<Triple<ByteArray, ByteArray, ByteArray>>()
        val (sql, args) = if (alias == null) {
            "SELECT huella, alias, sobre FROM buzon_sobres WHERE sentido = ? ORDER BY created_at, rowid" to arrayOf<Any>(sentido)
        } else {
            "SELECT huella, alias, sobre FROM buzon_sobres WHERE sentido = ? AND alias = ? ORDER BY created_at, rowid" to arrayOf<Any>(sentido, alias)
        }
        db.consultar(sql, args).use { c -> while (c.siguiente()) r.add(Triple(c.bytes(0)!!, c.bytes(1)!!, c.bytes(2)!!)) }
        r
    }

    fun borrarSobreBuzon(huella: ByteArray, sentido: String) = locked {
        db.ejecutar("DELETE FROM buzon_sobres WHERE huella = ? AND sentido = ?", arrayOf<Any>(huella, sentido))
    }

    fun borrarSobresBuzon(sentido: String) = locked {
        db.ejecutar("DELETE FROM buzon_sobres WHERE sentido = ?", arrayOf<Any>(sentido))
    }

    /** Los ACK que esperan al contacto, sin sacarlos (el Buzón se los lleva en copia). */
    fun acksPendientesCopia(peerId: String): List<ByteArray> = locked {
        val result = mutableListOf<ByteArray>()
        db.consultar("SELECT sobre FROM acks_pendientes WHERE peer_id = ? ORDER BY id", arrayOf(peerId)).use { c ->
            while (c.siguiente()) c.bytes(0)?.let { result.add(it) }
        }
        result
    }

    private fun leerPaquete(c: Filas): PaqueteGuardado = PaqueteGuardado(
        id = c.texto(0)!!,
        peerId = c.texto(1)!!,
        epoca = c.entero(2),
        nSobres = c.entero(3),
        bytes = c.largo(4),
        estado = c.texto(5)!!,
        createdAt = c.real(6),
    )

    fun markAcked(msgId: String) = locked {
        val now = ahoraMs() / 1000.0
        db.ejecutar("UPDATE messages SET state='acked', acked_at = ? WHERE id = ?", arrayOf<Any>(now, msgId))
    }

    /**
     * H4 (2.22.2): la fila [msgId] es MIA y va hacia [peerId]. Un contacto no
     * puede dar por entregado lo que no le mande a el (el id logico de un
     * grupo lo conocen todos los miembros).
     */
    fun esSalienteHacia(msgId: String, peerId: String): Boolean = locked {
        db.consultar(
            "SELECT 1 FROM messages WHERE id = ? AND peer_id = ? AND direction = 'outgoing'",
            arrayOf(msgId, peerId),
        ).use { c -> c.primera() }
    }

    // ---------------- 2.22.2: apretones, candidatas, fallos y toques ----------------

    /** El estado de un apreton visto ('adoptado', 'rechazado' o 'tentativa'), o null si nunca se vio. */
    fun apretonVisto(hash: String): String? = locked {
        db.consultar("SELECT estado FROM apretones_vistos WHERE hash = ?", arrayOf(hash)).use { c ->
            if (c.primera()) c.texto(0) else null
        }
    }

    fun anotarApreton(hash: String, peerId: String, estado: String, spk: String?) = locked {
        db.ejecutar(
            "INSERT INTO apretones_vistos (hash, peer_id, estado, spk, creado) VALUES (?, ?, ?, ?, ?) " +
                "ON CONFLICT(hash) DO UPDATE SET estado = excluded.estado",
            arrayOf<Any?>(hash, peerId, estado, spk, ahoraMs() / 1000.0),
        )
    }

    /** Lo que se ato a generaciones de prekeys que ya no existen se va con ellas. */
    fun podarApretones(spksVivas: Set<String>) = locked {
        if (spksVivas.isEmpty()) return@locked
        val marcas = spksVivas.joinToString(",") { "?" }
        db.ejecutar("DELETE FROM apretones_vistos WHERE spk IS NOT NULL AND spk NOT IN ($marcas)", spksVivas.toTypedArray())
    }

    class Candidata(
        val hash: String,
        val peerId: String,
        val ratchetJson: String,
        val handshake: ByteArray,
        val epoca0: Int,
        val epoca0Vigente: Int,
        val creada: Double,
        /**
         * 2.24.0 (docs/diseno-recuperacion-invisible.md §4.5): no es una
         * candidata sino la **sesion anterior en lectura** de quien rehizo:
         * abre y descifra lo que el otro siga mandando por ella (y lo
         * confirma por ella), nunca se adopta ni cifra contenido, y se borra
         * cuando la nueva se demuestra o a los 7 dias.
         */
        val anterior: Boolean = false,
    )

    fun candidatas(peerId: String): List<Candidata> = locked {
        val out = mutableListOf<Candidata>()
        db.consultar(
            "SELECT hash, peer_id, ratchet, handshake, epoca0, epoca0_vigente, creada, anterior FROM sesiones_candidatas " +
                "WHERE peer_id = ? ORDER BY creada",
            arrayOf(peerId),
        ).use { c ->
            while (c.siguiente()) {
                out.add(Candidata(c.texto(0)!!, c.texto(1)!!, c.texto(2)!!, c.bytes(3)!!, c.entero(4), c.entero(5), c.real(6), c.entero(7) != 0))
            }
        }
        out
    }

    fun peersConCandidatas(): Set<String> = locked {
        val out = HashSet<String>()
        db.consultar("SELECT DISTINCT peer_id FROM sesiones_candidatas", emptyArray<String>()).use { c ->
            while (c.siguiente()) c.texto(0)?.let { out.add(it) }
        }
        out
    }

    fun guardarCandidata(c: Candidata) = locked {
        db.ejecutar(
            "INSERT OR REPLACE INTO sesiones_candidatas (hash, peer_id, ratchet, handshake, epoca0, epoca0_vigente, creada, anterior) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf<Any>(c.hash, c.peerId, c.ratchetJson, c.handshake, c.epoca0, c.epoca0Vigente, c.creada, if (c.anterior) 1 else 0),
        )
    }

    fun actualizarRatchetCandidata(hash: String, ratchetJson: String) = locked {
        db.ejecutar("UPDATE sesiones_candidatas SET ratchet = ? WHERE hash = ?", arrayOf(ratchetJson, hash))
    }

    fun borrarCandidata(hash: String) = locked {
        db.ejecutar("DELETE FROM sesiones_candidatas WHERE hash = ?", arrayOf(hash))
    }

    /** Un sobre que no descifro: true si es la PRIMERA vez que se ve (solo entonces cuenta). */
    fun primerFalloDeSobre(digest: String, peerId: String): Boolean = locked {
        val ya = db.consultar("SELECT 1 FROM sobres_fallidos WHERE digest = ?", arrayOf(digest)).use { c -> c.primera() }
        if (!ya) db.ejecutar("INSERT INTO sobres_fallidos (digest, peer_id, visto) VALUES (?, ?, ?)", arrayOf<Any>(digest, peerId, ahoraMs() / 1000.0))
        !ya
    }

    /** Un nonce de toque visto: true si es nuevo (y queda anotado). */
    fun toqueNuevo(nonce: String, peerId: String): Boolean = locked {
        val ya = db.consultar("SELECT 1 FROM toques_vistos WHERE nonce = ?", arrayOf(nonce)).use { c -> c.primera() }
        if (!ya) db.ejecutar("INSERT INTO toques_vistos (nonce, peer_id, visto) VALUES (?, ?, ?)", arrayOf<Any>(nonce, peerId, ahoraMs() / 1000.0))
        !ya
    }

    /** Poda de lo de arriba: fallos de mas de 30 dias, nonces de mas de 72 h (±24 h de reloj, 2.24.0 §2.7). */
    fun podarFallosYToques() = locked {
        val ahora = ahoraMs() / 1000.0
        db.ejecutar("DELETE FROM sobres_fallidos WHERE visto < CAST(? AS REAL)", arrayOf((ahora - 30 * 86400.0).toString()))
        db.ejecutar("DELETE FROM toques_vistos WHERE visto < CAST(? AS REAL)", arrayOf((ahora - 72 * 3600.0).toString()))
    }

    /** R8: los ACK guardados iban con la sesion vieja; al sustituirla, fuera. */
    fun borrarAcksPendientes(peerId: String) = locked {
        db.ejecutar("DELETE FROM acks_pendientes WHERE peer_id = ?", arrayOf(peerId))
    }

    /** Hay un mensaje de [peerId] con este id ya recibido (regla del msg_id, H1). */
    fun recibidoDe(msgId: String, peerId: String): Boolean = locked {
        db.consultar(
            "SELECT 1 FROM messages WHERE id = ? AND peer_id = ? AND direction = 'incoming' LIMIT 1",
            arrayOf(msgId, peerId),
        ).use { c -> c.primera() }
    }

    fun markState(msgId: String, state: String) = locked {
        db.ejecutar("UPDATE messages SET state = ? WHERE id = ?", arrayOf(state, msgId))
    }

    /**
     * Fija `created_at` y `next_retry_at` de un mensaje. **Solo** lo usa el
     * seeder de capturas (debug): backdatea los tiempos para que se vean
     * naturales y aparca `next_retry_at` en el futuro para que la cola de
     * reintentos no cambie el estado sembrado. En release no lo llama nadie
     * (el receptor que lo usa vive en src/debug) y R8 lo elimina.
     */
    fun debugSeedTimes(msgId: String, createdAt: Double, nextRetryAt: Double) = locked {
        db.ejecutar(
            "UPDATE messages SET created_at = ?, next_retry_at = ? WHERE id = ?",
            arrayOf<Any>(createdAt, nextRetryAt, msgId),
        )
    }

    /** Ids de todo lo saliente de un peer que aun no esta confirmado (incluidos fragmentos). */
    /**
     * @param incluirEnviados con false se dejan fuera los `sent_unconfirmed`:
     *   ya estan escritos en un flujo y esperan su ACK; el backoff los
     *   devuelve a pendiente si no llega (ver `ChatEngine.retryNow`).
     */
    fun pendingOutgoingIds(peerId: String, incluirEnviados: Boolean = true): List<String> = locked {
        val result = mutableListOf<String>()
        db.consultar(
            // 'sin_sesion' se excluye: no hay nada cifrado que reintentar
            // hasta que la sesion con ese peer exista. 'perdido' (fallo 79)
            // tampoco: es terminal, y revivirlo con «Ahora» o porque el peer
            // hable mandaria otra vez un sobre que el otro no puede abrir.
            "SELECT id FROM messages WHERE peer_id = ? AND direction='outgoing' " +
                // 'en_paquete' tampoco: alguien lo lleva a mano y Tor no debe
                // adelantarse (docs/diseno-sin-internet.md §11.3).
                "AND state NOT IN ('acked', 'sin_sesion', 'programado', 'perdido', 'en_paquete') " +
                (if (incluirEnviados) "" else "AND state <> 'sent_unconfirmed' ") +
                "AND msg_type IN ('text', 'fragment', 'group_copy', 'group_ctrl', 'edicion', 'borrado', 'claves', 'pago', 'pago_control', 'llamada_control', 'llamada_aviso', '$TIPO_DESPEDIDA') " +
                "AND (msg_type <> 'llamada_control' OR created_at >= CAST(? AS REAL))",
            arrayOf(peerId, (ahoraMs() / 1000.0 - VIDA_SENALIZACION_LLAMADA_S).toString()),
        ).use { c ->
            while (c.siguiente()) result.add(c.texto(0)!!)
        }
        result
    }

    /**
     * Adelanta a ahora lo 'pending' de un peer SIN tocar su attempt_count.
     *
     * Es la mitad suave de scheduleNow, para la senal del relleno entregado:
     * un dummy que llega prueba que el peer es alcanzable ahora, asi que lo
     * que esperaba su turno de backoff puede intentarse ya. No se reinicia la
     * escalera ni se tocan los 'failed': si el reintento vuelve a fallar (una
     * sesion rota, por ejemplo), el siguiente hueco sigue siendo el largo, y
     * no se entra en un bucle de retransmisiones cada minuto.
     */
    fun adelantarPendientes(peerId: String) = locked {
        val now = ahoraMs() / 1000.0
        // Solo lo 'pending' (2.24.0, §4.8 regla 2): un relleno entregado no es
        // señal de vida, y lo ya entregado que espera ACK no se repite por el.
        db.ejecutar(
            "UPDATE messages SET next_retry_at = ? WHERE peer_id = ? AND direction='outgoing' " +
                "AND state = 'pending'",
            arrayOf<Any>(now, peerId),
        )
    }

    // ---------------- 2.24.0: señales de vida, el horizonte y las claves vigentes ----------------

    /**
     * Algo SUYO y autenticado acaba de llegar (docs/diseno-recuperacion-invisible.md
     * §4.8 regla 1): un ACK, un relleno o un sobre descifrado con su sesion,
     * un sondeo, un toque con MAC valido. La ultima señal pasa a penultima.
     * Devuelve la que habia (null si es la primera): con ella se decide si
     * hubo ≥ 1 h de silencio (regla 3).
     */
    fun anotarSenalDeVida(peerId: String, ahora: Double): Double? = locked {
        val anterior = db.consultar("SELECT ultima_senal FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.real(0) else null
        }
        db.ejecutar(
            "UPDATE contacts SET penultima_senal = ultima_senal, ultima_senal = ? WHERE peer_id = ?",
            arrayOf<Any>(ahora, peerId),
        )
        anterior
    }

    fun ultimaSenalDeVida(peerId: String): Double? = locked {
        db.consultar("SELECT ultima_senal FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.real(0) else null
        }
    }

    /** Los contactos con alguna señal de vida desde [desde] (epoch s): a los demas el relleno los evita (§4.8 regla 4). */
    fun conSenalDeVidaDesde(desde: Double): Set<String> = locked {
        val out = HashSet<String>()
        db.consultar(
            "SELECT peer_id FROM contacts WHERE ultima_senal IS NOT NULL AND ultima_senal >= CAST(? AS REAL)",
            arrayOf(desde.toString()),
        ).use { c -> while (c.siguiente()) c.texto(0)?.let { out.add(it) } }
        out
    }

    data class SalienteParaRevivir(val id: String, val state: String, val msgType: String)

    /**
     * Lo mio hacia [peerId] que una señal de vida suya puede revivir (§2.8
     * con §10.3): en cola, entregado sin confirmar o rendido; que no se haya
     * revivido desde [horaMinima] (como mucho una vez por hora); y escrito
     * —o curado— hace menos de [topeDesde] (el tope absoluto de 7 dias, tras
     * el que `failed` es definitivo hasta «Ahora» o una cura).
     */
    fun salientesParaRevivir(peerId: String, horaMinima: Double, topeDesde: Double): List<SalienteParaRevivir> = locked {
        val out = mutableListOf<SalienteParaRevivir>()
        db.consultar(
            "SELECT id, state, msg_type FROM messages WHERE peer_id = ? AND direction = 'outgoing' " +
                "AND state IN ('pending', 'sent_unconfirmed', 'failed') " +
                "AND (revivido_en IS NULL OR revivido_en <= CAST(? AS REAL)) " +
                "AND COALESCE(curado_en, created_at) >= CAST(? AS REAL) " +
                "AND msg_type IN ('text', 'fragment', 'group_copy', 'group_ctrl', 'reaccion', 'edicion', 'borrado', 'voz', 'claves', 'pago', 'pago_control', '$TIPO_DESPEDIDA') " +
                "ORDER BY created_at, id",
            arrayOf(peerId, horaMinima.toString(), topeDesde.toString()),
        ).use { c ->
            while (c.siguiente()) out.add(SalienteParaRevivir(c.texto(0)!!, c.texto(1)!!, c.texto(2)!!))
        }
        out
    }

    /**
     * Revivido sin recifrar: el horizonte se cuenta desde ahora y lo rendido
     * vuelve a la cola. Lo entregado sin confirmar conserva su `next_retry_at`:
     * con señal de vida sale UNA vez **y tras su backoff** (§10.4), no en el
     * acto (si no, un relleno suyo reenviaba lo que su ACK, en camino, ya
     * confirmaba).
     */
    fun marcarRevivido(msgId: String, ahora: Double) = locked {
        db.ejecutar(
            "UPDATE messages SET revivido_en = ?, " +
                "next_retry_at = CASE WHEN state = 'failed' THEN ? ELSE next_retry_at END, " +
                "state = CASE WHEN state = 'failed' THEN 'pending' ELSE state END WHERE id = ?",
            arrayOf<Any>(ahora, ahora, msgId),
        )
    }

    /** El mismo mensaje con otro sobre porque una señal de vida lo revivio (regla 3): como [reemplazarSobre], con `revivido_en`. */
    fun reemplazarSobreRevivido(msgId: String, blob: ByteArray, ahora: Double) = locked {
        db.ejecutar(
            "UPDATE messages SET ciphertext_blob = ?, attempt_count = 0, entregas = 0, primera_entrega = NULL, state = 'pending', " +
                "next_retry_at = ?, revivido_en = ? WHERE id = ?",
            arrayOf<Any?>(blob, ahora, ahora, msgId),
        )
    }

    /** El paquete de prekeys vigente que el contacto mando por el ratchet (C-4, §3.2). */
    data class ClavesVigentes(val paquete: ByteArray, val caduca: Int, val recibidoEn: Double)

    fun setClavesVigentes(peerId: String, paquete: ByteArray, caduca: Int, ahora: Double) = locked {
        db.ejecutar(
            "UPDATE contacts SET claves_vigentes = ?, claves_caduca = ?, claves_vigentes_en = ? WHERE peer_id = ? AND caducado = 0",
            arrayOf<Any?>(paquete, caduca, ahora, peerId),
        )
    }

    fun clavesVigentes(peerId: String): ClavesVigentes? = locked {
        db.consultar("SELECT claves_vigentes, claves_caduca, claves_vigentes_en FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) ClavesVigentes(c.bytes(0)!!, c.entero(1), if (c.esNulo(2)) 0.0 else c.real(2)) else null
        }
    }

    /** El ultimo texto 1:1 de [peerId] traia FLAG_MONERO (§6.1). */
    fun soportaMonero(peerId: String): Boolean = locked {
        db.consultar("SELECT soporta_monero FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            c.primera() && c.entero(0) != 0
        }
    }

    /** Lo que dijo el ultimo texto 1:1 de [peerId] de su monedero (no es pegajosa). */
    fun setSoportaMonero(peerId: String, soporta: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET soporta_monero = ? WHERE peer_id = ?", arrayOf<Any?>(if (soporta) 1 else 0, peerId))
    }

    // ---------------- Capacidades (docs/diseno-llamadas-grupo-y-directos.md §13.2) ----------------

    /** El mapa de capacidades que mando [peerId], o null si nunca mando ninguno. */
    fun capacidadesDe(peerId: String): Long? = locked {
        db.consultar("SELECT capacidades FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.largo(0) else null
        }
    }

    /** Los mapas de todos los contactos que han mandado uno (para un abanico: una consulta, no N). */
    fun capacidadesDeTodos(): Map<String, Long> = locked {
        val out = HashMap<String, Long>()
        db.consultar("SELECT peer_id, capacidades FROM contacts WHERE capacidades IS NOT NULL").use { c ->
            while (c.siguiente()) out[c.texto(0)!!] = c.largo(1)
        }
        out
    }

    fun setCapacidades(peerId: String, mapa: Long) = locked {
        db.ejecutar("UPDATE contacts SET capacidades = ? WHERE peer_id = ?", arrayOf<Any?>(mapa, peerId))
    }

    /** El mapa propio que ya se le mando a [peerId], o null si hay que mandarlo. */
    fun capacidadesEnviadas(peerId: String): Long? = locked {
        db.consultar("SELECT capacidades_enviadas FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.largo(0) else null
        }
    }

    fun setCapacidadesEnviadas(peerId: String, mapa: Long?) = locked {
        db.ejecutar("UPDATE contacts SET capacidades_enviadas = ? WHERE peer_id = ?", arrayOf<Any?>(mapa, peerId))
    }

    /** Borra la señalización de llamadas que ya no puede servir (más vieja que su vida). */
    fun borrarSenalizacionCaducada() = locked {
        db.ejecutar(
            "DELETE FROM messages WHERE msg_type = 'llamada_control' AND created_at < CAST(? AS REAL)",
            arrayOf<Any?>((ahoraMs() / 1000.0 - VIDA_SENALIZACION_LLAMADA_S).toString()),
        )
    }

    /** [peerId] ha dicho (por aviso o por FLAG_LLAMADAS, §15.2) que acepta llamadas mias. */
    fun soportaLlamadas(peerId: String): Boolean = locked {
        db.consultar("SELECT soporta_llamadas FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            c.primera() && c.entero(0) != 0
        }
    }

    /** Lo que dijo el ultimo texto 1:1 de [peerId] de sus llamadas (no es pegajosa). */
    fun setSoportaLlamadas(peerId: String, soporta: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET soporta_llamadas = ? WHERE peer_id = ?", arrayOf<Any?>(if (soporta) 1 else 0, peerId))
    }

    /** Yo he activado las llamadas con [peerId]. */
    fun llamadasActivas(peerId: String): Boolean = locked {
        db.consultar("SELECT llamadas_activas FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            c.primera() && c.entero(0) != 0
        }
    }

    fun setLlamadasActivas(peerId: String, si: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET llamadas_activas = ? WHERE peer_id = ?", arrayOf<Any?>(if (si) 1 else 0, peerId))
    }

    /** Los contactos con los que tengo las llamadas activadas. */
    fun contactosConLlamadasActivas(): List<String> = locked {
        val out = ArrayList<String>()
        db.consultar("SELECT peer_id FROM contacts WHERE llamadas_activas = 1").use { c ->
            while (c.siguiente()) out.add(c.texto(0)!!)
        }
        out
    }

    /** La marca del ultimo aviso aplicado de [peerId]; 0 si nunca ha mandado uno. */
    fun llamadasAvisoMs(peerId: String): Long = locked {
        db.consultar("SELECT llamadas_aviso_ms FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera()) c.largo(0) else 0L
        }
    }

    /**
     * Aplica un aviso de [peerId] si es mas nuevo que el ultimo. Una invitacion
     * nueva vuelve a mostrarse aunque cerrara la anterior.
     *
     * @return true si se ha aplicado.
     */
    fun aplicarAvisoLlamadas(peerId: String, activa: Boolean, marcaMs: Long): Boolean = locked {
        if (marcaMs <= llamadasAvisoMs(peerId)) return@locked false
        val sn = if (activa) 1 else 0
        db.ejecutar(
            "UPDATE contacts SET " +
                "llamadas_invitacion_oculta = CASE WHEN ? = 1 AND soporta_llamadas = 0 THEN 0 ELSE llamadas_invitacion_oculta END, " +
                "soporta_llamadas = ?, llamadas_aviso_ms = ? WHERE peer_id = ?",
            arrayOf<Any?>(sn, sn, marcaMs, peerId),
        )
        llamadasAvisoMs(peerId) == marcaMs
    }

    fun invitacionLlamadasOculta(peerId: String): Boolean = locked {
        db.consultar("SELECT llamadas_invitacion_oculta FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            c.primera() && c.entero(0) != 0
        }
    }

    fun setInvitacionLlamadasOculta(peerId: String, si: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET llamadas_invitacion_oculta = ? WHERE peer_id = ?", arrayOf<Any?>(if (si) 1 else 0, peerId))
    }

    /**
     * Paso a la disponibilidad por chat, una sola vez: quien tenia «Recibir
     * llamadas» encendido conserva todos sus contactos activados; quien no,
     * empieza con todos desactivados.
     */
    fun migrarLlamadasPorChat(teniaEncendido: Boolean) = locked {
        if (getSetting(CLAVE_LLAMADAS_POR_CHAT) == null) {
            if (teniaEncendido) db.ejecutar("UPDATE contacts SET llamadas_activas = 1")
            setSetting(CLAVE_LLAMADAS_POR_CHAT, "1")
        }
    }

    /** Los ajustes cuya clave empieza por [prefijo] (p. ej. el estado de las curaciones, `curacion.<peer>`). */
    fun ajustesConPrefijo(prefijo: String): Map<String, String> = locked {
        val out = LinkedHashMap<String, String>()
        db.consultar("SELECT key, value FROM settings WHERE key LIKE ?", arrayOf("$prefijo%")).use { c ->
            while (c.siguiente()) out[c.texto(0)!!] = c.texto(1)!!
        }
        out
    }

    /**
     * Adelanta el proximo intento a ahora mismo y **reinicia la secuencia**.
     *
     * `attempt_count` vuelve a 0 a proposito: sin eso, un mensaje que agoto el
     * backoff volveria a esperar 30 minutos tras el primer intento, y el boton
     * "Ahora" solo habria servido para una vez. Reiniciar la cuenta le devuelve
     * la escalera completa —30 s, 1 min, 5 min...—, que es lo que el usuario
     * espera de "reintentar".
     */
    fun scheduleNow(msgId: String) = locked {
        val now = ahoraMs() / 1000.0
        db.ejecutar(
            "UPDATE messages SET next_retry_at = ?, attempt_count = 0 WHERE id = ?",
            arrayOf<Any>(now, msgId),
        )
    }

    // ---------------- Fragmentos de adjuntos ----------------

    /**
     * Fragmentos entrantes de un adjunto, ordenados. Se guardan como filas
     * 'fragment' con el payload YA EN CLARO: la clave de mensaje del ratchet
     * es de un solo uso, asi que el ciphertext original no se puede volver a
     * descifrar mas tarde. En reposo lo protege SQLCipher.
     */
    fun incomingFragments(peerId: String, msgIdHex: String): List<Pair<Int, ByteArray>> = locked {
        val result = mutableListOf<Pair<Int, ByteArray>>()
        db.consultar(
            "SELECT fragment_index, ciphertext_blob FROM messages " +
                "WHERE peer_id = ? AND direction='incoming' AND msg_type='fragment' AND id LIKE ? " +
                "ORDER BY fragment_index",
            arrayOf(peerId, msgIdHex + "-%"),
        ).use { c ->
            while (c.siguiente()) result.add(c.entero(0) to c.bytes(1)!!)
        }
        result
    }

    /** true si todos los fragmentos salientes de ese adjunto estan confirmados. */
    /**
     * Si YA estan confirmados todos los fragmentos del adjunto.
     *
     * Cuenta contra [total] y no contra las filas que existen: desde la
     * 1.20.0 los fragmentos se cifran en una ventana de 16, asi que
     * «no queda ninguna fila sin confirmar» seria cierto a los 16 MB de un
     * archivo de 10 GB. Con [total] a 0 (o desconocido) se vuelve al
     * comportamiento anterior, que es el bueno para los adjuntos pequeños
     * que se encolan enteros.
     */
    fun allFragmentsAcked(msgIdHex: String, total: Int = 0): Boolean = locked {
        val confirmados = db.consultar(
            "SELECT COUNT(*) FROM messages WHERE msg_type='fragment' AND direction='outgoing' " +
                "AND id LIKE ? AND state='acked'",
            arrayOf(msgIdHex + "-%"),
        ).use { c -> if (c.primera()) c.entero(0) else 0 }
        if (total > 0) return@locked confirmados >= total
        val pendientes = db.consultar(
            "SELECT 1 FROM messages WHERE msg_type='fragment' AND direction='outgoing' " +
                "AND id LIKE ? AND state <> 'acked' LIMIT 1",
            arrayOf(msgIdHex + "-%"),
        ).use { it.primera() }
        confirmados > 0 && !pendientes
    }

    /**
     * (fragmentos confirmados, total) de un adjunto SALIENTE, para pintar su
     * avance en la burbuja. Un adjunto de 8 MB por Tor tarda minutos y sus
     * fragmentos se confirman de uno en uno; el dato ya vive en la base (cada
     * fragmento es una fila con su `state`), aqui solo se cuenta. total = 0
     * cuando no hay fragmentos (mensaje de texto, o adjunto entrante ya
     * reensamblado).
     */
    fun fragmentProgress(msgIdHex: String, total: Int = 0): Pair<Int, Int> = locked {
        db.consultar(
            "SELECT COUNT(*), SUM(CASE WHEN state='acked' THEN 1 ELSE 0 END) " +
                "FROM messages WHERE msg_type='fragment' AND direction='outgoing' AND id LIKE ?",
            arrayOf("$msgIdHex-%"),
        ).use { c ->
            // El denominador es el total del adjunto, no las filas que hay:
            // con la ventana de la 1.20.0 solo existen las de los fragmentos
            // ya cifrados (16 como mucho).
            if (c.primera()) maxOf(total, c.entero(0)) to c.entero(1) else total to 0
        }
    }

    /** Tamaño de cada fragmento entrante ya recibido (indice -> bytes), sin traer los bytes. */
    fun incomingFragmentSizes(peerId: String, msgIdHex: String): Map<Int, Int> = locked {
        val result = mutableMapOf<Int, Int>()
        db.consultar(
            "SELECT fragment_index, LENGTH(ciphertext_blob) FROM messages " +
                "WHERE peer_id = ? AND direction='incoming' AND msg_type='fragment' AND id LIKE ?",
            arrayOf(peerId, msgIdHex + "-%"),
        ).use { c ->
            while (c.siguiente()) result[c.entero(0)] = c.entero(1)
        }
        result
    }

    /** Un fragmento entrante concreto. Se piden de uno en uno para no tener el archivo entero en memoria. */
    fun incomingFragment(peerId: String, msgIdHex: String, index: Int): ByteArray? = locked {
        db.consultar(
            "SELECT ciphertext_blob FROM messages WHERE peer_id = ? AND direction='incoming' AND msg_type='fragment' AND id = ?",
            arrayOf(peerId, "$msgIdHex-$index"),
        ).use { c -> if (c.primera()) c.bytes(0) else null }
    }

    /** Un adjunto entrante a medio llegar: cuantos fragmentos hay de cuantos. */

    /**
     * Fragmentos propios que ya salieron del telefono (escritos en el flujo
     * onion, con o sin ACK todavia). Lo que la barra del emisor debe pintar
     * (1.18.0): el ACK vuelve por el camino inverso de Tor, que puede ir
     * mas lento que la ida, y contar solo confirmados hacia creer que el
     * envio iba por la mitad cuando el otro ya lo tenia entero.
     */
    fun fragmentSent(msgIdHex: String): Int = locked {
        db.consultar(
            "SELECT COUNT(*) FROM messages WHERE msg_type='fragment' AND direction='outgoing' " +
                "AND state IN ('sent_unconfirmed', 'acked') AND id LIKE ?",
            arrayOf("$msgIdHex-%"),
        ).use { c -> if (c.primera()) c.entero(0) else 0 }
    }

    fun deleteFragments(peerId: String, msgIdHex: String) = locked {
        db.ejecutar(
            "DELETE FROM messages WHERE peer_id = ? AND msg_type='fragment' AND id LIKE ?",
            arrayOf(peerId, msgIdHex + "-%"),
        )
    }

    // ---------------- Borrado ----------------

    /**
     * Ids de los mensajes con adjunto de un peer. Existen para que quien
     * borre filas pueda borrar tambien los ficheros de `attachmentsDir`, que
     * llevan estos ids como nombre: la base no sabe de ficheros, y borrar la
     * fila sola dejaria el ciphertext huerfano en disco.
     */
    /**
     * @param conReels tambien los clips de historia de ese peer (2.9.0): al
     *   borrar el contacto se van con el; al vaciar la conversacion, no,
     *   porque no son parte de ella (caducan solos).
     */
    fun attachmentIds(peerId: String, conReels: Boolean = false): List<String> = locked {
        val out = mutableListOf<String>()
        db.consultar(
            if (conReels) {
                "SELECT id FROM messages WHERE peer_id = ? AND msg_type IN ('attachment', 'voz', 'reel')"
            } else {
                "SELECT id FROM messages WHERE peer_id = ? AND msg_type IN ('attachment', 'voz')"
            },
            arrayOf(peerId),
        ).use { c ->
            while (c.siguiente()) out.add(c.texto(0)!!)
        }
        out
    }

    /**
     * Borra un mensaje y, si era un adjunto, sus filas de fragmento (que
     * comparten el id con sufijo `-n`). El fichero del adjunto lo borra el
     * que llama; ver [attachmentIds]. Si era una fila logica de grupo, caen
     * con ella sus copias por miembro (`group_parent`), que sin padre no
     * tendrian ya quien las pinte ni quien agregue su estado.
     */
    fun deleteMessage(id: String) = locked {
        db.ejecutar("DELETE FROM messages WHERE id = ?", arrayOf(id))
        db.ejecutar(
            "DELETE FROM messages WHERE msg_type='fragment' AND id LIKE ?",
            arrayOf("$id-%"),
        )
        db.ejecutar("DELETE FROM messages WHERE group_parent = ?", arrayOf(id))
        db.ejecutar("DELETE FROM agenda WHERE msg_id = ?", arrayOf(id))
    }

    /** Borra todos los mensajes de un peer (o de un grupo, con sus copias).
     * Contacto y sesion, intactos.
     *
     * Con [conservarAgenda] (Mis notas, docs/diseno-calendario-notas.md
     * §10.1) se quedan los mensajes que son una entrada de la agenda: vaciar
     * las notas no puede llevarse por sorpresa las citas por venir. */
    fun clearConversation(peerId: String, conservarAgenda: Boolean = false) = locked {
        if (conservarAgenda) {
            db.ejecutar(
                "DELETE FROM messages WHERE peer_id = ? AND msg_type <> 'reel' " +
                    "AND id NOT IN (SELECT msg_id FROM agenda)",
                arrayOf(peerId),
            )
            return@locked
        }
        db.ejecutar(
            "DELETE FROM agenda WHERE msg_id IN (SELECT id FROM messages WHERE peer_id = ? AND msg_type <> 'reel')",
            arrayOf(peerId),
        )
        // Las copias de grupo cuelgan de filas logicas cuyo peer_id es el
        // grupo, pero viven con el peer_id del miembro: sin esta pasada
        // quedarian huerfanas reintentando para siempre.
        db.ejecutar(
            "DELETE FROM messages WHERE group_parent IN (SELECT id FROM messages WHERE peer_id = ? AND msg_type <> 'reel')",
            arrayOf(peerId),
        )
        // Las historias recibidas de ese contacto no son la conversacion
        // (2.9.0): siguen su caducidad y no se vacian con ella.
        db.ejecutar("DELETE FROM messages WHERE peer_id = ? AND msg_type <> 'reel'", arrayOf(peerId))
    }

    /**
     * Borra los mensajes 'acked' cuyo ephemeral_ttl ya expiro. Con
     * secure_delete=ON el borrado sobrescribe la pagina, no solo desenlaza
     * la fila. Devuelve cuantos se han borrado.
     *
     * @param onAttachment se llama con el id de cada mensaje purgado que era
     *   un adjunto, ANTES de borrar su fila: es la unica oportunidad de saber
     *   que fichero de `attachmentsDir` hay que borrar con el. Sin esto, el
     *   autoborrado a 24 h borraba la fila y dejaba el ciphertext del adjunto
     *   en disco para siempre.
     */
    fun purgeEphemeral(onAttachment: (String) -> Unit = {}): Int = locked {
        val now = ahoraMs() / 1000.0
        val doomed = mutableListOf<String>()
        db.consultar(
            // Mismo motivo que en dueForRetry: sin el CAST, la comparacion con
            // un parametro de texto es siempre cierta y esto borraria todos los
            // mensajes efimeros en cuanto se confirman, no a las 24 h.
            "SELECT id, msg_type FROM messages WHERE state='acked' AND ephemeral_ttl IS NOT NULL " +
                "AND (COALESCE(acked_at, created_at) + ephemeral_ttl) <= CAST(? AS REAL)",
            arrayOf(now.toString()),
        ).use { c ->
            while (c.siguiente()) {
                doomed.add(c.texto(0)!!)
                if (c.texto(1) == "attachment") onAttachment(c.texto(0)!!)
            }
        }
        for (id in doomed) {
            db.ejecutar("DELETE FROM messages WHERE id = ?", arrayOf(id))
            // Copias de grupo del mensaje purgado: mueren con su padre, o el
            // autoborrado dejaria los sobres cifrados vivos en la base.
            db.ejecutar("DELETE FROM messages WHERE group_parent = ?", arrayOf(id))
        }
        // Los huerfanos de grupo (mensajes validos a la espera de su lista)
        // tienen la misma caducidad que las huellas de sobres: pasada una
        // semana, la lista que los legitimaria ya no va a llegar.
        db.ejecutar(
            "DELETE FROM messages WHERE msg_type='group_orphan' AND created_at < CAST(? AS REAL)",
            arrayOf((now - 7.0 * 24 * 3600).toString()),
        )
        doomed.size
    }

    // ---------------- Historias del perfil (2.9.0, docs/diseno-reels.md) ----------------

    /**
     * Un clip guardado: propio (`peer_id` = mi id, con sus copias colgando
     * por `group_parent`) o recibido (`peer_id` = el autor). Nunca sale en
     * [messagesFor]: no es parte de ninguna conversacion.
     */
    data class ReelGuardado(
        val id: String,
        val peerId: String,
        val outgoing: Boolean,
        val nombre: String,
        val pie: String?,
        val reelId: String,
        val indice: Int,
        val publicadoEn: Long,
        val caducaEn: Long,
        val visto: Boolean,
        val createdAt: Double,
    )

    /** Los clips que siguen vivos a [ahoraMs], propios y ajenos, en orden de cadena. */
    fun reelsVivos(ahoraMs: Long): List<ReelGuardado> = locked {
        val out = mutableListOf<ReelGuardado>()
        db.consultar(
            "SELECT id, peer_id, direction, body, pie, reel_id, reel_indice, reel_publicado, reel_caduca, reel_visto, created_at " +
                "FROM messages WHERE msg_type='reel' AND reel_caduca > CAST(? AS INTEGER) " +
                "ORDER BY peer_id, reel_publicado, reel_indice",
            arrayOf(ahoraMs.toString()),
        ).use { c ->
            while (c.siguiente()) {
                out.add(
                    ReelGuardado(
                        id = c.texto(0)!!,
                        peerId = c.texto(1)!!,
                        outgoing = c.texto(2) == "outgoing",
                        nombre = if (c.esNulo(3)) "" else c.texto(3)!!,
                        pie = if (c.esNulo(4)) null else c.texto(4),
                        reelId = c.texto(5) ?: "",
                        indice = c.entero(6),
                        publicadoEn = c.largo(7),
                        caducaEn = c.largo(8),
                        visto = c.entero(9) != 0,
                        createdAt = c.real(10),
                    ),
                )
            }
        }
        out
    }

    /** Marca local: lo he visto. Nada viaja. */
    fun setReelVisto(id: String) = locked {
        db.ejecutar("UPDATE messages SET reel_visto = 1 WHERE id = ? AND msg_type='reel'", arrayOf(id))
    }

    /** Una copia de un clip propio hacia un contacto: su id (el del paquete) y como va. */
    data class CopiaReel(val id: String, val peerId: String, val state: String)

    fun copiasDeReel(clipId: String): List<CopiaReel> = locked {
        val out = mutableListOf<CopiaReel>()
        db.consultar(
            "SELECT id, peer_id, state FROM messages WHERE msg_type='reel_copia' AND group_parent = ?",
            arrayOf(clipId),
        ).use { c ->
            while (c.siguiente()) out.add(CopiaReel(c.texto(0)!!, c.texto(1)!!, c.texto(2)!!))
        }
        out
    }

    /** El clip propio del que es copia una fila 'reel_copia', o null. */
    fun reelDeCopia(copiaId: String): String? = locked {
        db.consultar(
            "SELECT group_parent FROM messages WHERE id = ? AND msg_type='reel_copia'",
            arrayOf(copiaId),
        ).use { c -> if (c.primera() && !c.esNulo(0)) c.texto(0) else null }
    }

    /** Una reaccion recibida a un clip propio: quien y con que emoji (la ultima de cada uno). */
    data class ReaccionReel(val peerId: String, val emoji: String, val createdAt: Double)

    /**
     * Las reacciones que han llegado a un clip propio. Cada contacto reacciono
     * sobre SU copia (el id que le llego), asi que se buscan por las copias.
     * Solo la ultima de cada contacto, y solo si no es vacia (quitar la suya).
     */
    fun reaccionesAReel(clipId: String): List<ReaccionReel> = locked {
        val ultimas = LinkedHashMap<String, ReaccionReel>()
        db.consultar(
            "SELECT peer_id, body, created_at FROM messages WHERE msg_type='reaccion' AND direction='incoming' " +
                "AND reply_to IN (SELECT id FROM messages WHERE msg_type='reel_copia' AND group_parent = ?) " +
                "ORDER BY created_at, id",
            arrayOf(clipId),
        ).use { c ->
            while (c.siguiente()) {
                val peer = c.texto(0)!!
                val emoji = if (c.esNulo(1)) "" else c.texto(1)!!
                if (emoji.isEmpty()) ultimas.remove(peer) else ultimas[peer] = ReaccionReel(peer, emoji, c.real(2))
            }
        }
        ultimas.values.toList()
    }

    /** Cuantas respuestas privadas ha recibido un clip propio (textos que lo citan). */
    fun respuestasAReel(clipId: String): Int = locked {
        db.consultar(
            "SELECT COUNT(*) FROM messages WHERE msg_type='text' AND direction='incoming' " +
                "AND reply_to IN (SELECT id FROM messages WHERE msg_type='reel_copia' AND group_parent = ?)",
            arrayOf(clipId),
        ).use { c -> if (c.primera()) c.entero(0) else 0 }
    }

    /** Fuera una copia y sus fragmentos: lo que aun no salio deja de estar en cola. */
    fun deleteCopiaReel(copiaId: String) = locked {
        db.ejecutar("DELETE FROM messages WHERE msg_type='fragment' AND id LIKE ?", arrayOf("$copiaId-%"))
        db.ejecutar("DELETE FROM messages WHERE id = ?", arrayOf(copiaId))
    }

    /** Fuera un clip con todas sus copias y fragmentos. El fichero lo borra el que llama. */
    fun deleteReel(clipId: String) = locked {
        for (copia in copiasDeReelSinCerrojo(clipId)) {
            db.ejecutar("DELETE FROM messages WHERE msg_type='fragment' AND id LIKE ?", arrayOf("$copia-%"))
            db.ejecutar("DELETE FROM messages WHERE id = ?", arrayOf(copia))
        }
        db.ejecutar("DELETE FROM messages WHERE id = ? AND msg_type='reel'", arrayOf(clipId))
    }

    private fun copiasDeReelSinCerrojo(clipId: String): List<String> {
        val out = mutableListOf<String>()
        db.consultar(
            "SELECT id FROM messages WHERE msg_type='reel_copia' AND group_parent = ?",
            arrayOf(clipId),
        ).use { c -> while (c.siguiente()) out.add(c.texto(0)!!) }
        return out
    }

    /**
     * La caducidad de las historias (docs/diseno-reels.md §6): todo clip
     * (propio o recibido) cuyo `reel_caduca` ya paso se va con borrado
     * seguro, y con el sus copias y los fragmentos que esperaban en cola —se
     * RETIRAN, no se marcan `failed`, para que «Ahora» no los reviva—.
     * [onFichero] recibe el id de cada clip antes de borrar su fila, que es
     * la unica oportunidad de saber que fichero borrar con el.
     */
    fun purgeReels(ahoraMs: Long, onFichero: (String) -> Unit): Int = locked {
        val vencidos = mutableListOf<String>()
        db.consultar(
            "SELECT id FROM messages WHERE msg_type='reel' AND reel_caduca <= CAST(? AS INTEGER)",
            arrayOf(ahoraMs.toString()),
        ).use { c -> while (c.siguiente()) vencidos.add(c.texto(0)!!) }
        for (id in vencidos) {
            onFichero(id)
            for (copia in copiasDeReelSinCerrojo(id)) {
                db.ejecutar("DELETE FROM messages WHERE msg_type='fragment' AND id LIKE ?", arrayOf("$copia-%"))
                db.ejecutar("DELETE FROM messages WHERE id = ?", arrayOf(copia))
            }
            db.ejecutar("DELETE FROM messages WHERE id = ?", arrayOf(id))
        }
        vencidos.size
    }

    /** Si un fragmento en cola pertenece a la copia de una historia (para «solo con Wi-Fi»). */
    fun esFragmentoDeReel(fragmentId: String): Boolean = locked {
        val dash = fragmentId.lastIndexOf('-')
        if (dash <= 0) return@locked false
        db.consultar(
            "SELECT 1 FROM messages WHERE id = ? AND msg_type='reel_copia'",
            arrayOf(fragmentId.substring(0, dash)),
        ).use { it.primera() }
    }

    // ---------------- Grupos ----------------

    data class StoredGroup(
        val groupId: String,
        /** El nombre que fijo el admin (viaja en la lista firmada). */
        val nombre: String,
        /** Renombrado local del usuario, o null. Nunca viaja. */
        val nombreLocal: String?,
        val adminPeerId: String,
        /**
         * Las tres claves del admin, fijadas al unirse; toda lista, roles o
         * permisos que no firme esta identidad se rechaza. Null solo en un
         * grupo de 1.x (`caducado`), que ya no verifica nada.
         */
        val adminIdentidad: es.secureaudit.p2pmsg.crypto.PublicIdentity?,
        val listaVersion: Int,
        /** El ultimo LISTA validado, bytes tal cual. */
        val listaFirmada: ByteArray?,
        val soyAdmin: Boolean,
        /** La foto del grupo, puesta por el admin, y su contador. */
        val foto: ByteArray? = null,
        val fotoVersion: Long = 0,
        /** Los roles firmados del admin (lote B) y su version monotona. */
        val rolesVersion: Int = 0,
        val rolesFirmados: ByteArray? = null,
        /** Los permisos firmados del admin (1.19.0): version, bits PERMISO_* y los bytes tal cual. */
        val permisosVersion: Int = 0,
        val permisosFlags: Int = 0,
        val permisosFirmados: ByteArray? = null,
        /** 1.21.0: cuando se le pidio al admin el estado del grupo (epoch s), o null. */
        val solicitado: Double? = null,
        /** invitado | activo | salido */
        val estado: String,
        val ephemeralTtl: Int?,
        /** El coste del abanico, medido: bytes de copias cifradas encoladas. */
        val bytesEnviados: Long,
        val createdAt: Double,
        /** Grupo de la identidad de 1.x: de solo lectura (2.0, §6.2). */
        val caducado: Boolean = false,
        /**
         * 2.15 (docs/diseno-grupos-200.md §3.1): 2 = formatos de 2.0–2.14 (hasta
         * 16 miembros); 3 = regimen grande (LISTA3, ROLES3, PERMISOS3, MENSAJE2).
         * Solo sube.
         */
        val formato: Int = 2,
        /** El grupo_msg_id del ultimo mensaje propio, para la cadena por autor (§3.4). */
        val ultimoPropio: String? = null,
    ) {
        val grande: Boolean get() = formato >= 3
    }

    data class StoredGroupMember(
        val peerId: String,
        val onion: String?,
        /** invitado | activo | salido */
        val estado: String,
        /** true si ya se envio la presentacion para este par (no repetirla). */
        val presentado: Boolean,
        /** Grupo.ROL_MIEMBRO o ROL_SOLO_LECTURA (lote B). */
        val rol: Int = 0,
        /** Moderador nombrado por el admin (1.19.0, en PERMISOS). */
        val moderador: Boolean = false,
        /** 1.21.0: miembro por el que pasan las presentaciones de este, o null (el admin). */
        val presentador: String? = null,
        /** 2.15: cuando salio la presentacion de este par (epoch s), para repetirla si no cuaja. */
        val presentadoEn: Double? = null,
        /** 2.15 (§3.4): el ultimo grupo_msg_id SUYO que enlazo bien con su cadena. */
        val ultimoVisto: String? = null,
    )

    fun createGroup(
        groupId: String,
        nombre: String,
        adminPeerId: String,
        adminIdentidad: es.secureaudit.p2pmsg.crypto.PublicIdentity,
        soyAdmin: Boolean,
        estado: String,
        listaVersion: Int,
        listaFirmada: ByteArray?,
    ) = locked {
        // admin_ed25519 sigue siendo NOT NULL en las bases de 1.x: se rellena
        // con la Ed25519 del admin, que es verdad, y la identidad entera va
        // en admin_identidad, que es lo que se lee.
        db.ejecutar(
            """INSERT INTO groups (group_id, nombre, admin_peer_id, admin_ed25519, admin_identidad, lista_version,
               lista_firmada, soy_admin, estado, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(group_id) DO UPDATE SET
                 nombre=excluded.nombre, lista_version=excluded.lista_version,
                 lista_firmada=excluded.lista_firmada, estado=excluded.estado""",
            arrayOf(
                groupId, nombre, adminPeerId, adminIdentidad.ed25519Public, adminIdentidad.bytes, listaVersion, listaFirmada,
                if (soyAdmin) 1 else 0, estado, ahoraMs() / 1000.0,
            ),
        )
    }

    fun listGroups(): List<StoredGroup> = locked {
        val result = mutableListOf<StoredGroup>()
        db.consultar(
            "SELECT group_id, nombre, nombre_local, admin_peer_id, admin_identidad, lista_version, " +
                "lista_firmada, soy_admin, estado, ephemeral_ttl, bytes_enviados, created_at, foto, foto_version, " +
                "roles_version, roles_firmados, permisos_version, permisos_flags, permisos_firmados, " +
                "solicitado, caducado, formato, ultimo_propio FROM groups",
            emptyArray<String>(),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    StoredGroup(
                        groupId = c.texto(0)!!,
                        nombre = c.texto(1)!!,
                        nombreLocal = if (c.esNulo(2)) null else c.texto(2),
                        adminPeerId = c.texto(3)!!,
                        adminIdentidad = c.bytes(4)?.let { b ->
                            runCatching { es.secureaudit.p2pmsg.crypto.PublicIdentity.fromBytes(b) }.getOrNull()
                        },
                        listaVersion = c.entero(5),
                        listaFirmada = if (c.esNulo(6)) null else c.bytes(6),
                        soyAdmin = c.entero(7) != 0,
                        estado = c.texto(8)!!,
                        ephemeralTtl = if (c.esNulo(9)) null else c.entero(9),
                        bytesEnviados = c.largo(10),
                        createdAt = c.real(11),
                        foto = if (c.esNulo(12)) null else c.bytes(12),
                        fotoVersion = c.largo(13),
                        rolesVersion = c.entero(14),
                        rolesFirmados = if (c.esNulo(15)) null else c.bytes(15),
                        permisosVersion = c.entero(16),
                        permisosFlags = c.entero(17),
                        permisosFirmados = if (c.esNulo(18)) null else c.bytes(18),
                        solicitado = if (c.esNulo(19)) null else c.real(19),
                        caducado = c.entero(20) != 0,
                        formato = c.entero(21),
                        ultimoPropio = if (c.esNulo(22)) null else c.texto(22),
                    ),
                )
            }
        }
        result
    }

    fun group(groupId: String): StoredGroup? = listGroups().firstOrNull { it.groupId == groupId }

    fun setGroupEstado(groupId: String, estado: String) = locked {
        db.ejecutar("UPDATE groups SET estado = ? WHERE group_id = ?", arrayOf(estado, groupId))
    }

    fun setGroupFoto(groupId: String, foto: ByteArray?, version: Long) = locked {
        db.ejecutar("UPDATE groups SET foto = ?, foto_version = ? WHERE group_id = ?", arrayOf<Any?>(foto, version, groupId))
    }

    fun setGroupNombreLocal(groupId: String, nombre: String?) = locked {
        db.ejecutar("UPDATE groups SET nombre_local = ? WHERE group_id = ?", arrayOf(nombre, groupId))
    }

    fun setGroupEphemeralTtl(groupId: String, seconds: Int?) = locked {
        db.ejecutar("UPDATE groups SET ephemeral_ttl = ? WHERE group_id = ?", arrayOf<Any?>(seconds, groupId))
    }

    fun getGroupEphemeralTtl(groupId: String): Int? = locked {
        db.consultar("SELECT ephemeral_ttl FROM groups WHERE group_id = ?", arrayOf(groupId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.entero(0) else null
        }
    }

    /** Guarda una lista ya VALIDADA: version, nombre del admin y bytes tal cual. */
    fun saveGroupLista(groupId: String, version: Int, nombre: String, listaFirmada: ByteArray) = locked {
        db.ejecutar(
            "UPDATE groups SET lista_version = ?, nombre = ?, lista_firmada = ? WHERE group_id = ?",
            arrayOf(version, nombre, listaFirmada, groupId),
        )
    }

    fun upsertGroupMember(
        groupId: String,
        peerId: String,
        onion: String?,
        estado: String,
    ) = locked {
        db.ejecutar(
            """INSERT INTO group_members (group_id, peer_id, onion, estado, added_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(group_id, peer_id) DO UPDATE SET
                 onion=excluded.onion, estado=excluded.estado""",
            arrayOf(groupId, peerId, onion, estado, ahoraMs() / 1000.0),
        )
    }

    /** Deja como miembros exactamente los de la lista aplicada (todos activos),
     * conservando el flag `presentado` de quien ya estaba. Quien no este en la
     * lista nueva desaparece: ha salido. */
    fun replaceGroupMembers(groupId: String, miembros: List<StoredGroupMember>) = locked {
        val ids = miembros.map { it.peerId }
        for (m in miembros) {
            db.ejecutar(
                """INSERT INTO group_members (group_id, peer_id, onion, estado, added_at)
                   VALUES (?, ?, ?, 'activo', ?)
                   ON CONFLICT(group_id, peer_id) DO UPDATE SET
                     onion=excluded.onion, estado='activo'""",
                arrayOf(groupId, m.peerId, m.onion, ahoraMs() / 1000.0),
            )
        }
        val placeholders = ids.joinToString(",") { "?" }
        val args = mutableListOf<Any>(groupId).apply { addAll(ids) }
        db.ejecutar(
            "DELETE FROM group_members WHERE group_id = ? AND peer_id NOT IN ($placeholders)",
            args.toTypedArray(),
        )
    }

    fun groupMembers(groupId: String): List<StoredGroupMember> = locked {
        val result = mutableListOf<StoredGroupMember>()
        db.consultar(
            "SELECT peer_id, onion, estado, presentado, rol, moderador, presentador, presentado_en, ultimo_visto FROM group_members " +
                "WHERE group_id = ? ORDER BY added_at",
            arrayOf(groupId),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    StoredGroupMember(
                        peerId = c.texto(0)!!,
                        onion = if (c.esNulo(1)) null else c.texto(1),
                        estado = c.texto(2)!!,
                        presentado = c.entero(3) != 0,
                        rol = c.entero(4),
                        moderador = c.entero(5) != 0,
                        presentador = if (c.esNulo(6)) null else c.texto(6),
                        presentadoEn = if (c.esNulo(7)) null else c.real(7),
                        ultimoVisto = if (c.esNulo(8)) null else c.texto(8),
                    ),
                )
            }
        }
        result
    }

    /**
     * 2.15: para cada peer, los grupos activos en los que esta activo, en el
     * orden en que entro a cada uno. Con esto un «Miembro ab12cd34» dice de
     * que grupo es (desde el 05-10-2026).
     */
    fun gruposActivosPorMiembro(): Map<String, List<String>> = locked {
        val result = mutableMapOf<String, MutableList<String>>()
        db.consultar(
            "SELECT gm.peer_id, gm.group_id FROM group_members gm JOIN groups g ON g.group_id = gm.group_id " +
                "WHERE gm.estado = 'activo' AND g.estado = 'activo' AND g.caducado = 0 ORDER BY gm.added_at",
            emptyArray<String>(),
        ).use { c ->
            while (c.siguiente()) result.getOrPut(c.texto(0)!!) { mutableListOf() }.add(c.texto(1)!!)
        }
        result
    }

    fun setMemberEstado(groupId: String, peerId: String, estado: String) = locked {
        db.ejecutar(
            "UPDATE group_members SET estado = ? WHERE group_id = ? AND peer_id = ?",
            arrayOf(estado, groupId, peerId),
        )
    }

    fun setMemberPresentado(groupId: String, peerId: String) = locked {
        db.ejecutar(
            "UPDATE group_members SET presentado = 1, presentado_en = ? WHERE group_id = ? AND peer_id = ?",
            arrayOf<Any>(ahoraMs() / 1000.0, groupId, peerId),
        )
    }

    /** 2.15 (§3.4): el ultimo mensaje de ese autor que enlazo con su cadena. */
    fun memberUltimoVisto(groupId: String, peerId: String): String? = locked {
        db.consultar("SELECT ultimo_visto FROM group_members WHERE group_id = ? AND peer_id = ?", arrayOf(groupId, peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.texto(0) else null
        }
    }

    /** 2.15 (§3.4): el mensaje de [autor] en [groupId] que declara a [anterior] como su anterior, si lo tengo. */
    fun siguienteEnCadena(groupId: String, autor: String, anterior: String): String? = locked {
        db.consultar(
            "SELECT id FROM messages WHERE peer_id = ? AND remitente = ? AND anterior_autor = ? LIMIT 1",
            arrayOf(groupId, autor, anterior),
        ).use { c -> if (c.primera()) c.texto(0) else null }
    }

    fun setMemberUltimoVisto(groupId: String, peerId: String, grupoMsgId: String) = locked {
        db.ejecutar("UPDATE group_members SET ultimo_visto = ? WHERE group_id = ? AND peer_id = ?", arrayOf(grupoMsgId, groupId, peerId))
    }

    /** 2.15 (§5): la presentacion no cuajo en 48 h; se vuelve a generar. */
    fun resetMemberPresentado(groupId: String, peerId: String) = locked {
        db.ejecutar(
            "UPDATE group_members SET presentado = 0, presentado_en = NULL WHERE group_id = ? AND peer_id = ?",
            arrayOf(groupId, peerId),
        )
    }

    fun isActiveMember(groupId: String, peerId: String): Boolean = locked {
        db.consultar(
            "SELECT 1 FROM group_members WHERE group_id = ? AND peer_id = ? AND estado='activo'",
            arrayOf(groupId, peerId),
        ).use { it.primera() }
    }

    /** Borra el grupo entero: filas logicas, copias, control, huerfanos,
     * miembros y el propio grupo. Las sesiones y contactos quedan. */
    fun deleteGroup(groupId: String) = locked {
        db.ejecutar(
            "DELETE FROM messages WHERE group_parent IN (SELECT id FROM messages WHERE peer_id = ?)",
            arrayOf(groupId),
        )
        db.ejecutar("DELETE FROM messages WHERE group_parent = ?", arrayOf(groupId))
        db.ejecutar("DELETE FROM messages WHERE peer_id = ?", arrayOf(groupId))
        db.ejecutar("DELETE FROM group_members WHERE group_id = ?", arrayOf(groupId))
        db.ejecutar("DELETE FROM group_peticiones WHERE group_id = ?", arrayOf(groupId))
        db.ejecutar("DELETE FROM groups WHERE group_id = ?", arrayOf(groupId))
    }

    // ---------------- Grupos: copias y estado agregado ----------------

    /** (copias confirmadas, total) de una fila logica, para "entregado a n/m". */
    /**
     * (entregadas, total) de una fila logica. Desde la 2.15 (§6) las copias
     * confirmadas se BORRAN y la fila logica lleva el recuento en `entregadas`:
     * con 199 copias por mensaje, 199 filas vacias por nada engordaban la base.
     * Las que trabajan (pendientes, fallidas, sin sesion) siguen siendo filas.
     */
    fun groupCopyProgress(parentId: String): Pair<Int, Int> = locked {
        db.consultar(
            "SELECT p.entregadas + COALESCE((SELECT SUM(CASE WHEN c.state='acked' THEN 1 ELSE 0 END) FROM messages c WHERE c.group_parent = p.id AND c.msg_type='group_copy'), 0), " +
                "p.entregadas + (SELECT COUNT(*) FROM messages c WHERE c.group_parent = p.id AND c.msg_type='group_copy') " +
                "FROM messages p WHERE p.id = ?",
            arrayOf(parentId),
        ).use { c ->
            if (c.primera()) c.entero(0) to c.entero(1) else 0 to 0
        }
    }

    /** 2.15 (§6): una copia confirmada suma en su padre y desaparece. */
    fun confirmarCopiaGrupo(copyId: String, parentId: String) = locked {
        db.ejecutar("UPDATE messages SET entregadas = entregadas + 1 WHERE id = ?", arrayOf(parentId))
        db.ejecutar("DELETE FROM messages WHERE id = ? AND msg_type='group_copy'", arrayOf(copyId))
    }

    fun groupParentOf(msgId: String): String? = locked {
        db.consultar("SELECT group_parent FROM messages WHERE id = ?", arrayOf(msgId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.texto(0) else null
        }
    }

    fun allGroupCopiesAcked(parentId: String): Boolean = locked {
        db.consultar(
            "SELECT 1 FROM messages WHERE group_parent = ? AND msg_type='group_copy' " +
                "AND state <> 'acked' LIMIT 1",
            arrayOf(parentId),
        ).use { !it.primera() }
    }

    /** Descarga el sobre de una copia ya confirmada: no se retransmite mas y
     * guardarlo solo engorda la base. */
    // ---------------- Lote B (1.15.0): editar, lapida, encuestas, roles ----------------

    /** El texto nuevo y, en un grupo, las menciones que trae la edicion (sustituyen a las del original). */
    fun setEditado(id: String, body: String, menciones: String? = null, meMenciona: Boolean = false) = locked {
        db.ejecutar(
            "UPDATE messages SET body = ?, editado = 1, menciones = ?, me_menciona = ? WHERE id = ?",
            arrayOf<Any?>(body, menciones, if (meMenciona) 1 else 0, id),
        )
    }

    /**
     * Cambia el texto de una nota **sin** marcarla como editada: marcar una
     * casilla de una lista no es editar (docs/diseno-calendario-notas.md §4.4).
     * Solo para Mis notas; quien llama lo comprueba.
     */
    fun setCuerpoDeNota(id: String, body: String) = locked {
        db.ejecutar("UPDATE messages SET body = ? WHERE id = ?", arrayOf<Any?>(body, id))
    }

    /** La tarjeta de una llamada de grupo cambia al terminar (docs/diseno-llamadas-grupo-y-directos.md §14.3): solo filas 'sala'. */
    fun setCuerpoSala(id: String, body: String) = locked {
        db.ejecutar("UPDATE messages SET body = ? WHERE id = ? AND msg_type = 'sala'", arrayOf<Any?>(body, id))
    }

    /** Lapida: cuerpo y pie fuera, marca puesta; la fila se queda en su sitio.
     * [porOtro] (1.19.0): la pidio el admin o un moderador sobre un mensaje mio (marca 2). */
    fun marcarBorradoRemoto(id: String, porOtro: Boolean = false) = locked {
        db.ejecutar(
            "UPDATE messages SET body = '', pie = NULL, borrado_remoto = ? WHERE id = ?",
            arrayOf<Any>(if (porOtro) 2 else 1, id),
        )
    }

    data class EncuestaGuardada(
        val id: String,
        val opciones: List<String>,
        val multiple: Boolean,
        /** 1.21.0: cerrada por su autor o por el admin; no se vuelve a abrir. */
        val cerrada: Boolean = false,
        /** peer_id de quien la creo; null si la cree yo. */
        val autor: String? = null,
    )
    data class VotoGuardado(val encuestaId: String, val peerId: String, val indices: List<Int>)

    fun insertEncuesta(
        id: String,
        groupId: String,
        opciones: List<String>,
        multiple: Boolean,
        autor: String? = null,
    ) = locked {
        db.ejecutar(
            "INSERT OR IGNORE INTO encuestas (id, group_id, opciones, multiple, autor, created_at) " +
                "VALUES (?, ?, ?, ?, ?, ?)",
            arrayOf<Any?>(
                id, groupId, opciones.joinToString(SEP_OPCIONES), if (multiple) 1 else 0, autor,
                ahoraMs() / 1000.0,
            ),
        )
    }

    /** Cerrar es final: una encuesta cerrada no se reabre (docs/diseno-grupos-cierre.md §3). */
    fun cerrarEncuesta(id: String) = locked {
        db.ejecutar("UPDATE encuestas SET cerrada = 1 WHERE id = ?", arrayOf(id))
    }

    /** (autor, cerrada) de una encuesta, o null si no existe. */
    fun encuestaAutor(id: String): Pair<String?, Boolean>? = locked {
        db.consultar("SELECT autor, cerrada FROM encuestas WHERE id = ?", arrayOf(id)).use { c ->
            if (!c.primera()) null else (if (c.esNulo(0)) null else c.texto(0)) to (c.entero(1) != 0)
        }
    }

    fun encuestasDe(groupId: String): Map<String, EncuestaGuardada> = locked {
        val result = mutableMapOf<String, EncuestaGuardada>()
        db.consultar(
            "SELECT id, opciones, multiple, cerrada, autor FROM encuestas WHERE group_id = ?",
            arrayOf(groupId),
        ).use { c ->
            while (c.siguiente()) {
                result[c.texto(0)!!] = EncuestaGuardada(
                    c.texto(0)!!, c.texto(1)!!.split(SEP_OPCIONES), c.entero(2) != 0,
                    cerrada = c.entero(3) != 0,
                    autor = if (c.esNulo(4)) null else c.texto(4),
                )
            }
        }
        result
    }

    fun encuestaGrupo(encuestaId: String): String? = locked {
        db.consultar("SELECT group_id FROM encuestas WHERE id = ?", arrayOf(encuestaId)).use { c -> if (c.primera()) c.texto(0) else null }
    }

    /** El ultimo voto de cada uno es el que cuenta: sustituye. */
    fun guardarVoto(encuestaId: String, peerId: String, indices: List<Int>) = locked {
        db.ejecutar(
            "INSERT INTO votos (encuesta_id, peer_id, indices, created_at) VALUES (?, ?, ?, ?) " +
                "ON CONFLICT(encuesta_id, peer_id) DO UPDATE SET indices = excluded.indices, created_at = excluded.created_at",
            arrayOf<Any>(encuestaId, peerId, indices.joinToString(","), ahoraMs() / 1000.0),
        )
    }

    fun votosDe(groupId: String): List<VotoGuardado> = locked {
        val result = mutableListOf<VotoGuardado>()
        db.consultar(
            "SELECT v.encuesta_id, v.peer_id, v.indices FROM votos v JOIN encuestas e ON e.id = v.encuesta_id WHERE e.group_id = ?",
            arrayOf(groupId),
        ).use { c ->
            while (c.siguiente()) {
                val indices = c.texto(2).orEmpty().split(",").filter { it.isNotBlank() }.mapNotNull { it.toIntOrNull() }
                result.add(VotoGuardado(c.texto(0)!!, c.texto(1)!!, indices))
            }
        }
        result
    }

    fun setMemberRol(groupId: String, peerId: String, rol: Int) = locked {
        db.ejecutar("UPDATE group_members SET rol = ? WHERE group_id = ? AND peer_id = ?", arrayOf<Any>(rol, groupId, peerId))
    }

    fun memberRol(groupId: String, peerId: String): Int = locked {
        db.consultar("SELECT rol FROM group_members WHERE group_id = ? AND peer_id = ?", arrayOf(groupId, peerId)).use { c ->
            if (c.primera()) c.entero(0) else 0
        }
    }

    fun saveGroupRoles(groupId: String, version: Int, firmados: ByteArray) = locked {
        db.ejecutar("UPDATE groups SET roles_version = ?, roles_firmados = ? WHERE group_id = ?", arrayOf<Any>(version, firmados, groupId))
    }

    // ---------------- 1.19.0: moderadores, permisos y peticiones ----------------

    /** Por quien pasan las presentaciones de este miembro (1.21.0); null = el admin. */
    fun setMemberPresentador(groupId: String, peerId: String, presentador: String?) = locked {
        db.ejecutar(
            "UPDATE group_members SET presentador = ? WHERE group_id = ? AND peer_id = ?",
            arrayOf<Any?>(presentador, groupId, peerId),
        )
    }

    /** Deja constancia de que ya se pidio el estado del grupo, para no repetirlo en cada tick. */
    fun setGroupSolicitado(groupId: String, cuando: Double) = locked {
        db.ejecutar("UPDATE groups SET solicitado = ? WHERE group_id = ?", arrayOf<Any>(cuando, groupId))
    }

    /** 2.15: el formato del grupo solo sube (2 → 3); una bajada se ignora. */
    fun setGroupFormato(groupId: String, formato: Int) = locked {
        db.ejecutar("UPDATE groups SET formato = ? WHERE group_id = ? AND formato < ?", arrayOf<Any>(formato, groupId, formato))
    }

    /** 2.15: el ultimo mensaje propio del grupo, eslabon de la cadena por autor. */
    fun setGroupUltimoPropio(groupId: String, grupoMsgId: String) = locked {
        db.ejecutar("UPDATE groups SET ultimo_propio = ? WHERE group_id = ?", arrayOf(grupoMsgId, groupId))
    }

    fun setMemberModerador(groupId: String, peerId: String, moderador: Boolean) = locked {
        db.ejecutar(
            "UPDATE group_members SET moderador = ? WHERE group_id = ? AND peer_id = ?",
            arrayOf<Any>(if (moderador) 1 else 0, groupId, peerId),
        )
    }

    /** Moderador Y activo: un moderador expulsado deja de serlo con la lista. */
    fun isModerador(groupId: String, peerId: String): Boolean = locked {
        db.consultar(
            "SELECT 1 FROM group_members WHERE group_id = ? AND peer_id = ? AND moderador = 1 AND estado = 'activo'",
            arrayOf(groupId, peerId),
        ).use { it.primera() }
    }

    fun saveGroupPermisos(groupId: String, version: Int, flags: Int, firmados: ByteArray) = locked {
        db.ejecutar(
            "UPDATE groups SET permisos_version = ?, permisos_flags = ?, permisos_firmados = ? WHERE group_id = ?",
            arrayOf<Any>(version, flags, firmados, groupId),
        )
    }

    /** Una peticion al admin apuntada en local; sustituye a la anterior sobre el mismo miembro. */
    fun insertPeticion(groupId: String, peerId: String, tipo: Int) = locked {
        db.ejecutar(
            "INSERT OR REPLACE INTO group_peticiones (group_id, peer_id, tipo, created_at) VALUES (?, ?, ?, ?)",
            arrayOf<Any>(groupId, peerId, tipo, ahoraMs() / 1000.0),
        )
    }

    /** peer_id -> tipo de las peticiones vivas (menos de 24 h) de un grupo. */
    fun peticiones(groupId: String): Map<String, Int> = locked {
        val out = mutableMapOf<String, Int>()
        val desde = ahoraMs() / 1000.0 - 86_400
        db.consultar(
            "SELECT peer_id, tipo FROM group_peticiones WHERE group_id = ? AND created_at > ?",
            arrayOf<Any>(groupId, desde),
        ).use { c ->
            while (c.siguiente()) out[c.texto(0)!!] = c.entero(1)
        }
        out
    }

    /** Llego una lista, unos roles o unos permisos nuevos: las peticiones ya tuvieron su respuesta. */
    fun clearPeticiones(groupId: String) = locked {
        db.ejecutar("DELETE FROM group_peticiones WHERE group_id = ?", arrayOf(groupId))
    }

    // ---------------- Lote A (1.14.0): marcas locales de un mensaje ----------------

    fun setMensajeFijado(id: String, fijado: Boolean) = locked {
        db.ejecutar("UPDATE messages SET fijado = ? WHERE id = ?", arrayOf<Any>(if (fijado) 1 else 0, id))
    }

    fun setMensajePendiente(id: String, pendiente: Boolean) = locked {
        db.ejecutar("UPDATE messages SET pendiente = ? WHERE id = ?", arrayOf<Any>(if (pendiente) 1 else 0, id))
    }

    /** [cuando] en epoch segundos; null quita el recordatorio. */
    fun setRecordatorio(id: String, cuando: Double?) = locked {
        db.ejecutar("UPDATE messages SET recordatorio = ? WHERE id = ?", arrayOf<Any?>(cuando, id))
    }

    data class Recordatorio(val id: String, val chatId: String, val texto: String)

    fun recordatoriosVencidos(ahora: Double): List<Recordatorio> = locked {
        val result = mutableListOf<Recordatorio>()
        db.consultar(
            "SELECT id, peer_id, body FROM messages WHERE recordatorio IS NOT NULL AND recordatorio <= CAST(? AS REAL)",
            arrayOf(ahora.toString()),
        ).use { c -> while (c.siguiente()) result.add(Recordatorio(c.texto(0)!!, c.texto(1)!!, c.texto(2).orEmpty())) }
        result
    }

    /** El recordatorio mas proximo de cualquier chat (epoch s), o null. Para la alarma. */
    fun proximoRecordatorio(): Double? = locked {
        db.consultar("SELECT MIN(recordatorio) FROM messages WHERE recordatorio IS NOT NULL", emptyArray<String>())
            .use { c -> if (c.siguiente() && !c.esNulo(0)) c.real(0) else null }
    }

    /** Los recordatorios puestos, por hora: la agenda los enseña mezclados con sus entradas. */
    fun recordatoriosPuestos(): List<Pair<Recordatorio, Double>> = locked {
        val result = mutableListOf<Pair<Recordatorio, Double>>()
        db.consultar(
            "SELECT id, peer_id, body, recordatorio FROM messages WHERE recordatorio IS NOT NULL ORDER BY recordatorio",
            emptyArray<String>(),
        ).use { c ->
            while (c.siguiente()) {
                result.add(Recordatorio(c.texto(0)!!, c.texto(1)!!, c.texto(2).orEmpty()) to c.real(3))
            }
        }
        result
    }

    // ---------------- Agenda de Mis notas (docs/diseno-calendario-notas.md) ----------------

    /**
     * Una fila de `agenda` tal cual esta en la base: textos sin interpretar.
     * Quien entiende de fechas y reglas es `privchat.agenda`; el almacen solo
     * guarda y devuelve.
     */
    data class AgendaFila(
        val msgId: String,
        val tipo: Int = 0,
        val diaEntero: Boolean = false,
        val cuandoLocal: String? = null,
        val zona: String? = null,
        val duracionMin: Int? = null,
        val regla: String? = null,
        val excepciones: String? = null,
        val avisos: String = "0",
        val proximo: Double? = null,
        val avisado: Double? = null,
        val pospuesto: Double? = null,
        val hecha: Double? = null,
        val hechaHasta: String? = null,
        val etiqueta: Int = 0,
    )

    fun guardarAgenda(f: AgendaFila) = locked {
        db.ejecutar(
            "INSERT OR REPLACE INTO agenda (msg_id, tipo, dia_entero, cuando_local, zona, duracion_min, regla, " +
                "excepciones, avisos, proximo, avisado, pospuesto, hecha, hecha_hasta, etiqueta) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf<Any?>(
                f.msgId, f.tipo, if (f.diaEntero) 1 else 0, f.cuandoLocal, f.zona, f.duracionMin, f.regla,
                f.excepciones, f.avisos, f.proximo, f.avisado, f.pospuesto, f.hecha, f.hechaHasta, f.etiqueta,
            ),
        )
    }

    fun agenda(msgId: String): AgendaFila? = locked {
        db.consultar("SELECT $COLUMNAS_AGENDA FROM agenda WHERE msg_id = ?", arrayOf(msgId))
            .use { c -> if (c.siguiente()) c.aAgenda() else null }
    }

    /** Las entradas de [peerId] (las de Mis notas son las de mi propio id). */
    fun agendaDe(peerId: String): List<AgendaFila> = locked {
        val result = mutableListOf<AgendaFila>()
        db.consultar(
            "SELECT $COLUMNAS_AGENDA FROM agenda WHERE msg_id IN (SELECT id FROM messages WHERE peer_id = ?)",
            arrayOf(peerId),
        ).use { c -> while (c.siguiente()) result.add(c.aAgenda()) }
        result
    }

    /** Las entradas a las que les toca avisar: pospuestas o no, con su hora ya pasada. */
    fun agendaVencida(ahora: Double): List<AgendaFila> = locked {
        val result = mutableListOf<AgendaFila>()
        db.consultar(
            "SELECT $COLUMNAS_AGENDA FROM agenda WHERE COALESCE(pospuesto, proximo) IS NOT NULL " +
                "AND COALESCE(pospuesto, proximo) <= CAST(? AS REAL) ORDER BY COALESCE(pospuesto, proximo)",
            arrayOf(ahora.toString()),
        ).use { c -> while (c.siguiente()) result.add(c.aAgenda()) }
        result
    }

    fun borrarAgenda(msgId: String) = locked {
        db.ejecutar("DELETE FROM agenda WHERE msg_id = ?", arrayOf(msgId))
    }

    /**
     * Las filas cuyo mensaje ya no existe. Una version anterior no conoce la
     * tabla: si borra una nota con fecha, deja su fila aqui (§13).
     */
    fun limpiarAgendaHuerfana() = locked {
        db.ejecutar("DELETE FROM agenda WHERE msg_id NOT IN (SELECT id FROM messages)")
    }

    /** Los adjuntos que son una entrada de la agenda: los que «vaciar solo las notas» no toca. */
    fun adjuntosConAgenda(peerId: String): Set<String> = locked {
        val result = mutableSetOf<String>()
        db.consultar(
            "SELECT id FROM messages WHERE peer_id = ? AND msg_type = 'attachment' AND id IN (SELECT msg_id FROM agenda)",
            arrayOf(peerId),
        ).use { c -> while (c.siguiente()) result.add(c.texto(0)!!) }
        result
    }

    /** Una fila con archivo, para Ajustes → Almacenamiento (19-11-2026). */
    data class FilaArchivo(
        val id: String,
        val peerId: String,
        val nombre: String,
        val tipo: String,
        val saliente: Boolean,
        val creado: Double,
        val conAgenda: Boolean,
    )

    /**
     * Todos los mensajes que pueden tener fichero: adjuntos, notas de voz de
     * la malla e historias. Las filas de fragmento de un envío también son
     * `attachment` pero no tienen fichero propio: quien llama mira el disco.
     */
    fun filasDeArchivos(): List<FilaArchivo> = locked {
        val out = mutableListOf<FilaArchivo>()
        db.consultar(
            "SELECT id, peer_id, COALESCE(body, ''), msg_type, direction, created_at, " +
                "CASE WHEN id IN (SELECT msg_id FROM agenda) THEN 1 ELSE 0 END " +
                "FROM messages WHERE msg_type IN ('attachment', 'voz', 'reel')",
        ).use { c ->
            while (c.siguiente()) {
                out.add(
                    FilaArchivo(
                        id = c.texto(0)!!,
                        peerId = c.texto(1)!!,
                        nombre = c.texto(2) ?: "",
                        tipo = c.texto(3)!!,
                        saliente = c.texto(4) == "outgoing",
                        creado = c.real(5),
                        conAgenda = c.entero(6) != 0,
                    ),
                )
            }
        }
        out
    }

    private fun Filas.aAgenda() = AgendaFila(
        msgId = texto(0)!!,
        tipo = entero(1),
        diaEntero = entero(2) != 0,
        cuandoLocal = texto(3),
        zona = texto(4),
        duracionMin = if (esNulo(5)) null else entero(5),
        regla = texto(6),
        excepciones = texto(7),
        avisos = texto(8) ?: "0",
        proximo = if (esNulo(9)) null else real(9),
        avisado = if (esNulo(10)) null else real(10),
        pospuesto = if (esNulo(11)) null else real(11),
        hecha = if (esNulo(12)) null else real(12),
        hechaHasta = texto(13),
        etiqueta = entero(14),
    )

    /** Mensajes marcados como pendientes por chat, para la lista. */
    fun pendientesPorChat(): Map<String, Int> = locked {
        val result = mutableMapOf<String, Int>()
        db.consultar(
            "SELECT peer_id, COUNT(*) FROM messages WHERE pendiente = 1 " +
                "AND msg_type IN ('text', 'attachment', 'voz', 'group_text') GROUP BY peer_id",
            emptyArray<String>(),
        ).use { c -> while (c.siguiente()) result[c.texto(0)!!] = c.entero(1) }
        result
    }

    /** Un texto programado (estado 'programado', sin cifrar todavia): cuando toca salir. */
    fun setProgramado(id: String, cuando: Double) = locked {
        db.ejecutar("UPDATE messages SET programado = ? WHERE id = ?", arrayOf<Any>(cuando, id))
    }

    fun programadosVencidos(ahora: Double): List<StoredMessage> = locked {
        val ids = mutableListOf<String>()
        db.consultar(
            "SELECT id FROM messages WHERE state = 'programado' AND programado IS NOT NULL AND programado <= CAST(? AS REAL) ORDER BY programado",
            arrayOf(ahora.toString()),
        ).use { c -> while (c.siguiente()) ids.add(c.texto(0)!!) }
        ids.mapNotNull { storedMessage(it) }
    }

    fun clearBlob(msgId: String) = locked {
        db.ejecutar("UPDATE messages SET ciphertext_blob = x'' WHERE id = ?", arrayOf(msgId))
    }

    // ---------------- Transferencias grandes (docs/diseno-archivos-gb.md) ----------------

    data class Transferencia(
        val id: String,
        val peerId: String,
        /** outgoing | incoming */
        val direccion: String,
        /** URI del documento original con permiso persistente; null en las entrantes. */
        val origen: String?,
        val nombre: String,
        val pie: String?,
        val ttl: Int?,
        val totalBytes: Long,
        val totalFrag: Int,
        val trozo: Int,
        val cabeceraBytes: Int,
        val colaBytes: Int,
        /** Proximo fragmento a cifrar (saliente). */
        val siguiente: Int,
        val confirmados: Int,
        /** Mapa de bits de fragmentos escritos (entrante). */
        val recibidos: ByteArray?,
        /** Cuando se confirmo (o llego) el ultimo fragmento: el reloj del «se rinde». */
        val ultimoOk: Double,
        /** El emisor guarda copia local (por debajo del tope viejo) o no. */
        val copiaLocal: Boolean,
        /** activa | hecha | rendida */
        val estado: String,
        val createdAt: Double,
    ) {
        /** Cifrados y todavia sin confirmar: lo que la ventana acota. */
        val enVuelo: Int get() = siguiente - confirmados
    }

    fun crearTransferencia(
        id: String,
        peerId: String,
        direccion: String,
        origen: String?,
        nombre: String,
        pie: String?,
        ttl: Int?,
        totalBytes: Long,
        totalFrag: Int,
        trozo: Int,
        cabeceraBytes: Int,
        colaBytes: Int,
        copiaLocal: Boolean,
    ) = locked {
        val now = ahoraMs() / 1000.0
        db.ejecutar(
            """INSERT OR REPLACE INTO transferencias
               (id, peer_id, direccion, origen, nombre, pie, ttl, total_bytes, total_frag, trozo,
                cabecera_bytes, cola_bytes, siguiente, confirmados, recibidos, ultimo_ok,
                copia_local, estado, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, NULL, ?, ?, 'activa', ?)""",
            arrayOf<Any?>(
                id, peerId, direccion, origen, nombre, pie, ttl, totalBytes, totalFrag, trozo,
                cabeceraBytes, colaBytes, now, if (copiaLocal) 1 else 0, now,
            ),
        )
    }

    private fun filaTransferencia(c: Filas) = Transferencia(
        id = c.texto(0)!!,
        peerId = c.texto(1)!!,
        direccion = c.texto(2)!!,
        origen = if (c.esNulo(3)) null else c.texto(3),
        nombre = c.texto(4)!!,
        pie = if (c.esNulo(5)) null else c.texto(5),
        ttl = if (c.esNulo(6)) null else c.entero(6),
        totalBytes = c.largo(7),
        totalFrag = c.entero(8),
        trozo = c.entero(9),
        cabeceraBytes = c.entero(10),
        colaBytes = c.entero(11),
        siguiente = c.entero(12),
        confirmados = c.entero(13),
        recibidos = if (c.esNulo(14)) null else c.bytes(14),
        ultimoOk = c.real(15),
        copiaLocal = c.entero(16) != 0,
        estado = c.texto(17)!!,
        createdAt = c.real(18),
    )

    private val COLUMNAS_TRANSFERENCIA =
        "id, peer_id, direccion, origen, nombre, pie, ttl, total_bytes, total_frag, trozo, " +
            "cabecera_bytes, cola_bytes, siguiente, confirmados, recibidos, ultimo_ok, " +
            "copia_local, estado, created_at"

    fun transferencia(id: String): Transferencia? = locked {
        db.consultar("SELECT $COLUMNAS_TRANSFERENCIA FROM transferencias WHERE id = ?", arrayOf(id)).use { c ->
            if (c.primera()) filaTransferencia(c) else null
        }
    }

    /** Las que siguen en marcha, mas antiguas primero: se atiende una a una. */
    fun transferenciasActivas(direccion: String, peerId: String? = null): List<Transferencia> = locked {
        val out = mutableListOf<Transferencia>()
        val sql = StringBuilder(
            "SELECT $COLUMNAS_TRANSFERENCIA FROM transferencias WHERE estado='activa' AND direccion = ?",
        )
        val args = mutableListOf<Any?>(direccion)
        if (peerId != null) { sql.append(" AND peer_id = ?"); args.add(peerId) }
        sql.append(" ORDER BY created_at")
        db.consultar(sql.toString(), args.toTypedArray()).use { c ->
            while (c.siguiente()) out.add(filaTransferencia(c))
        }
        out
    }

    fun avanzarTransferencia(id: String, siguiente: Int) = locked {
        db.ejecutar("UPDATE transferencias SET siguiente = ? WHERE id = ?", arrayOf<Any>(siguiente, id))
    }

    /** Un fragmento mas confirmado: mueve la ventana y reinicia el reloj del «se rinde». */
    fun confirmarFragmentoTransferencia(id: String) = locked {
        db.ejecutar(
            "UPDATE transferencias SET confirmados = confirmados + 1, ultimo_ok = ? WHERE id = ?",
            arrayOf<Any>(ahoraMs() / 1000.0, id),
        )
    }

    fun setEstadoTransferencia(id: String, estado: String) = locked {
        db.ejecutar("UPDATE transferencias SET estado = ? WHERE id = ?", arrayOf(estado, id))
    }

    /** Reanudar a mano una rendida: vuelve a activa sin perder por donde iba. */
    fun reactivarTransferencia(id: String) = locked {
        db.ejecutar(
            "UPDATE transferencias SET estado='activa', ultimo_ok = ? WHERE id = ?",
            arrayOf<Any>(ahoraMs() / 1000.0, id),
        )
    }

    fun borrarTransferencia(id: String) = locked {
        db.ejecutar("DELETE FROM transferencias WHERE id = ?", arrayOf(id))
    }

    /**
     * Marca el fragmento [indice] como escrito y devuelve cuantos van. El
     * mapa es un bit por fragmento; leerlo y reescribirlo entero cuesta
     * 1 280 B para 10 GB, que al lado de un fragmento de 1 MB no es nada.
     */
    fun marcarFragmentoRecibido(id: String, indice: Int, totalFrag: Int): Int = locked {
        val bytes = (totalFrag + 7) / 8
        val mapa = db.consultar("SELECT recibidos FROM transferencias WHERE id = ?", arrayOf(id)).use { c ->
            if (!c.primera()) return@locked 0
            val actual = if (c.esNulo(0)) null else c.bytes(0)
            if (actual != null && actual.size == bytes) actual else ByteArray(bytes)
        }
        if (indice in 0 until totalFrag) {
            mapa[indice / 8] = (mapa[indice / 8].toInt() or (1 shl (indice % 8))).toByte()
        }
        db.ejecutar(
            "UPDATE transferencias SET recibidos = ?, ultimo_ok = ? WHERE id = ?",
            arrayOf<Any>(mapa, ahoraMs() / 1000.0, id),
        )
        var n = 0
        for (b in mapa) n += (b.toInt() and 0xFF).countOneBits()
        n
    }

    /** true si ese fragmento ya se escribio (un reintento no vuelve a contarlo). */
    fun fragmentoRecibido(id: String, indice: Int): Boolean = locked {
        db.consultar("SELECT recibidos FROM transferencias WHERE id = ?", arrayOf(id)).use { c ->
            if (!c.primera() || c.esNulo(0)) return@locked false
            val mapa = c.bytes(0) ?: return@locked false
            val i = indice / 8
            i < mapa.size && (mapa[i].toInt() and (1 shl (indice % 8))) != 0
        }
    }

    /** Copias a la espera de que exista sesion con su destinatario. El texto
     * vive en la fila logica (el padre), de donde se recifra al llegar la
     * sesion — primera y unica vez que se cifra, solo que mas tarde. */
    data class DeferredCopy(
        val id: String,
        val parentId: String,
        val groupId: String,
        val body: String,
        val replyTo: String?,
        val ephemeralTtl: Int?,
        /** Las menciones del padre (1.19.0), para cifrar la copia con ellas si el miembro las lee. */
        val menciones: String? = null,
        /** 2.15 (§3.4): el eslabon anterior del padre, para que la copia diferida lleve la misma cadena. */
        val anteriorAutor: String? = null,
    )

    fun deferredCopiesFor(peerId: String): List<DeferredCopy> = locked {
        val result = mutableListOf<DeferredCopy>()
        db.consultar(
            "SELECT m.id, m.group_parent, p.peer_id, p.body, p.reply_to, m.ephemeral_ttl, p.menciones, p.anterior_autor " +
                "FROM messages m JOIN messages p ON p.id = m.group_parent " +
                "WHERE m.peer_id = ? AND m.msg_type='group_copy' AND m.state='sin_sesion'",
            arrayOf(peerId),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    DeferredCopy(
                        id = c.texto(0)!!,
                        parentId = c.texto(1)!!,
                        groupId = c.texto(2)!!,
                        body = if (c.esNulo(3)) "" else c.texto(3)!!,
                        replyTo = if (c.esNulo(4)) null else c.texto(4),
                        ephemeralTtl = if (c.esNulo(5)) null else c.entero(5),
                        menciones = if (c.esNulo(6)) null else c.texto(6),
                        anteriorAutor = if (c.esNulo(7)) null else c.texto(7),
                    ),
                )
            }
        }
        result
    }

    /** Borra UNA fila por id, sin arrastrar nada. Para reemplazar una copia
     * diferida por la copia real ya cifrada (que lleva otro id: el del Packet). */
    fun deleteMessageRow(id: String) = locked {
        db.ejecutar("DELETE FROM messages WHERE id = ?", arrayOf(id))
    }

    /** Cancela las copias pendientes hacia un miembro que salio del grupo.
     * Devuelve los padres afectados, para recalcular su estado agregado. */
    fun deleteGroupCopiesForPeer(groupId: String, peerId: String): List<String> = locked {
        val parents = mutableListOf<String>()
        db.consultar(
            "SELECT DISTINCT group_parent FROM messages WHERE peer_id = ? AND msg_type='group_copy' " +
                "AND state <> 'acked' AND group_parent IN (SELECT id FROM messages WHERE peer_id = ?)",
            arrayOf(peerId, groupId),
        ).use { c ->
            while (c.siguiente()) parents.add(c.texto(0)!!)
        }
        db.ejecutar(
            "DELETE FROM messages WHERE peer_id = ? AND msg_type='group_copy' AND state <> 'acked' " +
                "AND group_parent IN (SELECT id FROM messages WHERE peer_id = ?)",
            arrayOf(peerId, groupId),
        )
        parents
    }

    // ---------------- Grupos: huerfanos ----------------
    //
    // Un mensaje de grupo criptograficamente valido puede llegar antes que la
    // LISTA que legitima a su autor. Descartarlo seria perderlo para siempre
    // (la clave de mensaje ya se consumio y el reintento no descifra), asi
    // que se guarda invisible y se confirma; al validar una lista se
    // reprocesa. Caducan a la semana (ver purgeEphemeral) y tienen tope por
    // grupo para que nadie infle la base.

    // 2.15: con 200 miembros, una lista atascada deja muchos mas mensajes
    // esperandola; el tope sube en proporcion.
    private val MAX_HUERFANOS_POR_GRUPO = 2000

    /** true si se guardo; false si el tope lo descarto. */
    fun insertGroupOrphan(
        grupoMsgId: String,
        groupId: String,
        remitente: String,
        cuerpo: ByteArray,
    ): Boolean = locked {
        val count = db.consultar(
            "SELECT COUNT(*) FROM messages WHERE peer_id = ? AND msg_type='group_orphan'",
            arrayOf(groupId),
        ).use { c -> if (c.primera()) c.entero(0) else 0 }
        if (count >= MAX_HUERFANOS_POR_GRUPO) return@locked false
        db.ejecutar(
            """INSERT OR IGNORE INTO messages
               (id, peer_id, direction, ciphertext_blob, msg_type, bucket_size, state,
                attempt_count, created_at, read, remitente)
               VALUES (?, ?, 'incoming', ?, 'group_orphan', 'TEXT', 'acked', 0, ?, 1, ?)""",
            arrayOf(grupoMsgId, groupId, cuerpo, ahoraMs() / 1000.0, remitente),
        )
        true
    }

    data class GroupOrphan(val id: String, val remitente: String, val cuerpo: ByteArray)

    fun groupOrphans(groupId: String): List<GroupOrphan> = locked {
        val result = mutableListOf<GroupOrphan>()
        db.consultar(
            "SELECT id, remitente, ciphertext_blob FROM messages " +
                "WHERE peer_id = ? AND msg_type='group_orphan' ORDER BY created_at",
            arrayOf(groupId),
        ).use { c ->
            while (c.siguiente()) {
                result.add(GroupOrphan(c.texto(0)!!, c.texto(1) ?: "", c.bytes(2)!!))
            }
        }
        result
    }

    /** Un huerfano cuya lista llego se convierte en mensaje de verdad, en su
     * misma fila: conserva id (deduplicacion) y momento de llegada. */
    fun promoteOrphan(
        id: String, body: String, replyTo: String?, ephemeralTtl: Int?,
        menciones: String? = null, meMenciona: Boolean = false,
        anteriorAutor: String? = null, hueco: Boolean = false,
    ) = locked {
        db.ejecutar(
            "UPDATE messages SET msg_type='group_text', body = ?, reply_to = ?, ephemeral_ttl = ?, " +
                "menciones = ?, me_menciona = ?, read = 0, ciphertext_blob = x'', anterior_autor = ?, hueco = ? " +
                "WHERE id = ? AND msg_type='group_orphan'",
            arrayOf<Any?>(body, replyTo, ephemeralTtl, menciones, if (meMenciona) 1 else 0, anteriorAutor, if (hueco) 1 else 0, id),
        )
    }

    /** Lo que dura (ms) la nota de voz de grupo [id], o null si la fila no lo lleva. */
    fun duracionVoz(id: String): Int? = locked {
        db.consultar("SELECT duracion_ms FROM messages WHERE id = ?", arrayOf(id)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.entero(0) else null
        }
    }

    fun setDuracionVoz(id: String, ms: Int) = locked {
        db.ejecutar("UPDATE messages SET duracion_ms = ? WHERE id = ?", arrayOf<Any?>(ms, id))
    }

    /**
     * Un huerfano que era una nota de voz de grupo (§8.1) pasa a ser el
     * adjunto que es, en su misma fila: el fichero ya lo ha escrito quien
     * llama, con este mismo id.
     */
    fun promoteOrphanVoz(id: String, nombre: String, bucket: String, ephemeralTtl: Int?) = locked {
        db.ejecutar(
            "UPDATE messages SET msg_type='attachment', body = ?, bucket_size = ?, ephemeral_ttl = ?, " +
                "read = 0, ciphertext_blob = x'' WHERE id = ? AND msg_type='group_orphan'",
            arrayOf<Any?>(nombre, bucket, ephemeralTtl, id),
        )
    }

    // ---------------- Canales: publicador ----------------

    data class CanalPropio(
        val canalId: String,
        val nombre: String,
        val descripcion: String,
        val onion: String?,
        /** La siguiente secuencia libre (0 = ni la cabecera publicada aun). */
        val seqActual: Int,
        /** Sondeos atendidos en total. NO son lectores unicos: los lectores
         * son anonimos e indistinguibles entre si, a proposito. */
        val sondeos: Int,
        /** Bytes servidos en total: el coste del publicador, medido. */
        val bytesServidos: Long,
        val createdAt: Double,
        /** La foto del canal y la secuencia en que se publico (-1 = ninguna). */
        val foto: ByteArray? = null,
        val fotoSeq: Int = -1,
        /** Rotacion de clave (1.22.0, docs/diseno-canales-rotacion.md). En
         * que etapa esta el canal y desde que publicacion; 0/0 = nunca ha
         * rotado, que es como nacen y como se quedan si nadie toca nada. */
        val etapa: Int = 0,
        val etapaSeq: Int = 0,
        /** Por debajo de esta secuencia no se sirve nada: lo anterior a un
         * corte solo lo abren los lectores que el corte acaba de expulsar. */
        val corteSeq: Int = 0,
    )

    /** Avanza la etapa del canal. [corteSeq] solo cambia en un corte: marca
     * el suelo de lo que se sigue sirviendo. */
    fun setEtapaCanal(canalId: String, etapa: Int, etapaSeq: Int, corteSeq: Int) = locked {
        db.ejecutar(
            "UPDATE canales_propios SET etapa = ?, etapa_seq = ?, corte_seq = ? WHERE canal_id = ?",
            arrayOf<Any>(etapa, etapaSeq, corteSeq, canalId),
        )
    }

    /** El nombre y la descripcion del canal, cuando se republica su cabecera. */
    fun renombrarCanalPropio(canalId: String, nombre: String, descripcion: String) = locked {
        db.ejecutar(
            "UPDATE canales_propios SET nombre = ?, descripcion = ? WHERE canal_id = ?",
            arrayOf(nombre, descripcion, canalId),
        )
    }

    fun setCanalPropioFoto(canalId: String, foto: ByteArray?, seq: Int) = locked {
        db.ejecutar("UPDATE canales_propios SET foto = ?, foto_seq = ? WHERE canal_id = ?", arrayOf<Any?>(foto, seq, canalId))
    }

    fun crearCanalPropio(canalId: String, nombre: String, descripcion: String) = locked {
        db.ejecutar(
            "INSERT INTO canales_propios (canal_id, nombre, descripcion, created_at) VALUES (?, ?, ?, ?)",
            arrayOf<Any>(canalId, nombre, descripcion, ahoraMs() / 1000.0),
        )
    }

    fun setCanalOnion(canalId: String, onion: String) = locked {
        db.ejecutar("UPDATE canales_propios SET onion = ? WHERE canal_id = ?", arrayOf(onion, canalId))
    }

    /** Un sondeo atendido mas y sus bytes. Solo totales: nada por peticion. */
    fun registrarSondeoServido(canalId: String, bytes: Int) = locked {
        db.ejecutar(
            "UPDATE canales_propios SET sondeos = sondeos + 1, bytes_servidos = bytes_servidos + ? WHERE canal_id = ?",
            arrayOf<Any>(bytes, canalId),
        )
    }

    /** Bytes recibidos de un canal suscrito, y la fecha del ultimo sondeo
     * con respuesta (el dato del «no responde desde…»). */
    fun registrarSondeoRecibido(canalId: String, bytes: Int) = locked {
        db.ejecutar(
            "UPDATE suscripciones SET bytes_recibidos = bytes_recibidos + ?, ultimo_ok = ? WHERE canal_id = ?",
            arrayOf<Any>(bytes, ahoraMs() / 1000.0, canalId),
        )
    }

    /** El coste del abanico de un grupo, acumulado al encolar cada copia. */
    fun sumarBytesGrupo(groupId: String, bytes: Int) = locked {
        db.ejecutar(
            "UPDATE groups SET bytes_enviados = bytes_enviados + ? WHERE group_id = ?",
            arrayOf<Any>(bytes, groupId),
        )
    }

    /**
     * Recorta la historia servida: borra las publicaciones 1..desdeSeq-1.
     * La cabecera (seq 0) se conserva siempre — lleva el nombre firmado.
     * Gesto explicito del publicador; el diseño del lote 2 explica por que
     * esto no regala ninguna reescritura (el hueco sigue deteniendo a un
     * lector con historia verificada).
     */
    fun recortarPublicaciones(canalId: String, desdeSeq: Int) = locked {
        db.ejecutar(
            "DELETE FROM publicaciones WHERE canal_id = ? AND seq > 0 AND seq < ?",
            arrayOf<Any>(canalId, desdeSeq),
        )
    }

    /** Reengancha una suscripcion tras aceptar un recorte: borra lo local y
     * deja el cursor virgen para que el proximo sondeo haga TOFU. */
    fun resetSuscripcionCursor(canalId: String) = locked {
        db.ejecutar("DELETE FROM lecturas WHERE canal_id = ?", arrayOf(canalId))
        db.ejecutar(
            "UPDATE suscripciones SET ultimo_seq = -1, ultimo_hash = NULL, leido_hasta = 0 WHERE canal_id = ?",
            arrayOf(canalId),
        )
    }

    fun listCanalesPropios(): List<CanalPropio> = locked {
        val result = mutableListOf<CanalPropio>()
        db.consultar(
            "SELECT canal_id, nombre, descripcion, onion, seq_actual, sondeos, bytes_servidos, created_at, " +
                "foto, foto_seq, etapa, etapa_seq, corte_seq FROM canales_propios",
            emptyArray<String>(),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    CanalPropio(
                        canalId = c.texto(0)!!,
                        nombre = c.texto(1)!!,
                        descripcion = c.texto(2)!!,
                        onion = if (c.esNulo(3)) null else c.texto(3),
                        seqActual = c.entero(4),
                        sondeos = c.entero(5),
                        bytesServidos = c.largo(6),
                        createdAt = c.real(7),
                        foto = if (c.esNulo(8)) null else c.bytes(8),
                        fotoSeq = c.entero(9),
                        etapa = c.entero(10),
                        etapaSeq = c.entero(11),
                        corteSeq = c.entero(12),
                    ),
                )
            }
        }
        result
    }

    data class Publicacion(
        val seq: Int,
        val fecha: Double,
        val hash: ByteArray,
        val hashAnterior: ByteArray,
        val cuerpo: ByteArray,
        val firma: ByteArray,
        /** La etapa en la que salio: es SU clave la que la cifra al servir,
         * no la actual. Sin esto, republicar el archivo bajo la clave nueva
         * le daria al lector recien llegado justo lo que la etapa le quita. */
        val etapa: Int = 0,
        /** La firma ML-DSA-65 (2.0): viaja como sello de la respuesta que la sirve de ultima. */
        val firmaPq: ByteArray = ByteArray(0),
    )

    /** Anade una publicacion y avanza la secuencia, como una sola cosa. */
    fun appendPublicacion(
        canalId: String,
        seq: Int,
        fecha: Double,
        hash: ByteArray,
        hashAnterior: ByteArray,
        cuerpo: ByteArray,
        firma: ByteArray,
        etapa: Int = 0,
        firmaPq: ByteArray = ByteArray(0),
    ) = locked {
        db.ejecutar(
            "INSERT INTO publicaciones (canal_id, seq, fecha, hash, hash_anterior, cuerpo, firma, etapa, firma_pq) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf(canalId, seq, fecha, hash, hashAnterior, cuerpo, firma, etapa, firmaPq),
        )
        db.ejecutar(
            "UPDATE canales_propios SET seq_actual = ? WHERE canal_id = ?",
            arrayOf<Any>(seq + 1, canalId),
        )
    }

    /** Publicaciones desde una secuencia, en orden, acotadas. */
    fun publicacionesDesde(canalId: String, desdeSeq: Int, max: Int): List<Publicacion> = locked {
        val result = mutableListOf<Publicacion>()
        db.consultar(
            "SELECT seq, fecha, hash, hash_anterior, cuerpo, firma, etapa, firma_pq FROM publicaciones " +
                "WHERE canal_id = ? AND seq >= ? ORDER BY seq LIMIT ?",
            arrayOf(canalId, desdeSeq.toString(), max.toString()),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    Publicacion(
                        c.entero(0), c.real(1), c.bytes(2)!!, c.bytes(3)!!, c.bytes(4)!!, c.bytes(5)!!,
                        c.entero(6), c.bytes(7) ?: ByteArray(0),
                    ),
                )
            }
        }
        result
    }

    /** (seq, hash) de la ultima publicacion, o null si el canal esta vacio. */
    fun ultimaPublicacion(canalId: String): Pair<Int, ByteArray>? = locked {
        db.consultar(
            "SELECT seq, hash FROM publicaciones WHERE canal_id = ? ORDER BY seq DESC LIMIT 1",
            arrayOf(canalId),
        ).use { c -> if (c.primera()) c.entero(0) to c.bytes(1)!! else null }
    }

    fun borrarCanalPropio(canalId: String) = locked {
        db.ejecutar("DELETE FROM publicaciones WHERE canal_id = ?", arrayOf(canalId))
        db.ejecutar("DELETE FROM canales_propios WHERE canal_id = ?", arrayOf(canalId))
    }

    // ---------------- Pestañas de la lista ----------------

    // ---------------- Comodidad: silenciar, fijar, archivar, borrador ----------------

    /**
     * Estado local de un chat en la lista. Nada de esto viaja: silenciar no se
     * le notifica a nadie, fijar solo cambia el orden en esta pantalla y el
     * borrador es texto que aun no has mandado.
     *
     * El borrador se guarda en la base cifrada, igual que los mensajes. Es un
     * dato mas en disco: se borra al enviarlo, al borrar el chat y con el
     * borrado total. Vaciar la conversacion NO lo toca — es texto tuyo que
     * aun no has mandado, no historial.
     */
    data class EstadoChat(
        val silenciado: Boolean = false,
        val fijado: Boolean = false,
        val archivado: Boolean = false,
        val borrador: String = "",
        /** Nota privada sobre la conversacion (1.14.0): tuya, local, nunca viaja. */
        val nota: String = "",
    ) {
        /** true si no hay nada que guardar: la fila puede desaparecer. */
        val vacio: Boolean
            get() = !silenciado && !fijado && !archivado && borrador.isEmpty() && nota.isEmpty()
    }

    /** Todo el estado de una vez: la lista lo necesita entero en cada pasada. */
    fun estadoDeChats(): Map<String, EstadoChat> = locked {
        val result = mutableMapOf<String, EstadoChat>()
        db.consultar(
            "SELECT chat_id, silenciado, fijado, archivado, borrador, nota FROM chats_estado",
            emptyArray<String>(),
        ).use { c ->
            while (c.siguiente()) {
                result[c.texto(0)!!] = EstadoChat(
                    silenciado = c.entero(1) != 0,
                    fijado = c.entero(2) != 0,
                    archivado = c.entero(3) != 0,
                    borrador = c.texto(4).orEmpty(),
                    nota = c.texto(5).orEmpty(),
                )
            }
        }
        result
    }

    /**
     * Cambia una bandera. Si la fila queda a cero en todo se borra, para que
     * la tabla no acumule filas de chats que nadie ha tocado de verdad.
     */
    fun setEstadoChat(chatId: String, cambio: (EstadoChat) -> EstadoChat) = locked {
        val actual = leerEstado(chatId)
        val nuevo = cambio(actual)
        if (nuevo == actual) return@locked
        if (nuevo.vacio) {
            db.ejecutar("DELETE FROM chats_estado WHERE chat_id = ?", arrayOf(chatId))
        } else {
            db.ejecutar(
                """
                INSERT INTO chats_estado (chat_id, silenciado, fijado, archivado, borrador, nota)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                    silenciado = excluded.silenciado,
                    fijado     = excluded.fijado,
                    archivado  = excluded.archivado,
                    borrador   = excluded.borrador,
                    nota       = excluded.nota
                """.trimIndent(),
                arrayOf(
                    chatId,
                    if (nuevo.silenciado) 1 else 0,
                    if (nuevo.fijado) 1 else 0,
                    if (nuevo.archivado) 1 else 0,
                    nuevo.borrador,
                    nuevo.nota,
                ),
            )
        }
    }

    /** Se llama al borrar el chat: no dejar el borrador de una conversacion muerta. */
    fun borrarEstadoChat(chatId: String) = locked {
        db.ejecutar("DELETE FROM chats_estado WHERE chat_id = ?", arrayOf(chatId))
        // «Traducir siempre este chat» y el idioma recordado de quien escribía (docs/diseno-traduccion-chats.md §11):
        // las mismas claves que ServicioTraduccion.olvidarChat, para que ningún camino de borrado las deje atrás.
        db.ejecutar("DELETE FROM settings WHERE key IN (?, ?)", arrayOf("traduccion.siempre.$chatId", "traduccion.idioma.$chatId"))
    }

    /**
     * Todos los borradores fuera (2.22.1, §4.125): antes de una mudanza, que
     * copia el fichero de la base tal cual y un borrador **no viaja**. Lo
     * demas del estado del chat (silenciado, fijado, nota) se queda. Con
     * `secure_delete` las paginas viejas se sobrescriben, y el `checkpoint`
     * vacia el WAL si lo hubiera, para que tampoco quede alli.
     */
    fun borrarBorradores() = locked {
        db.ejecutar("UPDATE chats_estado SET borrador = '' WHERE borrador IS NOT NULL AND borrador != ''")
        db.ejecutar(SQL_ESTADO_VACIO)
        runCatching { db.consultar("PRAGMA wal_checkpoint(TRUNCATE)").use { it.siguiente() } }
    }

    private fun leerEstado(chatId: String): EstadoChat =
        db.consultar(
            "SELECT silenciado, fijado, archivado, borrador, nota FROM chats_estado WHERE chat_id = ?",
            arrayOf(chatId),
        ).use { c ->
            if (!c.primera()) EstadoChat()
            else EstadoChat(
                silenciado = c.entero(0) != 0,
                fijado = c.entero(1) != 0,
                archivado = c.entero(2) != 0,
                borrador = c.texto(3).orEmpty(),
                nota = c.texto(4).orEmpty(),
            )
        }

    data class Pestana(val id: String, val nombre: String, val orden: Int)

    fun crearPestana(id: String, nombre: String) = locked {
        val orden = db.consultar("SELECT COALESCE(MAX(orden), -1) + 1 FROM pestanas", emptyArray<String>())
            .use { c -> if (c.primera()) c.entero(0) else 0 }
        db.ejecutar(
            "INSERT INTO pestanas (id, nombre, orden, created_at) VALUES (?, ?, ?, ?)",
            arrayOf<Any>(id, nombre, orden, ahoraMs() / 1000.0),
        )
    }

    fun renombrarPestana(id: String, nombre: String) = locked {
        db.ejecutar("UPDATE pestanas SET nombre = ? WHERE id = ?", arrayOf(nombre, id))
    }

    /** Borra la pestaña y su pertenencia. Los chats no se tocan. */
    fun borrarPestana(id: String) = locked {
        db.ejecutar("DELETE FROM pestana_chats WHERE pestana_id = ?", arrayOf(id))
        db.ejecutar("DELETE FROM pestanas WHERE id = ?", arrayOf(id))
    }

    fun listPestanas(): List<Pestana> = locked {
        val result = mutableListOf<Pestana>()
        db.consultar("SELECT id, nombre, orden FROM pestanas ORDER BY orden", emptyArray<String>()).use { c ->
            while (c.siguiente()) result.add(Pestana(c.texto(0)!!, c.texto(1)!!, c.entero(2)))
        }
        result
    }

    fun chatsDePestana(id: String): Set<String> = locked {
        val result = mutableSetOf<String>()
        db.consultar("SELECT chat_id FROM pestana_chats WHERE pestana_id = ?", arrayOf(id)).use { c ->
            while (c.siguiente()) result.add(c.texto(0)!!)
        }
        result
    }

    fun setChatEnPestana(pestanaId: String, chatId: String, dentro: Boolean) = locked {
        if (dentro) {
            db.ejecutar(
                "INSERT OR IGNORE INTO pestana_chats (pestana_id, chat_id) VALUES (?, ?)",
                arrayOf(pestanaId, chatId),
            )
        } else {
            db.ejecutar(
                "DELETE FROM pestana_chats WHERE pestana_id = ? AND chat_id = ?",
                arrayOf(pestanaId, chatId),
            )
        }
    }

    // ---------------- Canales: lector ----------------

    data class Suscripcion(
        val canalId: String,
        val nombre: String,
        val nombreLocal: String?,
        val descripcion: String,
        val onion: String,
        /** Las claves del canal, aprendidas de su cabecera (2.0). Null hasta entonces. */
        val ed25519: ByteArray?,
        val mlDsa: ByteArray?,
        /** Lo que la invitacion anclo: el hash de esas claves. */
        val canalHash: ByteArray,
        val claveLectura: ByteArray,
        /** La ultima secuencia verificada; -1 = nada recibido aun. */
        val ultimoSeq: Int,
        /** El hash de esa secuencia: contra el encadena la siguiente. */
        val ultimoHash: ByteArray?,
        val sondeoFondo: Boolean,
        val ephemeralTtl: Int?,
        val leidoHasta: Int,
        /** Bytes recibidos en total: el coste del lector, medido. */
        val bytesRecibidos: Long,
        /** Fecha del ultimo sondeo con respuesta; null = nunca respondio. */
        val ultimoOk: Double?,
        val createdAt: Double,
        /** La foto del canal y la secuencia en que llego (-1 = ninguna). */
        val foto: ByteArray? = null,
        val fotoSeq: Int = -1,
        /** Cuantas derivaciones lleva la etapa en la que iba este lector,
         * contadas desde [claveLectura] (1.22.0). Es una pista para acertar
         * a la primera, no un dato del que dependa nada: la clave de entrada
         * es la que manda y no se toca nunca. */
        val etapas: Int = 0,
        /** La primera publicacion que abre la clave de entrada. */
        val desdeSeq: Int = 0,
        /** El canal corto: esta clave ya no abre nada nuevo y hace falta una
         * invitacion nueva. Lo ya leido se queda donde esta. */
        val caducada: Boolean = false,
        /** Suscripcion de PrivChat 1.x (2.0, §6.2): el canal ya no existe con esa clave. */
        val versionAnterior: Boolean = false,
    ) {
        /** Las claves del canal, o null si todavia no ha llegado ninguna cabecera. */
        val identidad: es.secureaudit.p2pmsg.protocol.Canal.IdentidadCanal?
            get() {
                val ed = ed25519 ?: return null
                val pq = mlDsa ?: return null
                return runCatching { es.secureaudit.p2pmsg.protocol.Canal.IdentidadCanal(ed, pq) }.getOrNull()
            }
    }

    /**
     * Alta o **re-alta** desde una invitacion. Si ya existe la fila y la
     * clave es distinta, es una invitacion nueva despues de un corte: se
     * reemplaza la clave y se **reinicia el cursor y el hash**. Sin eso, la
     * cadena no encajaria y el lector se quedaria parado creyendo que le han
     * recortado la historia.
     */
    fun crearSuscripcion(
        canalId: String,
        nombre: String,
        onion: String,
        canalHash: ByteArray,
        claveLectura: ByteArray,
        desdeSeq: Int = 0,
    ) = locked {
        val anterior = db.consultar(
            "SELECT clave_lectura FROM suscripciones WHERE canal_id = ?",
            arrayOf(canalId),
        ).use { c -> if (c.primera()) c.bytes(0) else null }
        if (anterior == null) {
            db.ejecutar(
                """INSERT INTO suscripciones
                   (canal_id, nombre, onion, canal_hash, clave_lectura, desde_seq, ultimo_seq, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                arrayOf(
                    canalId, nombre, onion, canalHash, claveLectura, desdeSeq,
                    desdeSeq - 1, ahoraMs() / 1000.0,
                ),
            )
        } else if (!anterior.contentEquals(claveLectura)) {
            db.ejecutar(
"""UPDATE suscripciones SET clave_lectura = ?, desde_seq = ?, etapas = 0,
                   caducada = 0, version_anterior = 0, ultimo_seq = ?, ultimo_hash = NULL, onion = ?,
                   canal_hash = ?
                   WHERE canal_id = ?""",
                arrayOf(claveLectura, desdeSeq, desdeSeq - 1, onion, canalHash, canalId),
            )
        }
    }

    /** Las claves del canal, aprendidas de su cabecera y ya contrastadas con el hash. */
    fun setSuscripcionIdentidad(canalId: String, ed25519: ByteArray, mlDsa: ByteArray) = locked {
        db.ejecutar(
            "UPDATE suscripciones SET ed25519 = ?, mldsa = ? WHERE canal_id = ?",
            arrayOf(ed25519, mlDsa, canalId),
        )
    }

    /** En que etapa iba el ultimo registro que abrio, para empezar por ahi
     * en el siguiente sondeo. */
    fun avanzarEtapaSuscripcion(canalId: String, etapas: Int) = locked {
        db.ejecutar(
            "UPDATE suscripciones SET etapas = ?, caducada = 0 WHERE canal_id = ?",
            arrayOf<Any>(etapas, canalId),
        )
    }

    fun setSuscripcionCaducada(canalId: String, caducada: Boolean) = locked {
        db.ejecutar(
            "UPDATE suscripciones SET caducada = ? WHERE canal_id = ?",
            arrayOf<Any>(if (caducada) 1 else 0, canalId),
        )
    }

    fun listSuscripciones(): List<Suscripcion> = locked {
        val result = mutableListOf<Suscripcion>()
        db.consultar(
            "SELECT canal_id, nombre, nombre_local, descripcion, onion, ed25519, clave_lectura, " +
                "ultimo_seq, ultimo_hash, sondeo_fondo, ephemeral_ttl, leido_hasta, " +
                "bytes_recibidos, ultimo_ok, created_at, foto, foto_seq, " +
                "etapas, desde_seq, caducada, mldsa, canal_hash, version_anterior FROM suscripciones",
            emptyArray<String>(),
        ).use { c ->
            while (c.siguiente()) {
                result.add(
                    Suscripcion(
                        canalId = c.texto(0)!!,
                        nombre = c.texto(1)!!,
                        nombreLocal = if (c.esNulo(2)) null else c.texto(2),
                        descripcion = c.texto(3)!!,
                        onion = c.texto(4)!!,
                        ed25519 = if (c.esNulo(5)) null else c.bytes(5),
                        claveLectura = c.bytes(6)!!,
                        ultimoSeq = c.entero(7),
                        ultimoHash = if (c.esNulo(8)) null else c.bytes(8),
                        sondeoFondo = c.entero(9) != 0,
                        ephemeralTtl = if (c.esNulo(10)) null else c.entero(10),
                        leidoHasta = c.entero(11),
                        bytesRecibidos = c.largo(12),
                        ultimoOk = if (c.esNulo(13)) null else c.real(13),
                        createdAt = c.real(14),
                        foto = if (c.esNulo(15)) null else c.bytes(15),
                        fotoSeq = c.entero(16),
                        etapas = c.entero(17),
                        desdeSeq = c.entero(18),
                        caducada = c.entero(19) != 0,
                        mlDsa = if (c.esNulo(20)) null else c.bytes(20),
                        // Una suscripcion de 1.x no tiene hash: se le pone uno
                        // vacio, y como esta marcada version_anterior no se
                        // sondea nunca.
                        canalHash = c.bytes(21) ?: ByteArray(0),
                        versionAnterior = c.entero(22) != 0,
                    ),
                )
            }
        }
        result
    }

    fun suscripcion(canalId: String): Suscripcion? =
        listSuscripciones().firstOrNull { it.canalId == canalId }

    /** Cursor de la cadena verificada, y de paso el nombre firmado si llego. */
    fun avanzarSuscripcion(
        canalId: String,
        ultimoSeq: Int,
        ultimoHash: ByteArray,
        nombre: String?,
        descripcion: String?,
    ) = locked {
        db.ejecutar(
            "UPDATE suscripciones SET ultimo_seq = ?, ultimo_hash = ? WHERE canal_id = ?",
            arrayOf(ultimoSeq, ultimoHash, canalId),
        )
        if (nombre != null) {
            db.ejecutar(
                "UPDATE suscripciones SET nombre = ?, descripcion = ? WHERE canal_id = ?",
                arrayOf(nombre, descripcion.orEmpty(), canalId),
            )
        }
    }

    fun borrarLectura(canalId: String, seq: Int) = locked {
        db.ejecutar("DELETE FROM lecturas WHERE canal_id = ? AND seq = ?", arrayOf<Any>(canalId, seq))
    }

    fun setSuscripcionFoto(canalId: String, foto: ByteArray?, seq: Int) = locked {
        db.ejecutar("UPDATE suscripciones SET foto = ?, foto_seq = ? WHERE canal_id = ?", arrayOf<Any?>(foto, seq, canalId))
    }

    fun setSuscripcionNombreLocal(canalId: String, nombre: String?) = locked {
        db.ejecutar("UPDATE suscripciones SET nombre_local = ? WHERE canal_id = ?", arrayOf(nombre, canalId))
    }

    fun setSuscripcionSondeoFondo(canalId: String, activo: Boolean) = locked {
        db.ejecutar(
            "UPDATE suscripciones SET sondeo_fondo = ? WHERE canal_id = ?",
            arrayOf<Any>(if (activo) 1 else 0, canalId),
        )
    }

    fun setSuscripcionEphemeralTtl(canalId: String, seconds: Int?) = locked {
        db.ejecutar(
            "UPDATE suscripciones SET ephemeral_ttl = ? WHERE canal_id = ?",
            arrayOf<Any?>(seconds, canalId),
        )
    }

    fun insertarLectura(canalId: String, seq: Int, fecha: Double, cuerpo: ByteArray, hash: ByteArray) = locked {
        db.ejecutar(
            """INSERT OR IGNORE INTO lecturas (canal_id, seq, fecha, cuerpo, hash, llegada)
               VALUES (?, ?, ?, ?, ?, ?)""",
            arrayOf(canalId, seq, fecha, cuerpo, hash, ahoraMs() / 1000.0),
        )
    }

    data class Lectura(val seq: Int, val fecha: Double, val cuerpo: ByteArray)

    /** Lo leido de un canal, en orden. La cabecera (seq 0) no se pinta. */
    fun lecturas(canalId: String): List<Lectura> = locked {
        val result = mutableListOf<Lectura>()
        db.consultar(
            "SELECT seq, fecha, cuerpo FROM lecturas WHERE canal_id = ? AND seq > 0 ORDER BY seq",
            arrayOf(canalId),
        ).use { c ->
            while (c.siguiente()) result.add(Lectura(c.entero(0), c.real(1), c.bytes(2)!!))
        }
        result
    }

    fun marcarCanalLeido(canalId: String): Boolean = locked {
        val tope = db.consultar(
            "SELECT MAX(seq) FROM lecturas WHERE canal_id = ?",
            arrayOf(canalId),
        ).use { c -> if (c.primera() && !c.esNulo(0)) c.entero(0) else 0 }
        val cambia = db.consultar(
            "SELECT 1 FROM suscripciones WHERE canal_id = ? AND leido_hasta < ?",
            arrayOf(canalId, tope.toString()),
        ).use { it.primera() }
        if (cambia) {
            db.ejecutar(
                "UPDATE suscripciones SET leido_hasta = ? WHERE canal_id = ?",
                arrayOf<Any>(tope, canalId),
            )
        }
        cambia
    }

    /** Publicaciones sin leer por canal (la cabecera no cuenta). */
    fun sinLeerPorCanal(): Map<String, Int> = locked {
        val out = mutableMapOf<String, Int>()
        db.consultar(
            "SELECT l.canal_id, COUNT(*) FROM lecturas l JOIN suscripciones s ON s.canal_id = l.canal_id " +
                "WHERE l.seq > s.leido_hasta AND l.seq > 0 GROUP BY l.canal_id",
            emptyArray(),
        ).use { c ->
            while (c.siguiente()) out[c.texto(0)!!] = c.entero(1)
        }
        out
    }

    fun borrarSuscripcion(canalId: String) = locked {
        db.ejecutar("DELETE FROM lecturas WHERE canal_id = ?", arrayOf(canalId))
        db.ejecutar("DELETE FROM suscripciones WHERE canal_id = ?", arrayOf(canalId))
    }

    fun vaciarLecturas(canalId: String) = locked {
        // Se conserva la cabecera (seq 0): el nombre firmado no es historia.
        db.ejecutar("DELETE FROM lecturas WHERE canal_id = ? AND seq > 0", arrayOf(canalId))
    }

    /** El purgado efimero de las lecturas de canal: retencion local por
     * suscripcion, contada desde la LLEGADA (no la fecha del publicador, que
     * la controla otro). Lo llama purgeEphemeral del motor. */
    fun purgarLecturasEfimeras(): Int = locked {
        val now = ahoraMs() / 1000.0
        var total = 0
        for (s in listSuscripciones()) {
            val ttl = s.ephemeralTtl ?: continue
            db.consultar(
                "SELECT COUNT(*) FROM lecturas WHERE canal_id = ? AND seq > 0 AND llegada + ? <= CAST(? AS REAL)",
                arrayOf(s.canalId, ttl.toString(), now.toString()),
            ).use { c -> if (c.primera()) total += c.entero(0) }
            db.ejecutar(
                "DELETE FROM lecturas WHERE canal_id = ? AND seq > 0 AND llegada + ? <= CAST(? AS REAL)",
                arrayOf(s.canalId, ttl.toString(), now),
            )
        }
        total
    }

    /**
     * Recifra la base con otra passphrase (PRAGMA rekey de SQLCipher) y la
     * reconstruye con VACUUM.
     *
     * El rekey por si solo reescribe las paginas en uso, pero deja el fichero
     * con el mismo tamano: las paginas libres pueden seguir conteniendo
     * ciphertext de la clave anterior. VACUUM reconstruye la base entera, y
     * como secure_delete esta activo, lo que se libera se sobrescribe.
     *
     * Lo que esto NO puede garantizar: que el bloque fisico de flash quede
     * limpio. El wear levelling del propio almacenamiento puede conservar una
     * copia del bloque antiguo fuera del alcance del sistema de ficheros. Es un
     * limite del hardware, no de SQLCipher, y conviene no venderlo como
     * borrado seguro absoluto.
     *
     * Tarda proporcionalmente al tamano de la base: fuera del hilo principal.
     */
    fun changePassphrase(newPassphrase: CharArray) = locked { db.cambiarPassphrase(newPassphrase) }

    // ---------------- Recifrado en sitio con vuelta atras (fallo 124) ----------------

    /**
     * Recifra la base EN SITIO con una copia previa para volver atras
     * (docs/diagnostico-fluidez-calculadora.md §7.1-7.3): bajo el cerrojo,
     * `wal_checkpoint(TRUNCATE)`, cierre de la conexion, fuera los auxiliares
     * `-wal/-shm/-journal`, copia a `<base>.antes` con fsync y renombrado
     * atomico (si existe, esta entera), `rekey` sobre
     * una conexion con la passphrase [actual] (sin VACUUM), y reapertura con
     * [nueva] comprobando el esquema. Si algo falla, se restaura `.antes` y se
     * vuelve a abrir con [actual] antes de relanzar: la base queda como
     * estaba. `.antes` se conserva hasta [asentarRecifrado] o
     * [deshacerRecifrado]; en un arranque, [restaurarAntesSiHay] sabe que
     * hacer con el.
     *
     * No es `sqlcipher_export` a un fichero aparte porque ese export no existe
     * en el driver JDBC del escritorio y el demonio (revision §2.1), y el
     * mecanismo tiene que ser el mismo en todas las plataformas.
     */
    fun recifrarEnSitio(actual: CharArray, nueva: CharArray, ruta: Fichero, reabrir: (CharArray) -> Almacen) = locked {
        runCatching { db.consultar("PRAGMA wal_checkpoint(TRUNCATE)").use { it.primera() } }
        db.cerrar()
        borrarAuxiliares(ruta)
        val antes = copiaAntes(ruta)
        if (antes.exists()) antes.delete()
        // Al lado y renombrada: `.antes` solo existe entera. Con el nombre
        // definitivo, una muerte a mitad de esta copia dejaba una copia parcial
        // que el arranque restauraba ENCIMA de la base buena: base corrupta o,
        // con 0 bytes, vacia y sin error (autoprueba con muerte real, 09-11).
        val parcial = copiaAntesParcial(ruta)
        if (parcial.exists()) parcial.delete()
        ruta.copiarA(parcial)
        renombrarEncima(parcial, antes)
        try {
            val a = reabrir(actual)
            try {
                a.cambiarPassphrase(nueva)
            } finally {
                a.cerrar()
            }
            borrarAuxiliares(ruta)
            val n = reabrir(nueva)
            try {
                tocarEsquema(n)
            } catch (e: Exception) {
                runCatching { n.cerrar() }
                throw e
            }
            db = n
        } catch (e: Exception) {
            borrarAuxiliares(ruta)
            antes.copiarA(ruta)
            antes.delete()
            db = reabrir(actual)
            throw e
        }
    }

    /** El recifrado se da por bueno: fuera la copia previa y, como mejor esfuerzo, `VACUUM`. */
    fun asentarRecifrado(ruta: Fichero) = locked {
        copiaAntes(ruta).delete()
        runCatching { db.compactar() }
    }

    /** Vuelta atras tras un [recifrarEnSitio] que si termino (porque fallo otra cosa despues). */
    fun deshacerRecifrado(actual: CharArray, ruta: Fichero, reabrir: (CharArray) -> Almacen) = locked {
        val antes = copiaAntes(ruta)
        if (!antes.exists()) return@locked
        db.cerrar()
        borrarAuxiliares(ruta)
        antes.copiarA(ruta)
        antes.delete()
        db = reabrir(actual)
    }

    // ---------------- Copia periodica y restauracion (docs/diseno-copia-periodica.md) ----------------

    /** Todo [block] con el cerrojo del almacen cogido: nadie mas escribe mientras (el modo «completar»). */
    fun <T> exclusivo(block: () -> T): T = locked(block)

    /** SQL directo para quien copia filas entre bases ([es.secureaudit.privchat.copia.Completar]). */
    internal fun ejecutarCrudo(sql: String, args: Array<out Any?> = emptyArray()) = locked { db.ejecutar(sql, args) }

    internal fun consultarCrudo(sql: String, args: Array<out Any?> = emptyArray()): Filas = db.consultar(sql, args)

    /**
     * Una instantanea consistente de la base en [destino] (`VACUUM INTO`):
     * completa, sin `-wal` y **cifrada con la misma clave** (SQLCipher 4.5+
     * y SQLite3MultipleCiphers lo garantizan; lo comprueba `CopiaTest`
     * abriendola con esa clave). Es la base que entra en una copia de
     * seguridad (§1.2) y la instantanea previa del modo «completar» (§3.4).
     */
    fun instantaneaEn(destino: Fichero) = locked {
        if (destino.exists()) destino.delete()
        db.ejecutar("VACUUM INTO '" + destino.absolutePath.replace("'", "''") + "'")
    }

    fun setCuarentena(peerId: String, en: Boolean) = locked {
        db.ejecutar("UPDATE contacts SET cuarentena = ? WHERE peer_id = ?", arrayOf(if (en) 1 else 0, peerId))
    }

    /** Los contactos cuya sesion esta en cuarentena. */
    fun enCuarentena(): List<String> = locked {
        val out = mutableListOf<String>()
        db.consultar("SELECT peer_id FROM contacts WHERE cuarentena <> 0 AND caducado = 0", emptyArray()).use { c ->
            while (c.siguiente()) out.add(c.texto(0)!!)
        }
        out
    }

    /** Al restaurar: toda sesion viva pasa a cuarentena. Devuelve cuantas. */
    fun ponerEnCuarentenaConSesion(excepto: String): Int = locked {
        db.ejecutar(
            "UPDATE contacts SET cuarentena = 1 WHERE ratchet_state IS NOT NULL AND caducado = 0 AND peer_id <> ?",
            arrayOf(excepto),
        )
        db.consultar("SELECT count(*) FROM contacts WHERE cuarentena <> 0 AND caducado = 0", emptyArray()).use { c ->
            if (c.siguiente()) c.entero(0) else 0
        }
    }

    /** Al restaurar (§2.6): toda invitacion abierta deja de valer. Devuelve cuantas se revocaron. */
    fun revocarInvitacionesSinUsar(): Int = locked {
        val n = db.consultar("SELECT count(*) FROM invitations WHERE used_by IS NULL AND revoked = 0", emptyArray()).use { c ->
            if (c.siguiente()) c.entero(0) else 0
        }
        db.ejecutar("UPDATE invitations SET revoked = 1 WHERE used_by IS NULL AND revoked = 0")
        n
    }

    /** Lo que hay, para el manifiesto (§3.2) y la pantalla de «que hay dentro». */
    fun recuentoParaCopia(): Copia.Recuento = locked { PurgaCopia.recuento(db) }

    /** Un adjunto candidato a ir en la copia: el fichero se llama como el mensaje. */
    data class AdjuntoParaCopia(val id: String, val conversacion: String, val createdAt: Double)

    /** Los adjuntos no efimeros, del mas reciente al mas antiguo (§1.3). */
    fun adjuntosParaCopia(): List<AdjuntoParaCopia> = locked {
        val out = mutableListOf<AdjuntoParaCopia>()
        db.consultar(
            "SELECT id, peer_id, created_at FROM messages WHERE ephemeral_ttl IS NULL " +
                "AND msg_type IN ('attachment', 'voz') ORDER BY created_at DESC",
            emptyArray(),
        ).use { c ->
            while (c.siguiente()) out.add(AdjuntoParaCopia(c.texto(0)!!, c.texto(1)!!, c.real(2)))
        }
        out
    }

    /** Cuando fue el ultimo mensaje con cada contacto: el orden en que se rehacen las sesiones (§2.2). */
    fun ultimaActividadPorContacto(): Map<String, Double> = locked {
        val out = HashMap<String, Double>()
        db.consultar("SELECT peer_id, MAX(created_at) FROM messages GROUP BY peer_id", emptyArray()).use { c ->
            while (c.siguiente()) out[c.texto(0)!!] = c.real(1)
        }
        out
    }

    fun borrarAjuste(key: String) = locked { db.ejecutar("DELETE FROM settings WHERE key = ?", arrayOf(key)) }

    /** Borra los ajustes cuya clave empieza por [prefijo]. */
    fun borrarAjustes(prefijo: String) = locked {
        db.ejecutar("DELETE FROM settings WHERE key LIKE ?", arrayOf(prefijo.replace("%", "\\%").replace("_", "\\_") + "%"))
    }

    /** Un texto 1:1 escrito en cuarentena: espera sin cifrar a que la sesion se rehaga. */
    data class TextoDiferido(val id: String, val body: String, val replyTo: String?)

    fun textosDiferidos(peerId: String): List<TextoDiferido> = locked {
        val out = mutableListOf<TextoDiferido>()
        db.consultar(
            "SELECT id, body, reply_to FROM messages WHERE peer_id = ? AND direction = 'outgoing' " +
                "AND state = 'sin_sesion' AND group_parent IS NULL AND msg_type = 'text' ORDER BY created_at, id",
            arrayOf(peerId),
        ).use { c ->
            while (c.siguiente()) out.add(TextoDiferido(c.texto(0)!!, c.texto(1) ?: "", if (c.esNulo(2)) null else c.texto(2)))
        }
        out
    }

    /** El texto diferido, ya cifrado: entra en la cola como uno normal. */
    fun activarDiferido(msgId: String, blob: ByteArray, bucket: String) = locked {
        db.ejecutar(
            "UPDATE messages SET ciphertext_blob = ?, bucket_size = ?, attempt_count = 0, entregas = 0, primera_entrega = NULL, state = 'pending', " +
                "next_retry_at = ? WHERE id = ?",
            arrayOf<Any?>(blob, bucket, ahoraMs() / 1000.0, msgId),
        )
    }

    /** Todos los peer_id de la tabla de contactos (vivos y caducados). */
    fun peerIdsConocidos(): Set<String> = locked {
        val out = HashSet<String>()
        db.consultar("SELECT peer_id FROM contacts", emptyArray()).use { c -> while (c.siguiente()) out.add(c.texto(0)!!) }
        out
    }

    fun groupIds(): Set<String> = locked {
        val out = HashSet<String>()
        db.consultar("SELECT group_id FROM groups", emptyArray()).use { c -> while (c.siguiente()) out.add(c.texto(0)!!) }
        out
    }

    fun fotoDeContacto(peerId: String): ByteArray? = locked {
        db.consultar("SELECT foto FROM contacts WHERE peer_id = ?", arrayOf(peerId)).use { c ->
            if (c.primera() && !c.esNulo(0)) c.bytes(0) else null
        }
    }

    fun close() = locked { db.cerrar() }
    // ---------------- Migracion a 2.0 (docs/diseno-firmas-postcuanticas.md §6) ----------------

    /**
     * Todo lo de la identidad de 1.x pasa a solo lectura: contactos y
     * grupos `caducado`, suscripciones `version_anterior`. Se limpian las
     * sesiones, los handshakes y las invitaciones, que ya no valen; se dejan
     * los mensajes, que si. Las despedidas se encolaron ANTES de esto, con
     * las sesiones todavia vivas.
     */
    fun archivarTodoDe1x() = locked {
        db.ejecutar(
            "UPDATE contacts SET caducado = 1, ratchet_state = NULL, pending_handshake = NULL, " +
                "peer_invite_id = NULL, my_invite_id = NULL, peer_bundle = NULL, fallos_sesion = 0, " +
                "pendiente_invite_id = NULL, pendiente_hash = NULL",
        )
        db.ejecutar("UPDATE groups SET caducado = 1")
        db.ejecutar("UPDATE suscripciones SET caducada = 1, version_anterior = 1")
        db.ejecutar("DELETE FROM invitations")
        db.ejecutar("DELETE FROM received_envelopes")
        db.ejecutar("DELETE FROM group_peticiones")
        db.ejecutar("DELETE FROM transferencias")
        // Lo que esperaba en la cola hacia sesiones que ya no existen no puede
        // entregarse: se marca, no se borra, para que la conversacion diga la
        // verdad. Las despedidas llevan su propio tipo y siguen vivas.
        db.ejecutar(
            "UPDATE messages SET state = 'failed' WHERE direction = 'out' AND state <> 'acked' " +
                "AND msg_type <> '$TIPO_DESPEDIDA'",
        )
    }

    /**
     * Los contactos con sesion viva y direccion: a quienes se puede despedir.
     * La forma de la direccion no se mira aqui: la enruta el transporte, y
     * el peer de prueba (loopback) merece la misma despedida que un onion.
     */
    fun contactosParaDespedida(): List<StoredContact> = locked {
        consultarContactos("caducado = 0 AND ratchet_state IS NOT NULL AND onion_address IS NOT NULL AND onion_address <> ''")
    }

    /** Un chat de 1.x recolocado bajo un id nuevo: pestañas y estado siguen al canal recreado. */
    fun reasignarChatId(viejo: String, nuevo: String) = locked {
        db.ejecutar("UPDATE OR IGNORE pestana_chats SET chat_id = ? WHERE chat_id = ?", arrayOf(nuevo, viejo))
        db.ejecutar("DELETE FROM pestana_chats WHERE chat_id = ?", arrayOf(viejo))
        db.ejecutar("UPDATE OR IGNORE chats_estado SET chat_id = ? WHERE chat_id = ?", arrayOf(nuevo, viejo))
        db.ejecutar("DELETE FROM chats_estado WHERE chat_id = ?", arrayOf(viejo))
        val fondo = getSetting("fondo_$viejo")
        if (fondo != null) {
            setSetting("fondo_$nuevo", fondo)
            setSetting("fondo_$viejo", "")
        }
    }

    companion object {
        /** msg_type de la despedida de la migracion: una fila saliente normal que la cola reintenta. */
        const val TIPO_DESPEDIDA = "despedida_2_0"

        fun copiaAntes(ruta: Fichero): Fichero = Fichero(ruta.parentFile, ruta.name + ".antes")

        /** Donde se escribe [copiaAntes] hasta estar entera: nunca se restaura, solo se tira. */
        private fun copiaAntesParcial(ruta: Fichero): Fichero = Fichero(ruta.parentFile, ruta.name + ".antes.tmp")

        /** Los auxiliares de SQLite de [ruta]: paginas con la clave de antes que no deben aplicarse a un fichero recifrado. */
        fun borrarAuxiliares(ruta: Fichero) {
            for (sufijo in listOf("-wal", "-shm", "-journal")) {
                val f = Fichero(ruta.parentFile, ruta.name + sufijo)
                if (f.exists()) f.delete()
            }
        }

        /**
         * En un arranque: si quedo `<base>.antes`, el cambio no se asento.
         * Con [restaurar] = true se pone la copia previa en su sitio; si no,
         * solo se tira. Devuelve true si habia copia previa.
         */
        fun restaurarAntesSiHay(ruta: Fichero, restaurar: Boolean): Boolean {
            copiaAntesParcial(ruta).let { if (it.exists()) it.delete() }
            val antes = copiaAntes(ruta)
            if (!antes.exists()) return false
            if (restaurar) {
                borrarAuxiliares(ruta)
                antes.copiarA(ruta)
            }
            antes.delete()
            return true
        }

        /** Lee el esquema: lo que obliga a SQLite a descifrar una pagina y fallar si la clave no es la suya. */
        fun tocarEsquema(almacen: Almacen) {
            almacen.consultar("SELECT count(*) FROM sqlite_master").use { it.primera() }
        }
    }
}

/** Separador de las opciones de una encuesta en la base: un control que ningun texto teclea. */
/**
 * Lo que vive la señalización de una llamada en la cola (docs/diseno-videollamadas.md
 * §15.2): pasado esto, la llamada ya ha caducado por plazo (sin respuesta en 60 s)
 * y reenviarla solo haría sonar un teléfono por nada.
 */
const val VIDA_SENALIZACION_LLAMADA_S = 90.0

/** Ya se ha hecho el paso a la disponibilidad de llamadas por chat. */
private const val CLAVE_LLAMADAS_POR_CHAT = "llamadas.por_chat_migrado"

private const val SEP_OPCIONES = "\u001F"

private const val COLUMNAS_AGENDA =
    "msg_id, tipo, dia_entero, cuando_local, zona, duracion_min, regla, excepciones, avisos, " +
        "proximo, avisado, pospuesto, hecha, hecha_hasta, etiqueta"
