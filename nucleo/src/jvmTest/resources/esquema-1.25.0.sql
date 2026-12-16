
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

CREATE TABLE IF NOT EXISTS group_members (
    group_id   TEXT NOT NULL,
    peer_id    TEXT NOT NULL,
    ed25519    BLOB NOT NULL,
    x25519     BLOB NOT NULL,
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

CREATE TABLE IF NOT EXISTS suscripciones (
    canal_id      TEXT PRIMARY KEY,
    nombre        TEXT NOT NULL,
    nombre_local  TEXT,
    descripcion   TEXT NOT NULL DEFAULT '',
    onion         TEXT NOT NULL,
    ed25519       BLOB NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_messages_state ON messages(state, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_messages_peer ON messages(peer_id, created_at);
CREATE INDEX IF NOT EXISTS idx_received_envelopes_age ON received_envelopes(created_at);
