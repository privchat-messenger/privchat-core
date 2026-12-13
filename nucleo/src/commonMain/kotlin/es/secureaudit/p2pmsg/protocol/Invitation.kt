package es.secureaudit.p2pmsg.protocol

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.FirmaHibrida
import es.secureaudit.p2pmsg.crypto.MlKem
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.PublicIdentity
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes
import es.secureaudit.p2pmsg.comun.latin1
import es.secureaudit.p2pmsg.comun.igualesTiempoConstante
import es.secureaudit.p2pmsg.comun.Base64Url
import es.secureaudit.p2pmsg.comun.aHex

/**
 * Invitación: el paquete que un peer entrega a otro *fuera de banda* (QR, o
 * copiado por otro canal) para que pueda iniciar el PQXDH.
 *
 * Aquí es donde se paga la ausencia de servidor. Signal publica los prekey
 * bundles en su servidor, así que basta con conocer un número de teléfono.
 * Sin servidor, alguien tiene que transportar el bundle, y ese alguien es el
 * usuario (§4.3 y §5.1 del documento de diseño).
 *
 * **Cada invitación lleva su propio `invite_id`**, y esa es la pieza que
 * convierte "un código para todo el mundo" en "un código para Ana". Quien te
 * escribe devuelve el identificador de la invitación que usó y la app puede
 * ponerle el nombre que tú le diste al crearla. Viaja dentro del bloque de
 * handshake, que va sellado.
 *
 * ## Dos formas del mismo objeto (PrivChat 2.0, docs/diseno-firmas-postcuanticas.md §4.1–4.3)
 *
 * Con la clave ML-DSA-65 dentro de la identidad, la invitación entera son
 * **6850 bytes**: diecisiete códigos QR, que es una cantidad que empuja a la
 * gente a pasarse el texto por otra aplicación, y eso sí es una rebaja real.
 * Así que:
 *
 * - **Completa** (`PCI` v4): autocontenida, funciona sin conexión. Es el texto
 *   pegable, lo que viaja en las presentaciones de grupo, lo que se guarda
 *   para rehacer una sesión y lo que responde la petición por el onion.
 *
 *     "PCI"(3) | 04 | invite_id(16) | ed25519(32) | ml_dsa(1952) | x25519(32) |
 *     spk(32) | kem(1184) | n_otp(1) | otp*32 | firma_hibrida(3373) |
 *     len_nombre(1) | nombre | len_direccion(1) | direccion
 *
 *   Y desde la 2.2 la **v5** (docs/diseno-cierre-criptografia.md §8.3), la
 *   que se copia y la que se sirve a quien sabe leerla: igual, con
 *   `capacidades(1) | caduca(4)` entre `kem` y `n_otp`, y la firma que va es
 *   la v3, que los cubre. Las OTP ya no son diez compartidas: el texto lleva
 *   cero y la respuesta por Tor una, nueva, de un solo uso de verdad (§5.3).
 *
 * - **Compacta** (`PCK` v1): lo que va en el QR. **Un solo código** de 41
 *   módulos (hoy son cuatro de 71). Lleva el compromiso de la identidad —el
 *   mismo hash del que sale el peer_id— y el resto se **pide al onion** del
 *   invitador ([encodePeticion]/[decodeRespuesta]) y se comprueba contra ese
 *   hash: 256 bits atan lo mismo que llevar las claves enteras.
 *
 *     "PCK"(3) | 01 | invite_id(16) | id_hash(32) | len_direccion(1) | direccion
 *
 * El texto no es secreto —solo contiene claves públicas— pero sí es
 * *auténtico* en un sentido limitado: las prekeys van firmadas por la
 * identidad, así que se detecta si alguien las manipula por el camino. Lo que
 * la firma NO detecta es que la invitación entera sea de un impostor; para
 * eso está la comparación de la huella.
 */
object Invitation {

    private val MAGIC = "PCI".encodeToByteArray()

    // ---------------- El enlace (docs/diseno-enlace-invitacion.md) ----------------

    /**
     * Donde vive el enlace de invitación: la forma compacta, en base64url,
     * detrás de la almohadilla. El fragmento no se envía nunca al servidor,
     * así que la web solo ve `GET /i`, y eso solo cuando no hay app. Este es
     * el prefijo del inglés (la raíz de la web); los otros tres idiomas
     * llevan su carpeta delante de `/i` ([prefijoEnlace]).
     */
    const val ENLACE_PREFIJO = "https://privchat.wiki/i#"

    /** El sitio: `https`, nuestro dominio y nada más (sin `www.`, sin puerto). */
    private const val ENLACE_SITIO = "https://privchat.wiki/"

    /**
     * Los idiomas de la web con página `/i` propia además del inglés
     * (`/es/i`, `/ru/i`, `/zh/i`). Si la app está en otro idioma, el enlace
     * va en inglés. Cada uno de estos tiene que estar también en el
     * `intent-filter` de Android y en el AASA de Apple.
     */
    val IDIOMAS_ENLACE: Set<String> = setOf("es", "ru", "zh")

    /** El esquema propio, solo donde no hay `https` verificado (Linux, el msi de Windows, macOS). */
    const val ESQUEMA = "privchat:"

    /**
     * El idioma con el que sale el enlace a partir del de la app en ese
     * momento (`es-ES`, `zh-Hans`, `ru`…): uno de [IDIOMAS_ENLACE] o `en`.
     * Es el idioma **de quien invita**, nunca el del contacto ni nada que
     * viaje en la compacta: quien lo abre sin la app ve la página en el idioma
     * del que se lo mandó, que es lo único que la app sabe de él.
     */
    fun idiomaDelEnlace(idiomaApp: String?): String =
        idiomaApp.orEmpty().trim().lowercase().split('-', '_').first().takeIf { it in IDIOMAS_ENLACE } ?: "en"

    /** El prefijo del enlace para un idioma de la app: `https://privchat.wiki/i#` o `https://privchat.wiki/<xx>/i#`. */
    fun prefijoEnlace(idiomaApp: String?): String = when (val i = idiomaDelEnlace(idiomaApp)) {
        "en" -> ENLACE_PREFIJO
        else -> "$ENLACE_SITIO$i/i#"
    }

    /**
     * El enlace de una invitación: su forma compacta pegable con la dirección
     * delante, en el idioma de la app de quien invita (null o desconocido:
     * inglés, el enlace de siempre).
     */
    fun enlaceDe(compactaPegable: String, idiomaApp: String? = null): String =
        prefijoEnlace(idiomaApp) + compactaPegable.trim()

    /**
     * Lo que la app acepta como enlace: `https://privchat.wiki/i#<PCK>`, sus
     * tres variantes por idioma (`/es/i#`, `/ru/i#`, `/zh/i#`) o
     * `privchat:<PCK>` (también `privchat://<PCK>`), con un fragmento que
     * decodifica a una compacta `PCK` v1. Esquema y dominio sin distinguir
     * mayúsculas (el navegador los normaliza); la ruta, exacta, con o sin
     * barra final. `http://`, otro dominio, otra ruta: null. Devuelve la
     * cadena pegable de siempre, o null si no es nuestro enlace o no lleva
     * una compacta. No abre red, no sigue nada: solo mira el texto.
     */
    fun deEnlace(url: String): String? {
        val limpio = url.trim()
        val carga = when {
            limpio.startsWith("$ESQUEMA//") -> limpio.removePrefix("$ESQUEMA//")
            limpio.startsWith(ESQUEMA) -> limpio.removePrefix(ESQUEMA)
            else -> fragmentoDeNuestraUrl(limpio) ?: return null
        }.trim().trimEnd('/')
        if (carga.isEmpty() || !carga.startsWith("UENL")) return null
        if (!carga.all { it.isLetterOrDigit() || it == '-' || it == '_' }) return null
        val bytes = runCatching { Base64Url.descodificar(carga) }.getOrNull() ?: return null
        if (bytes.size < MAGIC_COMPACTA.size + 1 + INVITE_ID_BYTES + ID_HASH_BYTES + 1) return null
        if (!bytes.copyOfRange(0, 3).contentEquals(MAGIC_COMPACTA) || bytes[3] != VERSION_COMPACTA) return null
        return runCatching { leer(carga) as? Leida.Compacta }.getOrNull()?.let { carga }
    }

    /**
     * Si `url` es `https://privchat.wiki/<ruta>#<frag>` con una de nuestras
     * cuatro rutas (`/i`, `/es/i`, `/ru/i`, `/zh/i`, con o sin barra final),
     * el fragmento; si no, null. Esquema y dominio en cualquier caja; la ruta
     * tal cual. Sin puerto, sin `www.`, sin consulta `?` antes de la
     * almohadilla, y `http://` fuera.
     */
    private fun fragmentoDeNuestraUrl(url: String): String? {
        val almohadilla = url.indexOf('#')
        if (almohadilla < 0) return null
        val antes = url.substring(0, almohadilla)
        val sitio = ENLACE_SITIO.length
        if (antes.length < sitio || !antes.substring(0, sitio).equals(ENLACE_SITIO, ignoreCase = true)) return null
        val ruta = antes.substring(sitio).trimEnd('/')
        val nuestra = ruta == "i" || (ruta.length == 4 && ruta.endsWith("/i") && ruta.substring(0, 2) in IDIOMAS_ENLACE)
        return if (nuestra) url.substring(almohadilla + 1) else null
    }

    /**
     * La huella del invitador que lleva una invitación (en cualquiera de sus
     * dos formas), para enseñarla antes de añadir: la compacta la trae en el
     * `id_hash`, la completa en la identidad. Null si no se puede leer.
     */
    fun huellaDe(texto: String): String? = runCatching {
        when (val l = leer(texto)) {
            is Leida.Compacta -> PublicIdentity.fingerprintDeHash(l.compacta.idHash)
            is Leida.Completa -> l.parsed.bundle.identity.fingerprint()
        }
    }.getOrNull()
    private const val MAGIC_ASCII = "PCI"
    /** La v4 (2.0/2.1): sin capacidades ni caducidad. Se sigue sirviendo a quien pide con `PCIF` v1. */
    private const val VERSION: Byte = 4

    /**
     * La v5 (2.2, docs/diseno-cierre-criptografia.md §8.3): como la v4 mas
     * `capacidades(1) | caduca(4)` antes de las OTP, firmados junto a las
     * prekeys (firma v3). Es lo que se copia como texto y lo que se sirve a
     * quien pide con `PCIF` v2. Una 2.1 la rechaza por version.
     */
    const val VERSION_5: Byte = 5
    private val MAGIC_COMPACTA = "PCK".encodeToByteArray()
    private const val MAGIC_COMPACTA_ASCII = "PCK"
    private const val VERSION_COMPACTA: Byte = 1
    const val INVITE_ID_BYTES = 16
    const val ID_HASH_BYTES = 32

    /**
     * Cuántas one-time prekeys se publican en la invitación.
     *
     * Desde la 2.2 el texto copiado lleva **cero** OTP y la respuesta por Tor
     * lleva **una** (docs/diseno-cierre-criptografia.md §5.3), asi que este
     * recorte ya no quita nada. Se conserva como techo por si un bundle
     * viniera con mas: una OTP publicada solo se puede usar una vez de forma
     * segura, y una invitacion puede acabar en varias manos.
     */
    const val PUBLISHED_ONE_TIME_PREKEYS = 5

    /**
     * Por que no se pudo usar una invitacion.
     *
     * Va como enum y no solo como texto porque esta capa no sabe nada de Android:
     * no puede consultar un recurso de cadena, y el mensaje de la excepcion acaba
     * en un snackbar delante del usuario. El motivo es lo que la interfaz traduce;
     * el mensaje se queda para el log.
     */
    enum class MotivoInvitacionInvalida {
        NO_ES_PRIVCHAT,
        VERSION_NO_SOPORTADA,
        MAL_FORMADA,
        INCOMPLETA,
        MANIPULADA,
        ES_LA_TUYA,
        YA_EXISTE,
        /** Es una invitacion de PrivChat 1.x: esa identidad ya no vale. */
        DE_VERSION_ANTERIOR,
        /** Sus prekeys ya no valen (2.2): el que la dio ha rotado mas alla de lo que conserva. Pide otra. */
        CADUCADA,
    }

    class InvalidInvitation(
        val motivo: MotivoInvitacionInvalida,
        mensaje: String,
        causa: Throwable? = null,
    ) : Exception(mensaje, causa)

    data class Parsed(
        val inviteId: String,
        val address: String,
        val suggestedName: String,
        val bundle: PrekeyBundle,
        /** 4 o 5: dice que sabe hacer el invitador (§4.3). */
        val version: Int = 4,
    ) {
        val peerId: String get() = bundle.identity.peerId
    }

    /** La forma compacta, leida: lo que sabe quien escaneo el QR antes de pedir el resto. */
    data class Compacta(
        val inviteId: String,
        /** El compromiso de las tres claves del invitador (`PublicIdentity.idHash`). */
        val idHash: ByteArray,
        val address: String,
    ) {
        val peerId: String get() = PublicIdentity.peerIdDeHash(idHash)
    }

    /** Lo que sale de leer un texto pegado o escaneado: una de las dos formas. */
    sealed interface Leida {
        data class Completa(val parsed: Parsed) : Leida
        data class Compacta(val compacta: Invitation.Compacta) : Leida
    }

    // ---------------- Completa ----------------

    fun encode(
        inviteId: String,
        address: String,
        displayName: String,
        bundle: PrekeyBundle,
        version: Byte = VERSION_5,
    ): String = Base64Url.codificar(encodeBytes(inviteId, address, displayName, bundle, version))

    /**
     * La invitacion completa en bytes: lo que viaja por el cable y lo que
     * responde la peticion. [version] 5 por defecto; 4 solo para quien pide
     * con `PCIF` v1 (una 2.1), que no sabe leer mas.
     */
    fun encodeBytes(
        inviteId: String,
        address: String,
        displayName: String,
        bundle: PrekeyBundle,
        version: Byte = VERSION_5,
    ): ByteArray {
        val inviteIdBytes = inviteId.hexToBytes(INVITE_ID_BYTES)
        val nameBytes = displayName.encodeToByteArray().take(255).toByteArray()
        val addressBytes = address.encodeToByteArray()
        require(addressBytes.size <= 255) { "Dirección demasiado larga para una invitación" }
        require(version == VERSION || version == VERSION_5) { "Version de invitacion desconocida: $version" }
        val firma = if (version == VERSION_5) {
            requireNotNull(bundle.firmaV3) { "una invitacion v5 necesita la firma v3 de las prekeys" }
        } else {
            bundle.firma
        }
        require(firma.size == FirmaHibrida.BYTES) { "Firma de prekeys con talla invalida" }

        val otps = bundle.oneTimePrekeysPublic.take(PUBLISHED_ONE_TIME_PREKEYS)
        val extraV5 = if (version == VERSION_5) 1 + 4 else 0
        val size = MAGIC.size + 1 + INVITE_ID_BYTES + PublicIdentity.BYTES + 32 +
            MlKem.PUBLIC_KEY_BYTES + extraV5 + 1 + otps.size * 32 + FirmaHibrida.BYTES +
            1 + nameBytes.size + 1 + addressBytes.size

        val buf = EscritorBytes(size)
        buf.put(MAGIC)
        buf.put(version)
        buf.put(inviteIdBytes)
        buf.put(bundle.identity.bytes)
        buf.put(bundle.signedPrekeyPublic)
        buf.put(bundle.kemPublic)
        if (version == VERSION_5) {
            buf.put(bundle.capacidades.toByte())
            buf.putInt(bundle.caduca)
        }
        buf.put(otps.size.toByte())
        otps.forEach { buf.put(it) }
        buf.put(firma)
        buf.put(nameBytes.size.toByte())
        buf.put(nameBytes)
        buf.put(addressBytes.size.toByte())
        buf.put(addressBytes)
        return buf.array()
    }

    // ---------------- Compacta ----------------

    /** Los bytes del QR: un solo codigo. */
    fun encodeCompactaBytes(inviteId: String, identidad: PublicIdentity, address: String): ByteArray {
        val addressBytes = address.encodeToByteArray()
        require(addressBytes.size <= 255) { "Dirección demasiado larga para una invitación" }
        val buf = EscritorBytes(MAGIC_COMPACTA.size + 1 + INVITE_ID_BYTES + ID_HASH_BYTES + 1 + addressBytes.size)
        buf.put(MAGIC_COMPACTA)
        buf.put(VERSION_COMPACTA)
        buf.put(inviteId.hexToBytes(INVITE_ID_BYTES))
        buf.put(identidad.idHash)
        buf.put(addressBytes.size.toByte())
        buf.put(addressBytes)
        return buf.array()
    }

    /** La compacta en su forma pegable (base64url, empieza por «UENL»). */
    fun encodeCompacta(inviteId: String, identidad: PublicIdentity, address: String): String =
        Base64Url.codificar(encodeCompactaBytes(inviteId, identidad, address))

    // ---------------- Las dos formas, pegables ----------------

    /**
     * La misma invitacion en su forma pegable, venga como venga.
     *
     * El QR lleva bytes crudos, y esos bytes metidos en un campo de texto se
     * ven como caracteres ilegibles y no se pueden reenviar por otro canal.
     * Lo que el usuario ve, copia o comparte tiene que ser siempre base64;
     * los bytes son un detalle de como viaja el codigo.
     */
    fun asPastableText(raw: String): String {
        val limpio = raw.trim()
        if (!limpio.startsWith(MAGIC_ASCII) && !limpio.startsWith(MAGIC_COMPACTA_ASCII)) return limpio
        return Base64Url.codificar(latin1(limpio))
    }

    /** true si el texto parece una invitacion 1:1 en cualquiera de sus formas; para enrutar sin decodificar. */
    fun pareceInvitacion(texto: String): Boolean {
        val limpio = texto.trim()
        return limpio.startsWith(MAGIC_ASCII) || limpio.startsWith("UENJ") ||
            limpio.startsWith(MAGIC_COMPACTA_ASCII) || limpio.startsWith("UENL")
    }

    /** Los bytes crudos de una invitacion pegable, para pruebas de formato. */
    fun decodeBytes(text: String): ByteArray = Base64Url.descodificar(text.trim())

    /** Lee cualquiera de las dos formas. */
    fun leer(text: String): Leida {
        val raw = bytesDe(text)
        if (raw.size >= 3 && raw.copyOfRange(0, 3).contentEquals(MAGIC_COMPACTA)) {
            return Leida.Compacta(decodeCompactaBytes(raw))
        }
        return Leida.Completa(decodeCompleta(raw))
    }

    /**
     * Lee la forma completa. Una compacta lanza con [MotivoInvitacionInvalida.MAL_FORMADA]
     * y un mensaje que lo dice: quien acepta las dos usa [leer].
     */
    fun decode(text: String): Parsed {
        val raw = bytesDe(text)
        if (raw.size >= 3 && raw.copyOfRange(0, 3).contentEquals(MAGIC_COMPACTA)) {
            throw InvalidInvitation(
                MotivoInvitacionInvalida.MAL_FORMADA,
                "Es una invitación compacta: hay que pedir el resto al onion",
            )
        }
        return decodeCompleta(raw)
    }

    private fun bytesDe(text: String): ByteArray {
        val limpio = text.trim()
        // Dos formas de la misma invitacion: base64 (lo que se copia y se pega)
        // y bytes crudos (lo que viaja en el QR). Se distinguen sin ambiguedad
        // por la cabecera: los bytes empiezan por "PCI"/"PCK" y su base64 por
        // "UENJ"/"UENL".
        return try {
            if (limpio.startsWith(MAGIC_ASCII) || limpio.startsWith(MAGIC_COMPACTA_ASCII)) {
                latin1(limpio)
            } else {
                Base64Url.descodificar(limpio)
            }
        } catch (e: Exception) {
            throw InvalidInvitation(MotivoInvitacionInvalida.MAL_FORMADA, "El texto no es una invitación válida", e)
        }
    }

    private fun decodeCompleta(raw: ByteArray): Parsed {
        val parsed = try {
            val buf = LectorBytes(raw)
            val magic = ByteArray(MAGIC.size).also { buf.get(it) }
            if (!magic.contentEquals(MAGIC)) throw InvalidInvitation(MotivoInvitacionInvalida.NO_ES_PRIVCHAT, "Eso no es una invitación de PrivChat")
            val version = buf.get()
            if (version in 1..3) {
                throw InvalidInvitation(
                    MotivoInvitacionInvalida.DE_VERSION_ANTERIOR,
                    "Invitación de PrivChat 1.x (versión $version): esa identidad ya no vale",
                )
            }
            if (version != VERSION && version != VERSION_5) throw InvalidInvitation(MotivoInvitacionInvalida.VERSION_NO_SOPORTADA, "Versión de invitación no soportada: $version")

            val inviteId = ByteArray(INVITE_ID_BYTES).also { buf.get(it) }.toHex()
            val identidad = PublicIdentity.fromBytes(ByteArray(PublicIdentity.BYTES).also { buf.get(it) })
            val spk = ByteArray(32).also { buf.get(it) }
            val kemPublic = ByteArray(MlKem.PUBLIC_KEY_BYTES).also { buf.get(it) }
            val capacidades = if (version == VERSION_5) buf.get().toInt() and 0xFF else 0
            val caduca = if (version == VERSION_5) buf.int else 0
            val otpCount = buf.get().toInt() and 0xFF
            val otps = (1..otpCount).map { ByteArray(32).also { slot -> buf.get(slot) } }
            val firma = ByteArray(FirmaHibrida.BYTES).also { buf.get(it) }
            val name = ByteArray(buf.get().toInt() and 0xFF).also { buf.get(it) }
            val address = ByteArray(buf.get().toInt() and 0xFF).also { buf.get(it) }
            if (buf.hasRemaining()) throw InvalidInvitation(MotivoInvitacionInvalida.MAL_FORMADA, "Sobran ${buf.remaining()} bytes en la invitación")

            // En una v5 la unica firma que viaja es la v3, que cubre tambien
            // capacidades y caducidad; en una v4, la v2 de siempre.
            val bundle = if (version == VERSION_5) {
                PrekeyBundle(identidad, spk, otps, kemPublic, ByteArray(0), capacidades, caduca, firma)
            } else {
                PrekeyBundle(identidad, spk, otps, kemPublic, firma)
            }
            Parsed(
                inviteId = inviteId,
                address = address.decodeToString(),
                suggestedName = name.decodeToString(),
                bundle = bundle,
                version = version.toInt(),
            )
        } catch (e: InvalidInvitation) {
            throw e
        } catch (e: FaltanBytes) {
            throw InvalidInvitation(MotivoInvitacionInvalida.INCOMPLETA, "La invitación está incompleta", e)
        } catch (e: Exception) {
            throw InvalidInvitation(MotivoInvitacionInvalida.MAL_FORMADA, "La invitación está mal formada", e)
        }

        // La firma es lo único verificable sin conocer al peer de antemano:
        // prueba que las prekeys vienen de quien dice la identidad.
        if (!parsed.bundle.verify()) {
            throw InvalidInvitation(MotivoInvitacionInvalida.MANIPULADA, "La firma de la invitación no verifica — alguien la ha manipulado")
        }
        // Una v5 dice hasta cuando valen sus prekeys; una v4 no puede. Se
        // rechaza aqui, antes de crear nada, y con un motivo que la pantalla
        // sabe traducir.
        if (parsed.bundle.caducada()) {
            throw InvalidInvitation(MotivoInvitacionInvalida.CADUCADA, "Las prekeys de esta invitación han caducado: pide otra")
        }
        return parsed
    }

    private fun decodeCompactaBytes(raw: ByteArray): Compacta {
        try {
            val buf = LectorBytes(raw)
            buf.position(MAGIC_COMPACTA.size)
            val version = buf.get()
            if (version != VERSION_COMPACTA) throw InvalidInvitation(MotivoInvitacionInvalida.VERSION_NO_SOPORTADA, "Versión de invitación compacta no soportada: $version")
            val inviteId = ByteArray(INVITE_ID_BYTES).also { buf.get(it) }.toHex()
            val idHash = ByteArray(ID_HASH_BYTES).also { buf.get(it) }
            val address = ByteArray(buf.get().toInt() and 0xFF).also { buf.get(it) }
            if (buf.hasRemaining()) throw InvalidInvitation(MotivoInvitacionInvalida.MAL_FORMADA, "Sobran ${buf.remaining()} bytes en la invitación")
            val direccion = address.decodeToString()
            if (direccion.isEmpty()) throw InvalidInvitation(MotivoInvitacionInvalida.MAL_FORMADA, "Invitación sin dirección")
            return Compacta(inviteId, idHash, direccion)
        } catch (e: InvalidInvitation) {
            throw e
        } catch (e: FaltanBytes) {
            throw InvalidInvitation(MotivoInvitacionInvalida.INCOMPLETA, "La invitación está incompleta", e)
        } catch (e: Exception) {
            throw InvalidInvitation(MotivoInvitacionInvalida.MAL_FORMADA, "La invitación está mal formada", e)
        }
    }

    /**
     * true si la invitacion completa recibida por el onion es la que el QR
     * compacto anclo: mismo `invite_id`, misma direccion y, sobre todo, una
     * identidad cuyo hash es el del QR. Sin esto, quien controle el flujo
     * podria contestar con una identidad suya.
     */
    fun cuadraConCompacta(completa: Parsed, compacta: Compacta): Boolean =
        completa.inviteId == compacta.inviteId &&
            completa.address == compacta.address &&
            igualesTiempoConstante(completa.bundle.identity.idHash, compacta.idHash)

    // ---------------- Peticion y respuesta por el onion ----------------

    private val MAGIA_PETICION = "PCIF".encodeToByteArray()
    private val MAGIA_RESPUESTA = "PCIR".encodeToByteArray()
    private const val VERSION_PETICION: Byte = 1

    /**
     * 2.2: quien pide con v2 sabe leer PCI v5 y se le sirve v5; a quien pide
     * con v1 (una 2.1) se le sirve v4. Una 2.1 que reciba una v2 la descarta
     * sin contestar, y el que pidio reintenta con v1 (ChatEngine). La
     * respuesta lleva siempre version 1: la lee cualquiera.
     */
    const val VERSION_PETICION_2: Byte = 2

    /**
     * 2.24.0 (C-3, docs/diseno-recuperacion-invisible.md §3.1): la petición
     * **autenticada** de un contacto ya emparejado, del mismo tamaño. La
     * monta y la lee [PeticionPaqueteV3]; [decodePeticion] la devuelve como
     * null a propósito, que es lo que hace una versión anterior con ella:
     * cerrar el flujo sin contestar.
     */
    const val VERSION_PETICION_3: Byte = 3

    /** true si estos bytes son una petición v3 (la de un contacto, con MAC). */
    fun esPeticionV3(bytes: ByteArray): Boolean = esPeticion(bytes) && bytes[4] == VERSION_PETICION_3

    /** Toda peticion se rellena a este tamano: todas identicas en el cable. */
    const val PETICION_BYTES = 64

    /**
     * Toda respuesta mide esto, exista la invitacion o no: nadie que mire el
     * flujo distingue «aqui va» de «no disponible». Cabe la invitacion mas
     * larga posible (nombre y direccion de 255) con margen.
     */
    const val RESPUESTA_BYTES = 8192

    /** true si estos bytes son una peticion de invitacion (y no un sobre). */
    fun esPeticion(bytes: ByteArray): Boolean =
        bytes.size == PETICION_BYTES && bytes.copyOfRange(0, 4).contentEquals(MAGIA_PETICION)

    /** Lo que pide una peticion: que invitacion y con que version la sabe leer. */
    data class Peticion(val inviteId: String, val version: Int) {
        /** La version de invitacion que hay que servirle. */
        val versionInvitacion: Byte get() = if (version >= 2) VERSION_5 else VERSION
    }

    /** `"PCIF" | version | invite_id | relleno`, siempre de [PETICION_BYTES]. */
    fun encodePeticion(inviteId: String, version: Byte = VERSION_PETICION_2): ByteArray {
        val buf = EscritorBytes(PETICION_BYTES)
        buf.put(MAGIA_PETICION)
        buf.put(version)
        buf.put(inviteId.hexToBytes(INVITE_ID_BYTES))
        buf.put(CryptoPrimitives.randomBytes(buf.remaining()))
        return buf.array()
    }

    /** Lo pedido, o null si eso no es una peticion valida (o de una version que no se conoce). */
    fun decodePeticion(bytes: ByteArray): Peticion? {
        if (!esPeticion(bytes)) return null
        val version = bytes[4].toInt()
        if (version != VERSION_PETICION.toInt() && version != VERSION_PETICION_2.toInt()) return null
        return Peticion(bytes.copyOfRange(5, 5 + INVITE_ID_BYTES).toHex(), version)
    }

    /**
     * `"PCIR" | version | estado | len | invitacion | relleno`, siempre de
     * [RESPUESTA_BYTES]. [invitacion] null = no disponible (estado 0).
     */
    fun encodeRespuesta(invitacion: ByteArray?): ByteArray {
        require(invitacion == null || invitacion.size <= RESPUESTA_BYTES - 8) { "Invitación demasiado larga para la respuesta" }
        val buf = EscritorBytes(RESPUESTA_BYTES)
        buf.put(MAGIA_RESPUESTA)
        buf.put(VERSION_PETICION)
        buf.put(if (invitacion != null) 1 else 0)
        buf.putShort((invitacion?.size ?: 0).toShort())
        invitacion?.let { buf.put(it) }
        buf.put(CryptoPrimitives.randomBytes(buf.remaining()))
        return buf.array()
    }

    /**
     * Los bytes de la invitacion completa que trae la respuesta, o null si
     * la respuesta dice «no disponible». Lanza [InvalidInvitation] si eso no
     * es una respuesta (lo que sobra es relleno y se ignora).
     */
    fun decodeRespuesta(bytes: ByteArray): ByteArray? {
        try {
            if (bytes.size != RESPUESTA_BYTES) throw InvalidInvitation(MotivoInvitacionInvalida.MAL_FORMADA, "Respuesta de invitación con talla invalida")
            val buf = LectorBytes(bytes)
            val magia = ByteArray(4).also { buf.get(it) }
            if (!magia.contentEquals(MAGIA_RESPUESTA)) throw InvalidInvitation(MotivoInvitacionInvalida.NO_ES_PRIVCHAT, "Eso no es una respuesta de invitación")
            if (buf.get() != VERSION_PETICION) throw InvalidInvitation(MotivoInvitacionInvalida.VERSION_NO_SOPORTADA, "Versión de respuesta no soportada")
            val estado = buf.get().toInt()
            val len = buf.short.toInt() and 0xFFFF
            if (estado == 0) return null
            if (estado != 1 || len == 0 || len > buf.remaining()) throw InvalidInvitation(MotivoInvitacionInvalida.MAL_FORMADA, "Respuesta de invitación mal formada")
            return ByteArray(len).also { buf.get(it) }
        } catch (e: InvalidInvitation) {
            throw e
        } catch (e: FaltanBytes) {
            throw InvalidInvitation(MotivoInvitacionInvalida.INCOMPLETA, "Respuesta de invitación truncada", e)
        }
    }
}

internal fun ByteArray.toHex(): String = aHex()

internal fun String.hexToBytes(expectedLength: Int): ByteArray {
    require(length == expectedLength * 2) { "Se esperaban ${expectedLength * 2} caracteres hex" }
    return ByteArray(expectedLength) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
