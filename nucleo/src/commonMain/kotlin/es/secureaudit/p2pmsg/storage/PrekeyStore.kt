package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.crypto.AlmacenPrekeys
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.FirmaHibrida
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.MlKem
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.ClavePrivadaX25519
import es.secureaudit.p2pmsg.comun.Fichero
import es.secureaudit.p2pmsg.comun.leerBytes
import es.secureaudit.p2pmsg.comun.escribirBytes
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.p2pmsg.comun.name
import es.secureaudit.p2pmsg.comun.path
import es.secureaudit.p2pmsg.comun.absolutePath
import es.secureaudit.p2pmsg.comun.parentFile

/**
 * Persistencia del paquete de prekeys propio.
 *
 * Tiene que sobrevivir al cierre de la app por la misma razon que la
 * identidad, aunque menos obvia: quien inicia el handshake usa la signed
 * prekey que le dimos en la invitacion, y puede hacerlo dias despues. Si al
 * reabrir la app generasemos otras prekeys, la privada correspondiente ya no
 * existiria y `X3DH.respond` no podria derivar el mismo root key — el primer
 * mensaje de ese contacto seria indescifrable para siempre.
 *
 * ## Version 4 (2.2.0): generaciones y OTP de verdad
 *
 * Hasta la 2.1 habia **una** generacion para siempre y diez OTP que viajaban
 * en todas las invitaciones y no se borraban nunca
 * (docs/diseno-cierre-criptografia.md §5.1). Ahora el blob, sellado con
 * [KeystoreVault] en la app y con la frase de paso en el demonio, guarda:
 *
 *   n_gen(1) | [creada(8) | spk_pub(32) | spk_priv_pkcs8 | kem_pub(1184) | kem_priv | firma(3373) | firma_v3(3373)]×n |
 *   n_otp(2) | [creada(8) | invite_id(16) | pub(32) | priv_pkcs8]×n_otp
 *
 * como campos de [Fields]. Una generacion nueva cada [ROTAR_CADA_MS], se
 * conservan [GENERACIONES]; una OTP por invitacion servida por Tor, borrada
 * al usarse y caducada a [OTP_VIVE_MS].
 *
 * Un blob v3 (2.0 y 2.1) se lee como una sola generacion nacida ahora y sus
 * diez OTP se **descartan**: no eran de un solo uso. Un blob anterior se
 * regenera, como siempre: las prekeys son material renovable, y lo unico que
 * se pierde es responder a handshakes de invitaciones que ya no valen. La
 * identidad, que si es irremplazable, vive en [IdentityStore] y no se toca.
 */
class PrekeyStore(
    dir: Fichero,
    /** Quien sella el blob: el Keystore en la app, la passphrase en el demonio. */
    private val sellado: Sellado,
    private val fileName: String = "prekeys.bin",
    private val keyAlias: String = "privchat_prekeys_master_v1",
    /** Ver la nota en IdentityStore: mismo motivo. */
    contentKey: ByteArray? = null,
) : AlmacenPrekeys {

    /**
     * Mutable por el cambio de PIN (fallo 124): hasta la 2.23.1 este almacen
     * se quedaba con la clave de contenido VIEJA tras poner o quitar el PIN,
     * y la siguiente rotacion o consumo de OTP reescribia `prekeys.bin` con
     * ella sobre un material ya conmutado: ilegible en el siguiente arranque.
     */
    @kotlin.concurrent.Volatile
    private var contentKey: ByteArray? = contentKey

    private val file = Fichero(dir, fileName)
    private val lock = Cerrojo()

    /** La clave de contenido nueva, al conmutar el material (bajo el cerrojo: nadie escribe a medias). */
    fun actualizarContentKey(nueva: ByteArray) {
        bloqueado(lock) { contentKey = nueva }
    }

    /**
     * Ejecuta [bloque] sin que este almacen pueda escribir mientras: el
     * cambio de PIN recifra `prekeys.bin` al lado y lo renombra encima dentro
     * de este cerrojo, y asi ninguna rotacion se cuela entre medias.
     */
    fun <T> conCerrojo(bloque: () -> T): T = bloqueado(lock) { bloque() }

    private class Otp(val creada: Long, val inviteId: String, val publica: ByteArray, val privada: ClavePrivadaX25519)

    private var identity: IdentityKeyPair? = null

    /** De la mas nueva a la mas vieja. */
    private var gens: MutableList<PrekeyBundle.Companion.GeneratedBundle> = mutableListOf()
    private val otps: MutableList<Otp> = mutableListOf()

    /** Carga (o crea) y deja el almacen listo. Devuelve `this` para pasarlo al motor. */
    fun cargar(identity: IdentityKeyPair, ahoraMs: Long = ahoraMs()): PrekeyStore {
        bloqueado(lock) {
            if (this.identity != null) return this
            this.identity = identity
            if (!read(identity)) {
                gens = mutableListOf(PrekeyBundle.generate(identity, numOneTime = 0, ahoraMs = ahoraMs))
                otps.clear()
                write()
            }
            return this
        }
    }

    /** Lo que usaban la app y el demonio hasta la 2.1: la generacion vigente. */
    fun loadOrCreate(identity: IdentityKeyPair): PrekeyBundle.Companion.GeneratedBundle =
        cargar(identity).vigente()

    /**
     * Cero sobre lo borrable de las generaciones en memoria (la privada
     * ML-KEM de cada una; lote de endurecimiento, punto 5) y fuera de la
     * lista: tras esto no se sirve ni se responde ningun handshake. Solo al
     * cerrar el motor. La clave de contenido es de quien la paso y la borra
     * el.
     */
    override fun olvidarClaves() {
        bloqueado(lock) {
            gens.forEach { it.borrar() }
            gens = mutableListOf()
            otps.clear()
            identity = null
        }
    }

    override fun vigente(): PrekeyBundle.Companion.GeneratedBundle = bloqueado(lock) { gens.first() }

    override fun generaciones(): List<PrekeyBundle.Companion.GeneratedBundle> = bloqueado(lock) { gens.toList() }

    override fun nuevaOtp(inviteId: String): ByteArray {
        // `prekeys.bin` guarda el id de cada OTP en binario (`unhex`): uno que
        // no sea hexadecimal no se podria escribir. Se rechaza ANTES de tocar
        // la lista.
        require(inviteId.length % 2 == 0 && inviteId.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            "el id de una OTP tiene que ser hexadecimal: se guarda en binario"
        }
        bloqueado(lock) {
            // Tope por invitacion y total: cada peticion PCIF creaba una OTP y
            // reescribia el fichero entero, y cualquiera con un invite_id vivo
            // podia pedir sin parar (auditoria 2026-09, M-3). Por encima del
            // tope se sirve la mas reciente de esa invitacion: sigue siendo de
            // un solo uso, porque consumirOtp la borra al primer handshake que
            // la use.
            val deEsta = otps.filter { it.inviteId == inviteId }
            if (deEsta.size >= OTP_POR_INVITACION || otps.size >= OTP_TOTAL) {
                val reutilizada = deEsta.maxByOrNull { it.creada } ?: otps.maxByOrNull { it.creada }
                if (reutilizada != null) return reutilizada.publica
            }
            val par = CryptoPrimitives.generateX25519()
            val nueva = Otp(ahoraMs(), inviteId, par.publicKey, par.jcaPrivate)
            otps.add(nueva)
            // Si no se puede guardar, fuera de la lista: una OTP en memoria que
            // el fichero no admite hacia fallar TODAS las escrituras siguientes
            // (rotacion, consumir, OTP normales) hasta reiniciar. Visto el
            // 29-10 por Tor real con el id `peer:` de C-3.
            try {
                write()
            } catch (e: Exception) {
                otps.remove(nueva)
                throw e
            }
            return par.publicKey
        }
    }

    override fun otpPrivada(publica: ByteArray): ClavePrivadaX25519? = bloqueado(lock) {
        otps.firstOrNull { it.publica.contentEquals(publica) }?.privada
    }

    override fun consumirOtp(publica: ByteArray) {
        bloqueado(lock) {
            if (otps.removeAll { it.publica.contentEquals(publica) }) write()
        }
    }

    override fun mantenimiento(ahoraMs: Long): Boolean {
        bloqueado(lock) {
            val identity = identity ?: return false
            var cambio = false
            if (ahoraMs - gens.first().creada >= ROTAR_CADA_MS) {
                gens.add(0, PrekeyBundle.generate(identity, numOneTime = 0, ahoraMs = ahoraMs))
                while (gens.size > GENERACIONES) gens.removeAt(gens.size - 1)
                Log.i(TAG, "Prekeys rotadas: ${gens.size} generaciones conservadas")
                cambio = true
            }
            if (otps.removeAll { ahoraMs - it.creada >= OTP_VIVE_MS }) cambio = true
            if (cambio) write()
            return cambio
        }
    }

    override fun rotarAhora(): Boolean {
        bloqueado(lock) {
            val identity = identity ?: return false
            // Una generacion nueva delante y las de la copia detras, como en
            // una rotacion normal: un contacto que guardo mi invitacion de
            // entonces tiene que poder REHACER la sesion con ella si mi onion
            // no le contesta la fresca (§2.2); las invitaciones abiertas ya
            // estan revocadas y un handshake con una revocada se descarta
            // (ChatEngine), asi que conservarlas no abre ninguna puerta. Las
            // OTP si se tiran: eran de invitaciones que ya no valen.
            gens.add(0, PrekeyBundle.generate(identity, numOneTime = 0, ahoraMs = ahoraMs()))
            while (gens.size > GENERACIONES) gens.removeAt(gens.size - 1)
            otps.clear()
            write()
            Log.i(TAG, "Prekeys rotadas tras restaurar una copia: ${gens.size} generaciones (la nueva delante)")
            return true
        }
    }

    /** Borra el fichero. Solo lo llama la migracion a 2.0: las prekeys nuevas nacen con la identidad nueva. */
    fun borrar() {
        bloqueado(lock) {
            identity = null
            gens = mutableListOf()
            otps.clear()
            SecureDelete.wipe(file)
        }
    }

    // ---------------- Disco ----------------

    /** true si habia blob y se pudo leer (v4, o v3 convertido). */
    private fun read(identity: IdentityKeyPair): Boolean {
        if (!file.exists()) return false
        val abierto = try {
            sellado.abrir(keyAlias, ContentVault.unwrap(contentKey, file.leerBytes()))
        } catch (e: VaultUnavailableException) {
            // Esta si es grave y tiene que salir a la superficie: la clave del
            // Keystore ya no puede abrir el blob.
            throw IdentityUnavailableException("Las prekeys guardadas ya no se pueden descifrar", e)
        }
        val camposV4 = runCatching { Fields.decode(MAGIC, VERSION, abierto) }.getOrNull()
        if (camposV4 != null) {
            leerV4(identity, camposV4)
            return true
        }
        val camposV3 = runCatching { Fields.decode(MAGIC, VERSION_3, abierto) }.getOrNull()
            ?: return false // blob de antes de la 2.0: se regenera
        leerV3(identity, camposV3)
        write()
        return true
    }

    private fun leerV4(identity: IdentityKeyPair, fields: List<ByteArray>) {
        try {
            var i = 0
            val nGen = fields[i++][0].toInt() and 0xFF
            val generaciones = mutableListOf<PrekeyBundle.Companion.GeneratedBundle>()
            repeat(nGen) {
                val creada = LectorBytes(fields[i++]).long
                val spkPub = fields[i++]
                val spkPriv = CryptoPrimitives.x25519PrivateFromPkcs8(fields[i++])
                val kemPub = fields[i++]
                val kemPriv = fields[i++]
                val firma = fields[i++]
                val firmaV3 = fields[i++]
                generaciones.add(generacion(identity, creada, spkPub, spkPriv, kemPub, kemPriv, firma, firmaV3))
            }
            val nOtp = LectorBytes(fields[i++]).short.toInt() and 0xFFFF
            val leidas = mutableListOf<Otp>()
            repeat(nOtp) {
                val creada = LectorBytes(fields[i++]).long
                val inviteId = fields[i++].hex()
                val pub = fields[i++]
                val priv = CryptoPrimitives.x25519PrivateFromPkcs8(fields[i++])
                leidas.add(Otp(creada, inviteId, pub, priv))
            }
            if (generaciones.isEmpty()) throw IdentityUnavailableException("El blob de prekeys no tiene ninguna generacion")
            gens = generaciones
            otps.clear()
            otps.addAll(leidas)
        } catch (e: IdentityUnavailableException) {
            throw e
        } catch (e: Exception) {
            throw IdentityUnavailableException("No se pudieron reconstruir las prekeys guardadas", e)
        }
    }

    /** El formato de 2.0 y 2.1: una generacion y diez OTP que no se conservan. */
    private fun leerV3(identity: IdentityKeyPair, fields: List<ByteArray>) {
        if (fields.size < 5) throw IdentityUnavailableException("El blob de prekeys v3 tiene ${fields.size} campos")
        try {
            val spkPub = fields[0]
            val spkPriv = CryptoPrimitives.x25519PrivateFromPkcs8(fields[1])
            val kemPub = fields[2]
            val kemPriv = fields[3]
            val firma = fields[4]
            val ahora = ahoraMs()
            // La firma v3 (capacidades y caducidad) no existia: se firma ahora,
            // con la misma identidad. Es la unica vez que una generacion se
            // firma despues de nacer.
            val identidad = identity.publicBundle()
            val caduca = PrekeyBundle.diaUnix(ahora) + PrekeyBundle.DIAS_DE_VALIDEZ
            val firmaV3 = identity.sign(
                PrekeyBundle.mensajeFirmadoV3(identidad, spkPub, kemPub, PrekeyBundle.CAP_SOBRE_V4, caduca),
            )
            gens = mutableListOf(generacion(identity, ahora, spkPub, spkPriv, kemPub, kemPriv, firma, firmaV3))
            otps.clear()
            Log.i(TAG, "Prekeys de 2.0/2.1 convertidas a una generacion; las OTP compartidas se descartan")
        } catch (e: IdentityUnavailableException) {
            throw e
        } catch (e: Exception) {
            throw IdentityUnavailableException("No se pudieron reconstruir las prekeys guardadas", e)
        }
    }

    private fun generacion(
        identity: IdentityKeyPair,
        creada: Long,
        spkPub: ByteArray,
        spkPriv: ClavePrivadaX25519,
        kemPub: ByteArray,
        kemPriv: ByteArray,
        firma: ByteArray,
        firmaV3: ByteArray,
    ): PrekeyBundle.Companion.GeneratedBundle {
        if (spkPub.size != 32 || kemPub.size != MlKem.PUBLIC_KEY_BYTES || firma.size != FirmaHibrida.BYTES || firmaV3.size != FirmaHibrida.BYTES) {
            throw IdentityUnavailableException("El blob de prekeys tiene campos con talla invalida")
        }
        val caduca = PrekeyBundle.diaUnix(creada) + PrekeyBundle.DIAS_DE_VALIDEZ
        val bundle = PrekeyBundle(
            identity.publicBundle(), spkPub, emptyList(), kemPub, firma,
            capacidades = PrekeyBundle.CAP_SOBRE_V4, caduca = caduca, firmaV3 = firmaV3,
        )
        // Que las firmas guardadas sean de ESTA identidad: si la identidad
        // cambio por debajo (no deberia poder pasar), regenerar es mejor que
        // repartir una invitacion que nadie podra verificar.
        if (!bundle.verify() || !bundle.verifyV3()) {
            throw IdentityUnavailableException("Las prekeys guardadas no son de esta identidad")
        }
        return PrekeyBundle.Companion.GeneratedBundle(bundle, spkPriv, emptyMap(), kemPriv, creada)
    }

    private fun write() {
        val fields = mutableListOf<ByteArray>()
        fields.add(byteArrayOf(gens.size.toByte()))
        for (g in gens) {
            fields.add(EscritorBytes(8).putLong(g.creada).array())
            fields.add(g.bundle.signedPrekeyPublic)
            fields.add(CryptoPrimitives.x25519PrivateToPkcs8(g.signedPrekeyPrivateJca))
            fields.add(g.bundle.kemPublic)
            fields.add(g.kemPrivate)
            fields.add(g.bundle.firma)
            fields.add(requireNotNull(g.bundle.firmaV3) { "una generacion de la 2.2 lleva firma v3" })
        }
        // El contador es de 2 bytes: por encima se leerian `size mod 65536`
        // OTP al recargar, en silencio. Los topes lo impiden; esto lo dice.
        require(otps.size <= 65535) { "demasiadas OTP vivas para el formato PCPK: ${otps.size}" }
        fields.add(EscritorBytes(2).putShort(otps.size.toShort()).array())
        for (o in otps) {
            fields.add(EscritorBytes(8).putLong(o.creada).array())
            fields.add(o.inviteId.unhex())
            fields.add(o.publica)
            fields.add(CryptoPrimitives.x25519PrivateToPkcs8(o.privada))
        }
        val sealed = ContentVault.wrap(contentKey, sellado.sellar(keyAlias, Fields.encode(MAGIC, VERSION, fields)))
        val tmp = Fichero(file.parentFile, "$fileName.tmp")
        tmp.escribirBytes(sealed)
        if (!tmp.renameTo(file)) {
            file.escribirBytes(sealed)
            tmp.delete()
        }
    }

    companion object {
        const val TAG = "PrekeyStore"
        val MAGIC = "PCPK".encodeToByteArray()
        const val VERSION: Byte = 4
        const val VERSION_3: Byte = 3

        /** Una generacion nueva cada semana (docs/diseno-cierre-criptografia.md §5.2). */
        const val ROTAR_CADA_MS = 7L * 24 * 60 * 60 * 1000

        /** Cuatro conservadas: 28 dias, lo que vale un texto copiado. */
        const val GENERACIONES = 4

        /** Una OTP servida que nadie usa en una semana se borra. */
        const val OTP_VIVE_MS = 7L * 24 * 60 * 60 * 1000

        /** OTP vivas como maximo por invitacion; por encima se reutiliza la mas reciente (M-3). */
        const val OTP_POR_INVITACION = 8

        /** OTP vivas como maximo en total. */
        const val OTP_TOTAL = 256
    }
}
