package es.secureaudit.p2pmsg.crypto

/**
 * ML-DSA-65 (FIPS 204), la mitad post-cuantica de toda firma de PrivChat 2.0
 * (docs/diseno-firmas-postcuanticas.md §3.1).
 *
 * Nunca firma sola: va siempre al lado de Ed25519 sobre los mismos bytes
 * ([FirmaHibrida]). Existe porque Ed25519 lo rompe el algoritmo de Shor, y
 * una firma de canal la comprueba tambien quien se suscriba dentro de diez
 * anos: ahi si hay «firmar hoy, falsificar manana».
 *
 * La implementacion es de la plataforma ([MlDsaNativo]): en la JVM, la API
 * de bajo nivel de Bouncy Castle y no la de JCA, por la misma razon que en
 * [MlKem]: la de JCA para PQC ha cambiado de nombres entre versiones y aqui
 * importa que actualizar la biblioteca no cambie ni un byte de lo que viaja
 * o de lo que hay guardado en el disco.
 *
 * **65 y no 44 ni 87.** Decision del usuario (08-09-2026): la categoria 3
 * empareja con ML-KEM-768 y deja margen; el coste frente a la 44 son 640 B
 * mas de clave y 889 B mas por firma, que con el sello por respuesta del
 * canal y el QR compacto no cambian ningun bucket.
 *
 * La clave privada se guarda como **semilla de 32 bytes**: FIPS 204 la
 * admite como forma de la clave y la plataforma la reexpande al firmar. La
 * publica (1952 B) se guarda ademas tal cual, porque de sus bytes exactos
 * sale el peer_id.
 */
object MlDsa {

    const val PUBLIC_KEY_BYTES = 1952
    const val SIGNATURE_BYTES = 3309
    const val SEED_BYTES = 32

    /** @param publica los [PUBLIC_KEY_BYTES] que viajan; @param semilla lo que se guarda. */
    class KeyPair(val publica: ByteArray, val semilla: ByteArray)

    fun generar(): KeyPair = MlDsaNativo.generar()

    /**
     * La publica que corresponde a una semilla. Sirve para comprobar, al
     * restaurar una identidad del disco, que la publica guardada es de
     * verdad la de esa semilla: un fichero corrupto no puede dejar a alguien
     * firmando con una clave y anunciando otra.
     */
    fun publicaDe(semilla: ByteArray): ByteArray {
        require(semilla.size == SEED_BYTES) { "semilla ML-DSA de ${semilla.size} bytes, se esperaban $SEED_BYTES" }
        return MlDsaNativo.publicaDe(semilla)
    }

    /**
     * Firma «hedged», como manda FIPS 204 por defecto: mezcla aleatoriedad
     * fresca en cada firma. Frente a la variante determinista protege del
     * ataque por fallo inducido en el dispositivo; el coste es nulo.
     */
    fun firmar(semilla: ByteArray, mensaje: ByteArray): ByteArray {
        require(semilla.size == SEED_BYTES) { "semilla ML-DSA de ${semilla.size} bytes, se esperaban $SEED_BYTES" }
        return MlDsaNativo.firmar(semilla, mensaje)
    }

    /** Nunca lanza: una clave o una firma con la talla equivocada es «no verifica». */
    fun verificar(publica: ByteArray, mensaje: ByteArray, firma: ByteArray): Boolean {
        if (publica.size != PUBLIC_KEY_BYTES || firma.size != SIGNATURE_BYTES) return false
        return try {
            MlDsaNativo.verificar(publica, mensaje, firma)
        } catch (e: Exception) {
            false
        }
    }
}

/** La implementacion de ML-DSA-65 de cada plataforma. Las tallas ya vienen comprobadas. */
internal expect object MlDsaNativo {
    fun generar(): MlDsa.KeyPair
    fun publicaDe(semilla: ByteArray): ByteArray
    fun firmar(semilla: ByteArray, mensaje: ByteArray): ByteArray
    fun verificar(publica: ByteArray, mensaje: ByteArray, firma: ByteArray): Boolean
}

/**
 * La firma de PrivChat 2.0: `Ed25519(msg) ‖ ML-DSA-65(msg)`, las dos sobre
 * **exactamente los mismos bytes**, y verificar exige las dos
 * (docs/diseno-firmas-postcuanticas.md §3.2).
 *
 * No hay modo «solo Ed25519» en ninguna parte: asi nunca se esta por debajo
 * de donde estaba la 1.x, ni siquiera el dia que aparezca un ataque contra
 * ML-DSA. La etiqueta de dominio va delante del mensaje, puesta por quien
 * firma, y no en el `ctx` de FIPS 204: asi las dos primitivas ven lo mismo.
 */
object FirmaHibrida {

    const val ED25519_BYTES = 64
    const val BYTES = ED25519_BYTES + MlDsa.SIGNATURE_BYTES

    fun firmar(ed25519Privada: ClavePrivadaEd25519, mlDsaSemilla: ByteArray, mensaje: ByteArray): ByteArray =
        CryptoPrimitives.sign(ed25519Privada, mensaje) + MlDsa.firmar(mlDsaSemilla, mensaje)

    /** Y logico de las dos. Nunca lanza. */
    fun verificar(identidad: PublicIdentity, mensaje: ByteArray, firma: ByteArray): Boolean {
        if (firma.size != BYTES) return false
        val ed = firma.copyOfRange(0, ED25519_BYTES)
        val pq = firma.copyOfRange(ED25519_BYTES, BYTES)
        val edOk = try {
            CryptoPrimitives.verify(CryptoPrimitives.rawToEd25519PublicKey(identidad.ed25519Public), mensaje, ed)
        } catch (e: Exception) {
            false
        }
        // Las dos se evaluan siempre: que la primera falle no ahorra la
        // segunda, para que el tiempo no diga cual de las dos fue.
        val pqOk = MlDsa.verificar(identidad.mlDsaPublic, mensaje, pq)
        return edOk && pqOk
    }
}
