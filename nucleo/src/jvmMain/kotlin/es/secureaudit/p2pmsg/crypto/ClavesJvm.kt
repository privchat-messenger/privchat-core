package es.secureaudit.p2pmsg.crypto

import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec

/**
 * Lo que solo tiene sentido en la JVM y alguien de fuera de `:nucleo` necesita
 * mirar: las pruebas de la app contrastan nuestras primitivas contra JCA a
 * pelo, y para eso les hace falta la clave publica X25519 como `PublicKey`.
 * Es una extension y no parte de [CryptoPrimitives] a proposito: el objeto es
 * comun y no puede nombrar un tipo de la JVM.
 */
@Suppress("UnusedReceiverParameter")
fun CryptoPrimitives.rawToX25519PublicKey(raw: ByteArray): PublicKey {
    require(raw.size == 32) { "Clave publica X25519 raw debe ser de 32 bytes" }
    val prefijo = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00)
    return KeyFactory.getInstance("X25519").generatePublic(X509EncodedKeySpec(prefijo + raw))
}
