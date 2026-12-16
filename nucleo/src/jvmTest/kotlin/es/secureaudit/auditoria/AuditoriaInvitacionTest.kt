package es.secureaudit.auditoria

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.storage.PrekeyStore
import es.secureaudit.p2pmsg.storage.Sellado
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * AUDITORIA 2026-09 — la invitacion v4 que sigue emitiendose, y el coste de
 * atender peticiones `PCIF` de cualquiera.
 */
class AuditoriaInvitacionTest {

    /** Sellado de juguete: XOR, para no depender del Keystore en la JVM. */
    private object SelladoNulo : Sellado {
        override fun sellar(alias: String, claro: ByteArray) = claro.map { (it.toInt() xor 0x5A).toByte() }.toByteArray()
        override fun abrir(alias: String, sellado: ByteArray) = sellado.map { (it.toInt() xor 0x5A).toByte() }.toByteArray()
        override fun existe(alias: String) = true
        override fun destruir(alias: String) {}
    }

    /**
     * E1 — la misma generacion de prekeys, servida como v5 y como v4. La v4
     * lleva la firma v2, que **no cubre** capacidades ni caducidad: quien la
     * reciba no sabra que el invitador abre sobres hibridos ni cuando dejan
     * de valer sus prekeys. Y la v4 se sirve a quien la pida (`PCIF` v1).
     */
    @Test
    fun laV4SigueSirviendoseYPierdeCapacidadesYCaducidad() {
        val yo = IdentityKeyPair.generate()
        val gen = PrekeyBundle.generate(yo)
        val inviteId = "0123456789abcdef0123456789abcdef"
        val dir = "x".repeat(56) + ".onion"

        val v5 = Invitation.decode(Invitation.encode(inviteId, dir, "Yo", gen.bundle, Invitation.VERSION_5))
        val v4 = Invitation.decode(Invitation.encode(inviteId, dir, "Yo", gen.bundle, 4))

        println("E1 v5: version=${v5.version} capacidades=${v5.bundle.capacidades} caduca=${v5.bundle.caduca} " +
            "abreSobreHibrido=${v5.bundle.abreSobreHibrido()} verifyV2=${v5.bundle.verifyV2()} verifyV3=${v5.bundle.verifyV3()}")
        println("E1 v4: version=${v4.version} capacidades=${v4.bundle.capacidades} caduca=${v4.bundle.caduca} " +
            "abreSobreHibrido=${v4.bundle.abreSobreHibrido()} verifyV2=${v4.bundle.verifyV2()} verifyV3=${v4.bundle.verifyV3()}")
        println("E1 v4 caducada dentro de 10 anos: ${v4.bundle.caducada(PrekeyBundle.diaUnix() + 3650)}")
        println("E1 v5 caducada dentro de 10 anos: ${v5.bundle.caducada(PrekeyBundle.diaUnix() + 3650)}")
        println("E1 la misma identidad y las mismas prekeys en las dos: " +
            "${v4.bundle.identity == v5.bundle.identity && v4.bundle.signedPrekeyPublic.contentEquals(v5.bundle.signedPrekeyPublic)}")
        println("E1 tamanos: v5=${Invitation.decodeBytes(Invitation.encode(inviteId, dir, "Yo", gen.bundle, Invitation.VERSION_5)).size} B, " +
            "v4=${Invitation.decodeBytes(Invitation.encode(inviteId, dir, "Yo", gen.bundle, 4)).size} B")
    }

    /**
     * E2 — cada peticion `PCIF` atendida crea una OTP nueva **y reescribe el
     * blob entero** de prekeys. Nadie autentica al que pide.
     */
    @Test
    fun cadaPeticionDeInvitacionEngordaElAlmacenDePrekeys() {
        val dir = Files.createTempDirectory("auditoria-prekeys").toFile()
        val yo = IdentityKeyPair.generate()
        val store = PrekeyStore(dir, SelladoNulo).cargar(yo)
        val fichero = File(dir, "prekeys.bin")
        val t0 = System.nanoTime()
        val n = 2000
        val distintas = HashSet<String>()
        repeat(n) { distintas.add(store.nuevaOtp("0123456789abcdef0123456789abcdef").joinToString("") { "%02x".format(it) }) }
        val ms = (System.nanoTime() - t0) / 1_000_000
        println("E2 $n peticiones -> prekeys.bin de ${fichero.length() / 1024} KiB, ${ms} ms de CPU+disco (JVM de escritorio, sellado de juguete)")
        println("E2 OTP distintas servidas para el mismo invite_id: ${distintas.size}")
        // Desde la 2.3 (M-3): tope por invitacion; por encima se reutiliza la mas reciente.
        org.junit.Assert.assertEquals("tope por invite_id", PrekeyStore.OTP_POR_INVITACION, distintas.size)
        org.junit.Assert.assertTrue("y el fichero no engorda", fichero.length() < 16 * 1024)
        // Y el tope total, con invitaciones distintas.
        val publicas = (0 until PrekeyStore.OTP_TOTAL + 50).map { i -> store.nuevaOtp("%032x".format(i + 1)) }
        val store2 = PrekeyStore(dir, SelladoNulo).cargar(yo)
        val vivas = publicas.map { it.joinToString("") { b -> "%02x".format(b) } }.toSet().count { hex ->
            store2.otpPrivada(hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()) != null
        }
        println("E2 OTP vivas tras ${PrekeyStore.OTP_TOTAL + 50} invitaciones: $vivas")
        org.junit.Assert.assertTrue("tope total", vivas <= PrekeyStore.OTP_TOTAL)
        dir.deleteRecursively()
    }
}
