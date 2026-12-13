@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.voz.pc_voz_avance
import es.secureaudit.voz.pc_voz_cancelar
import es.secureaudit.voz.pc_voz_cargar
import es.secureaudit.voz.pc_voz_liberar
import es.secureaudit.voz.pc_voz_soltar
import es.secureaudit.voz.pc_voz_transcribir
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned

/**
 * La misma envoltura de whisper.cpp que usa la JNI (voz-jni/src/voz.cpp), por
 * cinterop: `libprivchat_voz.a` (voz-jni/construir-apple.sh) enlazada dentro
 * del framework.
 */
object VozIos : MotorVoz {

    private const val ERR = 256
    private const val LENGUA = 16

    override fun cargar(modelo: ByteArray, detector: ByteArray): Long {
        if (modelo.isEmpty() || detector.isEmpty()) return 0
        return memScoped {
            val err = allocArray<ByteVar>(ERR)
            modelo.usePinned { m ->
                detector.usePinned { d ->
                    pc_voz_cargar(
                        m.addressOf(0).reinterpret<UByteVar>(), modelo.size.convert(),
                        d.addressOf(0).reinterpret<UByteVar>(), detector.size.convert(),
                        err, ERR.convert(),
                    )
                }
            }
        }
    }

    override fun transcribir(id: Long, pcm: FloatArray, idioma: String?, hilos: Int): MotorVoz.Transcrito? {
        if (pcm.isEmpty()) return MotorVoz.Transcrito("", "")
        return memScoped {
            val err = allocArray<ByteVar>(ERR)
            val lengua = allocArray<ByteVar>(LENGUA)
            val p = pcm.usePinned { f ->
                pc_voz_transcribir(id, f.addressOf(0), pcm.size.convert(), idioma, hilos, lengua, LENGUA.convert(), err, ERR.convert())
            } ?: return@memScoped null
            try {
                MotorVoz.Transcrito(p.toKString(), lengua.toKString())
            } finally {
                pc_voz_liberar(p)
            }
        }
    }

    override fun avance(): Int = pc_voz_avance()

    override fun cancelar() = pc_voz_cancelar()

    override fun soltar(id: Long) {
        pc_voz_soltar(id)
    }
}
