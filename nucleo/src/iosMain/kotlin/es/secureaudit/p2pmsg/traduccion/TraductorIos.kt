@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.traductor.pc_trad_cargar
import es.secureaudit.traductor.pc_trad_liberar
import es.secureaudit.traductor.pc_trad_soltar
import es.secureaudit.traductor.pc_trad_traducir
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
 * La misma envoltura de bergamot-translator que usa la JNI
 * (traductor-jni/src/traductor.cpp), por cinterop: `libprivchat_traductor.a`
 * (traductor-jni/construir-ios.sh) enlazada dentro del framework.
 */
object TraductorIos : MotorTraduccion {

    private const val ERR = 256

    override fun cargar(modelo: ByteArray, lista: ByteArray, vocabOrigen: ByteArray, vocabDestino: ByteArray?): Long {
        if (modelo.isEmpty() || lista.isEmpty() || vocabOrigen.isEmpty() || vocabDestino?.isEmpty() == true) return 0
        return memScoped {
            val err = allocArray<ByteVar>(ERR)
            modelo.usePinned { m ->
                lista.usePinned { l ->
                    vocabOrigen.usePinned { vo ->
                        if (vocabDestino != null) {
                            vocabDestino.usePinned { vd ->
                                pc_trad_cargar(
                                    m.addressOf(0).reinterpret<UByteVar>(), modelo.size.convert(),
                                    l.addressOf(0).reinterpret<UByteVar>(), lista.size.convert(),
                                    vo.addressOf(0).reinterpret<UByteVar>(), vocabOrigen.size.convert(),
                                    vd.addressOf(0).reinterpret<UByteVar>(), vocabDestino.size.convert(),
                                    err, ERR.convert(),
                                )
                            }
                        } else {
                            pc_trad_cargar(
                                m.addressOf(0).reinterpret<UByteVar>(), modelo.size.convert(),
                                l.addressOf(0).reinterpret<UByteVar>(), lista.size.convert(),
                                vo.addressOf(0).reinterpret<UByteVar>(), vocabOrigen.size.convert(),
                                null, 0.convert(),
                                err, ERR.convert(),
                            )
                        }
                    }
                }
            }
        }
    }

    override fun traducir(id: Long, texto: String): String? {
        // Un 0 dentro del texto corta la cadena en C: no se manda.
        if (texto.indexOf('\u0000') >= 0) return null
        return memScoped {
            val err = allocArray<ByteVar>(ERR)
            val p = pc_trad_traducir(id, texto, err, ERR.convert()) ?: return@memScoped null
            try {
                p.toKString()
            } finally {
                pc_trad_liberar(p)
            }
        }
    }

    override fun soltar(id: Long) {
        pc_trad_soltar(id)
    }
}
