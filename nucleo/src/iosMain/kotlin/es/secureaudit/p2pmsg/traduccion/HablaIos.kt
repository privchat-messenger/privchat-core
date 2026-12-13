@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package es.secureaudit.p2pmsg.traduccion

import kotlinx.cinterop.get
import platform.AVFAudio.AVAudioPCMBuffer
import platform.AVFAudio.AVSpeechBoundary
import platform.AVFAudio.AVSpeechSynthesisVoice
import platform.AVFAudio.AVSpeechSynthesizer
import platform.AVFAudio.AVSpeechUtterance
import platform.Foundation.NSDate
import platform.Foundation.NSDefaultRunLoopMode
import platform.Foundation.NSLocale
import platform.Foundation.NSLocaleCountryCode
import platform.Foundation.NSLock
import platform.Foundation.NSRunLoop
import platform.Foundation.currentLocale
import platform.Foundation.dateWithTimeIntervalSinceNow
import platform.Foundation.runMode
import platform.Foundation.timeIntervalSinceNow
import platform.posix.usleep

/**
 * Texto a voz en el iPhone con las voces del sistema (`AVSpeechSynthesizer`),
 * para «Escuchar la traducción» (docs/diseno-traduccion-chats.md §4.3). El
 * audio se recoge en memoria con `writeUtterance(toBufferCallback:)`: ni
 * fichero ni altavoz. Medido en la F0 con la red negada al proceso: sintetiza
 * igual. Las voces «mejoradas» las baja la persona en Ajustes; la app no.
 */
object HablaIos : MotorHabla {

    override val conPaquete: Boolean = false

    private val cerrojo = NSLock()
    @kotlin.concurrent.Volatile
    private var pedidaCancelacion = false
    @kotlin.concurrent.Volatile
    private var enCurso = false

    /** La voz instalada de ese idioma: la de mejor calidad y, a igualdad, la de la región del usuario. */
    private fun vozDe(idioma: String): AVSpeechSynthesisVoice? {
        if (idioma.length !in 2..3 || idioma.any { it !in 'a'..'z' }) return null
        val region = NSLocale.currentLocale.objectForKey(NSLocaleCountryCode) as? String
        val mia = region?.let { "$idioma-$it" }
        var mejor: AVSpeechSynthesisVoice? = null
        var nota = -1L
        for (v in AVSpeechSynthesisVoice.speechVoices()) {
            val voz = v as? AVSpeechSynthesisVoice ?: continue
            val l = voz.language
            if (l != idioma && !l.startsWith("$idioma-")) continue
            val n = voz.quality * 2 + (if (l == mia) 1 else 0)
            if (n > nota) { nota = n; mejor = voz }
        }
        return mejor
    }

    override fun admite(idioma: String): Boolean = vozDe(idioma) != null

    override fun poner(nombre: String, bytes: ByteArray): Boolean = false

    override fun cargar(hilos: Int): Long = 1

    override fun sintetizar(id: Long, texto: String, idioma: String): MotorHabla.Audio? {
        if (id != 1L || texto.isBlank()) return null
        val voz = vozDe(idioma) ?: return null
        pedidaCancelacion = false
        enCurso = true
        try {
            val trozos = ArrayList<FloatArray>()
            var hz = 0.0
            var fin = false
            val s = AVSpeechSynthesizer()
            val u = AVSpeechUtterance.speechUtteranceWithString(texto)
            u.voice = voz
            s.writeUtterance(u) { b ->
                val pcm = b as? AVAudioPCMBuffer
                if (pcm != null) {
                    val n = pcm.frameLength.toInt()
                    cerrojo.lock()
                    try {
                        if (n == 0) {
                            fin = true
                        } else {
                            hz = pcm.format.sampleRate
                            // El primer canal: las voces del sistema son mono.
                            val f = pcm.floatChannelData?.get(0)
                            val c = pcm.int16ChannelData?.get(0)
                            if (f != null) trozos.add(FloatArray(n) { f[it] })
                            else if (c != null) trozos.add(FloatArray(n) { c[it] / 32768f })
                        }
                    } finally {
                        cerrojo.unlock()
                    }
                }
            }
            // Los búferes llegan por el bucle de eventos: se le da vueltas al de este hilo. Tope: 90 s.
            val limite = NSDate.dateWithTimeIntervalSinceNow(90.0)
            while (true) {
                cerrojo.lock()
                val ya = fin
                cerrojo.unlock()
                if (ya) break
                if (pedidaCancelacion || limite.timeIntervalSinceNow < 0) {
                    s.stopSpeakingAtBoundary(AVSpeechBoundary.AVSpeechBoundaryImmediate)
                    return null
                }
                if (!NSRunLoop.currentRunLoop.runMode(NSDefaultRunLoopMode, NSDate.dateWithTimeIntervalSinceNow(0.05))) usleep(20_000u)
            }
            cerrojo.lock()
            try {
                val total = trozos.sumOf { it.size }
                if (total == 0 || hz <= 0) return null
                val sal = FloatArray(total)
                var p = 0
                for (t in trozos) { t.copyInto(sal, p); p += t.size }
                return MotorHabla.Audio(sal, (hz + 0.5).toInt())
            } finally {
                cerrojo.unlock()
            }
        } finally {
            enCurso = false
        }
    }

    override fun cancelar() {
        if (enCurso) pedidaCancelacion = true
    }

    override fun soltar(id: Long) {}
}
