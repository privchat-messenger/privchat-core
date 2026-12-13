package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.Registro
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.privchat.chat.CortePausas
import es.secureaudit.privchat.chat.MotorSubtitulos

/**
 * Los subtítulos de una llamada (docs/diseno-traduccion-chats.md §10, F5).
 * **Todo pasa en quien escucha, con la voz que ya le suena**: no se manda
 * nada, no se guarda nada y el flujo constante de la llamada no cambia.
 *
 * A diferencia del directo de canal (`SubtitulosDirecto`), aquí no hay búfer
 * por delante: la voz suena en cuanto llega, así que el subtítulo sale
 * **después**, lo que tarda en cerrarse el trozo (se corta en cuanto se oye
 * una pausa pasadas [minTramas], o al llegar a [maxTramas]) más lo que cuesta
 * transcribirlo.
 *
 * El hilo del altavoz solo deja aquí cada trama que suena ([sonada]: un
 * cerrojo corto, nunca espera al motor); un hilo propio descodifica con **su**
 * descodificador, corta, transcribe y, si hace falta, traduce.
 *
 * Si los trozos se acumulan (uno lleva más de [TARDE_MS] esperando cuando le
 * toca), no se transcribe: se salta. Con [TARDE_SEGUIDOS] seguidos tarde, este
 * aparato no da: [atrasado] y se deja de intentar. El primero que se
 * transcribe no cuenta: lleva la carga del modelo.
 */
class SubtitulosLlamada(
    private val motor: MotorSubtitulos,
    private val deco: DescodificadorVoz,
    private val reloj: () -> Long,
    private val alCambiar: () -> Unit,
    minTramas: Int = MIN_TRAMAS,
    maxTramas: Int = MAX_TRAMAS,
) {
    /** [retrasoMs]: de cuando sonó el principio del trozo a cuando salió su texto. */
    class Linea(val texto: String, val original: String?, val idioma: String, val desdeMs: Long, val retrasoMs: Long)

    private val hilo = HiloUnico("privchat-llamada-subtitulos")
    private val cerrojo = Cerrojo()
    private val corte = CortePausas(minTramas, maxTramas, pronto = true)
    private var pendientes = ArrayList<ByteArray?>(LOTE)
    private var n = 0L
    private var idioma: String? = null
    private var tardeSeguidos = 0
    private var calentado = false

    @kotlin.concurrent.Volatile
    private var linea: Linea? = null

    @kotlin.concurrent.Volatile
    private var fuera = false

    /** Este aparato no llega a tiempo: se ha dejado de transcribir. */
    @kotlin.concurrent.Volatile
    var atrasado = false
        private set

    /** Para las pruebas y las medidas. */
    @kotlin.concurrent.Volatile
    var trozos = 0
        private set

    @kotlin.concurrent.Volatile
    var vacios = 0
        private set

    @kotlin.concurrent.Volatile
    var saltados = 0
        private set

    /** Milisegundos que costó el último trozo (transcribir y traducir). */
    @kotlin.concurrent.Volatile
    var ultimoMs = 0L
        private set

    /** La trama que acaba de sonar (null = se ocultó una pérdida). La llama el hilo del altavoz cada 20 ms: no bloquea. */
    fun sonada(trama: ByteArray?) {
        if (fuera || atrasado) return
        val lote = bloqueado(cerrojo) {
            pendientes.add(trama)
            if (pendientes.size < LOTE) return
            val l = pendientes
            pendientes = ArrayList(LOTE)
            l
        }
        val hora = reloj()
        hilo.ejecutar { procesar(lote, hora) }
    }

    /** [hora]: cuándo sonó la última trama de [lote]. */
    private fun procesar(lote: List<ByteArray?>, hora: Long) {
        for ((i, t) in lote.withIndex()) {
            if (fuera || atrasado) return
            // Copia: el descodificador puede devolver siempre su mismo búfer (el del escritorio lo hace).
            val pcm = runCatching { deco.descodificar(t).copyOf() }.getOrNull() ?: ShortArray(MezclaSala.MUESTRAS)
            val esta = n++
            val trozo = corte.meter(esta, pcm) ?: continue
            // El corte cae en una pausa anterior a la trama que lo cierra: la hora de su final, contando hacia atrás.
            val horaDeEsta = hora - (lote.size - 1 - i) * TRAMA_MS
            trozo(trozo, horaDeEsta - (esta + 1 - trozo.hasta) * TRAMA_MS)
        }
    }

    private fun trozo(t: CortePausas.Trozo, finMs: Long) {
        if (fuera || atrasado) return
        trozos++
        // Silencio digital (micro del otro cerrado, pérdidas ocultadas): ni se mira.
        var pico = 0f
        for (x in t.pcm) { val a = if (x < 0) -x else x; if (a > pico) pico = a }
        if (pico < PICO_MINIMO) {
            vacios++
            return
        }
        if (reloj() - finMs > TARDE_MS) {
            // Lleva demasiado esperando: transcribirlo ahora solo atrasaría el siguiente.
            saltados++
            Registro.w(TAG, "trozo saltado: llevaba ${reloj() - finMs} ms esperando (seguidos: ${tardeSeguidos + 1})")
            if (++tardeSeguidos >= TARDE_SEGUIDOS) rendirse()
            return
        }
        val t0 = reloj()
        val r = runCatching { motor.transcribir(t.pcm, idioma) }.getOrNull()
        if (fuera) return
        val cuenta = calentado
        calentado = true
        if (r == null || r.texto.isBlank()) {
            ultimoMs = reloj() - t0
            vacios++
            return
        }
        if (idioma == null && r.idioma.isNotBlank()) idioma = r.idioma
        val traducido = runCatching { motor.traducir(r.texto, r.idioma) }.getOrNull()?.takeIf { it.isNotBlank() }
        val ahora = reloj()
        ultimoMs = ahora - t0
        if (fuera) return
        tardeSeguidos = if (cuenta && ahora - finMs > TARDE_MS) tardeSeguidos + 1 else 0
        if (tardeSeguidos > 0) Registro.w(TAG, "trozo tarde: ${t.hasta - t.desde} tramas costaron $ultimoMs ms (seguidos: $tardeSeguidos)")
        if (tardeSeguidos >= TARDE_SEGUIDOS) {
            rendirse()
            return
        }
        val inicioMs = finMs - (t.hasta - t.desde) * TRAMA_MS
        linea = Linea(traducido ?: r.texto, if (traducido != null) r.texto else null, r.idioma, ahora, ahora - inicioMs)
        alCambiar()
    }

    private fun rendirse() {
        atrasado = true
        linea = null
        alCambiar()
    }

    /** La línea que se enseña ahora: la última, hasta [DURA_MS] después de salir. Barata. */
    fun linea(ahora: Long): Linea? = linea?.takeIf { ahora - it.desdeMs < DURA_MS }

    fun cerrar() {
        fuera = true
        hilo.apagarYa()
        runCatching { deco.cerrar() }
        linea = null
    }

    companion object {
        private const val TAG = "Subtitulos"
        private const val TRAMA_MS = 20L

        /** 200 ms de tramas por viaje al hilo de los subtítulos: lo que se espera aquí es retraso. */
        const val LOTE = 10

        /** 3 s y 4,5 s: lo medido en §14.7 (por debajo de 3 s el error se dispara; con 5 s el subtítulo traducido pasaba de los 6 s de retraso). */
        const val MIN_TRAMAS = 150
        const val MAX_TRAMAS = 225

        /** Un trozo que lleva más de esto esperando, o cuyo texto sale más de esto después de acabar de sonar, va tarde. */
        const val TARDE_MS = 3_000L
        const val TARDE_SEGUIDOS = 3

        /** Una línea se queda 6 s si no llega otra. */
        const val DURA_MS = 6_000L

        /** Por debajo de 60/32768 de pico no hay nada que transcribir. */
        const val PICO_MINIMO = 60f / 32768f
    }
}
