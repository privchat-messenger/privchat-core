package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro
import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.HiloUnico
import es.secureaudit.p2pmsg.comun.bloqueado
import es.secureaudit.privchat.llamada.DescodificadorVoz

/**
 * Con qué se transcribe y se traduce un trozo de un directo. Las dos llamadas
 * **bloquean** y corren en el hilo de los subtítulos, nunca en el del altavoz.
 */
interface MotorSubtitulos {
    /** Hay motor y está el paquete de voz: se puede transcribir ya. */
    fun listo(): Boolean

    /**
     * @param pcm mono, 16 kHz, [-1, 1].
     * @param idioma el que salió en un trozo anterior (no se vuelve a detectar: cuesta el doble), o null.
     * @return null si no hay voz, o si falló.
     */
    fun transcribir(pcm: FloatArray, idioma: String?): Texto?

    /** [texto] en el idioma de «Leer en», o null si ya lo está, si faltan idiomas o si no se pudo. */
    fun traducir(texto: String, origen: String): String?

    class Texto(val texto: String, val idioma: String)
}

/**
 * Corta la voz de un directo **en las pausas** (docs/diseno-traduccion-chats.md
 * §14.5, V16): cortar por segmento parte palabras y sube el error 7–14 puntos;
 * cortar en la pausa más clara lo deja como el del audio entero.
 *
 * Trabaja en tramas de 20 ms. Cuando hay [maxTramas] sin cortar, busca entre
 * [minTramas] y [maxTramas] la ventana de [VENTANA] tramas con menos energía y
 * corta en su centro. No guarda nada más que el trozo en curso.
 */
class CortePausas(
    private val minTramas: Int = MIN_TRAMAS,
    private val maxTramas: Int = MAX_TRAMAS,
    /**
     * Cortar **en cuanto se oye la pausa** (pasado el mínimo), sin esperar a
     * llenar la ventana. Para las llamadas, donde no hay búfer por delante y
     * cada trama que se espera es retraso del subtítulo (§14.7). En el directo
     * de canal no hace falta: hay segundos de sobra y elegir la pausa más
     * clara de toda la ventana corta mejor.
     */
    private val pronto: Boolean = false,
) {
    class Trozo(val desde: Long, val hasta: Long, val pcm: FloatArray)

    private val energias = ArrayList<Long>()
    private val muestras = ArrayList<ShortArray>()
    private var inicio = 0L
    private var energia = 0L

    /** La trama [n] (en la cuenta de quien llama), ya descodificada. Devuelve el trozo que se cierra con ella, si lo hay. */
    fun meter(n: Long, pcm: ShortArray): Trozo? {
        if (muestras.isEmpty()) inicio = n
        var e = 0L
        for (x in pcm) e += if (x < 0) -x.toLong() else x.toLong()
        energias.add(e)
        muestras.add(pcm)
        energia += e
        if (pronto && muestras.size >= minTramas + VENTANA && muestras.size < maxTramas) {
            // Las últimas VENTANA tramas, muy por debajo de la media del trozo: es una pausa. Se corta en su centro.
            var cola = 0L
            for (i in muestras.size - VENTANA until muestras.size) cola += energias[i]
            val media = energia / muestras.size
            if (media > 0 && cola / VENTANA < media / PAUSA_FRACCION) return sacar(muestras.size - VENTANA / 2)
        }
        if (muestras.size < maxTramas) return null
        // La ventana más callada entre el mínimo y el final.
        var mejor = minTramas
        var menos = Long.MAX_VALUE
        var suma = 0L
        for (i in minTramas until minTramas + VENTANA) suma += energias[i]
        var i = minTramas
        while (true) {
            if (suma < menos) {
                menos = suma
                mejor = i
            }
            if (i + VENTANA >= muestras.size) break
            suma += energias[i + VENTANA] - energias[i]
            i++
        }
        return sacar(mejor + VENTANA / 2)
    }

    /** Lo que queda sin cortar (al acabar el directo, o en un salto). Null si es menos de medio segundo. */
    fun resto(): Trozo? = if (muestras.size < 25) { limpiar(); null } else sacar(muestras.size)

    private fun limpiar() {
        energias.clear()
        muestras.clear()
        energia = 0
    }

    private fun sacar(cuantas: Int): Trozo {
        var total = 0
        for (k in 0 until cuantas) total += muestras[k].size
        val pcm = FloatArray(total)
        var p = 0
        for (k in 0 until cuantas) for (x in muestras[k]) pcm[p++] = x / 32768f
        val t = Trozo(inicio, inicio + cuantas, pcm)
        val quedanM = ArrayList(muestras.subList(cuantas, muestras.size))
        val quedanE = ArrayList(energias.subList(cuantas, energias.size))
        muestras.clear(); muestras.addAll(quedanM)
        energias.clear(); energias.addAll(quedanE)
        energia = 0
        for (x in quedanE) energia += x
        inicio += cuantas
        return t
    }

    companion object {
        /** 200 ms. */
        const val VENTANA = 10

        /** Con [pronto]: pausa = 200 ms a menos de una décima de la media del trozo (unos 20 dB por debajo). */
        const val PAUSA_FRACCION = 10

        /** 3 s y 6 s: lo medido en §14.5 con el retardo real del directo (un trozo tiene que estar antes de que suene). */
        const val MIN_TRAMAS = 150
        const val MAX_TRAMAS = 300
    }
}

/**
 * Los subtítulos de un directo que miro (docs/diseno-traduccion-chats.md §10,
 * F4). **Todo pasa aquí, en quien escucha, con lo que ya le llega**: no se
 * manda nada, no se guarda nada y lo que se ve desde fuera no cambia.
 *
 * Las tramas de voz entran con el número que les da la cola del directo
 * ([meter]); un hilo propio las descodifica con **su** descodificador, las corta
 * en pausas, transcribe cada trozo y, si hace falta, lo traduce. El altavoz
 * pregunta con [para] qué línea toca con la trama que está sonando.
 *
 * Si un trozo llega tarde (su final ya ha sonado) no se transcribe: se salta y
 * se cuenta. Con [TARDE_SEGUIDOS] seguidos, este aparato no da: [atrasado] y se
 * deja de intentar. El primero que se transcribe no cuenta: lleva la carga
 * del modelo.
 */
class SubtitulosDirecto(
    private val motor: MotorSubtitulos,
    private val deco: DescodificadorVoz,
    private val sonadas: () -> Long,
    private val alCambiar: () -> Unit,
) {
    class Linea(val desde: Long, val hasta: Long, val texto: String, val original: String?, val idioma: String)

    private val hilo = HiloUnico("privchat-directo-subtitulos")
    private val cerrojo = Cerrojo()
    private val corte = CortePausas()
    private val lineas = ArrayDeque<Linea>()
    private var idioma: String? = null
    private var tardeSeguidos = 0
    private var siguiente = -1L
    private var calentado = false

    @kotlin.concurrent.Volatile
    private var fuera = false

    /** Este aparato no llega a tiempo: se ha dejado de transcribir. */
    @kotlin.concurrent.Volatile
    var atrasado = false
        private set

    /** Trozos que no se transcribieron porque ya habían sonado. Para las pruebas y las medidas. */
    @kotlin.concurrent.Volatile
    var saltados = 0
        private set

    /** Trozos cortados, y cuántos de ellos volvieron sin texto (silencio, o fallo del motor). Para las medidas. */
    @kotlin.concurrent.Volatile
    var trozos = 0
        private set

    @kotlin.concurrent.Volatile
    var vacios = 0
        private set

    /** Milisegundos que costó el último trozo (transcribir y traducir). */
    @kotlin.concurrent.Volatile
    var ultimoMs = 0L
        private set

    /** Las tramas de un segmento, la primera con el número [base]. No bloquea. */
    fun meter(base: Long, tramas: List<ByteArray>, reloj: () -> Long) {
        if (fuera || atrasado) return
        hilo.ejecutar {
            var n = base
            // Un salto en la cuenta (se perdió un segmento): lo que había a medias se cierra ahí.
            if (siguiente >= 0 && base != siguiente) corte.resto()?.let { trozo(it, reloj) }
            for (t in tramas) {
                if (fuera || atrasado) return@ejecutar
                // Copia: el descodificador puede devolver siempre su mismo búfer (el del escritorio lo hace).
                val pcm = runCatching { deco.descodificar(t).copyOf() }.getOrNull() ?: ShortArray(320)
                corte.meter(n, pcm)?.let { trozo(it, reloj) }
                n++
            }
            siguiente = n
        }
    }

    /** No llega nada más: lo que quede sin cortar se transcribe también. */
    fun acabar(reloj: () -> Long) {
        if (fuera) return
        hilo.ejecutar { corte.resto()?.let { trozo(it, reloj) } }
    }

    private fun trozo(t: CortePausas.Trozo, reloj: () -> Long) {
        if (fuera || atrasado) return
        trozos++
        if (t.hasta <= sonadas()) {
            // Ya ha sonado entero: transcribirlo ahora solo atrasaría el siguiente.
            saltados++
            Registro.w(TAG, "trozo saltado: acababa en la trama ${t.hasta} y ya suena la ${sonadas()} (seguidos: ${tardeSeguidos + 1})")
            if (++tardeSeguidos >= TARDE_SEGUIDOS) {
                atrasado = true
                bloqueado(cerrojo) { lineas.clear() }
                alCambiar()
            }
            return
        }
        val t0 = reloj()
        val r = runCatching { motor.transcribir(t.pcm, idioma) }.getOrNull()
        if (fuera) return
        if (r == null || r.texto.isBlank()) {
            ultimoMs = reloj() - t0
            vacios++
            return
        }
        if (idioma == null && r.idioma.isNotBlank()) idioma = r.idioma
        val traducido = runCatching { motor.traducir(r.texto, r.idioma) }.getOrNull()?.takeIf { it.isNotBlank() }
        ultimoMs = reloj() - t0
        if (fuera) return
        // El primer trozo que se transcribe carga el modelo (segundos, una vez): que llegue tarde no dice nada del aparato.
        val cuenta = calentado
        calentado = true
        tardeSeguidos = if (cuenta && t.hasta <= sonadas()) tardeSeguidos + 1 else 0
        if (tardeSeguidos > 0) Registro.w(TAG, "trozo tarde: ${t.hasta - t.desde} tramas costaron $ultimoMs ms; acababa en la ${t.hasta} y ya suena la ${sonadas()} (seguidos: $tardeSeguidos)")
        if (tardeSeguidos >= TARDE_SEGUIDOS) {
            atrasado = true
            bloqueado(cerrojo) { lineas.clear() }
            alCambiar()
            return
        }
        bloqueado(cerrojo) {
            lineas.addLast(Linea(t.desde, t.hasta, traducido ?: r.texto, if (traducido != null) r.texto else null, r.idioma))
            while (lineas.size > MAX_LINEAS) lineas.removeFirst()
        }
    }

    /**
     * La línea que toca con la trama [n] sonando: la última cuyo principio ya
     * ha sonado, mientras no haya pasado [GRACIA] de su final. Null = nada.
     * Barata: la llama el hilo del altavoz cada 20 ms.
     */
    fun para(n: Long): Linea? = bloqueado(cerrojo) {
        while (lineas.size > 1 && lineas[1].desde <= n) lineas.removeFirst()
        val l = lineas.firstOrNull() ?: return@bloqueado null
        if (l.desde <= n && n < l.hasta + GRACIA) l else null
    }

    fun cerrar() {
        fuera = true
        hilo.apagarYa()
        runCatching { deco.cerrar() }
        bloqueado(cerrojo) { lineas.clear() }
    }

    companion object {
        /** Tres trozos seguidos que llegan cuando ya han sonado: este aparato no da (T62). */
        const val TARDE_SEGUIDOS = 3

        /** Una línea se queda hasta 2 s después de su final si no llega otra. */
        const val GRACIA = 100L
        const val MAX_LINEAS = 16
        private const val TAG = "Subtitulos"
    }
}
