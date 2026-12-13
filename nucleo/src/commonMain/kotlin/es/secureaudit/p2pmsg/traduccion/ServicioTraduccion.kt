package es.secureaudit.p2pmsg.traduccion

import es.secureaudit.p2pmsg.storage.SecureStorage
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Lo que las dos interfaces (Android y `:escritorio-app`) necesitan de la
 * traducción, en un solo sitio (docs/diseno-traduccion-chats.md §7): los
 * ajustes, qué mensajes llevan el chip «Traducir del …», traducir al pulsar
 * y recordar lo traducido.
 *
 * Reglas que viven aquí y no en cada pantalla:
 * - **Nada se traduce sin pedirlo**, salvo en un chat con «Traducir siempre»,
 *   y entonces al pintarse, no al llegar.
 * - **Nada se baja solo.** Si falta un idioma se dice cuál; descargarlo es otro
 *   gesto de la persona.
 * - La traducción guardada lleva su idioma de origen y sus avisos; el
 *   original no se toca nunca.
 */
class ServicioTraduccion(
    private val storage: SecureStorage,
    val indice: IndiceTraduccion,
    val modelos: GestorModelos,
    val traductor: Traductor,
    /** Transcribir notas de voz (§9); null donde no hay motor. */
    val transcriptor: Transcriptor? = null,
    /** Leer en voz alta la traducción de una nota (F3, §4.3); null donde no hay motor. */
    val lector: Lector? = null,
    /** El idioma de la interfaz (dos letras): el valor de fábrica de «Leer en». */
    private val idiomaDeLaApp: () -> String,
) {
    data class Ajustes(
        /** «Leer en». */
        val leerEn: String,
        /** «Traducción automática»: el valor de fábrica de «Traducir siempre» para los chats que no lo han tocado. */
        val automatica: Boolean = false,
        /** «Mostrar el original» junto a la traducción. */
        val mostrarOriginal: Boolean = true,
        val soloWifi: Boolean = true,
    )

    sealed class Resultado {
        data class Hecha(val traduccion: IndiceTraduccion.Guardada) : Resultado()
        /** Hay que descargar estos idiomas (dos letras), en este orden. */
        data class FaltanIdiomas(val idiomas: List<String>) : Resultado()
        object NoDisponible : Resultado()
        /** «No se pudo traducir sin tocar números o direcciones. Mira el original.» */
        object Intocables : Resultado()
        object Fallo : Resultado()
    }

    sealed class ResultadoVoz {
        /** La transcripción, con el idioma que se habló en `origen`. */
        data class Hecha(val transcripcion: IndiceTraduccion.Guardada) : ResultadoVoz()
        /** Silencio, ruido o menos de un segundo: no hay texto (y no se inventa). */
        object SinVoz : ResultadoVoz()
        /** Hay que descargar el paquete de voz. */
        object FaltaPaquete : ResultadoVoz()
        object NoDisponible : ResultadoVoz()
        object Cancelada : ResultadoVoz()
        object Fallo : ResultadoVoz()
    }

    sealed class ResultadoHabla {
        /** El audio, en memoria: se hace sonar y se tira. */
        class Hecha(val audio: MotorHabla.Audio) : ResultadoHabla()
        /** Hay que descargar el paquete de voz sintética. */
        object FaltaPaquete : ResultadoHabla()
        object NoDisponible : ResultadoHabla()
        object Cancelada : ResultadoHabla()
        object Fallo : ResultadoHabla()
    }

    /**
     * Traducir, transcribir y leer en voz alta, **de uno en uno**: el modelo de
     * Bergamot, el de Whisper y el de la voz sintética no están nunca cargados
     * a la vez (§12).
     */
    private val turno = Mutex()

    private val _ajustes = MutableStateFlow(leerAjustes())
    val ajustes: StateFlow<Ajustes> = _ajustes.asStateFlow()

    /** false donde no hay motor nativo: la interfaz no enseña nada de traducción salvo «No disponible» en Ajustes. */
    val disponible: Boolean get() = traductor.disponible

    /** Los idiomas que se pueden elegir en «Leer en» y de los que se traduce. */
    val idiomas: List<String> get() = ModelosConocidos.idiomas()

    fun cambiar(f: (Ajustes) -> Ajustes) {
        val n = f(_ajustes.value)
        if (n.leerEn !in idiomas) return
        // «Leer en» solo se guarda cuando la persona lo elige: mientras no, sigue al idioma de la app.
        if (n.leerEn != _ajustes.value.leerEn || storage.getSetting(K_LEER_EN) != null) storage.setSetting(K_LEER_EN, n.leerEn)
        storage.setSetting(K_AUTOMATICA, if (n.automatica) "1" else "0")
        storage.setSetting(K_ORIGINAL, if (n.mostrarOriginal) "1" else "0")
        storage.setSetting(K_SOLO_WIFI, if (n.soloWifi) "1" else "0")
        _ajustes.value = n
    }

    /**
     * La interfaz está ahora en [idioma] (null = lo que diga la plataforma): si
     * «Leer en» no se ha elegido a mano, lo sigue. Lo llaman las pantallas al
     * pintarse, porque el idioma de la app puede cambiar con ella abierta.
     */
    fun seguirIdiomaDeLaApp(idioma: String? = null) {
        if (storage.getSetting(K_LEER_EN) != null) return
        val leerEn = deFabrica(idioma ?: idiomaDeLaApp())
        if (_ajustes.value.leerEn != leerEn) _ajustes.value = _ajustes.value.copy(leerEn = leerEn)
    }

    private fun deFabrica(idiomaApp: String): String =
        idiomaApp.substringBefore('-').substringBefore('_').lowercase().takeIf { it in ModelosConocidos.idiomas() } ?: ModelosConocidos.PIVOTE

    /** «Traducir siempre este chat» (o grupo, o canal). Sin tocar, vale lo de «Traducción automática». */
    fun siempre(chat: String): Boolean = when (storage.getSetting(K_SIEMPRE + chat)) {
        "1" -> true
        "0" -> false
        else -> _ajustes.value.automatica
    }

    fun ponerSiempre(chat: String, valor: Boolean) = storage.setSetting(K_SIEMPRE + chat, if (valor) "1" else "0")

    /** Al borrar un chat: sus ajustes de traducción se van con él. */
    fun olvidarChat(chat: String) {
        storage.borrarAjuste(K_SIEMPRE + chat)
        storage.borrarAjuste(K_IDIOMA_DE + chat)
    }

    /**
     * El idioma de un texto que ha escrito [remitente] (su peer_id, o el canal).
     * Recuerda el último idioma claro de cada remitente para desempatar sus
     * mensajes cortos. Null = no se sabe.
     */
    fun idiomaDe(texto: String, remitente: String?): String? {
        val pista = remitente?.let { storage.getSetting(K_IDIOMA_DE + it) }
        val sinFragmentos = Fragmentos.proteger(texto)?.let { p -> p.texto.replace(Regex(Regex.escape(p.prefijo) + "\\d+"), " ") } ?: texto
        val seguro = DetectorIdioma.detectar(sinFragmentos, pista = null)
        if (seguro != null) {
            // Solo un mensaje con cuerpo cambia lo recordado: «OK» no dice nada de nadie.
            if (remitente != null && seguro != pista && sinFragmentos.count { it.isLetter() } >= MIN_LETRAS_PARA_RECORDAR) {
                storage.setSetting(K_IDIOMA_DE + remitente, seguro)
            }
            return seguro
        }
        return DetectorIdioma.detectar(sinFragmentos, pista)
    }

    /**
     * ¿Lleva este mensaje el chip «Traducir del …»? Devuelve el idioma de
     * origen, o null si no hay nada que ofrecer: mismo idioma que «Leer en»,
     * idioma desconocido o sin modelo, texto sin letras, o plataforma sin motor.
     */
    fun ofrece(texto: String, remitente: String?): String? {
        if (!disponible || texto.none { it.isLetter() }) return null
        val origen = idiomaDe(texto, remitente) ?: return null
        val destino = _ajustes.value.leerEn
        return origen.takeIf { it != destino && traductor.admite(it, destino) }
    }

    /** Lo ya traducido de una conversación a «Leer en», por (mensaje, tipo). */
    fun guardadas(peerId: String): Map<Pair<String, String>, IndiceTraduccion.Guardada> =
        indice.deConversacion(peerId, _ajustes.value.leerEn).associateBy { it.mensaje to it.tipo }

    fun guardadasConPrefijo(prefijo: String): Map<Pair<String, String>, IndiceTraduccion.Guardada> =
        indice.conPrefijo(prefijo, _ajustes.value.leerEn).associateBy { it.mensaje to it.tipo }

    fun guardada(mensaje: String, tipo: String): IndiceTraduccion.Guardada? = indice.leer(mensaje, tipo, _ajustes.value.leerEn)

    /**
     * Traduce [texto] (el cuerpo o el pie del mensaje [mensaje]) a «Leer en» y
     * lo guarda. Si ya estaba, lo devuelve sin traducir otra vez.
     *
     * @param nombres nombres propios que no se traducen (contacto, miembros, canal).
     * @param guardar false para lo que no cuelga de un mensaje guardado (una historia a punto de caducar).
     */
    suspend fun traducir(
        mensaje: String,
        tipo: String,
        texto: String,
        origen: String,
        nombres: Collection<String> = emptyList(),
        guardar: Boolean = true,
    ): Resultado {
        val destino = _ajustes.value.leerEn
        if (guardar) indice.leer(mensaje, tipo, destino)?.let { return Resultado.Hecha(it) }
        return when (val r = turno.withLock { transcriptor?.soltar(); lector?.soltar(); traductor.traducir(texto, origen, destino, nombres) }) {
            is Traductor.Resultado.Hecha -> {
                var avisos = 0
                if (Comprobaciones.Aviso.CIFRAS in r.avisos) avisos = avisos or IndiceTraduccion.AVISO_CIFRAS
                if (Comprobaciones.Aviso.NEGACION in r.avisos) avisos = avisos or IndiceTraduccion.AVISO_NEGACION
                val g = IndiceTraduccion.Guardada(mensaje, tipo, destino, origen, r.texto, avisos, Traductor.MOTOR)
                if (guardar) indice.guardar(g)
                Resultado.Hecha(g)
            }
            is Traductor.Resultado.FaltanPaquetes -> Resultado.FaltanIdiomas(r.paquetes.map { it.removePrefix("texto-") })
            Traductor.Resultado.NoDisponible -> Resultado.NoDisponible
            Traductor.Resultado.Intocables -> Resultado.Intocables
            Traductor.Resultado.Fallo -> Resultado.Fallo
        }
    }

    /** Los idiomas que faltan para traducir de [origen] a «Leer en». Vacío = se puede ya. */
    fun faltan(origen: String): List<String> = traductor.faltan(origen, _ajustes.value.leerEn).map { it.removePrefix("texto-") }

    fun estadoIdioma(idioma: String): GestorModelos.Estado = modelos.estado(ModelosConocidos.idTexto(idioma))
    fun descargar(idioma: String) = modelos.descargar(ModelosConocidos.idTexto(idioma))
    fun cancelar(idioma: String) = modelos.cancelar(ModelosConocidos.idTexto(idioma))
    suspend fun borrarIdioma(idioma: String) { traductor.soltar(); modelos.borrar(ModelosConocidos.idTexto(idioma)) }
    suspend fun borrarTodos() { traductor.soltar(); transcriptor?.soltar(); lector?.soltar(); modelos.borrarTodos() }

    // ---------------------------------------------------------------- notas de voz (§9)

    /** false donde no hay motor de voz: la interfaz no ofrece «Transcribir». */
    val vozDisponible: Boolean get() = transcriptor?.disponible == true && ModelosConocidos.voz() != null

    fun estadoVoz(): GestorModelos.Estado = modelos.estado(ModelosConocidos.ID_VOZ)
    fun descargarVoz() = modelos.descargar(ModelosConocidos.ID_VOZ)
    fun cancelarDescargaVoz() = modelos.cancelar(ModelosConocidos.ID_VOZ)
    suspend fun borrarVoz() { transcriptor?.soltar(); modelos.borrar(ModelosConocidos.ID_VOZ) }

    /** Las transcripciones ya hechas de una conversación, por mensaje. */
    fun transcritas(peerId: String): Map<String, IndiceTraduccion.Guardada> =
        indice.deConversacion(peerId, IndiceTraduccion.TRANSCRITO).filter { it.tipo == IndiceTraduccion.TIPO_VOZ }.associateBy { it.mensaje }

    fun transcritasConPrefijo(prefijo: String): Map<String, IndiceTraduccion.Guardada> =
        indice.conPrefijo(prefijo, IndiceTraduccion.TRANSCRITO).filter { it.tipo == IndiceTraduccion.TIPO_VOZ }.associateBy { it.mensaje }

    fun transcrita(mensaje: String): IndiceTraduccion.Guardada? =
        indice.leer(mensaje, IndiceTraduccion.TIPO_VOZ, IndiceTraduccion.TRANSCRITO)

    /**
     * Transcribe la nota de voz del mensaje [mensaje] y guarda el texto
     * (cifrado, en la base). Si ya estaba, lo devuelve sin transcribir otra vez.
     * Traducirlo después es [traducir] con tipo [IndiceTraduccion.TIPO_VOZ].
     *
     * @param pcm la nota ya descodificada: mono, 16 kHz, [-1, 1]. Se pide con una
     *   función para no descodificar si ya estaba transcrita. Null = no se pudo leer.
     */
    suspend fun transcribir(mensaje: String, guardar: Boolean = true, idioma: String? = null, rapido: Boolean = false, pcm: suspend () -> FloatArray?): ResultadoVoz {
        val t = transcriptor?.takeIf { it.disponible } ?: return ResultadoVoz.NoDisponible
        if (guardar) transcrita(mensaje)?.let { return ResultadoVoz.Hecha(it) }
        if (!t.listo()) return ResultadoVoz.FaltaPaquete
        val muestras = pcm() ?: return ResultadoVoz.Fallo
        return when (val r = turno.withLock { t.transcribir(muestras, idioma, rapido) { traductor.soltar(); lector?.soltar() } }) {
            is Transcriptor.Resultado.Hecha -> {
                val g = IndiceTraduccion.Guardada(mensaje, IndiceTraduccion.TIPO_VOZ, IndiceTraduccion.TRANSCRITO, r.idioma, r.texto, 0, Transcriptor.MOTOR)
                if (guardar) indice.guardar(g)
                ResultadoVoz.Hecha(g)
            }
            Transcriptor.Resultado.SinVoz -> ResultadoVoz.SinVoz
            Transcriptor.Resultado.FaltaPaquete -> ResultadoVoz.FaltaPaquete
            Transcriptor.Resultado.NoDisponible -> ResultadoVoz.NoDisponible
            Transcriptor.Resultado.Cancelada -> ResultadoVoz.Cancelada
            Transcriptor.Resultado.Fallo -> ResultadoVoz.Fallo
        }
    }

    /** 0–100 de la transcripción en curso. */
    fun avanceVoz(): Int = transcriptor?.avance() ?: 0

    fun cancelarTranscripcion() { transcriptor?.cancelar() }

    /**
     * ¿Se ofrece traducir esta transcripción? El idioma es el que oyó Whisper
     * (más fiable que adivinarlo del texto). Null = mismo idioma que «Leer
     * en», o sin modelo de traducción para él.
     */
    fun ofreceTranscrita(t: IndiceTraduccion.Guardada): String? {
        if (!disponible || t.texto.none { it.isLetter() }) return null
        val destino = _ajustes.value.leerEn
        return t.origen.takeIf { it != destino && traductor.admite(it, destino) }
    }

    // ---------------------------------------------------------------- escuchar la traducción (F3, §4.3)

    /** false donde no hay motor de texto a voz: «Escuchar» sale apagado, con «No disponible». */
    val hablaDisponible: Boolean get() = lector?.disponible == true

    /** true donde la voz sintética se descarga (Android, Linux); false donde es la del sistema (Windows, Apple). */
    val hablaConPaquete: Boolean get() = lector?.conPaquete == true && ModelosConocidos.habla() != null

    /** ¿Hay voz para leer en [idioma] en este aparato? */
    fun hablaAdmite(idioma: String): Boolean = lector?.admite(idioma) == true

    fun estadoHabla(): GestorModelos.Estado = modelos.estado(ModelosConocidos.ID_HABLA)
    fun descargarHabla() = modelos.descargar(ModelosConocidos.ID_HABLA)
    fun cancelarDescargaHabla() = modelos.cancelar(ModelosConocidos.ID_HABLA)
    suspend fun borrarHabla() { lector?.soltar(); modelos.borrar(ModelosConocidos.ID_HABLA) }

    /**
     * Sintetiza [texto] (una traducción ya hecha) en [idioma]. No guarda nada:
     * el audio vuelve en memoria y quien lo pide lo hace sonar. Siempre lo pide
     * la persona; nada se lee solo.
     */
    suspend fun sintetizar(texto: String, idioma: String): ResultadoHabla {
        val l = lector?.takeIf { it.disponible } ?: return ResultadoHabla.NoDisponible
        if (!l.admite(idioma)) return ResultadoHabla.NoDisponible
        if (!l.listo()) return ResultadoHabla.FaltaPaquete
        return when (val r = turno.withLock { l.sintetizar(texto, idioma) { traductor.soltar(); transcriptor?.soltar() } }) {
            is Lector.Resultado.Hecho -> ResultadoHabla.Hecha(r.audio)
            Lector.Resultado.FaltaPaquete -> ResultadoHabla.FaltaPaquete
            Lector.Resultado.NoDisponible -> ResultadoHabla.NoDisponible
            Lector.Resultado.Cancelado -> ResultadoHabla.Cancelada
            Lector.Resultado.Fallo -> ResultadoHabla.Fallo
        }
    }

    fun cancelarHabla() { lector?.cancelar() }

    private fun leerAjustes(): Ajustes {
        val leerEn = storage.getSetting(K_LEER_EN)?.takeIf { it in ModelosConocidos.idiomas() } ?: deFabrica(idiomaDeLaApp())
        return Ajustes(
            leerEn = leerEn,
            automatica = storage.getSetting(K_AUTOMATICA) == "1",
            mostrarOriginal = storage.getSetting(K_ORIGINAL) != "0",
            soloWifi = storage.getSetting(K_SOLO_WIFI) != "0",
        )
    }

    companion object {
        /** Prefijo de todo lo de la traducción en `settings`. */
        const val PREFIJO = "traduccion."
        private const val K_LEER_EN = PREFIJO + "leer_en"
        private const val K_AUTOMATICA = PREFIJO + "automatica"
        private const val K_ORIGINAL = PREFIJO + "original"
        private const val K_SOLO_WIFI = PREFIJO + "solo_wifi"
        private const val K_SIEMPRE = PREFIJO + "siempre."
        private const val K_IDIOMA_DE = PREFIJO + "idioma."
        const val MIN_LETRAS_PARA_RECORDAR = 12

        /** MiB que baja un idioma: lo que dice el aviso antes de descargar. */
        const val MIB_POR_IDIOMA = ModelosConocidos.TROZOS_TEXTO
        /** MiB que baja el paquete de voz. */
        const val MIB_VOZ = ModelosConocidos.TROZOS_VOZ
        /** MiB que baja el paquete de voz sintética. */
        const val MIB_HABLA = ModelosConocidos.TROZOS_HABLA
    }
}

/**
 * Los subtítulos de un directo (F4, §10) sobre el mismo servicio: transcribe y
 * traduce **sin guardar nada** (un directo no es un mensaje) y respetando el
 * turno común de los modelos. Bloquea: lo llama el hilo de los subtítulos.
 */
class MotorSubtitulosDeServicio(
    private val servicio: ServicioTraduccion,
    /** Trozos cortos con prisa (llamadas): [MotorVoz.transcribirRapido]. */
    private val rapido: Boolean = false,
) : es.secureaudit.privchat.chat.MotorSubtitulos {
    override fun listo(): Boolean = servicio.transcriptor?.let { it.disponible && it.listo() } == true

    override fun transcribir(pcm: FloatArray, idioma: String?): es.secureaudit.privchat.chat.MotorSubtitulos.Texto? =
        kotlinx.coroutines.runBlocking {
            when (val r = servicio.transcribir(MENSAJE, guardar = false, idioma = idioma, rapido = rapido) { pcm }) {
                is ServicioTraduccion.ResultadoVoz.Hecha -> es.secureaudit.privchat.chat.MotorSubtitulos.Texto(r.transcripcion.texto, r.transcripcion.origen)
                else -> null
            }
        }

    override fun traducir(texto: String, origen: String): String? {
        if (!servicio.disponible || origen.isBlank() || origen == servicio.ajustes.value.leerEn) return null
        if (servicio.faltan(origen).isNotEmpty()) return null
        return kotlinx.coroutines.runBlocking {
            when (val r = servicio.traducir(MENSAJE, IndiceTraduccion.TIPO_VOZ, texto, origen, guardar = false)) {
                is ServicioTraduccion.Resultado.Hecha -> r.traduccion.texto
                else -> null
            }
        }
    }

    private companion object {
        /** No hay mensaje: nada se guarda con este nombre. */
        const val MENSAJE = "directo"
    }
}
