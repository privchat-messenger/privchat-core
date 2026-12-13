package es.secureaudit.privchat.llamada

/**
 * El codificador H.264 de una plataforma, con lo justo para la escalera de [CuentasPantallaComun.PELDANOS]: abrirlo a un
 * tamaño y un peldaño, codificar un NV12 (como clave si se pide) y cerrarlo.
 */
interface CodificadorPantalla {
    /** Abre (o vuelve a abrir) un codificador de [ancho]×[alto] en el peldaño [peldano]. False si el sistema no lo da. */
    fun abrir(ancho: Int, alto: Int, peldano: CuentasPantallaComun.Peldano): Boolean

    /** [nv12] (ancho·alto·3/2 bytes) codificado: el fotograma (un clave lleva delante su SPS/PPS) y si es clave; null si no salió nada. */
    fun codificar(nv12: ByteArray, clave: Boolean): Pair<ByteArray, Boolean>?

    fun cerrar()
}

/** Una captura de la pantalla: [argb] de [ancho]×[alto], fila a fila. */
class ImagenPantalla(val argb: IntArray, val ancho: Int, val alto: Int)

/**
 * Lo que decide quien comparte pantalla en cada captura, sin la plataforma (O333, docs/diseno-compartir-pantalla.md
 * §8.1): reducir a [CuentasPantallaComun.tamano], esperar a que se quede quieta tras un cambio grande, mandar un clave
 * cuando cambia lo bastante y bajar o subir por la escalera para no pasar de [CuentasPantallaComun.LIMITE_FOTOGRAMA].
 *
 * Son las reglas del escritorio del 30-11 (`EmisorPantallaJvm.bucle`, que de momento sigue con su copia y no cambia);
 * aquí, para que un teléfono mande por `VIDEO_PANTALLA` lo mismo que un PC. Cuándo capturar (como mucho
 * [CuentasPantallaComun.FPS_MAX] por segundo y solo con el cable vacío) y en qué hilo lo pone quien la usa.
 *
 * [vertical]: la pantalla de un teléfono, que de pie cabe en 720×1280 en vez de 1280×720. No es segura entre hilos:
 * [paso] desde uno solo; [pedirClave], desde cualquiera.
 */
class BuclePantalla(private val codificador: CodificadorPantalla, private val vertical: Boolean = false) {

    /** Lo que sale de una captura. */
    sealed class Salida {
        /** Nada que mandar (se está moviendo, o el codificador no dio nada). */
        object Nada : Salida()

        /** No hay imagen (la fuente está en pausa): no se manda nada y quien mira se queda con lo último. */
        object Pausada : Salida()

        /** A mandar. [reducida] ([ancho]×[alto]) es lo que se codificó, para la vista previa de quien comparte. */
        class Fotograma(val datos: ByteArray, val clave: Boolean, val reducida: IntArray, val ancho: Int, val alto: Int) : Salida()

        /** Ni en el último peldaño cabe en el cable: no se manda y el siguiente será clave. */
        class NoCabe(val bytes: Int) : Salida()
    }

    @kotlin.concurrent.Volatile private var forzarClave = true
    private var abierto = false
    private var ancho = 0
    private var alto = 0

    /** El peldaño de la escalera en que está (0, el más nítido). */
    var escalon = 0
        private set
    private var nv12 = ByteArray(0)
    private var anterior: ByteArray? = null
    private var cambiandoDesde = 0L
    private var clavePendiente = false
    private var ultimoExceso = 0L

    /** Que el siguiente fotograma sea clave (alguien nuevo mira, o se le perdió algo). */
    fun pedirClave() {
        forzarClave = true
    }

    private fun abrir() {
        check(codificador.abrir(ancho, alto, CuentasPantallaComun.PELDANOS[escalon])) { "el sistema no da codificador a ${ancho}x$alto" }
        abierto = true
    }

    /**
     * Una captura ([img], o null si la fuente está en pausa) a [ahora] ms. Lanza si el sistema no da codificador: quien la
     * usa lo cuenta como pantalla caída.
     */
    fun paso(img: ImagenPantalla?, ahora: Long): Salida {
        if (img == null) return Salida.Pausada
        val (tw, th) = CuentasPantallaComun.tamano(img.ancho, img.alto, vertical)
        var nuevo = false
        if (!abierto || tw != ancho || th != alto) {
            if (abierto) codificador.cerrar()
            ancho = tw
            alto = th
            abrir()
            nv12 = ByteArray(ancho * alto * 3 / 2)
            forzarClave = true
            nuevo = true
        }
        val reducida = CuentasPantallaComun.reducir(img.argb, img.ancho, img.alto, ancho, alto)
        CuentasPantallaComun.nv12(reducida, ancho, alto, nv12)
        val muestra = CuentasPantallaComun.muestra(nv12, ancho, alto)
        val cambio = CuentasPantallaComun.cambioPorMil(anterior, muestra)
        anterior = muestra
        // Se está moviendo: nada mientras siga, y al quedarse quieta, un clave nítido; como mucho se espera
        // ESPERA_QUIETA_MAX_MS (algo que no para, como un vídeo, manda un clave cada tanto).
        val moviendose = !nuevo && cambio >= CuentasPantallaComun.CAMBIO_MOVIMIENTO_POR_MIL
        if (moviendose) {
            if (cambiandoDesde == 0L) cambiandoDesde = ahora
            clavePendiente = true
            if (ahora - cambiandoDesde < CuentasPantallaComun.ESPERA_QUIETA_MAX_MS) return Salida.Nada
        }
        cambiandoDesde = if (moviendose) ahora else 0L
        val clave = forzarClave || clavePendiente || cambio > CuentasPantallaComun.CAMBIO_POR_MIL
        forzarClave = false
        clavePendiente = false
        // Tanto rato sin pasarse del tope: el próximo clave, en el peldaño de arriba (más nítido).
        if (clave && !nuevo && escalon > 0 && ahora - ultimoExceso > CuentasPantallaComun.VOLVER_A_SUBIR_MS) {
            escalon--
            codificador.cerrar()
            abrir()
            nuevo = true
        }
        // El primer fotograma de un codificador nuevo sin QP acotado no aplica la tasa (escritorio, 30-11): se tira uno.
        if (nuevo) codificador.codificar(nv12, true)
        var r = codificador.codificar(nv12, clave)
        // Demasiado grande: el peldaño siguiente, y el mismo fotograma otra vez, como clave.
        while (r != null && r.first.size > CuentasPantallaComun.LIMITE_FOTOGRAMA && escalon < CuentasPantallaComun.PELDANOS.lastIndex) {
            escalon++
            ultimoExceso = ahora
            codificador.cerrar()
            abrir()
            codificador.codificar(nv12, true)
            r = codificador.codificar(nv12, true)
        }
        if (r == null || r.first.isEmpty()) return Salida.Nada
        if (r.first.size > EncuadreVideo.MAX_FOTOGRAMA) {
            forzarClave = true
            return Salida.NoCabe(r.first.size)
        }
        return Salida.Fotograma(r.first, r.second, reducida, ancho, alto)
    }

    /** Suelta el codificador. */
    fun cerrar() {
        if (abierto) codificador.cerrar()
        abierto = false
    }
}
