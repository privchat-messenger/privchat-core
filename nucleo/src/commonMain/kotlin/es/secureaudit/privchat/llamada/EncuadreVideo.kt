package es.secureaudit.privchat.llamada

import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.bloqueado

/**
 * El vídeo de una llamada en el cable (docs/diseno-videollamadas.md §15.7).
 *
 * El codificador de cada plataforma da fotogramas H.264 de tamaño variable
 * (un fotograma clave pesa diez veces lo que uno normal). En el cable eso no
 * puede verse: lo que sale es **un mensaje de [TAM] bytes cada [PERIODO_MS]**,
 * pase lo que pase, y dentro va un trozo de un flujo de bytes continuo:
 *
 *     flujo  = fotograma ‖ fotograma ‖ …
 *     fotograma = id(4) | marcas(1) | largo(3) | datos
 *     mensaje (claro, siempre TAM) = secuencia(4) | inicio(2) | usados(2) | datos | relleno
 *
 * `marcas`: bit 0 = clave; bits 1-2 = giro de la imagen en cuartos de vuelta
 * (la cámara del teléfono va de lado; quien recibe lo endereza al pintar).
 * `inicio` es dónde empieza, dentro de los datos de este mensaje, la primera
 * cabecera de fotograma (0xFFFF si no empieza ninguno): con eso, quien recibe
 * se resincroniza tras perder un mensaje sin entender nada de H.264.
 *
 * Así la red ve **que hay vídeo** (R1, aceptado) y nunca el movimiento de la
 * imagen: Zerion reconoce que el suyo sí lo enseña (Apéndice D).
 *
 * Si el codificador se pasa de la tasa del cable y la cola crece por encima
 * de [MAX_COLA], se tiran los fotogramas encolados hasta el próximo clave y se
 * pide uno ([Emisor.pidaClave]): mejor un salto que un retraso creciente.
 */
object EncuadreVideo {
    const val PERIODO_MS = 100L
    /** El claro de cada mensaje: 2 200 B → con cabecera y etiqueta, 2 229 B en el cable (5 celdas). */
    const val TAM = 2_200
    const val CABECERA_MENSAJE = 8
    const val CABECERA_FOTOGRAMA = 8
    const val UTILES = TAM - CABECERA_MENSAJE
    /** Dos segundos de cable: más cola que eso es retraso que no se recupera. */
    const val MAX_COLA = UTILES * 20
    /** El mayor fotograma que se acepta (uno clave a 320×240 ronda 6–15 KB). */
    const val MAX_FOTOGRAMA = 120_000
    private const val SIN_INICIO = 0xFFFF

    class Fotograma(val id: Long, val clave: Boolean, val giro: Int, val datos: ByteArray)

    /** Lo que sale: se le dan fotogramas y él saca un mensaje de [TAM] por tic. */
    class Emisor {
        private val cerrojo = Cerrojo()
        private val cola = ArrayDeque<ByteArray>()
        private var enCola = 0
        private var siguienteId = 0L
        private var secuencia = 0L
        /** El primer byte de `cola.first()` que falta por mandar. */
        private var desfase = 0
        /** Tras desbordarse, lo que no sea clave se tira: el otro no podría descodificarlo. */
        private var hastaClave = false

        /** Si el codificador debe sacar un clave ya (cola desbordada). Se lee y se borra. */
        var pidaClave = false
            private set

        fun pidaClaveLeida(): Boolean = bloqueado(cerrojo) { pidaClave.also { pidaClave = false } }

        /**
         * Los bytes de fotogramas ya metidos que aún no han salido por el cable. Solo se lee: lo que sale no cambia.
         * Lo usa quien comparte pantalla (bloque 6, 30-11-2026): no le da al codificador un fotograma nuevo hasta que el
         * anterior ha salido entero, y así un fotograma clave grande nunca desborda la cola.
         */
        val pendiente: Int get() = bloqueado(cerrojo) { enCola - desfase }

        fun meter(datos: ByteArray, clave: Boolean, giro: Int) {
            if (datos.isEmpty() || datos.size > MAX_FOTOGRAMA) return
            bloqueado(cerrojo) {
                if (hastaClave && !clave) return
                hastaClave = false
                if (enCola + datos.size > MAX_COLA) {
                    // Desbordado: fuera lo que espera (salvo el trozo a medio
                    // mandar), y si esto no es clave, se pide uno y se tira.
                    while (cola.size > 1) {
                        enCola -= cola.removeLast().size
                    }
                    if (!clave) {
                        pidaClave = true
                        hastaClave = true
                        return
                    }
                }
                val marcas = (if (clave) 1 else 0) or ((giro / 90 and 3) shl 1)
                val f = EscritorBytes(CABECERA_FOTOGRAMA + datos.size)
                    .putInt(siguienteId++.toInt())
                    .put(marcas.toByte())
                    .put((datos.size shr 16).toByte()).put((datos.size shr 8).toByte()).put(datos.size.toByte())
                    .put(datos).array()
                cola.addLast(f)
                enCola += f.size
            }
        }

        /** El mensaje de este tic, siempre de [TAM] bytes. */
        fun siguiente(): ByteArray = bloqueado(cerrojo) {
            val datos = ByteArray(UTILES)
            var usados = 0
            var inicio = SIN_INICIO
            while (usados < UTILES && cola.isNotEmpty()) {
                val f = cola.first()
                if (desfase == 0 && inicio == SIN_INICIO) inicio = usados
                val n = minOf(f.size - desfase, UTILES - usados)
                f.copyInto(datos, usados, desfase, desfase + n)
                usados += n
                desfase += n
                if (desfase == f.size) {
                    cola.removeFirst()
                    enCola -= f.size
                    desfase = 0
                }
            }
            EscritorBytes(TAM).putInt((secuencia++).toInt()).putShort(inicio.toShort()).putShort(usados.toShort())
                .put(datos).array()
        }
    }

    /** Lo que llega: mensajes en orden (con huecos); saca fotogramas enteros. */
    class Receptor {
        private val cerrojo = Cerrojo()
        private var esperada = -1L
        private var parcial: EscritorBytes? = null
        private var faltan = 0
        private var cab: ByteArray? = null
        private var cabLeidos = 0
        private var sincronizado = false
        /** Tras perder algo, hasta el próximo clave no se pinta (el decodificador no podría). */
        private var esperandoClave = true
        private var largoEnCurso = 0

        /**
         * El tamaño del fotograma que está llegando a medias, o 0 (docs/diseno-vista-llamada.md §3.2): con uno grande
         * (un clave de pantalla tarda segundos), quien mira ve «Actualizando…» sobre el último fotograma bueno.
         */
        val enCurso: Int get() = bloqueado(cerrojo) { if (parcial != null) largoEnCurso else 0 }

        /** Si hay que pedir un clave al otro (se perdió algo). Se lee y se borra. */
        var pideClave = false
            private set

        fun pideClaveLeida(): Boolean = bloqueado(cerrojo) { pideClave.also { pideClave = false } }

        var perdidos = 0L
            private set

        /** Un mensaje; devuelve los fotogramas que completa. Nunca lanza. */
        fun meter(claro: ByteArray): List<Fotograma> = bloqueado(cerrojo) {
            val salida = ArrayList<Fotograma>()
            runCatching {
                if (claro.size != TAM) return@bloqueado salida
                val l = LectorBytes(claro, 0, claro.size)
                val seq = l.int.toLong() and 0xffffffffL
                val inicio = l.short.toInt() and 0xffff
                val usados = (l.short.toInt() and 0xffff).coerceAtMost(UTILES)
                if (esperada >= 0 && seq < esperada) return@bloqueado salida
                if (esperada >= 0 && seq > esperada) {
                    perdidos += seq - esperada
                    descartar()
                }
                esperada = seq + 1
                var pos = 0
                if (!sincronizado) {
                    if (inicio == SIN_INICIO || inicio >= usados) return@bloqueado salida
                    pos = inicio
                    sincronizado = true
                }
                val datos = claro.copyOfRange(CABECERA_MENSAJE, CABECERA_MENSAJE + usados)
                while (pos < usados) {
                    if (parcial == null) {
                        // Leyendo una cabecera (puede venir partida entre mensajes).
                        val c = cab ?: ByteArray(CABECERA_FOTOGRAMA).also { cab = it }
                        val n = minOf(CABECERA_FOTOGRAMA - cabLeidos, usados - pos)
                        datos.copyInto(c, cabLeidos, pos, pos + n)
                        cabLeidos += n
                        pos += n
                        if (cabLeidos < CABECERA_FOTOGRAMA) break
                        val largo = ((c[5].toInt() and 0xff) shl 16) or ((c[6].toInt() and 0xff) shl 8) or (c[7].toInt() and 0xff)
                        if (largo <= 0 || largo > MAX_FOTOGRAMA) {
                            descartar()
                            break
                        }
                        parcial = EscritorBytes(largo)
                        faltan = largo
                        largoEnCurso = largo
                    } else {
                        val n = minOf(faltan, usados - pos)
                        parcial!!.put(datos, pos, n)
                        faltan -= n
                        pos += n
                        if (faltan == 0) {
                            val c = cab!!
                            val id = ((c[0].toLong() and 0xff) shl 24) or ((c[1].toLong() and 0xff) shl 16) or
                                ((c[2].toLong() and 0xff) shl 8) or (c[3].toLong() and 0xff)
                            val marcas = c[4].toInt()
                            val clave = marcas and 1 != 0
                            if (clave) esperandoClave = false
                            if (!esperandoClave) salida.add(Fotograma(id, clave, ((marcas shr 1) and 3) * 90, parcial!!.array()))
                            parcial = null
                            cab = null
                            cabLeidos = 0
                        }
                    }
                }
            }.onFailure { descartar() }
            salida
        }

        private fun descartar() {
            parcial = null
            cab = null
            cabLeidos = 0
            sincronizado = false
            esperandoClave = true
            pideClave = true
        }
    }
}
