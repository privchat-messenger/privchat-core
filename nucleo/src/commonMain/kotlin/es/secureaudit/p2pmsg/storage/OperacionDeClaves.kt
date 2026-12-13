package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.comun.Cerrojo
import es.secureaudit.p2pmsg.comun.Pestillo
import es.secureaudit.p2pmsg.comun.bloqueado
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * **Una sola operación de claves a la vez** (fallo 124, regla §4.1;
 * docs/diagnostico-fluidez-calculadora.md §1.5.a).
 *
 * Poner, cambiar y quitar el PIN, el PIN de pánico, la mudanza, la copia y
 * la restauración, la migración de B-6 y el borrado total pasan por aquí.
 * Hasta la 2.23.1 nada impedía dos cambios de PIN a la vez: cada uno con su
 * sal, y la base quedó con la clave del que falló. El segundo que llega no
 * se encola —encolar otro «poner el PIN» sería recifrar todo otra vez para
 * nada— sino que recibe [OperacionEnCurso] con texto propio.
 *
 * Además de serializar, **se ve**: [estado] dice qué operación hay en
 * marcha y cuánto lleva, para que la interfaz pinte «Poniendo el PIN…» con
 * el botón bloqueado, también tras girar la pantalla.
 *
 * Las lecturas que comparan un PIN con las claves en memoria (`checkPin`,
 * el desbloqueo en caliente, la puerta de la calculadora) usan [leer]: en la
 * ventana entre conmutar el material y asignar las claves nuevas, el PIN
 * bueno no abriría y contaría un intento (revisión §2.1). Mientras hay una
 * operación, esperan a que termine; mientras hay lecturas, la operación
 * espera a que acaben antes de empezar.
 */
object OperacionDeClaves {

    enum class Tipo { PONER_PIN, QUITAR_PIN, PIN_PANICO, MUDANZA, COPIA, RESTAURAR, MIGRAR_B6, BORRAR_TODO }

    /** Lo que hay en marcha: el tipo y, si se sabe, el avance (ficheros hechos de un total). */
    data class EnCurso(val tipo: Tipo, val hechos: Int = 0, val total: Int = 0, val nota: String? = null)

    /** El segundo que llega mientras hay una en marcha. `IllegalStateException` a propósito: es un estado, no un fallo del almacén. */
    class OperacionEnCurso(val tipo: Tipo) : IllegalStateException("Ya hay una operación de claves en marcha: $tipo")

    private val cerrojo = Cerrojo()
    private var ocupado: Tipo? = null
    private var lectores = 0

    /** Abierto cuando termina la operación en curso: los lectores esperan aquí. */
    private var libre: Pestillo? = null

    /** Abierto cuando no queda ningún lector: la operación que empieza espera aquí. */
    private var sinLectores: Pestillo? = null

    private val _estado = MutableStateFlow<EnCurso?>(null)
    val estado: StateFlow<EnCurso?> = _estado.asStateFlow()

    /** La operación en marcha ahora mismo, o null. */
    fun enCurso(): Tipo? = bloqueado(cerrojo) { ocupado }

    /**
     * Ejecuta [bloque] como la única operación de claves. [progreso]
     * (hechos, total) actualiza [estado]; [nota] es un texto corto opcional
     * para la interfaz («esperando a que termine una transferencia»).
     *
     * @throws OperacionEnCurso si ya hay otra en marcha.
     */
    fun <T> ejecutar(tipo: Tipo, bloque: (progreso: (Int, Int) -> Unit) -> T): T {
        val esperarLectores = bloqueado(cerrojo) {
            ocupado?.let { throw OperacionEnCurso(it) }
            ocupado = tipo
            libre = Pestillo(1)
            if (lectores > 0) Pestillo(1).also { sinLectores = it } else null
        }
        // Los lectores que ya estaban comparando terminan antes (Argon2id:
        // medio segundo; el plazo es solo una red de seguridad).
        esperarLectores?.esperar(10_000)
        _estado.value = EnCurso(tipo)
        try {
            return bloque { hechos, total -> _estado.value = EnCurso(tipo, hechos, total) }
        } finally {
            val abrir = bloqueado(cerrojo) {
                ocupado = null
                sinLectores = null
                libre.also { libre = null }
            }
            _estado.value = null
            abrir?.abrir()
        }
    }

    /**
     * Como [ejecutar], pero si hay otra en marcha **espera** a que termine
     * (como mucho [maxMs]) en vez de rechazar. Para lo que no puede fallar
     * por llegar en mal momento: el borrado total del PIN de pánico, la
     * migración de B-6 al arrancar.
     */
    fun <T> ejecutarEsperando(tipo: Tipo, maxMs: Long = 120_000, bloque: (progreso: (Int, Int) -> Unit) -> T): T {
        var esperado = 0L
        while (true) {
            try {
                return ejecutar(tipo, bloque)
            } catch (e: OperacionEnCurso) {
                if (esperado >= maxMs) throw e
                val pestillo = bloqueado(cerrojo) { libre }
                pestillo?.esperar(2_000)
                esperado += 2_000
            }
        }
    }

    /** Pone una nota en el estado de la operación en marcha (sin tocar el avance). */
    fun anotar(nota: String?) {
        val actual = _estado.value ?: return
        _estado.value = actual.copy(nota = nota)
    }

    /**
     * Una lectura que compara con las claves en memoria. Si hay una
     * operación en marcha, espera a que termine (como mucho [maxMs]) y
     * entonces lee con las claves ya asentadas.
     */
    fun <T> leer(maxMs: Long = 60_000, bloque: () -> T): T {
        val limite = maxMs
        var esperado = 0L
        while (true) {
            val pestillo = bloqueado(cerrojo) {
                if (ocupado == null) {
                    lectores++
                    null
                } else {
                    libre
                }
            }
            if (pestillo == null) break
            val tramo = minOf(5_000L, limite - esperado)
            if (tramo <= 0) throw OperacionEnCurso(enCurso() ?: Tipo.PONER_PIN)
            pestillo.esperar(tramo)
            esperado += tramo
        }
        try {
            return bloque()
        } finally {
            val abrir = bloqueado(cerrojo) {
                lectores--
                if (lectores == 0) sinLectores else null
            }
            abrir?.abrir()
        }
    }
}
