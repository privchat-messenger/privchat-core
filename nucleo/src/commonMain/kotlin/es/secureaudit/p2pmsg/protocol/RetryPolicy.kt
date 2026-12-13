package es.secureaudit.p2pmsg.protocol

/**
 * Backoff de la cola de reintentos, tal cual lo fija el documento de diseño
 * (§8.1): 30s -> 1min -> 5min -> 15min -> techo de 30min.
 *
 * El reintento retransmite EXACTAMENTE los mismos bytes ya cifrados. Volver
 * a cifrar en cada intento avanzaría el ratchet de un lado y no del otro, y
 * la conversación quedaría desincronizada para siempre.
 */
object RetryPolicy {

    val BACKOFF_SECONDS = listOf(30.0, 60.0, 300.0, 900.0, 1800.0)

    fun nextBackoff(attemptCount: Int): Double =
        BACKOFF_SECONDS[minOf(maxOf(attemptCount, 0), BACKOFF_SECONDS.size - 1)]

    /**
     * Cuanto se insiste antes de marcar un mensaje como `failed`.
     *
     * Hasta ahora no habia limite: `MessageState.FAILED` existia, la UI sabia
     * pintarlo como "sin entregar", y **nada lo asignaba jamas**. Un mensaje
     * imposible —por ejemplo uno cifrado contra un ratchet que ya no existe—
     * se reintentaba cada 30 minutos indefinidamente, llenando el log y
     * haciendo parecer roto lo que funcionaba.
     *
     * 24 h, y el numero no es arbitrario: es el mismo plazo del borrado
     * efimero. Un mensaje efimero que no ha llegado en 24 h se habria borrado
     * de todas formas, asi que seguir insistiendo no puede entregar nada.
     *
     * Rendirse aqui es barato porque **no es un callejon sin salida**: los
     * mensajes en `failed` siguen saliendo en `pendingOutgoingIds`, asi que
     * `retryNow` los revive. Y `retryNow` se dispara solo en cuanto ese peer
     * nos escribe algo, que es la senal mas fuerte de que ha vuelto. El usuario
     * tambien puede forzarlo con el boton "Ahora".
     *
     * Es decir: se deja de **sondear** a ciegas, no de intentarlo.
     */
    const val GIVE_UP_SECONDS = 24.0 * 60 * 60

    /**
     * Ventana previsible (1.16.0): mientras un mensaje propio lleve menos de
     * esto sin confirmar, esta haciendo lo normal —esperar su turno de
     * backoff o su ACK por Tor— y la interfaz dice «enviando…» o «enviado»
     * sin alarma, sin banda roja y sin boton «Ahora». Diez minutos cubren
     * los tres primeros escalones (30 s + 1 min + 5 min) con margen: si al
     * cabo de eso no hay ACK, algo pasa de verdad y entonces si se avisa.
     * Un 'failed' avisa siempre.
     */
    const val CALMA_SECONDS = 10.0 * 60
}
