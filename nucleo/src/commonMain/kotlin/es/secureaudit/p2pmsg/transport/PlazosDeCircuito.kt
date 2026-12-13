package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.comun.Fichero

/**
 * Olvida, antes de cada arranque de arti, el plazo que aprendió para construir
 * circuitos (`state/circuit_timeouts.json`).
 *
 * ## Por qué existe
 *
 * arti (`tor-circmgr`, `timeouts/pareto.rs`) mide cuánto tardan sus circuitos y
 * fija como plazo el que cumplen la mayoría. En una red rápida los circuitos se
 * hacen en 150–300 ms y el plazo aprendido queda en unos **270 ms** (el de
 * partida es 60 s). Lo guarda, y al volver a abrir la app lo aplica desde el
 * primer circuito. Los circuitos de servicio onion son más largos, pasan por
 * vanguardias fijas y tienen varias etapas: caen casi todos con «Circuit took
 * too long to build». No se sube el descriptor, no se montan los puntos de
 * introducción, y la propia dirección `.onion` no responde: en pantalla,
 * «comprobando que responde…» durante más de 19 minutos.
 *
 * arti solo vuelve al plazo de partida cuando fallan más de 18 de los últimos
 * 20 circuitos, y los normales de tres saltos fallan en torno a uno de cada
 * cinco: no llega a pasar.
 *
 * Medido el 11-12-2026 (PrivChat Live en una VM, `docs/diseno-privchat-live.md`
 * §13, L4), en los dos sentidos con la misma identidad: sin el fichero, en
 * línea a los 18 s; con el de 268 ms, sin responder en 300 s. Las identidades
 * de prueba de Windows de la misma red habían aprendido 358–364 ms.
 *
 * ## Lo que cuesta
 *
 * Cada arranque empieza con el plazo de partida, como una identidad recién
 * creada, y arti lo vuelve a aprender durante la sesión. Nada más: el fichero
 * no guarda ni guardianes ni vanguardias.
 */
object PlazosDeCircuito {

    /** El fichero de los plazos aprendidos dentro de la carpeta de estado de arti. */
    fun fichero(stateDir: Fichero): Fichero = Fichero(Fichero(stateDir, "state"), "circuit_timeouts.json")

    /**
     * Borra los plazos aprendidos. Devuelve `true` si había fichero y se borró.
     * Solo se llama sin ningún arti vivo, que lo volvería a escribir.
     */
    fun olvidar(stateDir: Fichero): Boolean {
        val f = fichero(stateDir)
        return f.exists() && f.delete()
    }
}
