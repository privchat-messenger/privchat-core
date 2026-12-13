package es.secureaudit.privchat.agenda

import java.time.Instant
import java.time.ZoneId

/* `java.time` esta en la JVM de escritorio y en Android desde la API 26; la minSdk es 33. */

actual fun zonaDelAparato(): String = ZoneId.systemDefault().id

actual fun desfaseDeZona(zona: String, instante: Long): Int = runCatching {
    ZoneId.of(zona).rules.getOffset(Instant.ofEpochSecond(instante)).totalSeconds
}.getOrDefault(0)
