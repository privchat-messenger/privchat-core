package es.secureaudit.privchat.agenda

import platform.Foundation.NSDate
import platform.Foundation.NSTimeZone
import platform.Foundation.dateWithTimeIntervalSince1970
import platform.Foundation.localTimeZone
import platform.Foundation.timeZoneWithName

actual fun zonaDelAparato(): String = NSTimeZone.localTimeZone.name

actual fun desfaseDeZona(zona: String, instante: Long): Int {
    val z = NSTimeZone.timeZoneWithName(zona) ?: return 0
    return z.secondsFromGMTForDate(NSDate.dateWithTimeIntervalSince1970(instante.toDouble())).toInt()
}
