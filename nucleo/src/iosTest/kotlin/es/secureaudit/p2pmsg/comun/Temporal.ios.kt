package es.secureaudit.p2pmsg.comun

import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSUUID

actual fun directorioTemporal(nombre: String): Fichero {
    val dir = Fichero(NSTemporaryDirectory().trimEnd('/') + "/" + nombre + "-" + NSUUID().UUIDString)
    check(dir.mkdirs()) { "no se pudo crear $dir" }
    return dir
}
