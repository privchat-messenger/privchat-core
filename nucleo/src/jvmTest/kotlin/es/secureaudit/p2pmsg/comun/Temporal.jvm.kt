package es.secureaudit.p2pmsg.comun

actual fun directorioTemporal(nombre: String): Fichero =
    java.nio.file.Files.createTempDirectory(nombre).toFile()
