package es.secureaudit.p2pmsg.comun

/** Un directorio temporal nuevo y vacio para una prueba; quien lo pide lo borra. */
expect fun directorioTemporal(nombre: String): Fichero
