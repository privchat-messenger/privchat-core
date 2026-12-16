package es.secureaudit.p2pmsg.storage

actual fun abrirAlmacenDePrueba(ruta: String, passphrase: CharArray): Almacen = AlmacenSqlite.abrir(ruta, passphrase)
