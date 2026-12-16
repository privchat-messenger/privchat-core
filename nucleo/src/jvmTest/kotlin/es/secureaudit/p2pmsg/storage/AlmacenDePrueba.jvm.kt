package es.secureaudit.p2pmsg.storage

actual fun abrirAlmacenDePrueba(ruta: String, passphrase: CharArray): Almacen = AlmacenJdbc.abrir(ruta, passphrase)
