package es.secureaudit.p2pmsg.comun

/* Relleno del objetivo linuxX64 de vigilancia; ver Plataforma.native.kt. */

private const val PENDIENTE = "nativo: pendiente de B1 (iOS)"

internal actual class ObjetoJson {
    actual constructor()
    actual constructor(texto: String)

    actual fun put(clave: String, valor: Any?): ObjetoJson = TODO(PENDIENTE)
    actual fun has(clave: String): Boolean = TODO(PENDIENTE)
    actual fun isNull(clave: String): Boolean = TODO(PENDIENTE)
    actual fun getInt(clave: String): Int = TODO(PENDIENTE)
    actual fun getLong(clave: String): Long = TODO(PENDIENTE)
    actual fun getBoolean(clave: String): Boolean = TODO(PENDIENTE)
    actual fun getString(clave: String): String = TODO(PENDIENTE)
    actual fun getObjeto(clave: String): ObjetoJson = TODO(PENDIENTE)
    actual fun getArray(clave: String): ArrayJson = TODO(PENDIENTE)
    actual fun optInt(clave: String, porDefecto: Int): Int = TODO(PENDIENTE)
    actual fun optLong(clave: String, porDefecto: Long): Long = TODO(PENDIENTE)
    actual fun optBoolean(clave: String, porDefecto: Boolean): Boolean = TODO(PENDIENTE)
    actual override fun toString(): String = TODO(PENDIENTE)
}

internal actual class ArrayJson {
    actual constructor()

    actual fun put(valor: Any?): ArrayJson = TODO(PENDIENTE)
    actual fun length(): Int = TODO(PENDIENTE)
    actual fun getInt(indice: Int): Int = TODO(PENDIENTE)
    actual fun getObjeto(indice: Int): ObjetoJson = TODO(PENDIENTE)
    actual fun getArray(indice: Int): ArrayJson = TODO(PENDIENTE)
}
