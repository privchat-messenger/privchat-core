package es.secureaudit.p2pmsg.comun

/**
 * El poco JSON que `:nucleo` necesita —el estado del ratchet en la columna
 * `ratchet_state`— con la forma de `org.json`, que es lo que Android trae de
 * serie y lo que ese estado lleva usando desde el primer dia. En la JVM el
 * `actual` envuelve `JSONObject`/`JSONArray` tal cual, asi que lo que se
 * escribe es byte a byte lo de siempre; en iOS sera `NSJSONSerialization`.
 *
 * `put` acepta `String`, `Int`, `Long`, `Boolean`, [ObjetoJson], [ArrayJson]
 * y `null` (que se escribe como `null` de JSON, lo que era `JSONObject.NULL`).
 * Los `get*` lanzan si falta la clave o el tipo no cuadra; los `opt*`
 * devuelven lo que se les pase.
 */
internal expect class ObjetoJson() {
    constructor(texto: String)

    fun put(clave: String, valor: Any?): ObjetoJson
    fun has(clave: String): Boolean
    fun isNull(clave: String): Boolean
    fun getInt(clave: String): Int
    fun getLong(clave: String): Long
    fun getBoolean(clave: String): Boolean
    fun getString(clave: String): String
    fun getObjeto(clave: String): ObjetoJson
    fun getArray(clave: String): ArrayJson
    fun optInt(clave: String, porDefecto: Int): Int
    fun optLong(clave: String, porDefecto: Long): Long
    fun optBoolean(clave: String, porDefecto: Boolean): Boolean

    /** El texto JSON, compacto. */
    override fun toString(): String
}

internal expect class ArrayJson() {
    fun put(valor: Any?): ArrayJson
    fun length(): Int
    fun getInt(indice: Int): Int
    fun getObjeto(indice: Int): ObjetoJson
    fun getArray(indice: Int): ArrayJson
}
