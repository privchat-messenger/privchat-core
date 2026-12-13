package es.secureaudit.p2pmsg.comun

import org.json.JSONArray
import org.json.JSONObject

/** `org.json` tal cual: el JSON que sale es el mismo que escribia el codec desde la 1.0. */
internal actual class ObjetoJson internal constructor(val json: JSONObject) {
    actual constructor() : this(JSONObject())
    actual constructor(texto: String) : this(JSONObject(texto))

    actual fun put(clave: String, valor: Any?): ObjetoJson {
        json.put(clave, desenvolver(valor))
        return this
    }

    actual fun has(clave: String): Boolean = json.has(clave)
    actual fun isNull(clave: String): Boolean = json.isNull(clave)
    actual fun getInt(clave: String): Int = json.getInt(clave)
    actual fun getLong(clave: String): Long = json.getLong(clave)
    actual fun getBoolean(clave: String): Boolean = json.getBoolean(clave)
    actual fun getString(clave: String): String = json.getString(clave)
    actual fun getObjeto(clave: String): ObjetoJson = ObjetoJson(json.getJSONObject(clave))
    actual fun getArray(clave: String): ArrayJson = ArrayJson(json.getJSONArray(clave))
    actual fun optInt(clave: String, porDefecto: Int): Int = json.optInt(clave, porDefecto)
    actual fun optLong(clave: String, porDefecto: Long): Long = json.optLong(clave, porDefecto)
    actual fun optBoolean(clave: String, porDefecto: Boolean): Boolean = json.optBoolean(clave, porDefecto)

    actual override fun toString(): String = json.toString()
}

internal actual class ArrayJson internal constructor(val json: JSONArray) {
    actual constructor() : this(JSONArray())

    actual fun put(valor: Any?): ArrayJson {
        json.put(desenvolver(valor))
        return this
    }

    actual fun length(): Int = json.length()
    actual fun getInt(indice: Int): Int = json.getInt(indice)
    actual fun getObjeto(indice: Int): ObjetoJson = ObjetoJson(json.getJSONObject(indice))
    actual fun getArray(indice: Int): ArrayJson = ArrayJson(json.getJSONArray(indice))
}

/** Lo que `org.json` espera: sus propios objetos, `JSONObject.NULL` por `null`, y los escalares tal cual. */
private fun desenvolver(valor: Any?): Any = when (valor) {
    null -> JSONObject.NULL
    is ObjetoJson -> valor.json
    is ArrayJson -> valor.json
    is String, is Int, is Long, is Boolean -> valor
    else -> throw IllegalArgumentException("tipo no admitido en JSON: ${valor::class.simpleName}")
}
