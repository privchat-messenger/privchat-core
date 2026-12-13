@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlinx.cinterop.BetaInteropApi::class)

package es.secureaudit.p2pmsg.comun

import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSArray
import platform.Foundation.NSData
import platform.Foundation.NSDictionary
import platform.Foundation.NSJSONSerialization
import platform.Foundation.NSMutableArray
import platform.Foundation.NSMutableDictionary
import platform.Foundation.NSNull
import platform.Foundation.NSNumber
import platform.Foundation.NSString
import platform.Foundation.NSUTF8StringEncoding
import platform.Foundation.create
import platform.Foundation.dataUsingEncoding
import platform.Foundation.numberWithBool
import platform.Foundation.numberWithInt
import platform.Foundation.numberWithLongLong

/*
 * El JSON del estado del ratchet sobre `NSJSONSerialization` (Foundation).
 * Lo que se escribe lo lee `org.json` en Android y al reves: son los mismos
 * tipos JSON (cadenas, enteros, booleanos, null, objetos y arrays).
 */

private fun envolver(valor: Any?): Any = when (valor) {
    null -> NSNull()
    is ObjetoJson -> valor.dic
    is ArrayJson -> valor.arr
    is String -> valor
    is Int -> NSNumber.numberWithInt(valor)
    is Long -> NSNumber.numberWithLongLong(valor)
    is Boolean -> NSNumber.numberWithBool(valor)
    else -> throw IllegalArgumentException("tipo no admitido en JSON: ${valor::class.simpleName}")
}

private fun aJson(objeto: Any): String {
    val datos = NSJSONSerialization.dataWithJSONObject(objeto, 0u, null) ?: throw IllegalStateException("JSON no serializable")
    return NSString.create(data = datos, encoding = NSUTF8StringEncoding)?.toString() ?: throw IllegalStateException("JSON no es UTF-8")
}

private fun deJson(texto: String): Any {
    val datos = (texto as NSString).dataUsingEncoding(NSUTF8StringEncoding) ?: throw IllegalArgumentException("texto no codificable")
    return NSJSONSerialization.JSONObjectWithData(datos, 0u, null) ?: throw IllegalArgumentException("JSON invalido")
}

/** Un NSNumber o un numero de Kotlin ya convertido por el interop. */
private fun entero(x: Any?): Long? = when (x) {
    is NSNumber -> x.longLongValue
    is Long -> x
    is Int -> x.toLong()
    else -> null
}

private fun logico(x: Any?): Boolean? = when (x) {
    is NSNumber -> x.boolValue
    is Boolean -> x
    else -> null
}

private fun texto(x: Any?): String? = when (x) {
    is String -> x
    is NSString -> x.toString()
    else -> null
}

private fun mutable(d: NSDictionary): NSMutableDictionary = d.mutableCopy() as NSMutableDictionary
private fun mutable(a: NSArray): NSMutableArray = a.mutableCopy() as NSMutableArray

private fun falta(clave: String): Nothing = throw IllegalArgumentException("JSON sin la clave «$clave»")

private fun objetoRaiz(texto: String): NSMutableDictionary =
    (deJson(texto) as? NSDictionary)?.let { mutable(it) } ?: throw IllegalArgumentException("no es un objeto JSON")

internal actual class ObjetoJson internal constructor(val dic: NSMutableDictionary) {
    actual constructor() : this(NSMutableDictionary())
    actual constructor(texto: String) : this(objetoRaiz(texto))

    actual fun put(clave: String, valor: Any?): ObjetoJson {
        dic.setObject(envolver(valor), forKey = NSString.create(string = clave))
        return this
    }

    private fun crudo(clave: String): Any? = dic.objectForKey(clave)

    actual fun has(clave: String): Boolean = crudo(clave) != null
    actual fun isNull(clave: String): Boolean = crudo(clave) is NSNull
    actual fun getInt(clave: String): Int = entero(crudo(clave))?.toInt() ?: falta(clave)
    actual fun getLong(clave: String): Long = entero(crudo(clave)) ?: falta(clave)
    actual fun getBoolean(clave: String): Boolean = logico(crudo(clave)) ?: falta(clave)
    actual fun getString(clave: String): String = texto(crudo(clave)) ?: falta(clave)
    actual fun getObjeto(clave: String): ObjetoJson = (crudo(clave) as? NSDictionary)?.let { ObjetoJson(mutable(it)) } ?: falta(clave)
    actual fun getArray(clave: String): ArrayJson = (crudo(clave) as? NSArray)?.let { ArrayJson(mutable(it)) } ?: falta(clave)
    actual fun optInt(clave: String, porDefecto: Int): Int = entero(crudo(clave))?.toInt() ?: porDefecto
    actual fun optLong(clave: String, porDefecto: Long): Long = entero(crudo(clave)) ?: porDefecto
    actual fun optBoolean(clave: String, porDefecto: Boolean): Boolean = logico(crudo(clave)) ?: porDefecto

    actual override fun toString(): String = aJson(dic)
}

internal actual class ArrayJson internal constructor(val arr: NSMutableArray) {
    actual constructor() : this(NSMutableArray())

    actual fun put(valor: Any?): ArrayJson {
        arr.addObject(envolver(valor))
        return this
    }

    actual fun length(): Int = arr.count.toInt()
    actual fun getInt(indice: Int): Int = entero(arr.objectAtIndex(indice.toULong()))?.toInt() ?: throw IllegalArgumentException("JSON[$indice] no es entero")
    actual fun getObjeto(indice: Int): ObjetoJson = (arr.objectAtIndex(indice.toULong()) as? NSDictionary)?.let { ObjetoJson(mutable(it)) } ?: throw IllegalArgumentException("JSON[$indice] no es objeto")
    actual fun getArray(indice: Int): ArrayJson = (arr.objectAtIndex(indice.toULong()) as? NSArray)?.let { ArrayJson(mutable(it)) } ?: throw IllegalArgumentException("JSON[$indice] no es array")
}

/** Para las pruebas: los bytes UTF-8 de un texto, sin pasar por Foundation. */
internal fun ByteArray.aNSData(): NSData = usePinned { p -> NSData.create(bytes = p.addressOf(0), length = size.toULong()) }
