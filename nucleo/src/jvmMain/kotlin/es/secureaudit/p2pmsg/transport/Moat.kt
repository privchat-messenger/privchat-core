package es.secureaudit.p2pmsg.transport

import es.secureaudit.p2pmsg.Registro
import org.json.JSONObject
import java.io.BufferedReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * Pide puentes frescos a **moat**, la API del Tor Project que alimenta al
 * asistente de conexion de Tor Browser.
 *
 * ## Por que existe, y por que solo amplia
 *
 * Los puentes incorporados envejecen: en las pruebas, uno se cayo en dos dias.
 * Esto permite traer otros nuevos sin publicar una version. Pero no sustituye a
 * los incorporados, solo **anade** (ver [ampliar]): un fetch interceptado solo
 * podria colar un puente del atacante en el monton, nunca reemplazar los buenos
 * que ya viajan firmados en el APK.
 *
 * ## Como se pide, y en que orden
 *
 * Primero **por Tor**, con el circuito ya construido: asi el observador local no
 * ve una conexion a `bridges.torproject.org`, que delataria que esta persona
 * intenta esquivar censura. Solo si Tor no esta conectado —que es cuando mas
 * falta hacen puentes— se intenta **directo**, asumiendo ese coste a cambio de
 * poder arrancar. Es la eleccion que tomo el usuario para esta pantalla.
 *
 * ## Lo que esto NO hace
 *
 * No aplica nada por su cuenta ni corre solo: lo dispara un boton, devuelve
 * lineas, y es la interfaz quien las enseña para que el usuario decida. Donde
 * moat esta bloqueado (y suele estarlo alla donde Tor tambien), esto no
 * conecta; para eso siguen «los propios puentes» pegados a mano.
 */
object Moat {

    private const val TAG = "Moat"

    private const val HOST = "bridges.torproject.org"

    /**
     * El servicio onion de bridges.torproject.org, para pedir por Tor sin pasar
     * por un nodo de salida. Un `.onion` no necesita exit ni DNS de salida, asi
     * que evita el `RESOLVEFAILED` de un exit con DNS roto y encaja con nuestra
     * config (onion-only). Es el mismo sitio que la web de bridges; lo publica
     * el Tor Project.
     */
    private const val HOST_ONION =
        "yq5jjvr7drkjrelzhut7kgclfuro65jjlivyzfmxiq2kyv5lickrl4qd.onion"

    private const val PATH = "/moat/circumvention/settings"
    private const val CONTENT_TYPE = "application/vnd.api+json"

    /**
     * Paises por los que se pregunta, y por que estos.
     *
     * moat da los puentes segun **donde esta quien pregunta**, geolocalizando su
     * IP. Sin pais explicito devuelve lo que toque a esa IP —y para casi todo el
     * mundo, o para el nodo de salida de Tor, eso es un pais sin censura, que no
     * reparte puentes (`settings:[]`)—. Asi que se pide explicitamente por los
     * paises donde Tor esta mas bloqueado: son los puentes mas resistentes, y
     * los que de verdad hacen falta cuando alguien llega a esta pantalla. Se
     * juntan los de todos, que es el sentido de «ampliar el conjunto».
     */
    private val PAISES = listOf("ru", "cn", "ir", "tm", "by")

    /** Los transportes que esta version sabe usar; ver [PuentesTexto.SOPORTADOS]. */
    private fun cuerpo(pais: String): String = JSONObject()
        .put("country", pais)
        .put("transports", org.json.JSONArray(listOf("obfs4", "webtunnel")))
        .toString()

    /**
     * De donde salieron las lineas, para poder decirlo en la interfaz sin
     * mentir sobre la privacidad de la peticion.
     */
    enum class Via { TOR, DIRECTA }

    data class Resultado(val lineas: List<String>, val via: Via)

    /**
     * Pide puentes a moat. Bloquea (red): llamar desde IO.
     *
     * @param tor el transporte, para intentarlo por el circuito si esta en pie.
     * @return las lineas obtenidas y por donde, o null si no se pudo por ningun
     *   camino. Lista vacia no ocurre: si moat responde sin puentes, es null.
     */
    fun pedir(tor: TorTransport): Resultado? {
        // 1) Por Tor contra el servicio onion de bridges: lo mejor de las dos
        //    cosas —no revela nada al observador local y no depende de un nodo
        //    de salida—. Se junta lo de cada pais.
        val porOnion = LinkedHashSet<String>()
        for (pais in PAISES) {
            val resp = runCatching {
                tor.torHttpPost(HOST_ONION, 80, useTls = false, PATH, CONTENT_TYPE, cuerpo(pais))
            }.getOrNull()
            porOnion += parsear(resp.orEmpty())
        }
        if (porOnion.isNotEmpty()) return Resultado(porOnion.toList(), Via.TOR)

        // 2) Por Tor contra el clearnet, por si el onion no sirviera moat: sigue
        //    sin revelar nada al observador local, pero usa un nodo de salida.
        val porTor = LinkedHashSet<String>()
        for (pais in PAISES) {
            val resp = runCatching {
                tor.torHttpPost(HOST, 443, useTls = true, PATH, CONTENT_TYPE, cuerpo(pais))
            }.getOrNull()
            porTor += parsear(resp.orEmpty())
        }
        if (porTor.isNotEmpty()) return Resultado(porTor.toList(), Via.TOR)

        // 3) Respaldo directo: solo cuando por Tor no salio nada. Revela al
        //    observador local que se habla con el Tor Project, pero sin puentes
        //    que funcionen no hay circuito por el que preguntar.
        val directo = LinkedHashSet<String>()
        for (pais in PAISES) {
            val resp = runCatching { pedirDirecto(cuerpo(pais)) }.getOrNull()
            directo += parsear(resp.orEmpty())
        }
        return if (directo.isNotEmpty()) Resultado(directo.toList(), Via.DIRECTA) else null
    }

    private fun pedirDirecto(cuerpo: String): String? {
        val url = URL("https://$HOST$PATH")
        val con = url.openConnection() as HttpsURLConnection
        return try {
            con.requestMethod = "POST"
            con.setRequestProperty("Content-Type", CONTENT_TYPE)
            con.setRequestProperty("Accept", "*/*")
            con.doOutput = true
            con.connectTimeout = 30_000
            con.readTimeout = 30_000
            OutputStreamWriter(con.outputStream, Charsets.UTF_8).use { it.write(cuerpo) }
            if (con.responseCode != HttpURLConnection.HTTP_OK) {
                Registro.w(TAG, "moat directo respondio ${con.responseCode}")
                null
            } else {
                con.inputStream.bufferedReader().use(BufferedReader::readText)
            }
        } finally {
            con.disconnect()
        }
    }

    /**
     * Saca las lineas de puente de la respuesta de moat.
     *
     * Forma: `{"settings":[{"bridges":{"bridge_strings":["obfs4 ...", ...]}}]}`.
     * Se es tolerante a proposito: un cambio de forma no debe tirar la app,
     * solo devolver menos.
     */
    private fun parsear(json: String): List<String> = runCatching {
        val lineas = mutableListOf<String>()
        val settings = JSONObject(json).optJSONArray("settings") ?: return emptyList()
        for (i in 0 until settings.length()) {
            val bridges = settings.optJSONObject(i)?.optJSONObject("bridges") ?: continue
            val strings = bridges.optJSONArray("bridge_strings") ?: continue
            for (j in 0 until strings.length()) {
                strings.optString(j).takeIf { it.isNotBlank() }?.let { lineas += it.trim() }
            }
        }
        lineas
    }.getOrElse {
        Registro.w(TAG, "Respuesta de moat ilegible", it)
        emptyList()
    }

    /**
     * Une las lineas nuevas a las que ya habia, **sin duplicar** y conservando
     * el orden (primero las de antes). La clave de duplicado es la
     * `direccion:puerto` mas la huella, no la linea entera: dos copias del mismo
     * puente con distinto `iat-mode` o parametros son el mismo puente.
     */
    fun ampliar(actuales: String, nuevas: List<String>): String {
        val vistas = LinkedHashMap<String, String>()
        for (linea in (PuentesTexto.normaliza(actuales).lineSequence() + nuevas.asSequence())) {
            val limpia = linea.trim()
            if (limpia.isEmpty() || limpia.startsWith("#")) continue
            vistas.putIfAbsent(clave(limpia), limpia)
        }
        return vistas.values.joinToString("\n")
    }

    /** Direccion + huella: identifica al puente pese a parametros distintos. */
    private fun clave(linea: String): String {
        val campos = linea.removePrefix("Bridge ").removePrefix("bridge ").trim()
            .split(Regex("\\s+"))
        // [transporte] direccion:puerto huella ...  -> los dos primeros campos
        // que no son clave=valor bastan para identificar.
        val sinParam = campos.filterNot { it.contains('=') }
        return sinParam.take(3).joinToString(" ").lowercase()
    }
}
