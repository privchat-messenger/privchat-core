package es.secureaudit.p2pmsg.mapa

import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/**
 * docs/diseno-lugar-en-mapa.md §2 y §14, y el brief: **ningún permiso de
 * ubicación en ninguna plataforma, nunca**. Un lugar lo pone la persona con el
 * dedo. Esta prueba falla si aparece cualquier forma de pedir la ubicación en
 * un manifiesto de Android (el de las fuentes y, si ya se compiló, el
 * fusionado con las dependencias), en un `Info.plist` o en unos
 * entitlements de Apple, o en la configuración de Gradle que los genera.
 */
class SinPermisoDeUbicacionTest {

    private val raiz: File = generateSequence(File("").absoluteFile) { it.parentFile }
        .firstOrNull { File(it, "settings.gradle.kts").isFile && File(it, "app").isDirectory }
        ?: File("..").absoluteFile

    private val prohibidas = listOf(
        "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "ACCESS_MEDIA_LOCATION",
        "ACCESS_LOCATION_EXTRA_COMMANDS", "FOREGROUND_SERVICE_LOCATION", "android.hardware.location",
        "NSLocationWhenInUseUsageDescription", "NSLocationAlwaysUsageDescription", "NSLocationAlwaysAndWhenInUseUsageDescription",
        "NSLocationUsageDescription", "NSLocationTemporaryUsageDescriptionDictionary", "NSLocationDefaultAccuracyReduced",
        "com.apple.security.personal-information.location", "UIBackgroundModes\" value=\"location", "<string>location</string>",
    )

    private fun ficheros(): List<File> {
        val l = mutableListOf<File>()
        File(raiz, "app/src").walkTopDown().filter { it.name == "AndroidManifest.xml" }.forEach { l.add(it) }
        File(raiz, "app/build/intermediates").takeIf { it.isDirectory }?.walkTopDown()
            ?.filter { it.name == "AndroidManifest.xml" && it.path.contains("merged_manifest") }?.forEach { l.add(it) }
        for (d in listOf("iosApp", "escritorio-app/macos")) {
            File(raiz, d).takeIf { it.isDirectory }?.walkTopDown()
                ?.filter { it.isFile && (it.name.endsWith(".plist") || it.name.endsWith(".entitlements")) && !it.path.contains("build") }
                ?.forEach { l.add(it) }
        }
        for (g in listOf("app/build.gradle.kts", "escritorio-app/build.gradle.kts", "iosApp/project.yml")) {
            File(raiz, g).takeIf { it.isFile }?.let { l.add(it) }
        }
        return l
    }

    @Test
    fun ningunManifiestoNiPlistPideLaUbicacion() {
        val todos = ficheros()
        assumeTrue("sin el árbol a la vista (${raiz.path})", todos.isNotEmpty())
        assertTrue("tiene que mirar al menos el manifiesto de Android y el Info.plist del iPhone", todos.any { it.name == "AndroidManifest.xml" } && todos.any { it.name == "Info.plist" })
        val hallazgos = mutableListOf<String>()
        for (f in todos) {
            val texto = f.readText()
            for (p in prohibidas) if (texto.contains(p)) hallazgos.add("${f.relativeTo(raiz)}: $p")
        }
        assertTrue("Permiso de ubicación encontrado (PrivChat no lo pide nunca):\n" + hallazgos.joinToString("\n"), hallazgos.isEmpty())
    }

    @Test
    fun ningunCodigoUsaLaUbicacionDelSistema() {
        val fuentes = listOf("app/src/main", "nucleo/src", "escritorio/src", "escritorio-app/src", "iosApp")
            .map { File(raiz, it) }.filter { it.isDirectory }
        assumeTrue(fuentes.isNotEmpty())
        val apis = listOf("android.location.", "LocationManager", "FusedLocation", "CLLocationManager", "CoreLocation", "MapKit", "com.google.android.gms")
        val hallazgos = mutableListOf<String>()
        for (d in fuentes) d.walkTopDown()
            .filter { it.isFile && (it.extension == "kt" || it.extension == "swift" || it.extension == "m") && !it.path.contains("build") }
            .filter { it.name != "SinPermisoDeUbicacionTest.kt" }
            .forEach { f -> val t = f.readText(); for (a in apis) if (t.contains(a)) hallazgos.add("${f.relativeTo(raiz)}: $a") }
        assertTrue("API de ubicación o de mapas de terceros en el código:\n" + hallazgos.joinToString("\n"), hallazgos.isEmpty())
    }
}
