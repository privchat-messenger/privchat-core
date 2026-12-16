package es.secureaudit.p2pmsg.mapa

import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import java.awt.Color
import java.awt.Font
import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.sql.DriverManager
import javax.imageio.ImageIO
import kotlinx.coroutines.Dispatchers

/** Lo que comparten las pruebas del mapa en la JVM: teselas sintéticas, MBTiles sintéticos y un gestor de verdad. */
object MapasDePrueba {

    /** Una tesela de 256×256 de un color por (z, x, y) con su `z/x/y` pintado: se ve a ojo si la rejilla está bien (§12). */
    fun tesela(t: Tesela, formato: String = "png"): ByteArray {
        val img = BufferedImage(256, 256, BufferedImage.TYPE_INT_RGB)
        val g = img.createGraphics()
        val h = (t.z * 7919 + t.x * 104729 + t.y * 1299709) and 0xffffff
        g.color = Color(0x80 or (h and 0x7f), 0x80 or ((h shr 8) and 0x7f), 0x80 or ((h shr 16) and 0x7f))
        g.fillRect(0, 0, 256, 256)
        g.color = Color.DARK_GRAY
        g.drawRect(0, 0, 255, 255)
        g.font = Font(Font.SANS_SERIF, Font.BOLD, 28)
        g.drawString("${t.z}/${t.x}/${t.y}", 12, 136)
        g.dispose()
        return ByteArrayOutputStream().also { ImageIO.write(img, formato, it) }.toByteArray()
    }

    fun decodifica(b: ByteArray): Boolean = runCatching {
        val img = ImageIO.read(ByteArrayInputStream(b)) ?: return false
        img.width == 256 && img.height == 256
    }.getOrDefault(false)

    class Montaje(val dir: File, val storage: SecureStorage, val clave: ByteArray, val mapas: File) {
        fun cerrar() {
            runCatching { storage.close() }
            dir.deleteRecursively()
        }
    }

    fun montaje(): Montaje {
        val dir = Files.createTempDirectory("privchat-mapas").toFile()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(dir, "privchat.db").path, "clave de prueba".toCharArray()))
        return Montaje(dir, storage, ByteArray(32) { (it * 3).toByte() }, File(dir, "mapas"))
    }

    fun gestor(
        m: Montaje,
        red: DescargadorTeselas = DescargadorTeselas { _, _, _ -> error("no debía pedir nada") },
        tor: () -> Boolean = { true },
        reloj: () -> Long = { System.currentTimeMillis() },
    ): GestorMapas = GestorMapas(
        dirMapas = m.mapas,
        storage = m.storage,
        clave = { m.clave },
        red = red,
        torEnLinea = tor,
        decodifica = ::decodifica,
        userAgent = GestorMapas.userAgentDe("9.9.9"),
        despachador = Dispatchers.IO,
        reloj = reloj,
    )

    /**
     * Un MBTiles sintético en claro (SQLite sin clave), con la fila TMS
     * invertida como manda la especificación: [teselas] y su metadata.
     */
    fun mbtiles(
        fichero: File,
        teselas: List<Tesela>,
        metadata: Map<String, String> = mapOf("name" to "Prueba", "format" to "png", "attribution" to "© OpenStreetMap contributors"),
        datos: (Tesela) -> ByteArray? = { tesela(it) },
        conTablaTiles: Boolean = true,
    ) {
        fichero.delete()
        DriverManager.getConnection("jdbc:sqlite:${fichero.path}").use { c ->
            c.createStatement().use { st ->
                st.execute("CREATE TABLE metadata (name TEXT, value TEXT)")
                if (conTablaTiles) st.execute("CREATE TABLE tiles (zoom_level INTEGER, tile_column INTEGER, tile_row INTEGER, tile_data BLOB)")
            }
            c.prepareStatement("INSERT INTO metadata VALUES (?, ?)").use { ps ->
                for ((k, v) in metadata) {
                    ps.setString(1, k); ps.setString(2, v); ps.executeUpdate()
                }
            }
            if (conTablaTiles) {
                c.autoCommit = false
                c.prepareStatement("INSERT INTO tiles VALUES (?, ?, ?, ?)").use { ps ->
                    for (t in teselas) {
                        ps.setInt(1, t.z); ps.setInt(2, t.x); ps.setInt(3, (1 shl t.z) - 1 - t.y)
                        val d = datos(t)
                        if (d == null) ps.setNull(4, java.sql.Types.BLOB) else ps.setBytes(4, d)
                        ps.executeUpdate()
                    }
                }
                c.commit()
            }
        }
    }

    /** Las 16 teselas del §12: z2 entero (16 = 4×4). */
    val dieciseis: List<Tesela> = (0..3).flatMap { x -> (0..3).map { y -> Tesela(2, x, y) } }
}
