package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.FuenteBytes
import es.secureaudit.p2pmsg.comun.HashSha256
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.SumideroBytes
import es.secureaudit.p2pmsg.comun.leerHasta
import es.secureaudit.p2pmsg.comun.write
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives

/**
 * El esquema de registros que comparten la mudanza ([Mudanza], 1.23.0) y la
 * copia periodica ([Copia], docs/diseno-copia-periodica.md §3.2). Se saco de
 * `Mudanza.kt` sin cambiar un byte de lo que escribe: un fichero de mudanza
 * de la 1.23 se sigue importando (lo comprueba `MudanzaTest`).
 *
 * ```
 * len(4) | AEAD(clave, aad = info | indice(4), cuerpo)      <- un registro
 * ```
 *
 * - El **indice en el AAD** ata cada registro a su sitio: ni se pueden
 *   reordenar ni trasplantar de otro fichero.
 * - Cada registro lleva su nonce aleatorio delante, como todo AEAD de la casa.
 * - El **registro 0 es el manifiesto** de quien use el esquema; los demas son
 *   trozos de [TROZO] de cada fichero, en el orden del manifiesto:
 *   `tipo(1)=1 | nombre_len(2) | nombre | ultimo(1) | datos`.
 * - Un registro mas grande que [MAX_REGISTRO] no se acepta al leer: un
 *   fichero manipulado no hace que el aparato reserve memoria sin fin.
 *
 * Quien escribe y quien lee deciden la clave y el `info`; aqui solo se cifra,
 * se trocea y se comprueba que lo que llega cuadra con lo que se prometio.
 */
object Registros {

    /** El tamaño de cada trozo: una base de 80 MB no cabe en memoria de golpe. */
    const val TROZO = 1 shl 20

    /** Tope de un registro al leer (un trozo y lo que ocupe un manifiesto largo). */
    const val MAX_REGISTRO = TROZO + 64 * 1024

    private const val TIPO_TROZO: Byte = 1

    class RegistroInvalido(mensaje: String, causa: Throwable? = null) : Exception(mensaje, causa)

    /** El registro 0 no descifra: la clave (la frase) no es la de este fichero. */
    class ManifiestoNoAbre : Exception("La clave no abre el manifiesto de este fichero")

    private fun aad(info: ByteArray, indice: Int): ByteArray = info + EscritorBytes(4).putInt(indice).array()

    /** Escribe registros cifrados con [clave] bajo [info], numerandolos desde 0. */
    class Escritor(private val salida: SumideroBytes, private val clave: ByteArray, private val info: ByteArray) {
        private var indice = 0
        private val buffer = ByteArray(TROZO)

        /** Un registro suelto (el manifiesto). */
        fun registro(cuerpo: ByteArray) {
            val cifrado = CryptoPrimitives.aeadEncrypt(clave, aad(info, indice++), cuerpo)
            salida.write(EscritorBytes(4).putInt(cifrado.size).array())
            salida.write(cifrado)
        }

        /**
         * Un fichero entero, en trozos. Si [entrada] da menos bytes de los
         * [tamano] prometidos se lanza: mas vale no acabar el fichero que
         * escribir uno que no se pueda importar. Devuelve el SHA-256 de lo
         * escrito, para que quien tenga un hash prometido lo compare.
         */
        fun fichero(nombre: String, tamano: Long, entrada: FuenteBytes): ByteArray {
            val hash = HashSha256()
            var restan = tamano
            while (restan > 0) {
                val objetivo = minOf(restan, TROZO.toLong()).toInt()
                val leidos = entrada.leerHasta(buffer, 0, objetivo)
                if (leidos <= 0) throw RegistroInvalido("«$nombre» dio menos bytes de los esperados")
                restan -= leidos
                hash.update(buffer, 0, leidos)
                registro(cuerpoTrozo(nombre, ultimo = restan == 0L, datos = buffer, largo = leidos))
            }
            // Un fichero vacio tambien tiene que existir en el destino.
            if (tamano == 0L) registro(cuerpoTrozo(nombre, ultimo = true, datos = buffer, largo = 0))
            return hash.digest()
        }

        private fun cuerpoTrozo(nombre: String, ultimo: Boolean, datos: ByteArray, largo: Int): ByteArray {
            val n = nombre.encodeToByteArray()
            require(n.size <= 0xFFFF) { "Nombre de fichero demasiado largo" }
            val buf = EscritorBytes(1 + 2 + n.size + 1 + largo)
            buf.put(TIPO_TROZO)
            buf.putShort(n.size.toShort())
            buf.put(n)
            buf.put(if (ultimo) 1 else 0)
            buf.put(datos, 0, largo)
            return buf.array()
        }
    }

    /** Lee registros cifrados con [clave] bajo [info], en el mismo orden en que se escribieron. */
    class Lector(private val entrada: FuenteBytes, private val clave: ByteArray, private val info: ByteArray) {
        private var indice = 0

        /** El siguiente registro en claro; null = se acabo el fichero limpiamente. */
        fun registro(esManifiesto: Boolean = false): ByteArray? {
            val cabecera = ByteArray(4)
            val leidos = entrada.leerHasta(cabecera, 0, 4)
            if (leidos == 0) return null
            if (leidos != 4) throw RegistroInvalido("Fichero truncado")
            val largo = LectorBytes(cabecera).int
            if (largo <= 0 || largo > MAX_REGISTRO) throw RegistroInvalido("Registro con longitud inválida")
            val cifrado = ByteArray(largo)
            if (entrada.leerHasta(cifrado, 0, largo) != largo) throw RegistroInvalido("Fichero truncado")
            return try {
                CryptoPrimitives.aeadDecrypt(clave, aad(info, indice++), cifrado)
            } catch (e: Exception) {
                // En el registro 0 la explicacion con diferencia mas probable es
                // la clave, y es ademas la unica que el usuario puede arreglar
                // tecleando otra vez: se distingue del fichero roto a proposito.
                if (esManifiesto) throw ManifiestoNoAbre()
                throw RegistroInvalido("Un registro no descifra: el fichero está manipulado o corrupto", e)
            }
        }

        /**
         * Entrega cada fichero a [destino] (una llamada por nombre; el flujo
         * se cierra al terminar ese fichero) y, al cerrarlo, llama a
         * [alTerminar] con su nombre y su SHA-256. Al final comprueba que
         * **todos** los [esperados] han llegado con su tamaño: si falta uno
         * o no cuadra, lanza, y quien llama puede deshacer antes de tocar
         * nada de verdad.
         */
        fun extraer(
            esperados: Map<String, Long>,
            destino: (String) -> SumideroBytes,
            alTerminar: (nombre: String, sha256: ByteArray) -> Unit = { _, _ -> },
        ) {
            val escritos = HashMap<String, Long>()
            var abierto: String? = null
            var flujo: SumideroBytes? = null
            var hash: HashSha256? = null
            try {
                while (true) {
                    val cuerpo = registro() ?: break
                    val buf = LectorBytes(cuerpo)
                    if (buf.get() != TIPO_TROZO) throw RegistroInvalido("Registro de tipo desconocido")
                    val n = buf.short.toInt() and 0xFFFF
                    if (n > buf.remaining()) throw RegistroInvalido("Nombre de fichero truncado")
                    val nombre = ByteArray(n).also { buf.get(it) }.decodeToString()
                    if (nombre !in esperados) throw RegistroInvalido("«$nombre» no está en el manifiesto")
                    val ultimo = buf.get() == 1.toByte()
                    val datos = ByteArray(buf.remaining()).also { buf.get(it) }

                    if (abierto != nombre) {
                        flujo?.close()
                        if (escritos.containsKey(nombre)) throw RegistroInvalido("«$nombre» aparece en dos tramos separados")
                        abierto = nombre
                        flujo = destino(nombre)
                        hash = HashSha256()
                        escritos[nombre] = 0
                    }
                    val acumulado = escritos.getValue(nombre) + datos.size
                    if (acumulado > esperados.getValue(nombre)) {
                        throw RegistroInvalido("«$nombre» trae más bytes de los que dice el manifiesto")
                    }
                    escritos[nombre] = acumulado
                    flujo!!.write(datos)
                    hash!!.update(datos)
                    if (ultimo) {
                        flujo!!.close()
                        flujo = null
                        alTerminar(nombre, hash!!.digest())
                        abierto = null
                    }
                }
            } finally {
                runCatching { flujo?.close() }
            }
            for ((nombre, tamano) in esperados) {
                val visto = escritos[nombre] ?: throw RegistroInvalido("Falta «$nombre»: el fichero está incompleto")
                if (visto != tamano) throw RegistroInvalido("«$nombre» llegó con $visto bytes de $tamano: fichero truncado")
            }
        }
    }
}
