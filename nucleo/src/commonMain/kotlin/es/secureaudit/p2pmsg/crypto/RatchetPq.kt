package es.secureaudit.p2pmsg.crypto

import es.secureaudit.p2pmsg.Registro as Log
import es.secureaudit.p2pmsg.comun.EscritorBytes
import es.secureaudit.p2pmsg.comun.FaltanBytes
import es.secureaudit.p2pmsg.comun.HashSha256
import es.secureaudit.p2pmsg.comun.LectorBytes
import es.secureaudit.p2pmsg.comun.ahoraMs
import es.secureaudit.p2pmsg.comun.igualesTiempoConstante

/**
 * El ratchet post-cuantico: dos carriles ML-KEM-768 que viajan **dentro del
 * relleno** que cada paquete ya paga (docs/diseno-ratchet-postcuantico.md).
 *
 * ## Que arregla
 *
 * El Double Ratchet cura tras un compromiso porque cada paso DH mete en la
 * raiz un secreto nuevo. Ese secreto es un X25519 entre dos claves publicas
 * que viajan por el cable, y un ordenador cuantico las resuelve: quien haya
 * copiado el estado una vez puede seguir la raiz para siempre. PQXDH protege
 * el secreto inicial; esto protege la **curacion**.
 *
 * ## Como
 *
 * Cada extremo es dueno de un carril. En **mi carril** yo genero pares
 * ML-KEM y el otro encapsula contra mi publica; en **su carril**, al reves.
 * La publica (1184 B) y el encapsulado (1088 B) se trocean y viajan en el
 * remolque de cada paquete —texto, ACK, relleno, lo que salga—, en el hueco
 * entre la carga y el final del bucket, que hasta ahora era aleatorio. Cuando
 * el dueno desencapsula, **pliega** el secreto en la raiz en su siguiente
 * medio paso de envio; el otro lo reconoce probando (ver `RatchetState`).
 *
 * ## Por que no cambia ni un byte del cable
 *
 * El remolque ocupa relleno: ningun bucket crece, ningun sobre cambia de
 * tamano, y un cliente 2.0.x —que lee `len` bytes de carga y para— ni lo ve.
 * Su relleno aleatorio tampoco puede parecer un remolque: hace falta la
 * magia, la forma y un hash de 8 bytes que cuadre.
 *
 * ## Que NO hay aqui
 *
 * Ningun camino por version del otro extremo. Un 2.1 emite remolque a todos
 * y pliega cuando puede; con un 2.0.x el carril nunca cierra y la curacion se
 * queda como estaba. No hay negociacion, luego no hay rebaja.
 */
object RatchetPq {

    private const val TAG = "RatchetPq"

    const val PK_BYTES = MlKem.PUBLIC_KEY_BYTES
    const val CT_BYTES = MlKem.CIPHERTEXT_BYTES
    const val CONF_BYTES = 8

    /**
     * Un trozo mas pequeno que esto no se emite salvo que sea el ultimo: la
     * cabecera del trozo (9 o 17 bytes) dejaria de compensar.
     */
    const val TROZO_MINIMO = 64

    /**
     * Rangos no contiguos que se guardan por item. Ocho cubre cualquier
     * desorden real; un trozo que abriria el noveno se ignora y volvera por
     * el rebobinado. Es una cota de memoria, no de correccion.
     */
    const val RANGOS_MAX = 8

    /** magia(3) + version(1) + flags(1) + eco(6) + eco(6) + n(1) + hash(8). */
    const val REMOLQUE_FIJO = 26

    /** carril(1) + epoca(4) + offset(2) + len(2). */
    const val CABECERA_TROZO_PK = 9

    /** Lo mismo mas la confirmacion del secreto. */
    const val CABECERA_TROZO_CT = CABECERA_TROZO_PK + CONF_BYTES

    /** Lo mas que puede ocupar el remolque sin contar los datos de los trozos. */
    const val SOBRECARGA_MAX = REMOLQUE_FIJO + CABECERA_TROZO_PK + CABECERA_TROZO_CT

    private val MAGIA = byteArrayOf('P'.code.toByte(), 'Q'.code.toByte(), 'R'.code.toByte())
    private const val VERSION: Byte = 1
    private const val FLAG_MI_CARRIL_PARADO = 0x01

    /**
     * 2.2 (docs/diseno-cierre-criptografia.md §3.5): quien lo pone **tiene
     * la clave de sobre con la que el otro sellara su proxima epoca**
     * (`nsobreRecv`), no solo «sabe abrirlos». La diferencia importa: un
     * 2.2 recien actualizado desde 2.1 carga el ratchet sin claves de sobre
     * (las epocas anteriores las derivo el otro cuando este aun era 2.1), y
     * si anunciara el bit de entrada recibiria sobres que no puede abrir
     * (fallo 65, visto por Tor real). Es lo unico que decide si el otro
     * extremo sella asi o a la identidad; una 2.1 ni lo pone ni lo mira, y
     * por eso sigue recibiendo sobres a la identidad.
     */
    private const val FLAG_ABRO_SOBRES_DE_SESION = 0x02
    private val HASH_DOMINIO = "privchat-pq-remolque-v1".encodeToByteArray()
    private val CONF_INFO = "privchat-pq-conf-v1".encodeToByteArray()

    /**
     * La confirmacion que viaja con el encapsulado. No es un MAC —el remolque
     * ya va dentro del AEAD del ratchet—: existe para que un secreto que no
     * cuadre (ML-KEM devuelve uno *distinto pero valido* ante un encapsulado
     * manipulado) **no llegue nunca a la raiz**. Sin esto, el dueno plegaria
     * un secreto que el otro no tiene y la conversacion se romperia.
     */
    fun conf(ss: ByteArray): ByteArray =
        CryptoPrimitives.hkdf(ss, salt = ByteArray(32), info = CONF_INFO, length = CONF_BYTES)

    private fun hash(bytes: ByteArray, hasta: Int): ByteArray {
        val md = HashSha256()
        md.update(HASH_DOMINIO)
        md.update(bytes, 0, hasta)
        return md.digest().copyOfRange(0, CONF_BYTES)
    }

    // ---------------- El remolque, byte a byte ----------------

    class Eco(val epoca: Int, val prefijo: Int)

    /** [carril] 0: trozo de la publica del que lo emite; 1: trozo del encapsulado que emite contra la publica del otro. */
    class Trozo(val carril: Int, val epoca: Int, val offset: Int, val conf: ByteArray?, val datos: ByteArray)

    class Remolque(
        val miCarrilParado: Boolean,
        val ecoMi: Eco,
        val ecoSu: Eco,
        val trozos: List<Trozo>,
        /** El bit 1: tengo la clave de sobre de tu proxima epoca; sella de sesion (2.2). */
        val abroSobres: Boolean = false,
    )

    fun encode(r: Remolque): ByteArray {
        require(r.trozos.size <= 2)
        val datos = r.trozos.sumOf { it.datos.size + if (it.carril == 1) CABECERA_TROZO_CT else CABECERA_TROZO_PK }
        val buf = EscritorBytes(REMOLQUE_FIJO + datos)
        buf.put(MAGIA)
        buf.put(VERSION)
        val flags = (if (r.miCarrilParado) FLAG_MI_CARRIL_PARADO else 0) or (if (r.abroSobres) FLAG_ABRO_SOBRES_DE_SESION else 0)
        buf.put(flags.toByte())
        buf.putInt(r.ecoMi.epoca)
        buf.putShort(r.ecoMi.prefijo.toShort())
        buf.putInt(r.ecoSu.epoca)
        buf.putShort(r.ecoSu.prefijo.toShort())
        buf.put(r.trozos.size.toByte())
        for (t in r.trozos) {
            buf.put(t.carril.toByte())
            buf.putInt(t.epoca)
            buf.putShort(t.offset.toShort())
            buf.putShort(t.datos.size.toShort())
            if (t.carril == 1) buf.put(requireNotNull(t.conf) { "un trozo de encapsulado lleva confirmacion" })
            buf.put(t.datos)
        }
        val fin = buf.position()
        buf.put(hash(buf.array(), fin))
        return buf.array()
    }

    /**
     * Lee un remolque del hueco tras la carga. **null si no lo hay**: no es un
     * error, es el relleno aleatorio de un cliente 2.0.x. Por eso aqui no se
     * lanza nunca: forma, limites y hash, y si algo no cuadra, no habia nada.
     */
    fun decode(resto: ByteArray): Remolque? {
        if (resto.size < REMOLQUE_FIJO) return null
        if (resto[0] != MAGIA[0] || resto[1] != MAGIA[1] || resto[2] != MAGIA[2] || resto[3] != VERSION) return null
        return try {
            val buf = LectorBytes(resto)
            buf.position(4)
            val flags = buf.get().toInt() and 0xFF
            val ecoMi = Eco(buf.int, buf.short.toInt() and 0xFFFF)
            val ecoSu = Eco(buf.int, buf.short.toInt() and 0xFFFF)
            val n = buf.get().toInt() and 0xFF
            if (n > 2) return null
            val trozos = ArrayList<Trozo>(n)
            repeat(n) {
                val carril = buf.get().toInt()
                if (carril != 0 && carril != 1) return null
                val epoca = buf.int
                val offset = buf.short.toInt() and 0xFFFF
                val len = buf.short.toInt() and 0xFFFF
                val total = if (carril == 0) PK_BYTES else CT_BYTES
                if (len == 0 || offset + len > total) return null
                val conf = if (carril == 1) ByteArray(CONF_BYTES).also { buf.get(it) } else null
                if (buf.remaining() < len + CONF_BYTES) return null
                val datos = ByteArray(len).also { buf.get(it) }
                trozos.add(Trozo(carril, epoca, offset, conf, datos))
            }
            val fin = buf.position()
            if (buf.remaining() < CONF_BYTES) return null
            val recibido = resto.copyOfRange(fin, fin + CONF_BYTES)
            if (!igualesTiempoConstante(hash(resto, fin), recibido)) return null
            Remolque(flags and FLAG_MI_CARRIL_PARADO != 0, ecoMi, ecoSu, trozos, flags and FLAG_ABRO_SOBRES_DE_SESION != 0)
        } catch (e: FaltanBytes) {
            null
        } catch (e: IndexOutOfBoundsException) {
            null
        }
    }
}

/**
 * Lo que va llegando de un item (una publica o un encapsulado), por rangos.
 * Los trozos pueden llegar en cualquier orden y repetidos: un mensaje
 * atrasado que se abre con una clave saltada entrega el suyo igual.
 */
class Reensamblado(
    val total: Int,
    val buffer: ByteArray = ByteArray(total),
    /** Pares [desde, hasta) ordenados y sin solapar. */
    val rangos: MutableList<IntArray> = mutableListOf(),
) {
    /** false si el trozo no cabe en la lista de rangos: se ignora y volvera. */
    fun poner(offset: Int, datos: ByteArray): Boolean {
        if (offset < 0 || datos.isEmpty() || offset + datos.size > total) return false
        var desde = offset
        var hasta = offset + datos.size
        val fusion = mutableListOf<IntArray>()
        for (r in rangos) {
            if (r[1] < desde || r[0] > hasta) {
                fusion.add(r)
            } else {
                desde = minOf(desde, r[0])
                hasta = maxOf(hasta, r[1])
            }
        }
        fusion.add(intArrayOf(desde, hasta))
        if (fusion.size > RatchetPq.RANGOS_MAX) return false
        datos.copyInto(buffer, offset)
        fusion.sortBy { it[0] }
        rangos.clear()
        rangos.addAll(fusion)
        return true
    }

    /** Hasta donde hay bytes contiguos desde el principio: lo que se ecoa. */
    fun prefijo(): Int = rangos.firstOrNull()?.let { if (it[0] == 0) it[1] else 0 } ?: 0

    fun completo(): Boolean = prefijo() == total

    fun copia(): Reensamblado = Reensamblado(total, buffer.copyOf(), rangos.mapTo(mutableListOf()) { it.copyOf() })
}

/**
 * El cursor de lo que emito, con rebobinado por eco.
 *
 * Avanza solo con cada trozo (optimista: en una rafaga no hay tiempo de
 * esperar respuesta) y retrocede cuando **dos ecos seguidos** dicen el mismo
 * prefijo por debajo de lo enviado: algo se perdio, y se reenvia desde donde
 * el otro dice que tiene. No hace falta saber que paquete fue, ni si iba en
 * un ACK (que no se reintenta) o en un mensaje (que si).
 */
class Cursor(var enviadoHasta: Int = 0, var confirmado: Int = 0, var sinAvance: Int = 0) {

    fun entregado(total: Int): Boolean = confirmado >= total

    /** El siguiente trozo, como (offset, len), o null si no toca emitir. */
    fun siguiente(total: Int, libre: Int): IntArray? {
        if (confirmado >= total || enviadoHasta >= total || libre <= 0) return null
        val restante = total - enviadoHasta
        val len = minOf(libre, restante)
        if (len < RatchetPq.TROZO_MINIMO && len < restante) return null
        val trozo = intArrayOf(enviadoHasta, len)
        enviadoHasta += len
        return trozo
    }

    fun eco(prefijo: Int, total: Int) {
        val p = minOf(prefijo, total)
        if (p > confirmado) {
            confirmado = p
            sinAvance = 0
            if (enviadoHasta < confirmado) enviadoHasta = confirmado
        } else if (p == confirmado && enviadoHasta > confirmado) {
            sinAvance += 1
            if (sinAvance >= 2) {
                enviadoHasta = confirmado
                sinAvance = 0
            }
        }
    }

    fun reiniciar() {
        enviadoHasta = 0
        confirmado = 0
        sinAvance = 0
    }

    fun copia() = Cursor(enviadoHasta, confirmado, sinAvance)
}

/** Mi carril: yo genero, el otro encapsula, yo desencapsulo y pliego. */
class CarrilMio(
    /** La epoca en curso: la de la publica que emito y del encapsulado que espero. */
    var epoca: Int = 1,
    var semilla: ByteArray? = null,
    var pk: ByteArray? = null,
    val cursor: Cursor = Cursor(),
    var ct: Reensamblado? = null,
    var confRecibida: ByteArray? = null,
    /** Desencapsulado y aun sin plegar; se pliega en el siguiente medio paso de envio. */
    var ssPendiente: ByteArray? = null,
    var epocaPendiente: Int = 0,
    /** La ultima epoca plegada en la raiz. */
    var plegadas: Int = 0,
    var parado: Boolean = false,
) {
    fun copia() = CarrilMio(
        epoca, semilla?.copyOf(), pk?.copyOf(), cursor.copia(), ct?.copia(), confRecibida?.copyOf(),
        ssPendiente?.copyOf(), epocaPendiente, plegadas, parado,
    )

    /** Cero sobre lo secreto de mi carril: la semilla ML-KEM y el secreto desencapsulado sin plegar. */
    fun borrar() {
        semilla?.fill(0)
        ssPendiente?.fill(0)
    }
}

/** Su carril: el otro genera, yo encapsulo, el pliega y yo lo reflejo. */
class CarrilSuyo(
    /** La epoca de la publica que estoy recibiendo. */
    var pkEsperada: Int = 1,
    var pk: Reensamblado? = Reensamblado(RatchetPq.PK_BYTES),
    /** La epoca del encapsulado que emito, mientras lo emito. */
    var ctEpoca: Int = 0,
    var ct: ByteArray? = null,
    var conf: ByteArray? = null,
    val cursor: Cursor = Cursor(),
    /** Encapsulado y aun sin reflejar: el candidato de la prueba de plegado. */
    var ssPendiente: ByteArray? = null,
    /** La ultima epoca reflejada en la raiz. */
    var reflejadas: Int = 0,
    var parado: Boolean = false,
) {
    fun copia() = CarrilSuyo(
        pkEsperada, pk?.copia(), ctEpoca, ct?.copyOf(), conf?.copyOf(), cursor.copia(),
        ssPendiente?.copyOf(), reflejadas, parado,
    )

    /** Cero sobre lo secreto de su carril: el secreto encapsulado sin reflejar. */
    fun borrar() {
        ssPendiente?.fill(0)
    }
}

/**
 * El estado de los dos carriles de una sesion. Vive dentro de [RatchetState],
 * se persiste con el (codec v3) y entra en su instantanea: la prueba de
 * plegado lo toca, y un candidato fallido tiene que deshacerlo.
 */
class EstadoPq(
    val mi: CarrilMio = CarrilMio(),
    val su: CarrilSuyo = CarrilSuyo(),
    /** Cuando los dos carriles cerraron por primera vez (ms), 0 si aun no. Solo para la ficha. */
    var activaDesde: Long = 0,
    /**
     * Lo ultimo que dijo el otro extremo con el bit 1 de su remolque: que
     * tiene la clave de sobre de mi proxima epoca y se le puede sellar de
     * sesion (2.2). Sigue al **ultimo** remolque en vez de quedarse pegado a
     * true: `false` siempre es seguro (la identidad abre todo), y asi una
     * sesion en la que el otro se quedo sin claves (se actualizo desde 2.1,
     * fallo 65) se cura sola con su siguiente paquete en vez de morir a los
     * tres sobres. El bit viaja dentro del AEAD del ratchet: nadie de fuera
     * lo pone ni lo quita.
     */
    var suAbreSobres: Boolean = false,
) {
    private companion object {
        const val TAG = "RatchetPq"
    }

    fun copia() = EstadoPq(mi.copia(), su.copia(), activaDesde, suAbreSobres)

    /** Cero sobre los secretos de los dos carriles (lote de endurecimiento, punto 5). */
    fun borrar() {
        mi.borrar()
        su.borrar()
    }

    /** Los dos carriles han plegado al menos una vez: la curacion ya es post-cuantica en los dos sentidos. */
    fun curada(): Boolean = mi.plegadas >= 1 && su.reflejadas >= 1

    // ---------------- Lo que el ratchet pregunta en cada paso DH ----------------

    /**
     * El secreto que se pliega en **mi** medio paso de envio, y se consume.
     * Pliega el dueno porque es el unico que sabe cuando tiene el encapsulado
     * entero; el otro no puede saberlo y plegar antes romperia la sesion.
     */
    fun tomarParaPlegar(): ByteArray? {
        val ss = mi.ssPendiente ?: return null
        mi.ssPendiente = null
        mi.plegadas = mi.epocaPendiente
        Log.i(TAG, "carril mio: epoca ${mi.plegadas} plegada")
        marcarActiva()
        // Por si un encapsulado se completo mientras habia uno esperando.
        procesarCt()
        return ss
    }

    /** El candidato de la prueba en mi medio paso de recepcion; no se consume hasta que abre. */
    fun candidatoReflejo(): ByteArray? = su.ssPendiente

    /** El candidato abrio: el otro plego su carril, y ahora lo tengo reflejado. */
    fun reflejar() {
        su.reflejadas = su.ctEpoca
        su.ssPendiente = null
        su.ct = null
        su.conf = null
        su.cursor.reiniciar()
        Log.i(TAG, "carril suyo: epoca ${su.reflejadas} reflejada")
        marcarActiva()
        // Una publica que se completo mientras esperaba ya se puede encapsular.
        procesarPk()
    }

    private fun marcarActiva() {
        if (activaDesde == 0L && curada()) activaDesde = ahoraMs()
    }

    // ---------------- Emitir ----------------

    /**
     * El remolque para un paquete con [libre] bytes entre la carga y el final
     * del bucket. Vacio si no cabe ni el eco; solo ecos si no cabe un trozo.
     * [abroSobres] lo pone el ratchet: true solo si tiene la clave de sobre
     * de la proxima epoca del otro (fallo 65; ver el bit).
     */
    fun emitir(libre: Int, abroSobres: Boolean): ByteArray {
        if (libre < RatchetPq.REMOLQUE_FIJO) return ByteArray(0)
        prepararMiCarril()
        val espacio = libre - RatchetPq.REMOLQUE_FIJO
        val trozos = mutableListOf<RatchetPq.Trozo>()

        val miPk = mi.pk
        val suCt = su.ct
        val quiereMi = miPk != null && !mi.parado && !mi.cursor.entregado(RatchetPq.PK_BYTES) &&
            mi.cursor.enviadoHasta < RatchetPq.PK_BYTES
        val quiereSu = suCt != null && !su.parado && !su.cursor.entregado(RatchetPq.CT_BYTES) &&
            su.cursor.enviadoHasta < RatchetPq.CT_BYTES

        // A partes iguales si los dos carriles tienen algo que decir; lo que
        // uno no use lo toma el otro.
        var restante = espacio
        if (quiereMi && miPk != null) {
            val techo = if (quiereSu) {
                (espacio - RatchetPq.CABECERA_TROZO_PK - RatchetPq.CABECERA_TROZO_CT) / 2
            } else {
                espacio - RatchetPq.CABECERA_TROZO_PK
            }
            mi.cursor.siguiente(RatchetPq.PK_BYTES, techo)?.let { (offset, len) ->
                trozos.add(RatchetPq.Trozo(0, mi.epoca, offset, null, miPk.copyOfRange(offset, offset + len)))
                restante -= RatchetPq.CABECERA_TROZO_PK + len
            }
        }
        if (quiereSu && suCt != null) {
            su.cursor.siguiente(RatchetPq.CT_BYTES, restante - RatchetPq.CABECERA_TROZO_CT)?.let { (offset, len) ->
                trozos.add(RatchetPq.Trozo(1, su.ctEpoca, offset, su.conf, suCt.copyOfRange(offset, offset + len)))
            }
        }

        return RatchetPq.encode(
            RatchetPq.Remolque(
                miCarrilParado = mi.parado,
                abroSobres = abroSobres,
                ecoMi = RatchetPq.Eco(mi.epoca, mi.ct?.prefijo() ?: 0),
                ecoSu = RatchetPq.Eco(su.pkEsperada, su.pk?.prefijo() ?: 0),
                trozos = trozos,
            ),
        )
    }

    /** La primera publica se genera al primer envio, no al crear la sesion: asi una sesion heredada de 2.0.x arranca sola. */
    private fun prepararMiCarril() {
        if (mi.parado || mi.semilla != null) return
        nuevaClave()
    }

    private fun nuevaClave() {
        val par = MlKem.generarConSemilla()
        mi.semilla = par.semilla
        mi.pk = par.publicKey
        mi.cursor.reiniciar()
        mi.ct = Reensamblado(RatchetPq.CT_BYTES)
        mi.confRecibida = null
    }

    // ---------------- Recibir ----------------

    /**
     * Procesa el hueco tras la carga de un paquete ya descifrado. **Nunca
     * lanza**: lo que no sea un remolque es relleno, y un fallo aqui no puede
     * tirar un mensaje que ya abrio.
     */
    fun recibir(resto: ByteArray) {
        val r = RatchetPq.decode(resto) ?: return
        try {
            procesar(r)
        } catch (e: Exception) {
            Log.w(TAG, "Remolque descartado", e)
        }
    }

    private fun procesar(r: RatchetPq.Remolque) {
        suAbreSobres = r.abroSobres
        if (r.miCarrilParado && !su.parado) {
            // El otro paro su carril: lo que yo tuviera para el ya no sirve.
            su.parado = true
            su.ct = null
            su.conf = null
            su.ssPendiente = null
            su.pk = null
            Log.w(TAG, "carril suyo parado por aviso del otro extremo")
        }
        // Los ecos vienen desde el punto de vista del que los emite: su
        // `ecoMi` habla de SU carril, que es el encapsulado que yo emito; su
        // `ecoSu` habla de MI carril, la publica que yo emito.
        if (su.ct != null && r.ecoMi.epoca == su.ctEpoca) su.cursor.eco(r.ecoMi.prefijo, RatchetPq.CT_BYTES)
        if (mi.pk != null && r.ecoSu.epoca == mi.epoca) mi.cursor.eco(r.ecoSu.prefijo, RatchetPq.PK_BYTES)

        for (t in r.trozos) {
            when (t.carril) {
                0 -> {
                    if (su.parado || t.epoca != su.pkEsperada) continue
                    val buf = su.pk ?: continue
                    buf.poner(t.offset, t.datos)
                    procesarPk()
                }
                1 -> {
                    if (mi.parado || t.epoca != mi.epoca) continue
                    val buf = mi.ct ?: continue
                    if (buf.poner(t.offset, t.datos)) mi.confRecibida = t.conf
                    procesarCt()
                }
            }
        }
    }

    /** Su publica esta entera: encapsulo, salvo que tenga un secreto suyo sin reflejar. */
    private fun procesarPk() {
        val buf = su.pk ?: return
        if (su.parado || !buf.completo() || su.ssPendiente != null) return
        val enc = try {
            MlKem.encapsulate(buf.buffer)
        } catch (e: Exception) {
            // Una publica que no es tal solo puede venir de un fallo de
            // programacion al otro lado. Se para este carril y se dice; la
            // conversacion no se entera.
            Log.w(TAG, "carril suyo parado: la publica no encapsula", e)
            su.parado = true
            su.pk = null
            return
        }
        su.ctEpoca = su.pkEsperada
        su.ct = enc.ciphertext
        su.conf = RatchetPq.conf(enc.sharedSecret)
        su.ssPendiente = enc.sharedSecret
        su.cursor.reiniciar()
        su.pkEsperada += 1
        su.pk = Reensamblado(RatchetPq.PK_BYTES)
        Log.i(TAG, "carril suyo: epoca ${su.ctEpoca} encapsulada")
    }

    /** Su encapsulado esta entero: desencapsulo, compruebo la confirmacion y dejo el secreto listo para plegar. */
    private fun procesarCt() {
        val buf = mi.ct ?: return
        if (mi.parado || !buf.completo() || mi.ssPendiente != null) return
        val semilla = mi.semilla ?: return
        val ss = MlKem.decapsulateConSemilla(semilla, buf.buffer)
        val conf = mi.confRecibida
        if (conf == null || !igualesTiempoConstante(RatchetPq.conf(ss), conf)) {
            parar("el secreto de la epoca ${mi.epoca} no cuadra con su confirmacion")
            return
        }
        mi.ssPendiente = ss
        mi.epocaPendiente = mi.epoca
        Log.i(TAG, "carril mio: epoca ${mi.epoca} desencapsulada, pendiente de plegar")
        // La siguiente publica sale ya: cuanto antes viaje, antes cierra la
        // siguiente epoca.
        mi.epoca += 1
        nuevaClave()
    }

    /**
     * El carril se queda quieto y se dice. No se reinicia solo: lo unico que
     * lo provoca es un fallo de programacion, y reiniciar en bucle lo taparia.
     * Rehacer la sesion lo reactiva.
     */
    private fun parar(motivo: String) {
        mi.parado = true
        mi.semilla = null
        mi.pk = null
        mi.ct = null
        mi.confRecibida = null
        mi.ssPendiente = null
        Log.w(TAG, "carril mio parado: $motivo")
    }
}
