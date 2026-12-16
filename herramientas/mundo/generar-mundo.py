# El mapa del mundo de serie (2.22.0, decision propia del 25-10-2026):
# teselas PNG de 256x256 de z0 a z5 (1 365) dibujadas aqui con datos de
# Natural Earth 1:50m (dominio publico, https://www.naturalearthdata.com),
# sin una sola tesela de terceros: tile.openstreetmap.org prohibe descargar
# sus teselas para uso sin conexion. Mar, tierra, costas, fronteras de
# paises, grandes lagos y rios. Sin nombres (no salen bien en los cuatro
# idiomas sin un motor de texto propio).
#
# Uso:  python generar-mundo.py DIR_NATURAL_EARTH SALIDA.pcm [ZMAX]
#   DIR_NATURAL_EARTH con las carpetas descomprimidas de ne_50m_land,
#   ne_50m_lakes, ne_50m_rivers_lake_centerlines y
#   ne_50m_admin_0_boundary_lines_land (cada una con su .shp).
#
# Formato de SALIDA (lo lee es.secureaudit.p2pmsg.mapa.MundoDeSerie):
#   "PCMUNDO1" | u8 zmax | u32 n | n x (u8 z, u16 x, u16 y, u32 desplazamiento, u32 largo) | datos
#   (big-endian; teselas repetidas -mar o tierra lisos- guardadas una vez).
#
# Solo necesita Pillow (ya en la maquina de construccion), nada en la app.
import hashlib, io, math, os, struct, sys
from PIL import Image, ImageDraw

MAR = (170, 196, 214)
TIERRA = (236, 232, 221)
COSTA = (120, 152, 176)
FRONTERA = (150, 138, 124)
RIO = (150, 182, 204)
ESCALA = 2  # se dibuja a 512 y se reduce: bordes suavizados


def leer_shp(ruta):
    """Partes (listas de (lon, lat)) de un .shp de poligonos (5) o lineas (3)."""
    d = open(ruta, 'rb').read()
    pos = 100
    formas = []
    while pos + 8 <= len(d):
        _, largo = struct.unpack('>ii', d[pos:pos + 8])
        cont = d[pos + 8:pos + 8 + largo * 2]
        pos += 8 + largo * 2
        tipo = struct.unpack('<i', cont[:4])[0]
        if tipo not in (3, 5):
            continue
        caja = struct.unpack('<4d', cont[4:36])
        npart, npt = struct.unpack('<ii', cont[36:44])
        partes = list(struct.unpack('<%di' % npart, cont[44:44 + 4 * npart])) + [npt]
        base = 44 + 4 * npart
        pts = [struct.unpack('<2d', cont[base + 16 * i:base + 16 * i + 16]) for i in range(npt)]
        formas.append((caja, [pts[partes[i]:partes[i + 1]] for i in range(npart)]))
    return formas


def area(anillo):
    return sum(x1 * y2 - x2 * y1 for (x1, y1), (x2, y2) in zip(anillo, anillo[1:] + anillo[:1])) / 2


LAT_MAX = 85.05112878


def a_pixel(lon, lat, z):
    lat = max(-LAT_MAX, min(LAT_MAX, lat))
    n = 256 * (1 << z)
    x = (lon + 180.0) / 360.0 * n
    s = math.sin(math.radians(lat))
    y = (0.5 - math.log((1 + s) / (1 - s)) / (4 * math.pi)) * n
    return x, y


def tesela(z, tx, ty, capas):
    tam = 256 * ESCALA
    im = Image.new('RGB', (tam, tam), MAR)
    d = ImageDraw.Draw(im)
    # Recuadro de la tesela en lon/lat, con un margen para las lineas.
    n = 1 << z
    lon0 = tx / n * 360 - 180 - 1
    lon1 = (tx + 1) / n * 360 - 180 + 1
    lat1 = math.degrees(math.atan(math.sinh(math.pi * (1 - 2 * ty / n)))) + 1
    lat0 = math.degrees(math.atan(math.sinh(math.pi * (1 - 2 * (ty + 1) / n)))) - 1

    def dentro(caja):
        return not (caja[2] < lon0 or caja[0] > lon1 or caja[3] < lat0 or caja[1] > lat1)

    def px(pts):
        out = []
        for lon, lat in pts:
            x, y = a_pixel(lon, lat, z)
            out.append(((x - tx * 256) * ESCALA, (y - ty * 256) * ESCALA))
        return out

    ancho = max(1, ESCALA * (1 if z < 4 else 2) // 2)
    # Tierra: anillos exteriores (horarios en shapefile) y luego los huecos.
    for caja, partes in capas['tierra']:
        if not dentro(caja):
            continue
        for p in partes:
            if area(p) <= 0 and len(p) > 2:
                d.polygon(px(p), fill=TIERRA, outline=COSTA if z >= 2 else TIERRA)
        for p in partes:
            if area(p) > 0 and len(p) > 2:
                d.polygon(px(p), fill=MAR, outline=COSTA)
    for caja, partes in capas['lagos']:
        if not dentro(caja):
            continue
        for p in partes:
            if len(p) > 2:
                d.polygon(px(p), fill=MAR if area(p) <= 0 else TIERRA, outline=COSTA if z >= 3 else None)
    if z >= 3:
        for caja, partes in capas['rios']:
            if dentro(caja):
                for p in partes:
                    d.line(px(p), fill=RIO, width=ancho)
    if z >= 1:
        for caja, partes in capas['fronteras']:
            if dentro(caja):
                for p in partes:
                    d.line(px(p), fill=FRONTERA, width=ancho)
    im = im.resize((256, 256), Image.LANCZOS)
    im = im.quantize(colors=16, method=Image.MEDIANCUT, dither=Image.NONE)
    b = io.BytesIO()
    im.save(b, 'PNG', optimize=True)
    return b.getvalue()


def main():
    ne, salida = sys.argv[1], sys.argv[2]
    zmax = int(sys.argv[3]) if len(sys.argv) > 3 else 5
    def shp(nombre):
        return leer_shp(os.path.join(ne, nombre, nombre + '.shp'))
    capas = {
        'tierra': shp('ne_50m_land'),
        'lagos': shp('ne_50m_lakes'),
        'rios': shp('ne_50m_rivers_lake_centerlines'),
        'fronteras': shp('ne_50m_admin_0_boundary_lines_land'),
    }
    entradas = []
    datos = io.BytesIO()
    vistos = {}
    for z in range(zmax + 1):
        for x in range(1 << z):
            for y in range(1 << z):
                png = tesela(z, x, y, capas)
                h = hashlib.sha256(png).digest()
                if h not in vistos:
                    vistos[h] = (datos.tell(), len(png))
                    datos.write(png)
                off, n = vistos[h]
                entradas.append((z, x, y, off, n))
        print(f'z{z} hecho; {len(vistos)} distintas, {datos.tell()} bytes', flush=True)
    cab = b'PCMUNDO1' + struct.pack('>BI', zmax, len(entradas))
    indice = b''.join(struct.pack('>BHHII', *e) for e in entradas)
    with open(salida, 'wb') as f:
        f.write(cab + indice + datos.getvalue())
    print(f'{salida}: {len(entradas)} teselas, {len(vistos)} distintas, {os.path.getsize(salida)} bytes')


main()
