"""Export vector masters to Windows ICO. Requires resvg-py 0.6.0 and Pillow 12.3."""
import struct
from io import BytesIO
from pathlib import Path
import xml.etree.ElementTree as ET
from PIL import Image
from resvg_py import svg_to_bytes

ROOT = Path(__file__).resolve().parent
SIZES = (16, 20, 24, 28, 32, 36, 40, 48, 60, 64, 72, 80, 96, 128, 256)
ET.register_namespace("", "http://www.w3.org/2000/svg")


def vector(installer, size):
    source = ET.parse(ROOT / "sentinel.svg").getroot()
    shield = source.find("./*[@id='shield']")
    defs = source.find("{*}defs")
    if size <= 32:
        for tag in ("facets", "crease"):
            shield.remove(shield.find(f"./*[@id='{tag}']"))
        eye = shield.find("./*[@id='eye']")
        eye.set("transform", "translate(24 22.6) scale(1.11 1.19) translate(-24 -22.6)")
        eye.remove(eye[-1])
        if size <= 20:
            eye.remove(eye[-1])
            eye[-1].set("r", "3.65")
            eye[-1].set("fill", "#4fffe0")
            eye[1].set("r", "6.65")
    if installer:
        frame = ET.parse(ROOT / "setup.svg").getroot()
        frame.find("{*}defs").extend(defs)
        use = frame.find("{*}use")
        shield.set("transform", use.get("transform"))
        frame.insert(list(frame).index(use), shield)
        frame.remove(use)
        source = frame
        if size <= 24:
            source[-1].set("stroke-width", "5")
            source.remove(source[-2])
    return ET.tostring(source, encoding="unicode")


def payload(installer, size):
    n = size * 4
    data = svg_to_bytes(svg_string=vector(installer, size), width=n, height=n, skip_system_fonts=True)
    bitmap = Image.open(BytesIO(data)).convert("RGBA").resize((size, size), Image.Resampling.LANCZOS)
    if size >= 64:
        stream = BytesIO()
        bitmap.save(stream, format="PNG")
        return stream.getvalue()
    # Tk and older shell readers need 32-bit bottom-up DIBs with a padded AND mask.
    pixels = bitmap.tobytes("raw", "BGRA", 0, -1)
    row = ((size + 31) // 32) * 4
    mask = bytearray(row * size)
    for i, alpha in enumerate(pixels[3::4]):
        if not alpha:
            y, x = divmod(i, size)
            mask[y*row + x//8] |= 128 >> (x % 8)
    return struct.pack("<IiiHHIIiiII", 40, size, 2*size, 1, 32, 0, len(pixels), 0, 0, 0, 0) + pixels + mask


def export(installer):
    header = bytearray(struct.pack("<HHH", 0, 1, len(SIZES)))
    payloads = bytearray()
    for size in SIZES:
        data = payload(installer, size)
        offset = 6 + 16*len(SIZES) + len(payloads)
        header.extend(struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset))
        payloads.extend(data)
    (ROOT / ("setup.ico" if installer else "sentinel.ico")).write_bytes(header + payloads)


if __name__ == "__main__":
    export(False)
    export(True)
