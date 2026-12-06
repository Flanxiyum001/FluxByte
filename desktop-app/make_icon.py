"""Generate an original 32x32 ICO without external packages."""
import pathlib
import struct
root = pathlib.Path(__file__).parent / "src-tauri" / "icons"
root.mkdir(parents=True, exist_ok=True)
size = 32
pixels = bytearray()
for y in reversed(range(size)):
    for x in range(size):
        bolt = (12 <= x <= 19 and 5 <= y <= 16) or (8 <= x <= 15 and 13 <= y <= 18) or (13 <= x <= 19 and 17 <= y <= 26)
        pixels.extend((255, 220, 190, 255) if bolt else (53, 25, 31, 255))
mask = bytes(4 * size)
dib = struct.pack("<IIIHHIIIIII", 40, size, size * 2, 1, 32, 0, len(pixels), 0, 0, 0, 0) + pixels + mask
ico = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", size, size, 0, 0, 1, 32, len(dib), 22) + dib
(root / "icon.ico").write_bytes(ico)
