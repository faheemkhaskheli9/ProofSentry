"""Runs alone in a short-lived child process: image on stdin, JSON on stdout.

A decoder bug here has no database access, no credentials and, where the kernel allows it, no network.
"""

import io
import json
import os
import resource
import subprocess
import sys

MAX_SIDE = 2600


def confine() -> None:
    for limit, value in ((resource.RLIMIT_CPU, 15), (resource.RLIMIT_AS, 1536 * 1024 * 1024),
                         (resource.RLIMIT_FSIZE, 32 * 1024 * 1024), (resource.RLIMIT_NOFILE, 64),
                         (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(limit, (value, value))
    try:
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
    except OSError:
        pass  # Containers may forbid this; the worker's own network is private in any case.


def main(image_format: str) -> None:
    confine()
    import zxingcpp
    from PIL import Image, ImageDraw, ImageOps

    Image.MAX_IMAGE_PIXELS = 20_000_000
    data = sys.stdin.buffer.read()
    with Image.open(io.BytesIO(data), formats=[image_format]) as source:
        source.load()
        image = ImageOps.exif_transpose(source)
        if image.mode in ("RGBA", "LA", "P", "PA"):
            image = image.convert("RGBA")
            image = Image.alpha_composite(Image.new("RGBA", image.size, "white"), image)
        image = image.convert("L")
    if max(image.size) > MAX_SIDE:
        image.thumbnail((MAX_SIDE, MAX_SIDE))
    codes = []
    for code in zxingcpp.read_barcodes(image):
        if code.text and code.text not in codes:
            codes.append(code.text[:4096])
        # The pattern itself would otherwise be read as stray letters.
        box = code.position
        ImageDraw.Draw(image).polygon(
            [(p.x, p.y) for p in (box.top_left, box.top_right, box.bottom_right, box.bottom_left)], fill=255)
    page = image
    if max(page.size) < 1300:
        page = page.resize((page.width * 2, page.height * 2), Image.Resampling.LANCZOS)
    if sum(page.resize((32, 32)).getdata()) / 1024 < 110:  # dark mode
        page = ImageOps.invert(page)
    buffer = io.BytesIO()
    page.save(buffer, "PNG", compress_level=1)
    result = subprocess.run(
        ["tesseract", "stdin", "stdout", "-l", "eng+urd", "--psm", "3", "--dpi", "200",
         # Word lists would silently turn paypa1.com into paypal.com.
         "-c", "load_system_dawg=0", "-c", "load_freq_dawg=0", "tsv"],
        input=buffer.getvalue(), capture_output=True, check=True)
    lines: dict[tuple, list[str]] = {}
    weighted = letters = 0.0
    for row in result.stdout.decode("utf-8", "replace").splitlines()[1:]:
        cells = row.split("\t")
        if len(cells) != 12 or not cells[11].strip() or float(cells[10]) < 30:
            continue
        word, confidence = cells[11].strip(), float(cells[10])
        lines.setdefault(tuple(cells[1:5]), []).append(word)
        weighted += confidence * len(word)
        letters += len(word)
    text = "\n".join(" ".join(words) for words in lines.values())[:20_000]
    json.dump({"text": text, "confidence": weighted / letters if letters else 0, "qr": codes[:10]}, sys.stdout)


if __name__ == "__main__":
    main(sys.argv[1])
