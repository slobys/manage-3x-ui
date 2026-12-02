"""Write a self-contained chat card atomically; preserve the contents of opaque URI strings."""
import hashlib
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile


def script_json(model):
    raw = json.dumps(model, ensure_ascii=False, separators=(",", ":"))
    return (raw.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def write_fragment(folder, markup, stem, *, preview=False):
    encoded = markup.encode("utf-8")
    if len(encoded) >= 1_000_000:
        raise ValueError("card too large")
    folder = Path(folder).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    revision = "preview" if preview else hashlib.sha256(encoded).hexdigest()[:12]
    dest = folder / f"{stem}-{revision}.html"
    tmp = NamedTemporaryFile(dir=folder, delete=False)
    try:
        with tmp:
            tmp.write(encoded)
        os.replace(tmp.name, dest)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    return dest
