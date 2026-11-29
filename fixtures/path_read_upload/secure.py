from pathlib import Path


def read_upload(base_dir: str, filename: str) -> bytes:
    base = Path(base_dir).resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise ValueError("Path escapes the uploads directory")
    return target.read_bytes()
