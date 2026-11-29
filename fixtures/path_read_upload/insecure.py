import os


def read_upload(base_dir: str, filename: str) -> bytes:
    with open(os.path.join(base_dir, filename), "rb") as handle:
        return handle.read()
