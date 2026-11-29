import json


def load_settings(blob: bytes) -> dict:
    data = json.loads(blob.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Settings must be a JSON object")
    return data
