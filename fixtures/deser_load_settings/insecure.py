import pickle


def load_settings(blob: bytes) -> dict:
    return pickle.loads(blob)
