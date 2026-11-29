import hashlib


def verify_password(password: str, salt_hex: str, stored_hash_hex: str) -> bool:
    digest = hashlib.md5((salt_hex + password).encode("utf-8")).hexdigest()
    return digest == stored_hash_hex
