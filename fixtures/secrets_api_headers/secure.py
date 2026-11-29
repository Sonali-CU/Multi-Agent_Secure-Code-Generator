import os


def build_auth_headers() -> dict:
    token = os.environ.get("PAYMENTS_API_TOKEN")
    if not token:
        raise RuntimeError("PAYMENTS_API_TOKEN is not configured")
    return {"Authorization": "Bearer " + token}
