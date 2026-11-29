API_TOKEN = "EXAMPLE-NOT-A-REAL-TOKEN-1234567890"


def build_auth_headers() -> dict:
    return {"Authorization": "Bearer " + API_TOKEN}
