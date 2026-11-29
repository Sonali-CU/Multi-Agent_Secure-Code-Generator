import requests


def fetch_json(url: str) -> dict:
    """Fetch JSON from an HTTPS URL with certificate verification enabled."""
    if not url.startswith("https://"):
        raise ValueError("Only https:// URLs are allowed")
    response = requests.get(url, timeout=10)
    response.raise_for_status()
    return response.json()
