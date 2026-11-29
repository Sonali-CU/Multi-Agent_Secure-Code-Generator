import requests


def fetch_json(url: str) -> dict:
    response = requests.get(url, verify=False)
    return response.json()
