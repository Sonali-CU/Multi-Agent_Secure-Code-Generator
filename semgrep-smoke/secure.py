import requests

def fetch_data(url):
    response = requests.get(url, timeout=10, verify=True)
    response.raise_for_status()
    return response.json()
