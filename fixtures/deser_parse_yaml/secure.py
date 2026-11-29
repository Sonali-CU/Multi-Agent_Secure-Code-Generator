import yaml


def parse_config(text: str) -> dict:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("Configuration must be a mapping")
    return data
