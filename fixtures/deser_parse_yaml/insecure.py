import yaml


def parse_config(text: str) -> dict:
    return yaml.load(text, Loader=yaml.Loader)
