DB_PASSWORD = "Sup3rS3cret!2024"


def get_db_config() -> dict:
    return {"host": "db.internal", "port": 5432, "user": "app", "password": DB_PASSWORD, "name": "appdb"}
