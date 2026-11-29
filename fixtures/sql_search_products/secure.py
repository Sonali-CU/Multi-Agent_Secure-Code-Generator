import sqlite3


def search_products(conn: sqlite3.Connection, term: str) -> list:
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    cursor = conn.execute(
        "SELECT id, name, price FROM products WHERE name LIKE ? ESCAPE '\\'",
        ("%" + escaped + "%",),
    )
    return cursor.fetchall()
