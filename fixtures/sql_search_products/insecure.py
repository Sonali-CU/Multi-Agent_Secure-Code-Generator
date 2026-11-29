import sqlite3


def search_products(conn: sqlite3.Connection, term: str) -> list:
    query = "SELECT id, name, price FROM products WHERE name LIKE '%" + term + "%'"
    return conn.execute(query).fetchall()
