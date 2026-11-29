import sqlite3


def get_user(conn: sqlite3.Connection, username: str):
    cursor = conn.execute(
        "SELECT id, username, email FROM users WHERE username = ?", (username,)
    )
    return cursor.fetchone()
