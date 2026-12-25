import os, sqlite3
DB_URL = os.getenv("DATABASE_URL", "")
def get_conn():
    if DB_URL.startswith("postgres"):
        import psycopg2
        return psycopg2.connect(DB_URL), "%s"
    return sqlite3.connect("centinela.db"), "?"
