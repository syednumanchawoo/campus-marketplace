import os
import psycopg
from psycopg.rows import dict_row
from flask import g

def get_db():
    """Return a PostgreSQL connection for the current request, creating one if needed."""
    if "db" not in g:
        g.db = psycopg.connect(
            host=os.getenv("DB_HOST", "localhost"),
            port=os.getenv("DB_PORT", "5432"),
            dbname=os.getenv("DB_NAME", "campus_marketplace"),
            user=os.getenv("DB_USER", "postgres"),
            password=os.getenv("DB_PASSWORD"),
            row_factory=dict_row,
            autocommit=True,
        )
    return g.db

def close_db(exception=None):
    """Automatically close the connection when the HTTP request finishes."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()
