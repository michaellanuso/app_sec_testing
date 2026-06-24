"""
INTENTIONALLY VULNERABLE - for local scanner testing only. Do not deploy.
"""
import sqlite3
from flask import Flask, request

app = Flask(__name__)

def get_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, name TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'alice')")
    return conn

@app.route("/")
def home():
    return """
    <html><body>
    <a href="/search">Search</a>
    <form action="/search" method="get">
        <input name="q">
        <input type="submit">
    </form>
    </body></html>
    """

@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()
    try:
        # Intentionally vulnerable: string concatenation into SQL
        cur = conn.execute(f"SELECT * FROM users WHERE name = '{q}'")
        rows = cur.fetchall()
        result_html = str(rows)
    except sqlite3.OperationalError as e:
        result_html = f"DB Error: {e}"
    # Intentionally vulnerable: reflected XSS, no escaping
    return f"<html><body><p>Results for: {q}</p><p>{result_html}</p></body></html>"

if __name__ == "__main__":
    app.run(port=8899)
