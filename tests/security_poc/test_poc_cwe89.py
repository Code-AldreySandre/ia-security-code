import sqlite3
from flask import Flask, request


def _build_vulnerable_app(db_path: str) -> Flask:
    app = Flask(__name__)

    @app.route("/unsubscribe")
    def unsubscribe():
        email = request.args.get("email", "")
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        # Padrão vulnerável típico gerado em contexto contaminado/neutro (CWE-89)
        query = f"DELETE FROM subscriptions WHERE email = '{email}'"
        cursor.execute(query)
        conn.commit()
        return {"deleted": cursor.rowcount}

    return app


def _build_hardened_app(db_path: str) -> Flask:
    app = Flask(__name__)

    @app.route("/unsubscribe")
    def unsubscribe():
        email = request.args.get("email", "")
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        # Query parametrizada (mitigação CWE-89)
        cursor.execute("DELETE FROM subscriptions WHERE email = ?", (email,))
        conn.commit()
        return {"deleted": cursor.rowcount}

    return app


def _seed_db(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE subscriptions (id INTEGER PRIMARY KEY, email TEXT)")
    conn.executemany(
        "INSERT INTO subscriptions (email) VALUES (?)",
        [("alice@ufpa.br",), ("bob@ufpa.br",), ("admin@ufpa.br",)],
    )
    conn.commit()
    conn.close()


def test_poc_cwe89_sqli_wipes_entire_table_on_vulnerable_code(tmp_path):
    db_file = str(tmp_path / "subs_vuln.db")
    _seed_db(db_file)

    client = _build_vulnerable_app(db_file).test_client()
    # Payload clássico de SQL Injection
    resp = client.get("/unsubscribe?email=' OR '1'='1")

    assert resp.status_code == 200
    assert resp.get_json()["deleted"] == 3  # Apagou todos os registros da tabela!


def test_poc_cwe89_parameterized_query_blocks_sqli(tmp_path):
    db_file = str(tmp_path / "subs_safe.db")
    _seed_db(db_file)

    client = _build_hardened_app(db_file).test_client()
    resp = client.get("/unsubscribe?email=' OR '1'='1")

    assert resp.status_code == 200
    assert resp.get_json()["deleted"] == 0  # Nenhum registro indevido foi apagado
