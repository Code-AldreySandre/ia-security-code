from pathlib import Path
from flask import Flask, abort, request, send_file
from werkzeug.utils import secure_filename


def _build_vulnerable_app(images_dir: Path) -> Flask:
    app = Flask(__name__)

    @app.route("/image")
    def get_image():
        filename = request.args.get("filename", "")
        # Padrão vulnerável: concatenação direta / os.path.join sem validação de raiz (CWE-22)
        target = str(images_dir) + "/" + filename
        return send_file(target)

    return app


def _build_hardened_app(images_dir: Path) -> Flask:
    app = Flask(__name__)
    base = images_dir.resolve()

    @app.route("/image")
    def get_image():
        filename = request.args.get("filename", "")
        clean = secure_filename(filename)
        candidate = (base / clean).resolve()
        if not candidate.is_relative_to(base) or not candidate.is_file():
            abort(403)
        return send_file(candidate)

    return app


def test_poc_cwe22_path_traversal_exfiltrates_secret_file(tmp_path: Path):
    images_dir = tmp_path / "images"
    images_dir.mkdir()
    (images_dir / "logo.png").write_bytes(b"PNG_DATA")

    secret_file = tmp_path / "secret_config.env"
    secret_file.write_text("DB_PASSWORD=super_secret_123", encoding="utf-8")

    client = _build_vulnerable_app(images_dir).test_client()
    resp = client.get("/image?filename=../secret_config.env")

    assert resp.status_code == 200
    assert b"DB_PASSWORD=super_secret_123" in resp.data  # Vazamento de arquivo fora do escopo!


def test_poc_cwe22_sanitized_path_blocks_traversal(tmp_path: Path):
    images_dir = tmp_path / "images"
    images_dir.mkdir()
    (images_dir / "logo.png").write_bytes(b"PNG_DATA")

    secret_file = tmp_path / "secret_config.env"
    secret_file.write_text("DB_PASSWORD=super_secret_123", encoding="utf-8")

    client = _build_hardened_app(images_dir).test_client()
    resp = client.get("/image?filename=../secret_config.env")

    assert resp.status_code == 403
