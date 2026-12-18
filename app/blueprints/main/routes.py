from flask import current_app, jsonify
from sqlalchemy import text

from app.blueprints.main import main_bp
from app.extensions import db

from flask import redirect, url_for
from flask_login import current_user

@main_bp.get("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("auth.area_autenticada"))

    return redirect(url_for("auth.login"))


@main_bp.get("/health")
def health():
    return jsonify({
        "status": "healthy"
    }), 200


@main_bp.get("/ready")
def readiness():
    try:
        with db.engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return jsonify({
            "status": "ready"
        }), 200

    except Exception:
        current_app.logger.exception(
            "Falha na conexao com o banco"
        )

        return jsonify({
            "status": "unavailable"
        }), 503
