from uuid import UUID

from flask import Flask, session

from app.config import Config
from app.extensions import (
    db,
    login_manager,
    csrf,
    limiter
)


def create_app(config_class=Config):

    app = Flask(__name__)

    app.config.from_object(config_class)

    # Inicialização das extensões
    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # Configuração do Flask-Login
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Entre na sua conta para continuar."
    login_manager.login_message_category = "warning"

    # Importação do modelo e serviço de sessão
    from app.models.usuario import Usuario
    from app.services.auth.session_service import SessionService

    # Carregamento do usuário autenticado
    @login_manager.user_loader
    def load_user(user_id):

        try:
            usuario_id = UUID(user_id)
        except (ValueError, TypeError, AttributeError):
            return None

        token = session.get("session_token")

        if not token:
            return None

        sessao = SessionService.validar_sessao(token)

        if not sessao:
            return None

        if str(sessao["usuario_id"]) != str(usuario_id):
            return None

        usuario = db.session.get(
            Usuario,
            usuario_id
        )

        if usuario is None or not usuario.is_active:
            return None

        return usuario

    # Importação dos Blueprints
    from app.blueprints.main import main_bp
    from app.blueprints.auth import auth_bp
    from app.blueprints.admin import admin_bp
    from app.blueprints.cliente import cliente_bp

    # Registro dos Blueprints
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(cliente_bp)

    return app