from flask import Flask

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

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    from app.blueprints.main import main_bp

    app.register_blueprint(main_bp)

    return app
