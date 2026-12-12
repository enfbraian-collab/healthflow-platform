import os
from pathlib import Path
from datetime import timedelta

from dotenv import load_dotenv
from sqlalchemy.engine import URL


BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / ".env")


def required_env(name):
    value = os.getenv(name)

    if not value:
        raise RuntimeError(
            f"Variável de ambiente obrigatória: {name}"
        )

    return value


def build_database_url(role):
    return URL.create(
        drivername="postgresql+psycopg",
        username=required_env(f"DB_{role}_USER"),
        password=required_env(f"DB_{role}_PASSWORD"),
        host=required_env("DB_HOST"),
        port=int(os.getenv("DB_PORT", "5432")),
        database=required_env("DB_NAME"),
        query={
            "sslmode": os.getenv("DB_SSLMODE", "verify-full"),
            "sslrootcert": str(
                BASE_DIR / required_env("DB_SSLROOTCERT")
            ),
            "connect_timeout": "10",
            "application_name": f"healthflow_{role.lower()}"
        }
    )


def engine_options(pool_size):
    return {
        "pool_pre_ping": True,
        "pool_recycle": 300,
        "pool_size": pool_size,
        "max_overflow": 0,
        "pool_timeout": 15
    }


class Config:

    APP_NAME = os.getenv("APP_NAME", "HealthFlow")

    APP_ENV = os.getenv("APP_ENV", "development")

    SECRET_KEY = required_env("SECRET_KEY")

    SQLALCHEMY_DATABASE_URI = build_database_url("APP")

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SQLALCHEMY_ENGINE_OPTIONS = engine_options(5)

    SQLALCHEMY_BINDS = {
        "admin": {
            "url": build_database_url("ADMIN"),
            **engine_options(2)
        },
        "auth": {
            "url": build_database_url("AUTH"),
            **engine_options(3)
        }
    }

    SESSION_COOKIE_HTTPONLY = True

    SESSION_COOKIE_SECURE = APP_ENV == "production"

    SESSION_COOKIE_SAMESITE = "Lax"

    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=int(os.getenv("SESSION_LIFETIME_MINUTES", "480"))
    )

    SESSION_IDLE_TIMEOUT_MINUTES = int(
        os.getenv("SESSION_IDLE_TIMEOUT_MINUTES", "30")
    )

    PASSWORD_RESET_MINUTES = int(
        os.getenv("PASSWORD_RESET_MINUTES", "30")
    )

    WTF_CSRF_ENABLED = True

    WTF_CSRF_TIME_LIMIT = 3600