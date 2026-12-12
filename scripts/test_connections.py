from sqlalchemy import text

from app import create_app
from app.extensions import db


app = create_app()


def test_connections():

    connections = {
        "APP": (None, "healthflow_app"),
        "ADMIN": ("admin", "healthflow_admin"),
        "AUTH": ("auth", "healthflow_auth")
    }

    failures = 0

    with app.app_context():

        for name, (bind, expected_user) in connections.items():

            try:

                engine = db.engines[bind]

                with engine.connect() as connection:

                    result = connection.execute(
                        text("""
                            SELECT
                                current_database() AS banco,
                                current_user AS usuario,
                                (
                                    SELECT ssl
                                    FROM pg_stat_ssl
                                    WHERE pid = pg_backend_pid()
                                ) AS ssl
                        """)
                    ).mappings().one()

                    if (
                        result["usuario"] != expected_user
                        or result["banco"] != "healthflow_platform"
                        or result["ssl"] is not True
                    ):
                        raise RuntimeError("Conexão fora do padrão esperado")

                    print(
                        f"[OK] {name} | "
                        f"Banco: {result['banco']} | "
                        f"Usuario: {result['usuario']} | "
                        f"SSL: {result['ssl']}"
                    )

            except Exception as error:

                failures += 1

                print(
                    f"[ERRO] {name}: "
                    f"{type(error).__name__}"
                )

    return failures


if __name__ == "__main__":

    raise SystemExit(1 if test_connections() else 0)