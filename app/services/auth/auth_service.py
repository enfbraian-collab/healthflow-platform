from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from app.extensions import db
from app.models.usuario import Usuario
from app.services.auth.password_service import PasswordService


class AuthService:

    MAX_TENTATIVAS = 5
    TEMPO_BLOQUEIO_MINUTOS = 15

    # Evita diferenças excessivas no tempo de resposta
    # entre usuarios existentes e inexistentes.
    DUMMY_HASH = PasswordService.gerar_hash(
        "HealthFlow-Dummy-Authentication"
    )

    @classmethod
    def autenticar(cls, email, senha):

        email = (email or "").strip().lower()

        if not email or not senha:
            return None

        if len(email) > 254 or len(senha) > 1024:
            return None

        agora = datetime.now(timezone.utc)

        try:

            stmt = (
                select(Usuario)
                .where(func.lower(Usuario.email) == email)
                .with_for_update()
                .execution_options(populate_existing=True)
            )

            usuario = db.session.execute(
                stmt
            ).scalar_one_or_none()

            if usuario is None:

                PasswordService.verificar_senha(
                    senha,
                    cls.DUMMY_HASH
                )

                db.session.rollback()
                return None

            if usuario.status != "ATIVO":

                db.session.rollback()
                return None

            if usuario.bloqueado_ate:

                if usuario.bloqueado_ate > agora:

                    db.session.rollback()
                    return None

                usuario.bloqueado_ate = None
                usuario.tentativas_falhas = 0

            senha_valida = PasswordService.verificar_senha(
                senha,
                usuario.senha_hash
            )

            if not senha_valida:

                usuario.tentativas_falhas = (
                    usuario.tentativas_falhas or 0
                ) + 1

                if (
                    usuario.tentativas_falhas
                    >= cls.MAX_TENTATIVAS
                ):

                    usuario.bloqueado_ate = (
                        agora + timedelta(
                            minutes=cls.TEMPO_BLOQUEIO_MINUTOS
                        )
                    )

                db.session.commit()

                return None

            # Autenticacao bem-sucedida
            usuario.tentativas_falhas = 0
            usuario.bloqueado_ate = None
            usuario.ultimo_login_em = agora

            if PasswordService.precisa_atualizar_hash(
                usuario.senha_hash
            ):

                usuario.senha_hash = (
                    PasswordService.gerar_hash(senha)
                )

            db.session.commit()

            return usuario

        except Exception:

            db.session.rollback()
            raise