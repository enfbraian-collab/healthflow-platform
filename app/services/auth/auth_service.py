from datetime import timedelta

from sqlalchemy import func, select

from app.extensions import db
from app.models.usuario import Usuario
from app.services.auth.password_service import PasswordService


class AuthService:

    MAX_TENTATIVAS = 5
    TEMPO_BLOQUEIO_MINUTOS = 15

    # Reduz diferencas de tempo entre respostas de autenticacao.
    DUMMY_HASH = PasswordService.gerar_hash(
        "HealthFlow-Dummy-Authentication"
    )

    @staticmethod
    def horario_banco():
        return db.session.execute(
            select(func.clock_timestamp()),
            bind_arguments={"mapper": Usuario}
        ).scalar_one()

    @classmethod
    def autenticar(cls, email, senha):
        email = (email or "").strip().lower()

        if not email or not senha:
            return None

        if len(email) > 254 or len(senha) > 1024:
            return None

        try:
            stmt = (
                select(Usuario)
                .where(func.lower(Usuario.email) == email)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            usuario = db.session.execute(stmt).scalar_one_or_none()

            if usuario is None or usuario.status != "ATIVO":
                db.session.rollback()
                PasswordService.verificar_senha(senha, cls.DUMMY_HASH)
                return None

            agora = cls.horario_banco()

            if usuario.bloqueado_ate:
                if usuario.bloqueado_ate > agora:
                    db.session.rollback()
                    PasswordService.verificar_senha(senha, cls.DUMMY_HASH)
                    return None

                usuario.bloqueado_ate = None
                usuario.tentativas_falhas = 0

            senha_valida = PasswordService.verificar_senha(
                senha, usuario.senha_hash
            )

            if not senha_valida:
                usuario.tentativas_falhas = (
                    usuario.tentativas_falhas or 0
                ) + 1

                if usuario.tentativas_falhas >= cls.MAX_TENTATIVAS:
                    usuario.bloqueado_ate = (
                        cls.horario_banco() + timedelta(
                            minutes=cls.TEMPO_BLOQUEIO_MINUTOS
                        )
                    )

                db.session.commit()
                return None

            usuario.tentativas_falhas = 0
            usuario.bloqueado_ate = None

            if PasswordService.precisa_atualizar_hash(usuario.senha_hash):
                usuario.senha_hash = PasswordService.gerar_hash(senha)

            usuario.ultimo_login_em = cls.horario_banco()
            versao = usuario.senha_alterada_em
            db.session.commit()
            usuario.credencial_autenticada_em = versao
            return usuario

        except Exception:
            db.session.rollback()
            raise
