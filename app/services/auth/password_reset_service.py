import hashlib
import secrets

from flask import current_app
from sqlalchemy import text

from app.extensions import db
from app.services.auth.password_service import PasswordService


class PasswordResetService:

    @staticmethod
    def gerar_token():
        return secrets.token_urlsafe(48)

    @staticmethod
    def gerar_hash_token(token):
        return hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

    # ==============================================
    # SOLICITAR RECUPERACAO
    # ==============================================

    @classmethod
    def solicitar_recuperacao(
        cls,
        email,
        endereco_ip=None
    ):

        email = (email or "").strip().lower()

        if not email or len(email) > 254:
            return None

        validade = int(
            current_app.config.get(
                "PASSWORD_RESET_MINUTES", 30
            )
        )

        with db.engines["auth"].begin() as conn:

            # Somente usuarios ativos, nao Root
            # e com e-mail verificado

            usuario = conn.execute(
                text("""
                    SELECT id, nome, email
                    FROM core.usuarios
                    WHERE LOWER(email) = :email
                      AND status = 'ATIVO'
                      AND is_root = FALSE
                      AND email_verificado = TRUE
                    FOR UPDATE
                """),
                {"email": email}
            ).mappings().first()

            if usuario is None:
                return None

            usuario_id = usuario["id"]
            agora = conn.execute(text("SELECT clock_timestamp()")).scalar_one()

            # Limitar solicitacoes por usuario
            quantidade = conn.execute(
                text("""
                    SELECT COUNT(*)
                    FROM core.tokens_recuperacao
                    WHERE usuario_id = :usuario_id
                      AND criado_em >=
                          :agora - INTERVAL '1 hour'
                """),
                {"usuario_id": usuario_id, "agora": agora}
            ).scalar_one()

            if quantidade >= 3:
                return None

            # Revogar tokens anteriores
            conn.execute(
                text("""
                    UPDATE core.tokens_recuperacao
                    SET revogado_em = :agora
                    WHERE usuario_id = :usuario_id
                      AND utilizado_em IS NULL
                      AND revogado_em IS NULL
                """),
                {"usuario_id": usuario_id, "agora": agora}
            )

            token = cls.gerar_token()
            token_hash = cls.gerar_hash_token(token)

            # Registrar novo token
            conn.execute(
                text("""
                    INSERT INTO core.tokens_recuperacao (
                        usuario_id,
                        token_hash,
                        criado_em,
                        expira_em,
                        endereco_ip
                    )
                    VALUES (
                        :usuario_id,
                        :token_hash,
                        :agora,
                        :agora + (
                            :validade * INTERVAL '1 minute'
                        ),
                        :endereco_ip
                    )
                """),
                {
                    "usuario_id": usuario_id,
                    "token_hash": token_hash,
                    "validade": validade,
                    "agora": agora,
                    "endereco_ip": endereco_ip
                }
            )

            return {
                "usuario_id": usuario_id,
                "nome": usuario["nome"],
                "email": usuario["email"],
                "token": token
            }

    # ==============================================
    # VALIDAR TOKEN
    # ==============================================

    @classmethod
    def validar_token(cls, token):

        if not token or len(token) > 128:
            return None

        with db.engines["auth"].connect() as conn:

            resultado = conn.execute(
                text("""
                    SELECT
                        t.id,
                        t.usuario_id,
                        t.expira_em
                    FROM core.tokens_recuperacao t
                    JOIN core.usuarios u
                      ON u.id = t.usuario_id
                    WHERE t.token_hash = :token_hash
                      AND t.utilizado_em IS NULL
                      AND t.revogado_em IS NULL
                      AND t.expira_em > clock_timestamp()
                      AND u.status = 'ATIVO'
                      AND u.is_root = FALSE
                      AND u.email_verificado = TRUE
                """),
                {
                    "token_hash":
                        cls.gerar_hash_token(token)
                }
            ).mappings().first()

            return dict(resultado) if resultado else None

    # ==============================================
    # REDEFINIR SENHA
    # ==============================================

    @classmethod
    def redefinir_senha(cls, token, nova_senha):

        if not token or len(token) > 128:
            return False

        if not nova_senha:
            return False

        if not 12 <= len(nova_senha) <= 1024:
            return False

        token_hash = cls.gerar_hash_token(token)

        if cls.validar_token(token) is None:
            return False

        novo_hash = PasswordService.gerar_hash(
            nova_senha
        )

        with db.engines["auth"].begin() as conn:

            # Identificar usuario vinculado ao token
            usuario_id = conn.execute(
                text("""
                    SELECT usuario_id
                    FROM core.tokens_recuperacao
                    WHERE token_hash = :token_hash
                """),
                {"token_hash": token_hash}
            ).scalar_one_or_none()

            if usuario_id is None:
                return False

            # Bloquear usuario durante a transacao
            # e validar novamente sua elegibilidade

            usuario = conn.execute(
                text("""
                    SELECT id
                    FROM core.usuarios
                    WHERE id = :usuario_id
                      AND status = 'ATIVO'
                      AND is_root = FALSE
                      AND email_verificado = TRUE
                    FOR UPDATE
                """),
                {"usuario_id": usuario_id}
            ).first()

            if usuario is None:
                return False

            agora = conn.execute(text("SELECT clock_timestamp()")).scalar_one()

            # Consumir token de forma atomica
            resultado = conn.execute(
                text("""
                    UPDATE core.tokens_recuperacao
                    SET utilizado_em = :agora
                    WHERE token_hash = :token_hash
                      AND utilizado_em IS NULL
                      AND revogado_em IS NULL
                      AND expira_em > :agora
                    RETURNING id
                """),
                {"token_hash": token_hash, "agora": agora}
            ).first()

            if resultado is None:
                return False

            # Atualizar senha
            conn.execute(
                text("""
                    UPDATE core.usuarios
                    SET
                        senha_hash = :senha_hash,
                        senha_alterada_em = clock_timestamp(),
                        alterar_senha = FALSE,
                        tentativas_falhas = 0,
                        bloqueado_ate = NULL
                    WHERE id = :usuario_id
                """),
                {
                    "senha_hash": novo_hash,
                    "usuario_id": usuario_id
                }
            )

            # Revogar demais tokens
            conn.execute(
                text("""
                    UPDATE core.tokens_recuperacao
                    SET revogado_em = clock_timestamp()
                    WHERE usuario_id = :usuario_id
                      AND utilizado_em IS NULL
                      AND revogado_em IS NULL
                """),
                {"usuario_id": usuario_id}
            )
            # Revogar sessoes existentes
            conn.execute(
                text("""
                    UPDATE core.sessoes
                    SET
                        revogado_em = clock_timestamp(),
                        motivo_revogacao = 'RESET_SENHA'
                    WHERE usuario_id = :usuario_id
                      AND revogado_em IS NULL
                """),
                {"usuario_id": usuario_id}
            )

            return True
