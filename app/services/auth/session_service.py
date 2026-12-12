import hashlib
import secrets

from datetime import datetime, timedelta, timezone

from flask import current_app
from sqlalchemy import text

from app.extensions import db


class SessionService:

    @staticmethod
    def gerar_token():
        return secrets.token_urlsafe(48)

    @staticmethod
    def gerar_hash_token(token):
        return hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

    @classmethod
    def criar_sessao(
        cls,
        usuario_id,
        tenant_id=None,
        endereco_ip=None,
        user_agent=None
    ):

        token = cls.gerar_token()
        token_hash = cls.gerar_hash_token(token)

        agora = datetime.now(timezone.utc)

        expira_em = agora + timedelta(
            minutes=current_app.config.get(
                "SESSION_LIFETIME_MINUTES", 480
            )
        )

        sql = text("""
            INSERT INTO core.sessoes (
                usuario_id,
                tenant_id,
                token_hash,
                endereco_ip,
                user_agent,
                criado_em,
                ultimo_acesso_em,
                expira_em
            )
            VALUES (
                :usuario_id,
                :tenant_id,
                :token_hash,
                :endereco_ip,
                :user_agent,
                :agora,
                :agora,
                :expira_em
            )
        """)

        with db.engines["auth"].begin() as conn:

            conn.execute(sql, {
                "usuario_id": usuario_id,
                "tenant_id": tenant_id,
                "token_hash": token_hash,
                "endereco_ip": endereco_ip,
                "user_agent": user_agent,
                "agora": agora,
                "expira_em": expira_em
            })

        return token

    @classmethod
    def validar_sessao(cls, token):

        if not token:
            return None

        token_hash = cls.gerar_hash_token(token)

        timeout = current_app.config.get(
            "SESSION_IDLE_TIMEOUT_MINUTES", 30
        )

        limite_inatividade = (
            datetime.now(timezone.utc)
            - timedelta(minutes=timeout)
        )

        sql = text("""
            UPDATE core.sessoes AS s
            SET ultimo_acesso_em = NOW()
            FROM core.usuarios AS u
            WHERE s.usuario_id = u.id
              AND s.token_hash = :token_hash
              AND s.revogado_em IS NULL
              AND s.expira_em > NOW()
              AND s.ultimo_acesso_em > :limite
              AND u.status = 'ATIVO'
              AND (
                  s.tenant_id IS NULL
                  OR EXISTS (
                      SELECT 1
                      FROM core.empresa_usuarios AS eu
                      JOIN core.empresas AS e
                        ON e.id = eu.tenant_id
                      WHERE eu.usuario_id = s.usuario_id
                        AND eu.tenant_id = s.tenant_id
                        AND eu.ativo = TRUE
                        AND e.status IN ('ATIVA', 'TESTE')
                  )
              )
            RETURNING
                s.id,
                s.usuario_id,
                s.tenant_id,
                s.expira_em
        """)

        with db.engines["auth"].begin() as conn:

            # Identifica o usuario da sessao para o RLS
            usuario_id = conn.execute(
                text("""
                    SELECT usuario_id
                    FROM core.sessoes
                    WHERE token_hash = :token_hash
                """),
                {"token_hash": token_hash}
            ).scalar_one_or_none()

            if usuario_id is None:
                return None

            conn.execute(
                text("""
                    SELECT set_config(
                        'app.usuario_id',
                        :usuario_id,
                        true
                    )
                """),
                {"usuario_id": str(usuario_id)}
            )

            resultado = conn.execute(sql, {
                "token_hash": token_hash,
                "limite": limite_inatividade
            }).mappings().first()

            return dict(resultado) if resultado else None

    @classmethod
    def revogar_sessao(cls, token, motivo="LOGOUT"):

        if not token:
            return False

        sql = text("""
            UPDATE core.sessoes
            SET
                revogado_em = NOW(),
                motivo_revogacao = :motivo
            WHERE token_hash = :token_hash
              AND revogado_em IS NULL
        """)

        with db.engines["auth"].begin() as conn:

            resultado = conn.execute(sql, {
                "token_hash": cls.gerar_hash_token(token),
                "motivo": motivo
            })

            return resultado.rowcount > 0