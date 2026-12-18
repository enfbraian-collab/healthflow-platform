import hashlib
import secrets

from uuid import UUID

from flask import current_app
from sqlalchemy import text

from app.extensions import db


class SessionService:

    # ==================================================
    # GERACAO DE TOKEN
    # ==================================================

    @staticmethod
    def gerar_token():
        return secrets.token_urlsafe(48)

    @staticmethod
    def gerar_hash_token(token):
        return hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

    @staticmethod
    def normalizar_uuid(valor):

        try:
            return UUID(str(valor))

        except (ValueError, TypeError, AttributeError):
            return None

    # ==================================================
    # CONTEXTO RLS DO USUARIO
    # ==================================================

    @staticmethod
    def definir_contexto_usuario(conn, usuario_id):

        conn.execute(
            text("""
                SELECT set_config(
                    'app.usuario_id',
                    :usuario_id,
                    TRUE
                )
            """),
            {"usuario_id": str(usuario_id)}
        )

    # ==================================================
    # LIMITE DE INATIVIDADE
    # ==================================================

    @staticmethod
    def limite_inatividade():
        return int(
            current_app.config.get(
                "SESSION_IDLE_TIMEOUT_MINUTES", 30
            )
        )

    # ==================================================
    # CRIAR SESSAO
    # ==================================================

    @classmethod
    def criar_sessao(
        cls,
        usuario_id,
        tenant_id=None,
        endereco_ip=None,
        user_agent=None,
        credencial_autenticada_em=None
    ):

        usuario_id = cls.normalizar_uuid(usuario_id)

        if usuario_id is None:
            raise ValueError("Usuario invalido.")

        # Toda sessao nasce sem tenant.
        # A selecao ocorre exclusivamente pelo metodo
        # vincular_tenant.

        if tenant_id is not None:
            raise ValueError(
                "Crie a sessao sem tenant e utilize "
                "vincular_tenant."
            )

        token = cls.gerar_token()
        token_hash = cls.gerar_hash_token(token)

        duracao = int(current_app.config.get("SESSION_LIFETIME_MINUTES", 480))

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
            SELECT
                u.id,
                NULL,
                :token_hash,
                :endereco_ip,
                :user_agent,
                statement_timestamp(),
                statement_timestamp(),
                statement_timestamp() + make_interval(mins => :duracao)
            FROM core.usuarios u
            WHERE u.id = :usuario_id
              AND u.status = 'ATIVO'
            RETURNING id
        """)

        with db.engines["auth"].begin() as conn:

            # Mesma ordem de bloqueio da redefinicao de senha: usuario primeiro.
            usuario = conn.execute(text("""
                SELECT senha_alterada_em
                FROM core.usuarios
                WHERE id = :usuario_id AND status = 'ATIVO'
                FOR UPDATE
            """), {"usuario_id": usuario_id}).mappings().first()

            if usuario is None or (
                credencial_autenticada_em is not None
                and usuario["senha_alterada_em"] != credencial_autenticada_em
            ):
                raise PermissionError("Credencial indisponivel para autenticacao.")

            resultado = conn.execute(sql, {
                "usuario_id": usuario_id,
                "token_hash": token_hash,
                "endereco_ip": endereco_ip,
                "user_agent": user_agent,
                "duracao": duracao
            }).scalar_one_or_none()

            if resultado is None:
                raise PermissionError(
                    "Usuario indisponivel para autenticacao."
                )

        return token

    # ==================================================
    # VALIDAR SESSAO
    # ==================================================

    @classmethod
    def validar_sessao(cls, token):

        if not token:
            return None

        token_hash = cls.gerar_hash_token(token)

        sql = text("""
            UPDATE core.sessoes AS s
            SET ultimo_acesso_em = statement_timestamp()
            FROM core.usuarios AS u
            WHERE s.usuario_id = u.id
              AND s.token_hash = :token_hash
              AND s.revogado_em IS NULL
              AND s.expira_em > statement_timestamp()
              AND s.ultimo_acesso_em >
                 statement_timestamp() - make_interval(mins => :limite)
              AND u.status = 'ATIVO'
              AND (
                  s.tenant_id IS NULL
                  OR (
                      u.is_root = FALSE
                      AND EXISTS (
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
              )
            RETURNING
                s.id,
                s.usuario_id,
                s.tenant_id,
                s.expira_em
        """)

        with db.engines["auth"].begin() as conn:

            usuario_id = conn.execute(
                text("""
                    SELECT usuario_id
                    FROM core.sessoes
                    WHERE token_hash = :token_hash
                    FOR UPDATE
                """),
                {"token_hash": token_hash}
            ).scalar_one_or_none()

            if usuario_id is None:
                return None

            cls.definir_contexto_usuario(
                conn,
                usuario_id
            )

            resultado = conn.execute(sql, {
                "token_hash": token_hash,
                "limite": cls.limite_inatividade()
            }).mappings().first()

            return dict(resultado) if resultado else None

    # ==================================================
    # VINCULAR OU TROCAR TENANT
    # ==================================================

    @classmethod
    def vincular_tenant(cls, token, tenant_id):

        tenant_id = cls.normalizar_uuid(tenant_id)

        if not token or tenant_id is None:
            return None

        token_hash = cls.gerar_hash_token(token)

        with db.engines["auth"].begin() as conn:

            usuario_id = conn.execute(
                text("""
                    SELECT usuario_id
                    FROM core.sessoes
                    WHERE token_hash = :token_hash
                    FOR UPDATE
                """),
                {"token_hash": token_hash}
            ).scalar_one_or_none()

            if usuario_id is None:
                return None

            cls.definir_contexto_usuario(
                conn,
                usuario_id
            )

            resultado = conn.execute(
                text("""
                    UPDATE core.sessoes AS s
                    SET
                        tenant_id = :tenant_id,
                        ultimo_acesso_em = statement_timestamp()
                    FROM core.usuarios AS u
                    WHERE s.usuario_id = u.id
                      AND s.token_hash = :token_hash
                      AND s.revogado_em IS NULL
                      AND s.expira_em > statement_timestamp()
                      AND s.ultimo_acesso_em > statement_timestamp() - make_interval(mins => :limite)
                      AND u.status = 'ATIVO'
                      AND u.is_root = FALSE

                      AND (
                          s.tenant_id IS NULL
                          OR EXISTS (
                              SELECT 1
                              FROM core.empresa_usuarios eu
                              JOIN core.empresas e
                                ON e.id = eu.tenant_id
                              WHERE eu.usuario_id = s.usuario_id
                                AND eu.tenant_id = s.tenant_id
                                AND eu.ativo = TRUE
                                AND e.status IN ('ATIVA', 'TESTE')
                          )
                      )

                      AND EXISTS (
                          SELECT 1
                          FROM core.empresa_usuarios eu
                          JOIN core.empresas e
                            ON e.id = eu.tenant_id
                          WHERE eu.usuario_id = s.usuario_id
                            AND eu.tenant_id = :tenant_id
                            AND eu.ativo = TRUE
                            AND e.status IN ('ATIVA', 'TESTE')
                      )

                    RETURNING
                        s.id,
                        s.usuario_id,
                        s.tenant_id,
                        s.expira_em
                """),
                {
                    "tenant_id": tenant_id,
                    "token_hash": token_hash,
                    "limite": cls.limite_inatividade()
                }
            ).mappings().first()

            return dict(resultado) if resultado else None

    # ==================================================
    # OBTER TENANT ATIVO
    # ==================================================

    @classmethod
    def obter_tenant_ativo(cls, token):

        sessao = cls.validar_sessao(token)

        if sessao is None:
            return None

        return sessao["tenant_id"]

    # ==================================================
    # REMOVER TENANT DA SESSAO
    # ==================================================

    @classmethod
    def remover_tenant(cls, token):

        if not token:
            return False

        token_hash = cls.gerar_hash_token(token)

        with db.engines["auth"].begin() as conn:

            usuario_id = conn.execute(
                text("""
                    SELECT usuario_id
                    FROM core.sessoes
                    WHERE token_hash = :token_hash
                    FOR UPDATE
                """),
                {"token_hash": token_hash}
            ).scalar_one_or_none()

            if usuario_id is None:
                return False

            cls.definir_contexto_usuario(
                conn,
                usuario_id
            )

            resultado = conn.execute(
                text("""
                    UPDATE core.sessoes AS s
                    SET
                        tenant_id = NULL,
                        ultimo_acesso_em = statement_timestamp()
                    FROM core.usuarios AS u
                    WHERE s.usuario_id = u.id
                      AND s.token_hash = :token_hash
                      AND s.revogado_em IS NULL
                      AND s.expira_em > statement_timestamp()
                      AND s.ultimo_acesso_em > statement_timestamp() - make_interval(mins => :limite)
                      AND u.status = 'ATIVO'
                      AND u.is_root = FALSE
                      AND (
                          s.tenant_id IS NULL
                          OR EXISTS (
                              SELECT 1
                              FROM core.empresa_usuarios eu
                              JOIN core.empresas e
                                ON e.id = eu.tenant_id
                              WHERE eu.usuario_id = s.usuario_id
                                AND eu.tenant_id = s.tenant_id
                                AND eu.ativo = TRUE
                                AND e.status IN ('ATIVA', 'TESTE')
                          )
                      )
                """),
                {
                    "token_hash": token_hash,
                    "limite": cls.limite_inatividade()
                }
            )

            return resultado.rowcount > 0

    # ==================================================
    # REVOGAR SESSAO
    # ==================================================

    @classmethod
    def revogar_sessao(cls, token, motivo="LOGOUT"):

        if not token:
            return False

        sql = text("""
            UPDATE core.sessoes
            SET
                revogado_em = statement_timestamp(),
                motivo_revogacao = :motivo
            WHERE token_hash = :token_hash
              AND revogado_em IS NULL
        """)

        with db.engines["auth"].begin() as conn:

            token_hash = cls.gerar_hash_token(token)
            conn.execute(text("""
                SELECT id FROM core.sessoes
                WHERE token_hash = :token_hash
                FOR UPDATE
            """), {"token_hash": token_hash}).first()

            resultado = conn.execute(sql, {
                "token_hash": token_hash,
                "motivo": motivo
            })

            return resultado.rowcount > 0