from functools import wraps

from flask import abort, session, g
from flask_login import current_user, login_required
from sqlalchemy import text

from app.extensions import db
from app.services.auth.session_service import SessionService
from app.services.tenant import TenantService


def tenant_required(func):

    @wraps(func)
    @login_required
    def wrapper(*args, **kwargs):

        # Bloquear usuarios inativos e Root
        if not current_user.is_active:
            abort(403)

        if current_user.is_root:
            abort(403)

        # Recuperar sessao autenticada
        token = session.get("session_token")

        if not token:
            abort(401)

        sessao = SessionService.validar_sessao(token)

        if sessao is None:
            abort(401)

        # Validar titularidade da sessao
        if str(sessao["usuario_id"]) != str(current_user.id):
            abort(403)

        tenant_id = sessao["tenant_id"]

        if tenant_id is None:
            abort(403)

        # Validar vinculo com a empresa
        empresa = TenantService.obter_empresa(
            usuario_id=current_user.id,
            tenant_id=tenant_id
        )

        if empresa is None:
            abort(403)

        # Abrir transacao com a role healthflow_app
        with db.engine.begin() as conn:

            # Definir contexto RLS da transacao
            conn.execute(
                text("""
                    SELECT
                        set_config(
                            'app.tenant_id',
                            :tenant_id,
                            TRUE
                        ),
                        set_config(
                            'app.usuario_id',
                            :usuario_id,
                            TRUE
                        )
                """),
                {
                    "tenant_id": str(tenant_id),
                    "usuario_id": str(current_user.id)
                }
            )

            # Validar perfil e vinculo ativo
            perfil = conn.execute(
                text("""
                    SELECT
                        p.id,
                        p.codigo,
                        p.nome

                    FROM core.empresa_usuarios eu

                    INNER JOIN core.perfis p
                        ON p.id = eu.perfil_id
                        AND p.tenant_id = eu.tenant_id

                    INNER JOIN core.empresas e
                        ON e.id = eu.tenant_id

                    WHERE eu.tenant_id = :tenant_id
                    AND eu.usuario_id = :usuario_id
                    AND eu.ativo = TRUE
                    AND p.ativo = TRUE
                    AND e.status IN ('ATIVA', 'TESTE')
                """),
                {
                    "tenant_id": tenant_id,
                    "usuario_id": current_user.id
                }
            ).mappings().first()

            if perfil is None:
                abort(403)

            # Contexto da requisicao
            g.tenant_id = tenant_id
            g.empresa = empresa
            g.perfil_id = perfil["id"]
            g.perfil = dict(perfil)
            g.tenant_conn = conn

            try:
                return func(*args, **kwargs)

            finally:
                g.pop("tenant_conn", None)

    return wrapper