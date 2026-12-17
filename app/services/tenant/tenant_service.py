from uuid import UUID

from sqlalchemy import text

from app.extensions import db


class TenantService:

    # ==================================================
    # VALIDAR UUID
    # ==================================================

    @staticmethod
    def normalizar_uuid(valor):

        try:
            return UUID(str(valor))

        except (ValueError, TypeError, AttributeError):
            return None

    # ==================================================
    # LISTAR EMPRESAS DISPONIVEIS
    # ==================================================

    @classmethod
    def listar_empresas(cls, usuario_id):

        usuario_id = cls.normalizar_uuid(usuario_id)

        if usuario_id is None:
            return []

        with db.engines["auth"].begin() as conn:

            conn.execute(
                text("""
                    SELECT set_config(
                        'app.usuario_id',
                        :usuario_id,
                        TRUE
                    )
                """),
                {
                    "usuario_id": str(usuario_id)
                }
            )

            resultado = conn.execute(
                text("""
                    SELECT
                        e.id AS tenant_id,
                        e.codigo,
                        e.razao_social,
                        e.nome_fantasia,
                        e.slug,
                        e.status,
                        e.timezone,
                        e.moeda,
                        e.idioma,
                        eu.perfil_id

                    FROM core.empresa_usuarios eu

                    INNER JOIN core.empresas e
                        ON e.id = eu.tenant_id

                    INNER JOIN core.usuarios u
                        ON u.id = eu.usuario_id

                    WHERE eu.usuario_id = :usuario_id
                    AND eu.ativo = TRUE
                    AND u.status = 'ATIVO'
                    AND u.is_root = FALSE
                    AND e.status IN ('ATIVA', 'TESTE')

                    ORDER BY e.nome_fantasia, e.id
                """),
                {
                    "usuario_id": usuario_id
                }
            )

            empresas = [
                dict(registro)
                for registro in resultado.mappings().all()
            ]

        # Validar perfis com a role APP e contexto RLS por transacao.
        elegiveis = []
        for empresa in empresas:
            with db.engine.begin() as conn:
                conn.execute(text("""
                    SELECT set_config('app.tenant_id', :tenant_id, TRUE),
                           set_config('app.usuario_id', :usuario_id, TRUE)
                """), {
                    "tenant_id": str(empresa["tenant_id"]),
                    "usuario_id": str(usuario_id)
                })
                perfil = conn.execute(text("""
                    SELECT p.id
                    FROM core.empresa_usuarios eu
                    JOIN core.perfis p ON p.id = eu.perfil_id
                        AND p.tenant_id = eu.tenant_id
                    JOIN core.empresas e ON e.id = eu.tenant_id
                    WHERE eu.tenant_id = :tenant_id
                      AND eu.usuario_id = :usuario_id
                      AND eu.ativo = TRUE
                      AND p.id = :perfil_id
                      AND p.ativo = TRUE
                      AND e.status IN ('ATIVA', 'TESTE')
                """), {
                    "tenant_id": empresa["tenant_id"],
                    "usuario_id": usuario_id,
                    "perfil_id": empresa["perfil_id"]
                }).scalar_one_or_none()
                if perfil is not None:
                    elegiveis.append(empresa)
        return elegiveis

    # ==================================================
    # OBTER EMPRESA ESPECIFICA
    # ==================================================

    @classmethod
    def obter_empresa(cls, usuario_id, tenant_id):

        tenant_id = cls.normalizar_uuid(tenant_id)

        if tenant_id is None:
            return None

        empresas = cls.listar_empresas(usuario_id)

        for empresa in empresas:

            if empresa["tenant_id"] == tenant_id:
                return empresa

        return None

    # ==================================================
    # VALIDAR VINCULO
    # ==================================================

    @classmethod
    def possui_acesso(cls, usuario_id, tenant_id):

        empresa = cls.obter_empresa(
            usuario_id=usuario_id,
            tenant_id=tenant_id
        )

        return empresa is not None

    # ==================================================
    # CONTABILIZAR EMPRESAS
    # ==================================================

    @classmethod
    def quantidade_empresas(cls, usuario_id):

        return len(
            cls.listar_empresas(usuario_id)
        )