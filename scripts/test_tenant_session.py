from uuid import UUID, uuid4

from app import create_app
from app.services.auth.session_service import SessionService


USUARIO = UUID(
    "2a01a701-2636-4516-b328-d581ebd6f71a"
)

ROOT = UUID(
    "ea9ad914-47f5-4349-bc38-864daa1a8bc6"
)

EMPRESA_A = UUID(
    "0a82d254-1de5-4f19-b8bb-983b179dd848"
)

EMPRESA_B = UUID(
    "99c4733a-368c-4768-bd60-31719e88ad5c"
)

EMPRESA_INVALIDA = uuid4()


def executar_testes():

    app = create_app()

    with app.app_context():

        token = None
        token_root = None
        testes = []

        try:

            token = SessionService.criar_sessao(
                usuario_id=USUARIO
            )

            sessao = SessionService.validar_sessao(token)

            testes.append((
                "Sessao criada sem tenant",
                sessao is not None
                and sessao["tenant_id"] is None
            ))

            resultado = SessionService.vincular_tenant(
                token,
                EMPRESA_A
            )

            testes.append((
                "Vinculacao empresa A",
                resultado is not None
                and resultado["tenant_id"] == EMPRESA_A
            ))

            testes.append((
                "Tenant A persistido",
                SessionService.obter_tenant_ativo(token)
                == EMPRESA_A
            ))

            resultado = SessionService.vincular_tenant(
                token,
                EMPRESA_B
            )

            testes.append((
                "Troca para empresa B",
                resultado is not None
                and resultado["tenant_id"] == EMPRESA_B
            ))

            testes.append((
                "Tenant B persistido",
                SessionService.obter_tenant_ativo(token)
                == EMPRESA_B
            ))

            testes.append((
                "Bloqueio de empresa inexistente",
                SessionService.vincular_tenant(
                    token,
                    EMPRESA_INVALIDA
                ) is None
            ))

            testes.append((
                "Tenant anterior preservado",
                SessionService.obter_tenant_ativo(token)
                == EMPRESA_B
            ))

            testes.append((
                "Remocao do tenant",
                SessionService.remover_tenant(token)
            ))

            sessao = SessionService.validar_sessao(token)

            testes.append((
                "Sessao continua autenticada sem tenant",
                sessao is not None
                and sessao["tenant_id"] is None
            ))

            token_root = SessionService.criar_sessao(
                usuario_id=ROOT
            )

            testes.append((
                "Root impedido de selecionar tenant",
                SessionService.vincular_tenant(
                    token_root,
                    EMPRESA_A
                ) is None
            ))

            testes.append((
                "Revogacao da sessao",
                SessionService.revogar_sessao(
                    token,
                    "TESTE_TENANT"
                )
            ))

            testes.append((
                "Sessao revogada rejeitada",
                SessionService.validar_sessao(token)
                is None
            ))

            testes.append((
                "Sessao revogada nao seleciona tenant",
                SessionService.vincular_tenant(
                    token,
                    EMPRESA_A
                ) is None
            ))

        finally:

            if token:
                SessionService.revogar_sessao(
                    token,
                    "TESTE_TENANT"
                )

            if token_root:
                SessionService.revogar_sessao(
                    token_root,
                    "TESTE_TENANT"
                )

        print("\n" + "=" * 60)
        print("HEALTHFLOW - TESTES DE SESSAO MULTI-TENANT")
        print("=" * 60)

        for nome, sucesso in testes:

            status = "OK" if sucesso else "FALHA"

            print(f"[{status}] {nome}")

        aprovados = sum(
            bool(sucesso)
            for _, sucesso in testes
        )

        print("=" * 60)
        print(f"Resultado: {aprovados}/{len(testes)}")
        print("=" * 60)

        if aprovados != len(testes):
            raise SystemExit(1)


if __name__ == "__main__":
    executar_testes()