from getpass import getpass

from app import create_app
from app.services.auth.auth_service import AuthService
from app.services.auth.session_service import SessionService
from app.services.auth.password_reset_service import PasswordResetService


app = create_app()

EMAIL = "teste.recuperacao@example.com"


with app.app_context():

    print("\n=== TESTE DE RECUPERACAO DE SENHA ===\n")

    senha_atual = getpass("Digite a senha atual: ")
    nova_senha = getpass("Digite a nova senha (minimo 12 caracteres): ")
    confirmacao = getpass("Confirme a nova senha: ")

    if len(nova_senha) < 12 or len(nova_senha) > 1024:
        raise SystemExit("Comprimento de senha invalido.")

    if nova_senha != confirmacao:
        raise SystemExit("As senhas nao coincidem.")

    if nova_senha == senha_atual:
        raise SystemExit("Escolha uma senha diferente da atual.")

    # 1. Autenticar usuario de homologacao
    usuario = AuthService.autenticar(
        EMAIL,
        senha_atual
    )

    if usuario is None or usuario.is_root:
        raise SystemExit("Usuario de teste invalido.")

    print("1. Autenticacao inicial: True")

    # 2. Criar sessao anterior
    sessao_anterior = SessionService.criar_sessao(
        usuario_id=usuario.id,
        tenant_id=None,
        endereco_ip="127.0.0.1",
        user_agent="Teste Password Reset"
    )

    sessao_valida = (
        SessionService.validar_sessao(
            sessao_anterior
        ) is not None
    )

    print("2. Sessao anterior valida:", sessao_valida)

    if not sessao_valida:
        raise SystemExit("Falha na validacao da sessao.")

    # 3. Solicitar novo token
    recuperacao = PasswordResetService.solicitar_recuperacao(
        EMAIL,
        "127.0.0.1"
    )

    if recuperacao is None:
        raise SystemExit("Falha ao solicitar recuperacao.")

    token = recuperacao["token"]

    print("3. Novo token gerado: True")

    # 4. Validar token
    token_valido = (
        PasswordResetService.validar_token(token)
        is not None
    )

    print("4. Token valido:", token_valido)

    if not token_valido:
        raise SystemExit("Token invalido.")

    # 5. Redefinir senha
    redefinida = PasswordResetService.redefinir_senha(
        token,
        nova_senha
    )

    print("5. Senha redefinida:", redefinida)

    if not redefinida:
        raise SystemExit("Falha na redefinicao.")

    # 6. Verificar utilizacao unica
    reutilizacao = PasswordResetService.redefinir_senha(
        token,
        nova_senha
    )

    print("6. Reutilizacao bloqueada:", not reutilizacao)

    # 7. Verificar revogacao da sessao anterior
    sessao_revogada = (
        SessionService.validar_sessao(
            sessao_anterior
        ) is None
    )

    print("7. Sessao anterior revogada:", sessao_revogada)

    # 8. Testar senha antiga
    usuario_antigo = AuthService.autenticar(
        EMAIL,
        senha_atual
    )

    print("8. Senha antiga rejeitada:", usuario_antigo is None)

    # 9. Testar nova senha
    usuario_novo = AuthService.autenticar(
        EMAIL,
        nova_senha
    )

    print("9. Nova senha aceita:", usuario_novo is not None)

    sucesso = all([
        sessao_valida,
        token_valido,
        redefinida,
        not reutilizacao,
        sessao_revogada,
        usuario_antigo is None,
        usuario_novo is not None
    ])

    print("\n=== RESULTADO FINAL ===")
    print("Todos os testes passaram:", sucesso)

    if not sucesso:
        raise SystemExit(1)