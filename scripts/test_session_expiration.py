from uuid import UUID
from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy import text
from app import create_app
from app.extensions import db
from app.services.auth.session_service import SessionService

USUARIO = UUID('2a01a701-2636-4516-b328-d581ebd6f71a')
EMPRESA = UUID('0a82d254-1de5-4f19-b8bb-983b179dd848')


def executar_testes():
    app = create_app()
    if app.config.get('APP_ENV') != 'development':
        raise RuntimeError('Execute somente em desenvolvimento.')
    app.config.update(TESTING=True)
    tokens = []
    resultados = []

    def nova_sessao():
        with app.app_context():
            token = SessionService.criar_sessao(USUARIO)
            tokens.append(token)
            if SessionService.vincular_tenant(token, EMPRESA) is None:
                raise RuntimeError('Vinculo de homologacao indisponivel.')
            return token

    def consultar(token):
        with app.app_context(), db.engines['auth'].begin() as conn:
            return dict(conn.execute(text('''
                SELECT criado_em, ultimo_acesso_em, expira_em
                FROM core.sessoes WHERE token_hash = :hash
                AND usuario_id = :usuario
            '''), {'hash': SessionService.gerar_hash_token(token),
                   'usuario': USUARIO}).mappings().one())

    def simular(token, minutos, absoluta=False):
        if token not in tokens:
            raise RuntimeError('Sessao nao pertence ao teste.')
        # Preserva a ordem cronologica dos campos da sessao.
        sql = '''UPDATE core.sessoes SET
            criado_em = NOW() - interval '2 days',
            ultimo_acesso_em = NOW() - :idade,
            expira_em = NOW() + :validade
            WHERE token_hash = :hash AND usuario_id = :usuario'''
        with app.app_context(), db.engines['auth'].begin() as conn:
            r = conn.execute(text(sql), {
                'idade': timedelta(minutes=minutos),
                'validade': timedelta(minutes=-1 if absoluta else 60),
                'hash': SessionService.gerar_hash_token(token),
                'usuario': USUARIO})
            if r.rowcount != 1:
                raise RuntimeError('Sessao temporaria nao encontrada.')

    def chamar(metodo, *args):
        with app.app_context():
            return metodo(*args)

    def bloqueio_http(token):
        client = app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(USUARIO)
            sess['_fresh'] = True
            sess['session_token'] = token
        resposta = client.get('/dashboard', follow_redirects=False)
        return (resposta.status_code == 302 and
                urlsplit(resposta.headers.get('Location', '')).path == '/auth/login')

    def registrar(nome, teste):
        try:
            ok = bool(teste())
            resultados.append(ok)
            print(f'[{"OK" if ok else "FALHA"}] {nome}')
        except Exception as erro:
            resultados.append(False)
            print(f'[ERRO] {nome}: {type(erro).__name__}')

    def expirada():
        token = nova_sessao()
        simular(token, 2, absoluta=True)
        return token

    def inativa():
        token = nova_sessao()
        simular(token, 31)
        return token

    def duracao():
        dados = consultar(nova_sessao())
        return dados['expira_em'] - dados['criado_em'] == timedelta(minutes=480)

    def atividade():
        token = nova_sessao()
        antes = consultar(token)
        valida = chamar(SessionService.validar_sessao, token)
        return valida is not None and consultar(token)['expira_em'] == antes['expira_em']

    def dentro_idle():
        token = nova_sessao()
        simular(token, 29)
        return chamar(SessionService.validar_sessao, token) is not None

    def renovar_idle():
        token = nova_sessao()
        simular(token, 10)
        antes = consultar(token)
        valida = chamar(SessionService.validar_sessao, token)
        depois = consultar(token)
        return (valida is not None and depois['ultimo_acesso_em'] > antes['ultimo_acesso_em']
                and depois['expira_em'] == antes['expira_em'])

    print('HEALTHFLOW - TESTES DE EXPIRACAO DE SESSAO')
    try:
        if app.config.get('SESSION_IDLE_TIMEOUT_MINUTES') != 30:
            raise RuntimeError('Configuracao esperada: inatividade de 30 minutos.')
        registrar('T01 - Duracao absoluta de 480 minutos', duracao)
        registrar('T02 - Sessao valida', lambda: chamar(SessionService.validar_sessao, nova_sessao()) is not None)
        registrar('T03 - Sessao expirada', lambda: chamar(SessionService.validar_sessao, expirada()) is None)
        registrar('T04 - Vincular tenant expirado', lambda: chamar(SessionService.vincular_tenant, expirada(), EMPRESA) is None)
        registrar('T05 - Remover tenant expirado', lambda: chamar(SessionService.remover_tenant, expirada()) is False)
        registrar('T06 - Dashboard expirado', lambda: bloqueio_http(expirada()))
        registrar('T07 - Preservar expiracao absoluta', atividade)
        registrar('T08 - Inatividade de 29 minutos', dentro_idle)
        registrar('T09 - Inatividade de 31 minutos', lambda: chamar(SessionService.validar_sessao, inativa()) is None)
        registrar('T10 - Vincular tenant inativo', lambda: chamar(SessionService.vincular_tenant, inativa(), EMPRESA) is None)
        registrar('T11 - Remover tenant inativo', lambda: chamar(SessionService.remover_tenant, inativa()) is False)
        registrar('T12 - Dashboard inativo', lambda: bloqueio_http(inativa()))
        registrar('T13 - Renovar ultimo acesso', renovar_idle)
    finally:
        for token in tokens:
            try:
                chamar(SessionService.revogar_sessao, token, 'TESTE_EXPIRACAO')
            except Exception as erro:
                resultados.append(False)
                print(f'[ERRO] Limpeza de sessao: {type(erro).__name__}')
    print(f'Resultado: {sum(resultados)}/13')
    if len(resultados) != 13 or not all(resultados):
        raise SystemExit(1)


if __name__ == '__main__':
    executar_testes()
