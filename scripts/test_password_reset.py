import secrets
from concurrent.futures import ThreadPoolExecutor
from getpass import getpass
from uuid import UUID
from sqlalchemy import text
from app import create_app
from app.extensions import db
from app.services.auth.password_service import PasswordService
from app.services.auth.password_reset_service import PasswordResetService as Reset
from app.services.auth.session_service import SessionService
from app.services.auth.auth_service import AuthService

ID = UUID('13ff6a15-b8f1-4e41-a4b2-29c56fdc847d')
EMAIL = 'teste.seguranca@healthflow.example'

def executar():
    app = create_app()
    if app.config.get('APP_ENV') != 'development':
        raise RuntimeError('Somente desenvolvimento')
    resultados = []
    def teste(nome, ok):
        resultados.append(bool(ok))
        print(f'[{"OK" if ok else "FALHA"}] {nome}')
        if not ok:
            raise RuntimeError('Teste interrompido: ' + nome)
    with app.app_context():
        engine = db.engines['auth']
        with engine.connect() as c:
            u = c.execute(text('SELECT * FROM core.usuarios WHERE id=:id'), {'id':ID}).mappings().one()
            if u['email'] != EMAIL or u['is_root'] or u['status'] != 'ATIVO' or not u['email_verificado']:
                raise RuntimeError('Fixture invalida')
            for tabela, filtro in [('sessoes','revogado_em IS NULL AND expira_em > clock_timestamp()'), ('tokens_recuperacao',"(criado_em >= clock_timestamp() - interval '1 hour' OR (revogado_em IS NULL AND utilizado_em IS NULL AND expira_em > clock_timestamp()))")]:
                if c.execute(text(f'SELECT count(*) FROM core.{tabela} WHERE usuario_id=:id AND ({filtro})'), {'id':ID}).scalar_one():
                    raise RuntimeError('Fixture possui sessoes ou tokens recentes; aguarde ou revise antes de repetir')
        senha = getpass('Senha atual do usuario de teste: ')
        if not PasswordService.verificar_senha(senha,u['senha_hash']):
            raise RuntimeError('Senha incorreta')
        nova = secrets.token_urlsafe(32)
        tokens = []
        sessao = None
        def emitir():
            r = Reset.solicitar_recuperacao(EMAIL,'127.0.0.1')
            if not r or r['usuario_id'] != ID:
                raise RuntimeError('Emissao falhou')
            tokens.append(r['token'])
            return r['token']
        def consumir(t):
            with app.app_context():
                return Reset.redefinir_senha(t,nova)
        try:
            teste('T01 - Email inexistente', Reset.solicitar_recuperacao(secrets.token_hex(16)+'@example.invalid') is None)
            sessao = SessionService.criar_sessao(ID)
            teste('T02 - Sessao inicial valida', SessionService.validar_sessao(sessao) is not None)
            a = emitir()
            with engine.connect() as c:
                r = c.execute(text('SELECT token_hash, extract(epoch from expira_em-criado_em) AS segundos FROM core.tokens_recuperacao WHERE token_hash=:h AND usuario_id=:id'), {'h':Reset.gerar_hash_token(a),'id':ID}).mappings().one()
            teste('T03 - Hash e validade de 30 minutos', r['token_hash'] != a and r['segundos']==1800)
            teste('T04 - Token valido', Reset.validar_token(a) is not None)
            with engine.begin() as c:
                c.execute(text("UPDATE core.tokens_recuperacao SET criado_em=clock_timestamp()-interval '32 minutes', expira_em=clock_timestamp()-interval '2 minutes' WHERE usuario_id=:id AND token_hash=:h"), {'id':ID,'h':Reset.gerar_hash_token(a)})
            teste('T05 - Token expirado rejeitado', Reset.validar_token(a) is None and not Reset.redefinir_senha(a,nova))
            b=emitir(); d=emitir()
            teste('T06 - Token anterior revogado', Reset.validar_token(b) is None and not Reset.redefinir_senha(b,nova))
            teste('T07 - Limite de tres solicitacoes', Reset.solicitar_recuperacao(EMAIL) is None)
            teste('T08 - Senha curta rejeitada', not Reset.redefinir_senha(d,'curta') and Reset.validar_token(d) is not None)
            with ThreadPoolExecutor(max_workers=2) as pool:
                respostas=list(pool.map(consumir,[d,d]))
            teste('T09 - Consumo concorrente unico', respostas.count(True)==1 and respostas.count(False)==1)
            teste('T10 - Reutilizacao rejeitada', not Reset.redefinir_senha(d,nova))
            teste('T11 - Sessao anterior revogada', SessionService.validar_sessao(sessao) is None)
            teste('T12 - Senha antiga rejeitada', AuthService.autenticar(EMAIL,senha) is None)
            teste('T13 - Nova senha aceita', AuthService.autenticar(EMAIL,nova) is not None)
        finally:
            db.session.remove()
            with engine.begin() as c:
                c.execute(text('UPDATE core.usuarios SET senha_hash=:senha_hash, senha_alterada_em=:senha_alterada_em, alterar_senha=:alterar_senha, tentativas_falhas=:tentativas_falhas, bloqueado_ate=:bloqueado_ate, ultimo_login_em=:ultimo_login_em WHERE id=:id AND email=:email AND is_root=FALSE'), {**{k:u[k] for k in ('senha_hash','senha_alterada_em','alterar_senha','tentativas_falhas','bloqueado_ate','ultimo_login_em')},'id':ID,'email':EMAIL})
                for t in tokens:
                    c.execute(text('UPDATE core.tokens_recuperacao SET revogado_em=clock_timestamp() WHERE usuario_id=:id AND token_hash=:h AND utilizado_em IS NULL AND revogado_em IS NULL'), {'id':ID,'h':Reset.gerar_hash_token(t)})
            if sessao:
                SessionService.revogar_sessao(sessao,'TESTE_RESET')
        print(f'Resultado: {sum(resultados)}/13')

if __name__ == '__main__':
    executar()
