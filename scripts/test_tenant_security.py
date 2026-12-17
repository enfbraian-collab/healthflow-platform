from uuid import UUID, uuid4
from html.parser import HTMLParser
from urllib.parse import urlsplit
from sqlalchemy import text
from app import create_app
from app.extensions import db
from app.services.auth.session_service import SessionService
from app.services.tenant import TenantService

USUARIO = UUID('2a01a701-2636-4516-b328-d581ebd6f71a')
ROOT = UUID('ea9ad914-47f5-4349-bc38-864daa1a8bc6')
A = UUID('0a82d254-1de5-4f19-b8bb-983b179dd848')
B = UUID('99c4733a-368c-4768-bd60-31719e88ad5c')

class CSRFParser(HTMLParser):
    token = None
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'input' and attrs.get('name') == 'csrf_token':
            self.token = attrs.get('value')

def executar_testes():
    app = create_app()
    if app.config.get('APP_ENV') != 'development':
        raise RuntimeError('Execute somente em desenvolvimento.')
    tokens, resultados = [], []
    with app.app_context():
        admin = db.engines['admin']
        with admin.connect() as conn:
            rows = conn.execute(text('''SELECT e.id, e.status, eu.ativo, p.id AS perfil_id, p.ativo AS perfil_ativo
                FROM core.empresas e JOIN core.empresa_usuarios eu ON eu.tenant_id=e.id
                JOIN core.perfis p ON p.id=eu.perfil_id AND p.tenant_id=e.id
                WHERE eu.usuario_id=:u AND e.id IN (:a,:b)'''), dict(u=USUARIO,a=A,b=B)).mappings().all()
        if len(rows)!=2 or any(r['status']!='TESTE' or not r['ativo'] or not r['perfil_ativo'] for r in rows):
            raise RuntimeError('Pre-condicao: empresas A/B TESTE, vinculos e perfis ativos.')
        perfil_b = next(r['perfil_id'] for r in rows if r['id']==B)
        if {e['tenant_id'] for e in TenantService.listar_empresas(USUARIO)} != {A,B}:
            raise RuntimeError('Usuario de teste deve possuir exatamente A e B elegiveis.')

    def check(nome, fn):
        try:
            ok = bool(fn())
            detalhe = ''
        except Exception as exc:
            ok, detalhe = False, ' (' + type(exc).__name__ + ')'
        resultados.append(ok)
        print(f"[{'OK' if ok else 'FALHA'}] {nome}{detalhe}")

    def cliente(usuario, tenant=None):
        with app.app_context():
            token = SessionService.criar_sessao(usuario_id=usuario)
            tokens.append(token)
            if tenant is not None and SessionService.vincular_tenant(token,tenant) is None:
                raise RuntimeError('Falha ao preparar sessao')
        c = app.test_client()
        with c.session_transaction() as s:
            s['_user_id'] = str(usuario)
            s['_fresh'] = True
            s['session_token'] = token
        return c, token

    def selecionar(c, tenant):
        r = c.get('/auth/selecionar-empresa')
        parser = CSRFParser()
        parser.feed(r.get_data(as_text=True))
        if r.status_code != 200 or not parser.token:
            raise RuntimeError('Formulario ou CSRF indisponivel')
        return c.post('/auth/selecionar-empresa', data={'tenant_id':str(tenant),'csrf_token':parser.token})

    def login_redirect(r):
        return r.status_code == 302 and urlsplit(r.location).path == '/auth/login'

    def tenant_atual(token):
        with app.app_context():
            return SessionService.obter_tenant_ativo(token)

    def rls(tenant):
        with app.app_context(), db.engine.begin() as conn:
            if tenant is not None:
                conn.execute(text("SELECT set_config('app.tenant_id',:t,true), set_config('app.usuario_id',:u,true)"),dict(t=str(tenant),u=str(USUARIO)))
            for tabela, coluna in [('empresas','id'),('empresa_usuarios','tenant_id'),('perfis','tenant_id'),('perfil_permissoes','tenant_id'),('empresa_modulos','tenant_id'),('configuracoes_empresa','tenant_id')]:
                ids=set(conn.execute(text(f'SELECT DISTINCT {coluna} FROM core.{tabela}')).scalars())
                if ids != ({tenant} if tenant else set()):
                    return False
            return True

    def alterar(tipo, ativo):
        with admin.begin() as conn:
            if tipo=='perfil':
                r=conn.execute(text('UPDATE core.perfis SET ativo=:v WHERE id=:p AND tenant_id=:b'),dict(v=ativo,p=perfil_b,b=B))
            else:
                r=conn.execute(text('UPDATE core.empresa_usuarios SET ativo=:v WHERE usuario_id=:u AND tenant_id=:b'),dict(v=ativo,u=USUARIO,b=B))
            if r.rowcount!=1:
                raise RuntimeError('Alteracao fora do esperado')

    def bloqueio_temporario(tipo):
        c, token = cliente(USUARIO,B)
        try:
            alterar(tipo,False)
            r=c.get('/dashboard')
            outro,_=cliente(USUARIO,A)
            negado=selecionar(outro,B)
            return (r.status_code in (401,403) or login_redirect(r)) and negado.status_code==403
        finally:
            alterar(tipo,True)

    def limpeza_rls():
        with app.app_context(), db.engine.connect() as conn:
            with conn.begin():
                conn.execute(text("SELECT set_config('app.tenant_id',:t,true),set_config('app.usuario_id',:u,true)"),dict(t=str(A),u=str(USUARIO)))
                if conn.execute(text('SELECT id FROM core.empresas')).scalars().all()!=[A]:
                    return False
            with conn.begin():
                return conn.execute(text('SELECT core.fn_tenant_atual(), core.fn_usuario_atual()')).one()==(None,None) and conn.execute(text('SELECT count(*) FROM core.empresas')).scalar_one()==0

    def autorizado():
        c,t=cliente(USUARIO)
        r=selecionar(c,A)
        return r.status_code==303 and tenant_atual(t)==A and c.get('/dashboard').status_code==200

    def nao_autorizado():
        c,t=cliente(USUARIO,A)
        try:
            alterar('vinculo',False)
            return selecionar(c,B).status_code==403 and tenant_atual(t)==A
        finally:
            alterar('vinculo',True)

    def inexistente():
        c,t=cliente(USUARIO,A)
        return selecionar(c,uuid4()).status_code==403 and tenant_atual(t)==A

    def revogado():
        c,t=cliente(USUARIO,A)
        with app.app_context():
            SessionService.revogar_sessao(t,'TESTE_SEGURANCA')
        return login_redirect(c.get('/dashboard'))

    print('HEALTHFLOW - HOMOLOGACAO MULTI-TENANT')
    try:
        check('T01 - Anonimo',lambda: login_redirect(app.test_client().get('/dashboard')))
        check('T02 - Root no cliente',lambda: cliente(ROOT)[0].get('/dashboard').status_code==403)
        check('T03 - Usuario no Root',lambda: cliente(USUARIO)[0].get('/admin/dashboard').status_code==403)
        check('T04 - Sem tenant',lambda: cliente(USUARIO)[0].get('/dashboard').status_code==403)
        check('T05 - Tenant autorizado',autorizado)
        check('T06 - Tenant existente sem vinculo ativo',nao_autorizado)
        check('T07 - Tenant inexistente',inexistente)
        check('T08 - RLS A',lambda: rls(A))
        check('T09 - RLS B',lambda: rls(B))
        check('T10 - RLS sem contexto',lambda: rls(None))
        check('T11 - POST sem CSRF',lambda: cliente(USUARIO)[0].post('/auth/selecionar-empresa',data={'tenant_id':str(A)}).status_code==400)
        check('T12 - Perfil desativado',lambda: bloqueio_temporario('perfil'))
        check('T13 - Vinculo desativado',lambda: bloqueio_temporario('vinculo'))
        check('T14 - Sessao revogada',revogado)
        check('T15 - Limpeza RLS na mesma conexao',limpeza_rls)
    finally:
        with app.app_context():
            for token in tokens:
                try:
                    SessionService.revogar_sessao(token,'TESTE_SEGURANCA')
                except Exception:
                    resultados.append(False)
                    print('[FALHA] Limpeza de sessao')
    print(f'Resultado: {sum(resultados)}/{len(resultados)}')
    raise SystemExit(0 if all(resultados) else 1)

if __name__=='__main__':
    executar_testes()
