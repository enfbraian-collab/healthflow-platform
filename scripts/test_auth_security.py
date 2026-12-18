from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from getpass import getpass
from uuid import UUID, uuid4
import sys

from sqlalchemy import text
from app import create_app
from app.extensions import db
from app.services.auth.auth_service import AuthService
from app.services.auth.password_service import PasswordService

USER_ID = UUID('13ff6a15-b8f1-4e41-a4b2-29c56fdc847d')
EMAIL = 'teste.seguranca@healthflow.example'


def executar():
    app = create_app()
    if app.config.get('APP_ENV') != 'development':
        raise RuntimeError('Execute somente em desenvolvimento.')
    senha = getpass('Senha do usuario exclusivo de teste: ')
    errada = uuid4().hex
    while errada == senha:
        errada = uuid4().hex
    resultados = []

    def estado():
        with db.engines['auth'].connect() as conn:
            return dict(conn.execute(text('''SELECT id, email, is_root, status,
                senha_hash, tentativas_falhas, bloqueado_ate, ultimo_login_em,
                clock_timestamp() AS agora FROM core.usuarios
                WHERE id=:id AND email=:email AND is_root=FALSE'''),
                {'id': USER_ID, 'email': EMAIL}).mappings().one())

    def atualizar(sql, **params):
        with db.engines['auth'].begin() as conn:
            r = conn.execute(text('UPDATE core.usuarios SET ' + sql +
                ' WHERE id=:id AND email=:email AND is_root=FALSE'),
                dict(params, id=USER_ID, email=EMAIL))
            if r.rowcount != 1:
                raise RuntimeError('Registro de teste indisponivel.')

    def login(password, email=EMAIL):
        with app.app_context():
            return AuthService.autenticar(email, password) is not None

    def teste(nome, ok):
        resultados.append(bool(ok))
        print(f"[{'OK' if ok else 'FALHA'}] {nome}")

    with app.app_context():
        original = estado()
        if '--inativo' in sys.argv:
            if original['status'] != 'INATIVO':
                raise RuntimeError('O usuario de teste deve estar INATIVO.')
            teste('T13 - Usuario inativo', not login(senha))
            return 0 if all(resultados) else 1
        if original['status'] != 'ATIVO' or not PasswordService.verificar_senha(senha, original['senha_hash']):
            raise RuntimeError('Usuario de teste inativo ou senha incorreta.')
        try:
            atualizar('tentativas_falhas=0, bloqueado_ate=NULL')
            teste('T01 - Login valido', login(senha))
            teste('T02 - Email inexistente', not login(senha, f'{uuid4().hex}@healthflow.example'))
            teste('T03 - Senha incorreta', not login(errada))
            teste('T04 - Primeira falha', estado()['tentativas_falhas'] == 1)
            for _ in range(3):
                login(errada)
            e = estado()
            teste('T05 - Quarta falha', e['tentativas_falhas'] == 4 and e['bloqueado_ate'] is None)
            antes = e['agora']
            negado = not login(errada)
            e = estado()
            prazo = e['bloqueado_ate']
            teste('T06 - Quinta falha', negado and e['tentativas_falhas'] == 5 and prazo is not None)
            teste('T07 - Duracao de 15 minutos', prazo is not None and antes + timedelta(minutes=15) <= prazo <= e['agora'] + timedelta(minutes=15))
            teste('T08 - Senha correta durante bloqueio', not login(senha))
            teste('T09 - Senha incorreta durante bloqueio', not login(errada))
            e = estado()
            teste('T10 - Preservar bloqueio', e['bloqueado_ate'] == prazo and e['tentativas_falhas'] == 5)
            atualizar("bloqueado_ate=clock_timestamp()-interval '1 second'")
            antes = estado()['agora']
            teste('T11 - Login apos expiracao', login(senha))
            e = estado()
            teste('T12 - Zerar contador', e['tentativas_falhas'] == 0 and e['bloqueado_ate'] is None)
            teste('T15 - Horario do ultimo login', e['ultimo_login_em'] is not None and antes <= e['ultimo_login_em'] <= e['agora'])
            with ThreadPoolExecutor(max_workers=2) as pool:
                respostas = list(pool.map(login, [errada]*5))
            e = estado()
            teste('T14 - Tentativas concorrentes', not any(respostas) and e['tentativas_falhas'] == 5 and e['bloqueado_ate'] is not None)
        finally:
            atualizar('tentativas_falhas=:falhas, bloqueado_ate=:prazo, ultimo_login_em=:ultimo, senha_hash=:hash', falhas=original['tentativas_falhas'], prazo=original['bloqueado_ate'], ultimo=original['ultimo_login_em'], hash=original['senha_hash'])
        print(f'Resultado: {sum(resultados)}/{len(resultados)} (T13 separado)')
        return 0 if all(resultados) else 1


if __name__ == '__main__':
    sys.exit(executar())
