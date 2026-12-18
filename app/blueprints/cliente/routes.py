from flask import render_template, g, abort
from flask_login import current_user
from app.blueprints.cliente import cliente_bp
from app.blueprints.cliente.decorators import tenant_required

MODULOS = {'crm': 'Clientes', 'catalogo': 'Produtos e serviços', 'comercial': 'Orçamentos', 'financeiro': 'Financeiro', 'agenda': 'Agenda', 'operacional': 'Operacional', 'configuracoes': 'Configurações'}

@cliente_bp.get('/dashboard')
@tenant_required
def dashboard():
    return render_template('cliente/dashboard.html', usuario=current_user, empresa=g.empresa, perfil=g.perfil, modulos=MODULOS, ativo='dashboard')

@cliente_bp.get('/demo/<modulo>')
@tenant_required
def demonstracao(modulo):
    if modulo not in MODULOS or g.empresa.get("status") != "TESTE":
        abort(404)
    return render_template('cliente/dashboard.html', usuario=current_user, empresa=g.empresa, perfil=g.perfil, modulos=MODULOS, ativo=modulo)
