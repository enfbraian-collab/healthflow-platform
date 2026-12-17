from flask import render_template, g
from flask_login import current_user

from app.blueprints.cliente import cliente_bp
from app.blueprints.cliente.decorators import tenant_required


@cliente_bp.get("/dashboard")
@tenant_required
def dashboard():

    return render_template(
        "cliente/dashboard.html",
        usuario=current_user,
        empresa=g.empresa,
        perfil=g.perfil
    )