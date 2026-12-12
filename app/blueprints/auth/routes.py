from flask import (
    render_template,
    flash,
    jsonify,
    redirect,
    url_for,
    request,
    session
)

from flask_login import (
    login_user,
    logout_user,
    login_required,
    current_user
)

from app.blueprints.auth import auth_bp
from app.blueprints.auth.forms import LoginForm
from app.extensions import limiter

from app.services.auth.auth_service import AuthService
from app.services.auth.session_service import SessionService


# ==================================================
# LOGIN
# ==================================================

@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("auth.area_autenticada"))

    form = LoginForm()

    if form.validate_on_submit():

        usuario = AuthService.autenticar(
            form.email.data,
            form.senha.data
        )

        if usuario is None:

            flash(
                "Credenciais inválidas ou acesso indisponível.",
                "danger"
            )

            return render_template(
                "auth/login.html",
                form=form
            )

        # Limpar a sessão anterior
        token_anterior = session.get("session_token")

        if token_anterior:
            SessionService.revogar_sessao(
                token_anterior,
                "NOVO_LOGIN"
            )

        session.clear()

        # Criar sessão no PostgreSQL
        token = SessionService.criar_sessao(
            usuario_id=usuario.id,
            tenant_id=None,
            endereco_ip=request.remote_addr,
            user_agent=str(request.user_agent)[:500]
        )

        session["session_token"] = token
        session.permanent = True

        if not login_user(usuario, remember=False):

            SessionService.revogar_sessao(
                token,
                "LOGIN_REJEITADO"
            )

            session.clear()

            flash(
                "Não foi possível realizar o acesso.",
                "danger"
            )

            return redirect(url_for("auth.login"))

        return redirect(
            url_for("auth.area_autenticada")
        )

    return render_template(
        "auth/login.html",
        form=form
    )


# ==================================================
# ÁREA AUTENTICADA
# ==================================================

@auth_bp.get("/area-autenticada")
@login_required
def area_autenticada():

    return render_template(
        "auth/area_autenticada.html"
    )


# ==================================================
# LOGOUT
# ==================================================

@auth_bp.post("/logout")
@login_required
def logout():

    token = session.get("session_token")

    if token:
        SessionService.revogar_sessao(
            token,
            "LOGOUT"
        )

    logout_user()
    session.clear()

    return redirect(url_for("auth.login"))


# ==================================================
# RECUPERAÇÃO DE SENHA
# ==================================================

@auth_bp.get("/recuperar-senha")
def recuperar_senha():

    return jsonify({
        "module": "auth",
        "page": "recuperar_senha",
        "status": "online"
    })