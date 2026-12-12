import os

from html import escape
from urllib.parse import urlsplit

from flask import (
    render_template,
    flash,
    redirect,
    url_for,
    request,
    session,
    current_app,
    make_response
)

from flask_login import (
    login_user,
    logout_user,
    login_required,
    current_user
)

from app.blueprints.auth import auth_bp

from app.blueprints.auth.forms import (
    LoginForm,
    PasswordResetRequestForm,
    PasswordResetForm
)

from app.extensions import limiter

from app.services.auth.auth_service import AuthService
from app.services.auth.session_service import SessionService
from app.services.auth.password_reset_service import PasswordResetService
from app.services.email import EmailService


# ==================================================
# LOGIN
# ==================================================

@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():

    if current_user.is_authenticated:
        return redirect(
            url_for("auth.area_autenticada")
        )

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

        token_anterior = session.get("session_token")

        if token_anterior:

            SessionService.revogar_sessao(
                token_anterior,
                "NOVO_LOGIN"
            )

        session.clear()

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
# AREA AUTENTICADA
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
# SOLICITAR RECUPERACAO DE SENHA
# ==================================================

@auth_bp.route(
    "/recuperar-senha",
    methods=["GET", "POST"]
)
@limiter.limit("3 per hour", methods=["POST"])
def recuperar_senha():

    form = PasswordResetRequestForm()

    if form.validate_on_submit():

        try:

            base_url = os.getenv(
                "APP_BASE_URL", ""
            ).strip().rstrip("/")

            url_configurada = urlsplit(base_url)

            if (
                url_configurada.scheme not in ("http", "https")
                or not url_configurada.hostname
                or url_configurada.username
                or url_configurada.password
                or url_configurada.query
                or url_configurada.fragment
                or url_configurada.path
            ):
                raise RuntimeError(
                    "APP_BASE_URL invalida."
                )

            if (
                current_app.config.get("APP_ENV") == "production"
                and url_configurada.scheme != "https"
            ):
                raise RuntimeError(
                    "HTTPS obrigatorio em producao."
                )

            recuperacao = (
                PasswordResetService.solicitar_recuperacao(
                    email=form.email.data,
                    endereco_ip=request.remote_addr
                )
            )

            if recuperacao is not None:

                caminho = url_for(
                    "auth.redefinir_senha",
                    token=recuperacao["token"],
                    _external=False
                )

                link_recuperacao = (
                    f"{base_url}{caminho}"
                )

                nome = recuperacao["nome"]
                nome_html = escape(nome)
                link_html = escape(
                    link_recuperacao,
                    quote=True
                )

                validade = int(
                    current_app.config.get(
                        "PASSWORD_RESET_MINUTES", 30
                    )
                )

                assunto = (
                    "HealthFlow | Recuperação de senha"
                )

                corpo_texto = (
                    f"Olá, {nome}!\n\n"
                    "Recebemos uma solicitação de "
                    "recuperação de senha da sua conta "
                    "na plataforma HealthFlow.\n\n"
                    "Para definir uma nova senha, "
                    "acesse o link abaixo:\n\n"
                    f"{link_recuperacao}\n\n"
                    f"Este link é válido por {validade} "
                    "minutos e poderá ser utilizado "
                    "somente uma vez.\n\n"
                    "Caso não tenha solicitado a recuperação, "
                    "ignore esta mensagem.\n\n"
                    "Atenciosamente,\n"
                    "Equipe HealthFlow"
                )

                corpo_html = f"""
                <!DOCTYPE html>
                <html lang="pt-BR">
                <body style="
                    margin:0;
                    padding:24px;
                    background:#f3f7f8;
                    font-family:Arial,sans-serif;
                    color:#172b3a;
                ">

                    <table role="presentation"
                           width="100%"
                           cellspacing="0"
                           cellpadding="0">

                        <tr>
                            <td align="center">

                                <table role="presentation"
                                       width="100%"
                                       cellspacing="0"
                                       cellpadding="0"
                                       style="
                                           max-width:560px;
                                           background:#ffffff;
                                           border:1px solid #dce3e9;
                                           border-radius:16px;
                                       ">

                                    <tr>
                                        <td style="
                                            background:#102b3c;
                                            padding:28px;
                                            text-align:center;
                                            color:#ffffff;
                                            border-radius:16px 16px 0 0;
                                        ">

                                            <h1 style="
                                                margin:0;
                                                font-size:26px;
                                            ">
                                                HealthFlow
                                            </h1>

                                            <p style="
                                                margin:8px 0 0;
                                                color:#51d6be;
                                                font-size:14px;
                                            ">
                                                Sua gestão. Conectada.
                                            </p>

                                        </td>
                                    </tr>

                                    <tr>
                                        <td style="padding:32px;">

                                            <h2 style="
                                                color:#102b3c;
                                                font-size:22px;
                                            ">
                                                Recuperação de senha
                                            </h2>

                                            <p>
                                                Olá, {nome_html}!
                                            </p>

                                            <p style="line-height:1.7;">
                                                Recebemos uma solicitação
                                                de recuperação de senha
                                                da sua conta na plataforma
                                                HealthFlow.
                                            </p>

                                            <p style="line-height:1.7;">
                                                Clique no botão abaixo
                                                para definir uma nova senha.
                                            </p>

                                            <div style="
                                                text-align:center;
                                                margin:32px 0;
                                            ">

                                                <a href="{link_html}"
                                                   style="
                                                       display:inline-block;
                                                       padding:16px 28px;
                                                       background:#16877c;
                                                       color:#ffffff;
                                                       text-decoration:none;
                                                       border-radius:8px;
                                                       font-weight:bold;
                                                   ">
                                                    Redefinir minha senha
                                                </a>

                                            </div>

                                            <div style="
                                                background:#e7f5f2;
                                                padding:16px;
                                                border-radius:8px;
                                                font-size:13px;
                                                line-height:1.7;
                                            ">

                                                <strong>
                                                    Informações de segurança
                                                </strong>

                                                <p style="margin-bottom:0;">
                                                    Este link é válido por
                                                    {validade} minutos e
                                                    poderá ser utilizado
                                                    somente uma vez.
                                                </p>

                                            </div>

                                            <p style="
                                                font-size:13px;
                                                color:#64748b;
                                                line-height:1.7;
                                            ">
                                                Caso não tenha solicitado
                                                a recuperação de senha,
                                                ignore esta mensagem.
                                            </p>

                                            <p>
                                                Atenciosamente,<br>
                                                <strong>
                                                    Equipe HealthFlow
                                                </strong>
                                            </p>

                                        </td>
                                    </tr>

                                    <tr>
                                        <td style="
                                            border-top:1px solid #dce3e9;
                                            padding:22px;
                                            text-align:center;
                                            font-size:12px;
                                            color:#64748b;
                                        ">

                                            Este é um e-mail automático.

                                            <br><br>

                                            © 2026 HealthFlow.
                                            Todos os direitos reservados.

                                        </td>
                                    </tr>

                                </table>

                            </td>
                        </tr>

                    </table>

                </body>
                </html>
                """

                resultado = EmailService.enviar_email(
                    destinatario=recuperacao["email"],
                    assunto=assunto,
                    corpo_texto=corpo_texto,
                    corpo_html=corpo_html
                )

                if not resultado.get("sucesso"):

                    current_app.logger.warning(
                        "Falha no envio de recuperacao via SES."
                    )

        except Exception as erro:

            # Nao registrar senhas, tokens ou links nos logs.

            current_app.logger.error(
                "Falha no fluxo de recuperacao: %s",
                type(erro).__name__
            )

        # Resposta generica para impedir enumeracao de usuarios.

        flash(
            "Se o e-mail informado estiver cadastrado "
            "e habilitado para recuperação, você receberá "
            "as instruções em instantes.",
            "success"
        )

        return redirect(
            url_for("auth.recuperar_senha")
        )

    return render_template(
        "auth/recuperar_senha.html",
        form=form
    )


# ==================================================
# REDEFINIR SENHA
# ==================================================

@auth_bp.route(
    "/redefinir-senha/<token>",
    methods=["GET", "POST"]
)
@limiter.limit("10 per minute")
def redefinir_senha(token):

    form = PasswordResetForm()

    token_valido = (
        PasswordResetService.validar_token(token)
        is not None
    )

    if token_valido and form.validate_on_submit():

        sucesso = PasswordResetService.redefinir_senha(
            token,
            form.nova_senha.data
        )

        if sucesso:

            token_sessao = session.get("session_token")

            if token_sessao:

                SessionService.revogar_sessao(
                    token_sessao,
                    "LOGOUT"
                )

            logout_user()
            session.clear()

            flash(
                "Senha redefinida com sucesso. "
                "Entre com sua nova senha.",
                "success"
            )

            response = redirect(
                url_for("auth.login")
            )

            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "no-referrer"

            return response

        token_valido = False

    response = make_response(
        render_template(
            "auth/redefinir_senha.html",
            form=form,
            token=token,
            token_valido=token_valido
        )
    )

    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"

    return response