from flask_wtf import FlaskForm

from wtforms import (
    StringField,
    PasswordField,
    SubmitField,
    HiddenField
)

from wtforms.validators import (
    DataRequired,
    Email,
    Length,
    EqualTo
)


# ==================================================
# LOGIN
# ==================================================

class LoginForm(FlaskForm):

    email = StringField(
        "E-mail",
        validators=[
            DataRequired(
                message="Informe seu e-mail."
            ),
            Email(
                message="Informe um e-mail válido."
            ),
            Length(max=254)
        ]
    )

    senha = PasswordField(
        "Senha",
        validators=[
            DataRequired(
                message="Informe sua senha."
            ),
            Length(max=1024)
        ]
    )

    submit = SubmitField(
        "Entrar na plataforma"
    )


# ==================================================
# SOLICITACAO DE RECUPERACAO
# ==================================================

class PasswordResetRequestForm(FlaskForm):

    email = StringField(
        "E-mail",
        validators=[
            DataRequired(
                message="Informe seu e-mail."
            ),
            Email(
                message="Informe um e-mail válido."
            ),
            Length(max=254)
        ]
    )

    submit = SubmitField(
        "Enviar link de recuperação"
    )


# ==================================================
# REDEFINICAO DE SENHA
# ==================================================

class PasswordResetForm(FlaskForm):

    nova_senha = PasswordField(
        "Nova senha",
        validators=[
            DataRequired(
                message="Informe a nova senha."
            ),
            Length(
                min=12,
                max=1024,
                message=(
                    "A senha deve possuir entre "
                    "12 e 1024 caracteres."
                )
            )
        ]
    )

    confirmar_senha = PasswordField(
        "Confirmar nova senha",
        validators=[
            DataRequired(
                message="Confirme sua nova senha."
            ),
            EqualTo(
                "nova_senha",
                message="As senhas não coincidem."
            )
        ]
    )

    submit = SubmitField(
        "Redefinir senha"
    )

# ==================================================
# SELECAO DE EMPRESA
# ==================================================

class SelecionarEmpresaForm(FlaskForm):
    tenant_id = HiddenField(
        validators=[DataRequired(), Length(min=36, max=36)]
    )
    submit = SubmitField("Acessar empresa")
