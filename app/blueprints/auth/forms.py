from flask_wtf import FlaskForm

from wtforms import (
    StringField,
    PasswordField,
    SubmitField
)

from wtforms.validators import (
    DataRequired,
    Email,
    Length
)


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