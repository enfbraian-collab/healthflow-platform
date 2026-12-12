from flask_login import UserMixin
from sqlalchemy.dialects.postgresql import UUID

from app.extensions import db


class Usuario(UserMixin, db.Model):

    __bind_key__ = "auth"
    __tablename__ = "usuarios"
    __table_args__ = {"schema": "core"}

    id = db.Column(
        UUID(as_uuid=True),
        primary_key=True
    )

    nome = db.Column(db.String, nullable=False)
    email = db.Column(db.String, nullable=False)
    senha_hash = db.Column(db.String, nullable=False)

    telefone = db.Column(db.String)

    is_root = db.Column(db.Boolean, nullable=False)
    status = db.Column(db.String, nullable=False)

    email_verificado = db.Column(db.Boolean)
    alterar_senha = db.Column(db.Boolean)

    tentativas_falhas = db.Column(db.Integer)

    bloqueado_ate = db.Column(
        db.DateTime(timezone=True)
    )

    ultimo_login_em = db.Column(
        db.DateTime(timezone=True)
    )

    senha_alterada_em = db.Column(
        db.DateTime(timezone=True)
    )

    criado_em = db.Column(
        db.DateTime(timezone=True)
    )

    atualizado_em = db.Column(
        db.DateTime(timezone=True)
    )

    @property
    def is_active(self):
        return self.status == "ATIVO"

    def get_id(self):
        return str(self.id)

    def __repr__(self):
        return f"<Usuario {self.id}>"