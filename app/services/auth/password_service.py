from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError
)


password_hasher = PasswordHasher()


class PasswordService:

    @staticmethod
    def gerar_hash(senha: str) -> str:

        return password_hasher.hash(senha)

    @staticmethod
    def verificar_senha(
        senha: str,
        senha_hash: str
    ) -> bool:

        try:

            return password_hasher.verify(
                senha_hash,
                senha
            )

        except (
            VerifyMismatchError,
            VerificationError,
            InvalidHashError
        ):

            return False

    @staticmethod
    def precisa_atualizar_hash(
        senha_hash: str
    ) -> bool:

        return password_hasher.check_needs_rehash(
            senha_hash
        )