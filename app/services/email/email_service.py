import os

import boto3

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from flask import current_app


class EmailService:

    @staticmethod
    def obter_cliente():

        return boto3.client(
            "sesv2",
            region_name=os.getenv(
                "AWS_DEFAULT_REGION",
                "us-east-2"
            ),
            config=Config(
                connect_timeout=5,
                read_timeout=10,
                retries={
                    "max_attempts": 2,
                    "mode": "standard"
                }
            )
        )

    @classmethod
    def enviar_email(
        cls,
        destinatario,
        assunto,
        corpo_texto,
        corpo_html=None
    ):

        remetente = os.getenv("SES_FROM_EMAIL")
        nome_remetente = os.getenv(
            "SES_FROM_NAME",
            "HealthFlow"
        )

        if not remetente:
            raise RuntimeError(
                "SES_FROM_EMAIL não configurado."
            )

        if not destinatario or not assunto or not corpo_texto:
            raise ValueError(
                "Destinatário, assunto e conteúdo são obrigatórios."
            )

        corpo = {
            "Text": {
                "Data": corpo_texto,
                "Charset": "UTF-8"
            }
        }

        if corpo_html:
            corpo["Html"] = {
                "Data": corpo_html,
                "Charset": "UTF-8"
            }

        try:

            cliente = cls.obter_cliente()

            resposta = cliente.send_email(
                FromEmailAddress=(
                    f"{nome_remetente} <{remetente}>"
                ),
                Destination={
                    "ToAddresses": [destinatario]
                },
                Content={
                    "Simple": {
                        "Subject": {
                            "Data": assunto,
                            "Charset": "UTF-8"
                        },
                        "Body": corpo
                    }
                }
            )

            return {
                "sucesso": True,
                "message_id": resposta.get("MessageId")
            }

        except (BotoCoreError, ClientError) as erro:

            codigo = (
                erro.response.get("Error", {}).get("Code")
                if isinstance(erro, ClientError)
                else type(erro).__name__
            )

            current_app.logger.error(
                "Falha no envio via Amazon SES: %s",
                codigo
            )

            return {
                "sucesso": False,
                "erro": codigo
            }