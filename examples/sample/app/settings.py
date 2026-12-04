"""Settings for the sample, as a class: each field is read from the environment under the class's prefix."""

from anthropic import Anthropic
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from twilio.rest import Client


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RAG_")

    twilio_sid: str
    twilio_token: SecretStr
    page_size: int = 50


settings = Settings()
sms = Client(settings.twilio_sid, settings.twilio_token.get_secret_value())
claude = Anthropic()  # given no key, it reads ANTHROPIC_API_KEY itself
