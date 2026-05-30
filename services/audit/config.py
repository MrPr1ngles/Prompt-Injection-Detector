from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://pid:pid_secret@localhost:5432/pid"
    port: int = 8002
    records_ttl_days: int = 90

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()