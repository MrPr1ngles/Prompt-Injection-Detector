from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://pid:pid_secret@localhost:5432/pid"
    port: int = 8003
    events_ttl_days: int = 30

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()