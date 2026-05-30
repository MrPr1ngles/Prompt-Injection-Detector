from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    ml_service_url: str = "http://localhost:8001"
    audit_service_url: str = "http://localhost:8002"
    stream_service_url: str = "http://localhost:8003"

    jwt_secret: str = "dev-secret-change-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60

    rate_limit_per_minute: int = 100
    http_timeout: float = 5.0
    ml_timeout: float = 10.0

    port: int = 8000

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()