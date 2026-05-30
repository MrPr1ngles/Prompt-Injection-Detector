from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    model: str = "llama3.2"
    ollama_url: str = "http://ollama:11434"
    max_tokens: int = 512
    port: int = 8001

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()