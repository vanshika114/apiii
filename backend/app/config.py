"""Runtime configuration loaded from environment variables."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings.

    Environment variables and an optional backend/.env file override the defaults.
    Process environment variables take precedence over the env file.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "API Sentinel"
    app_version: str = "0.3.0"
    environment: str = "development"
    database_url: str = "sqlite:///./api_sentinel.db"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # The bundled vulnerable lab binds to localhost only by default.
    lab_host: str = "127.0.0.1"
    lab_port: int = 8001

    # Conservative scanner limits. Never raise these for external targets
    # without a documented reason; the scanner is non-destructive by design.
    scan_request_timeout_seconds: float = 10.0
    scan_max_requests_per_endpoint: int = 25
    scan_max_total_requests: int = 300
    # Whole-scan wall-clock budget; exceeding it fails the scan (partial
    # findings are preserved).
    scan_timeout_seconds: float = 120.0

    @property
    def cors_origin_list(self) -> list[str]:
        """Return configured CORS origins, ignoring empty entries."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def lab_base_url(self) -> str:
        return f"http://{self.lab_host}:{self.lab_port}"


@lru_cache
def get_settings() -> Settings:
    """Return a cached settings instance."""
    return Settings()
