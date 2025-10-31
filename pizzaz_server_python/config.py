"""Configuration management for OAuth and server settings."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Google OAuth
    google_client_id: str
    google_client_secret: str

    # Session management
    secret_key: str

    # Server configuration
    base_url: str = "http://localhost:8000"
    allowed_emails: str = ""  # Comma-separated list

    # Session settings
    session_cookie_name: str = "pizzaz_session"
    session_max_age: int = 86400  # 24 hours

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    @property
    def allowed_emails_list(self) -> list[str]:
        """Parse allowed emails into a list."""
        if not self.allowed_emails:
            return []
        return [email.strip() for email in self.allowed_emails.split(",")]


settings = Settings()
