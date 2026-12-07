"""Environment-based application configuration using Pydantic Settings."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL, make_url


class Settings(BaseSettings):
    """Application settings loaded from environment variables or a local .env file.

    No passwords or secrets are hardcoded in source code; credentials must be
    supplied at runtime via environment variables or an untracked .env file.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = Field(default="Zero Trust Network Access Platform")
    app_version: str = Field(default="0.1.0")
    environment: Literal["development", "test", "production"] = Field(default="development")
    debug: bool = Field(default=False)

    api_v1_prefix: str = Field(default="/api/v1")

    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
        ]
    )

    # Structured PostgreSQL settings (non-secret defaults; password never hardcoded)
    postgres_host: str = Field(default="127.0.0.1")
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    postgres_db: str = Field(default="zero_trust_db")
    postgres_user: str = Field(default="postgres")
    postgres_password: SecretStr | None = Field(default=None)

    # Optional full SQLAlchemy URL override (stored as SecretStr to prevent repr leaks)
    database_url: SecretStr | None = Field(default=None)

    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_max_overflow: int = Field(default=10, ge=0, le=100)
    db_connect_timeout: int = Field(default=5, ge=1, le=60)
    db_echo: bool = Field(default=False)

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(default="INFO")
    log_json: bool = Field(default=True)

    # Authentication & JWT configuration (signing key MUST come from environment)
    jwt_secret_key: SecretStr | None = Field(default=None)
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = Field(default="HS256")
    jwt_issuer: str = Field(default="ztna-identity-service")
    jwt_audience: str = Field(default="ztna-api")
    access_token_expire_minutes: int = Field(default=10, ge=1, le=60)
    auth_cookie_name: str = Field(default="ztna_access_token")
    csrf_cookie_name: str = Field(default="ztna_csrf_token")
    cookie_samesite: Literal["lax", "strict", "none"] = Field(default="lax")
    cookie_secure: bool | None = Field(default=None)

    # Authentication abuse protection
    auth_rate_limit_max_attempts: int = Field(default=5, ge=1, le=100)
    auth_rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    account_lockout_threshold: int = Field(default=5, ge=1, le=20)
    account_lockout_minutes: int = Field(default=15, ge=1, le=1440)

    # TOTP Multi-Factor Authentication (Fernet key MUST come from environment)
    mfa_encryption_key: SecretStr | None = Field(default=None)
    totp_issuer_name: str = Field(default="ZeroTrustPlatform")
    totp_valid_window: int = Field(default=1, ge=0, le=2)
    mfa_verification_ttl_minutes: int = Field(default=15, ge=1, le=240)
    admin_reauth_max_age_seconds: int = Field(default=300, ge=30, le=3600)
    mfa_lockout_threshold: int = Field(default=5, ge=1, le=20)
    mfa_lockout_minutes: int = Field(default=10, ge=1, le=1440)

    # Simulated Device Posture thresholds
    # 15 minutes balances continuous re-assessment visibility with active lab sessions.
    device_posture_max_age_minutes: int = Field(default=15, ge=1, le=1440)

    # Policy Enforcement Point (PEP) internal capability assertion & lab context
    pep_internal_secret: SecretStr | None = Field(default=None)
    pep_assertion_ttl_seconds: int = Field(default=30, ge=5, le=120)
    allow_simulated_network_header: bool = Field(default=True)

    # Configurable UTC access windows per resource sensitivity tier [start_hour, end_hour)
    access_window_lab_notes_utc: tuple[int, int] = Field(default=(0, 24))
    access_window_datasets_utc: tuple[int, int] = Field(default=(6, 22))
    access_window_research_documents_utc: tuple[int, int] = Field(default=(6, 22))
    access_window_policy_admin_utc: tuple[int, int] = Field(default=(8, 20))
    access_window_admin_reports_utc: tuple[int, int] = Field(default=(8, 20))
    access_window_user_management_utc: tuple[int, int] = Field(default=(8, 20))

    # Non-web-exposed private storage directory for protected uploaded documents
    private_storage_dir: str | None = Field(default=None)
    max_document_upload_bytes: int = Field(default=5 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)

    # Optional single-origin built SPA static serving for containerized / cloud deploys
    serve_frontend_dist: bool = Field(default=False)
    frontend_dist_dir: str | None = Field(default=None)

    # Deterministic Risk Scoring Engine weights & thresholds
    # Note: Project-specific laboratory assumptions, not universal security standards.
    risk_weight_unknown_device: int = Field(default=30, ge=0, le=100)
    risk_weight_non_compliant_device: int = Field(default=30, ge=0, le=100)
    risk_weight_suspicious_session: int = Field(default=20, ge=0, le=100)
    risk_weight_unusual_access_time: int = Field(default=10, ge=0, le=100)
    risk_weight_untrusted_network: int = Field(default=20, ge=0, le=100)
    risk_weight_unknown_network: int = Field(default=15, ge=0, le=100)
    risk_weight_vpn_network: int = Field(default=5, ge=0, le=100)
    risk_weight_sensitive_resource: int = Field(default=10, ge=0, le=100)
    risk_weight_contextual_anomaly: int = Field(default=15, ge=0, le=100)
    risk_threshold_low_max: int = Field(default=30, ge=0, le=100)
    risk_threshold_medium_max: int = Field(default=60, ge=0, le=100)

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> object:
        """Accept either a JSON list or a comma-separated string of origins."""
        if isinstance(value, str) and not value.strip().startswith("["):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @field_validator("api_v1_prefix")
    @classmethod
    def normalize_api_prefix(cls, value: str) -> str:
        """Ensure the API prefix begins with '/' and has no trailing slash."""
        return "/" + value.strip("/")

    def get_sqlalchemy_url(self) -> URL:
        """Build the SQLAlchemy PostgreSQL URL without exposing secrets in logs."""
        if self.database_url is not None:
            raw_url = self.database_url.get_secret_value().strip()
            if raw_url:
                if raw_url.startswith("postgres://"):
                    raw_url = "postgresql+psycopg://" + raw_url[len("postgres://") :]
                elif raw_url.startswith("postgresql://"):
                    raw_url = "postgresql+psycopg://" + raw_url[len("postgresql://") :]
                return make_url(raw_url)

        password_value: str | None = None
        if self.postgres_password is not None:
            secret = self.postgres_password.get_secret_value()
            if secret:
                password_value = secret

        return URL.create(
            drivername="postgresql+psycopg",
            username=self.postgres_user or None,
            password=password_value,
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )

    def get_masked_database_url(self) -> str:
        """Return a credential-redacted database URL safe for logs and diagnostics."""
        return self.get_sqlalchemy_url().render_as_string(hide_password=True)

    def get_jwt_signing_key(self) -> str:
        """Return the JWT signing secret or fail closed if missing/too short."""
        if self.jwt_secret_key is None:
            raise RuntimeError("JWT_SECRET_KEY environment variable is not configured.")
        secret = self.jwt_secret_key.get_secret_value()
        if len(secret) < 32:
            raise RuntimeError("JWT_SECRET_KEY must be at least 32 characters long.")
        return secret

    def get_mfa_encryption_key(self) -> bytes:
        """Return the Fernet key bytes for MFA secret encryption or fail closed."""
        if self.mfa_encryption_key is None:
            raise RuntimeError("MFA_ENCRYPTION_KEY environment variable is not configured.")
        raw_key = self.mfa_encryption_key.get_secret_value().strip()
        if not raw_key:
            raise RuntimeError("MFA_ENCRYPTION_KEY environment variable is empty.")
        return raw_key.encode("utf-8")

    def get_pep_internal_secret(self) -> str:
        """Return the internal PEP-to-Resource signing key or fail closed."""
        if self.pep_internal_secret is None:
            raise RuntimeError("PEP_INTERNAL_SECRET environment variable is not configured.")
        secret = self.pep_internal_secret.get_secret_value()
        if len(secret) < 32:
            raise RuntimeError("PEP_INTERNAL_SECRET must be at least 32 characters long.")
        return secret

    def get_private_storage_dir(self) -> Path:
        """Return the resolved non-public storage directory for uploaded documents."""
        if self.private_storage_dir and self.private_storage_dir.strip():
            return Path(self.private_storage_dir.strip()).expanduser().resolve()
        return (Path(__file__).resolve().parents[1] / ".private_storage").resolve()

    def get_frontend_dist_dir(self) -> Path:
        """Return the resolved path to the built React frontend distribution directory."""
        if self.frontend_dist_dir and self.frontend_dist_dir.strip():
            return Path(self.frontend_dist_dir.strip()).expanduser().resolve()
        return (Path(__file__).resolve().parents[2] / "frontend" / "dist").resolve()

    def is_cookie_secure(self) -> bool:
        """Use Secure cookies in production (or when explicitly configured)."""
        if self.cookie_secure is not None:
            return self.cookie_secure
        return self.environment == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached application settings instance."""
    return Settings()
