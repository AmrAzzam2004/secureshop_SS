"""Settings for SecureShop. Secrets come from environment variables, never from the code."""
import os
import secrets
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "secureshop.db"))
    SQLALCHEMY_ENGINE_OPTIONS = {"connect_args": {"timeout": 15}}


    SESSION_COOKIE_HTTPONLY = True        # JavaScript cannot read the cookie (limits XSS damage)
    SESSION_COOKIE_SAMESITE = "Lax"       # cookie is not sent on cross-site POSTs (helps vs CSRF)
    SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"  # set to 1 when using HTTPS
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)                  # idle sessions expire

    # SECURITY: CSRF tokens on every POST form (Flask-WTF), valid for 1 hour.
    WTF_CSRF_TIME_LIMIT = 3600

    # to only accept requests for these site names, so a fake Host header can't put
    TRUSTED_HOSTS = os.environ.get("TRUSTED_HOSTS", "127.0.0.1,localhost").split(",")


    MAX_CONTENT_LENGTH = 1 * 1024 * 1024

    # Login lockout rules.
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 15
