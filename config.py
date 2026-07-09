import os
from datetime import timedelta


class Config:
    """Configuration de l'application, surchargeable par variables d'environnement."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "change-me-in-production")

    # Durée de vie de la session (au-delà, reconnexion requise).
    PERMANENT_SESSION_LIFETIME = timedelta(
        hours=int(os.environ.get("SESSION_HOURS", "8"))
    )

    # Bonus "first blood" (%) accordé au premier à valider un flag.
    FIRST_BLOOD_BONUS_PCT = int(os.environ.get("FIRST_BLOOD_BONUS_PCT", "20"))

    # Par défaut : SQLite (dev local sans dépendance). En Docker, on passe une
    # URL MySQL/MariaDB via DATABASE_URL (voir docker-compose.yml).
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///battlectf.db"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Durcissement du cookie de session.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    # Passe à True automatiquement en prod HTTPS (voir create_app).
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "") == "1"

    # Nom du flag historiquement utilisé comme "King" (sert au backfill de la
    # migration vers la colonne is_king ; la logique n'en dépend plus).
    KING_FLAG_NAME = "King"
