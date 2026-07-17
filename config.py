import os
import secrets
import sys
from datetime import timedelta

# Valeur placeholder historique : ne DOIT jamais servir de clé réelle (elle est
# publique via le dépôt et permettrait de forger des cookies de session admin).
_INSECURE_SECRET = "change-me-in-production"


def _resolve_secret_key():
    """Clé de signature des sessions. Refuse toute clé absente ou égale au
    placeholder public : dans ce cas on génère une clé aléatoire éphémère afin
    que l'app ne tourne JAMAIS avec un secret connu. Une clé éphémère invalide
    les sessions à chaque redémarrage et ne peut pas être partagée entre
    plusieurs processus : définir SECRET_KEY en production."""
    key = os.environ.get("SECRET_KEY")
    if not key or key == _INSECURE_SECRET:
        print(
            "WARNING: SECRET_KEY is not set (or uses the insecure default). "
            "Generating a random ephemeral key. Sessions will reset on restart "
            "and cannot span multiple processes. Set SECRET_KEY in the "
            "environment for a stable production deployment.",
            file=sys.stderr,
        )
        return secrets.token_urlsafe(48)
    return key


class Config:
    """Configuration de l'application, surchargeable par variables d'environnement."""

    SECRET_KEY = _resolve_secret_key()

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
