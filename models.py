from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()


def utcnow():
    """UTC naïf (cohérent avec le reste du code, sans la dépréciation de
    datetime.utcnow())."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

# Valeurs autorisées (tiennent lieu d'ENUM/CHECK, validées côté application
# pour rester portable entre SQLite (dev) et MariaDB (prod)).
DIFFICULTIES = ("easy", "medium", "hard", "insane")
STATUSES = ("UPCOMING", "ONGOING", "PAUSED", "END")


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(255), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    # Code pays ISO 3166-1 alpha-2 (ex : BJ) déclaré par l'utilisateur.
    country = db.Column(db.String(8), nullable=True)
    # Battle sur lequel le player est assigné (NULL pour un admin).
    battle_id = db.Column(db.Integer, db.ForeignKey("battle.id"), nullable=True)
    last_login = db.Column(db.DateTime, nullable=True)
    last_logout = db.Column(db.DateTime, nullable=True)
    # Colonne héritée, conservée pour compatibilité de schéma (NOT NULL sans
    # défaut en base). Le score réel est TOUJOURS dérivé des soumissions.
    points = db.Column(db.Integer, default=0, nullable=False)

    submissions = db.relationship(
        "Submission", backref="user", cascade="all, delete-orphan"
    )
    ips = db.relationship("UserIP", backref="user", cascade="all, delete-orphan")
    battle = db.relationship("Battle", foreign_keys=[battle_id])

    def set_password(self, raw_password):
        self.password = generate_password_hash(raw_password)

    def check_password(self, raw_password):
        return check_password_hash(self.password, raw_password)


class Flag(db.Model):
    __tablename__ = "flags"

    id = db.Column(db.Integer, primary_key=True)
    flag_code = db.Column(db.String(255), unique=True, nullable=False)
    flag_name = db.Column(db.String(255), nullable=False)
    flag_points = db.Column(db.Integer, default=0, nullable=False)
    # Flag "King" du battle (remplace l'ancien nom magique "King").
    is_king = db.Column(db.Boolean, default=False, nullable=False)
    # Battle auquel ce flag appartient.
    battle_id = db.Column(db.Integer, db.ForeignKey("battle.id"), nullable=True)

    submissions = db.relationship(
        "Submission", backref="flag", cascade="all, delete-orphan"
    )
    battle = db.relationship("Battle", foreign_keys=[battle_id])


class Submission(db.Model):
    __tablename__ = "submitted_flags"
    __table_args__ = (
        db.UniqueConstraint("user_id", "flag_id", name="uq_submission_user_flag"),
        db.Index("ix_submission_battle_time", "battle_id", "submission_time"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )
    flag_id = db.Column(db.Integer, db.ForeignKey("flags.id"), nullable=False)
    # Snapshot du battle au moment de la soumission.
    battle_id = db.Column(db.Integer, db.ForeignKey("battle.id"), nullable=True)
    submission_time = db.Column(db.DateTime, default=utcnow, nullable=False)
    # Premier à valider ce flag (bonus first blood).
    first_blood = db.Column(db.Boolean, default=False, nullable=False)


class Battle(db.Model):
    """Informations et cycle de vie d'un battle."""

    __tablename__ = "battle"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), unique=True, nullable=False)
    machine = db.Column(db.String(255), nullable=False)
    author = db.Column(db.String(255), nullable=False)
    difficulty = db.Column(db.String(50), default="hard", nullable=False)
    target = db.Column(db.String(255), nullable=False)
    start_at = db.Column(db.DateTime, nullable=True)
    # Durée du battle en minutes.
    duration = db.Column(db.Integer, nullable=True)
    # UPCOMING | ONGOING | PAUSED | END
    status = db.Column(db.String(20), default="UPCOMING")
    # Temps déjà consommé (secondes), figé pendant les pauses.
    elapsed_seconds = db.Column(db.Integer, default=0)
    # Début du segment ONGOING en cours (None si pas en cours).
    resumed_at = db.Column(db.DateTime, nullable=True)
    # Le King DU battle (pas de FK déclarée pour éviter le cycle users<->battle).
    king_user_id = db.Column(db.Integer, nullable=True)
    king_crowned_at = db.Column(db.DateTime, nullable=True)


class BattlePlayer(db.Model):
    """Historique de participation : un player a été assigné à un battle."""

    __tablename__ = "battle_players"
    __table_args__ = (
        db.UniqueConstraint("user_id", "battle_id", name="uq_battle_player"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    battle_id = db.Column(db.Integer, db.ForeignKey("battle.id"), nullable=False)
    joined_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class AttemptLog(db.Model):
    """Journal des tentatives (login, soumission de flag) : sert au rate
    limiting et à la détection de bruteforce / partage de flags."""

    __tablename__ = "attempt_log"
    __table_args__ = (
        db.Index("ix_attempt_ip_kind_time", "ip", "kind", "created_at"),
    )

    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(20), nullable=False)  # 'login' | 'submission'
    ip = db.Column(db.String(64), nullable=True)
    user_id = db.Column(db.Integer, nullable=True)
    username = db.Column(db.String(255), nullable=True)
    detail = db.Column(db.String(255), nullable=True)  # code soumis, etc.
    success = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class UserDevice(db.Model):
    """Appareils (jeton persistant en cookie) depuis lesquels un compte s'est
    connecté. Sert à détecter le partage de compte (plusieurs machines)."""

    __tablename__ = "user_devices"
    __table_args__ = (
        db.UniqueConstraint("user_id", "device_id", name="uq_user_device"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    device_id = db.Column(db.String(64), nullable=False)
    user_agent = db.Column(db.String(255), nullable=True)
    first_seen = db.Column(db.DateTime, default=utcnow, nullable=False)
    last_seen = db.Column(db.DateTime, default=utcnow, nullable=False)


class AppSetting(db.Model):
    """Réglages applicatifs modifiables à chaud (ex : fuseau d'affichage)."""

    __tablename__ = "app_settings"

    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.String(255), nullable=True)


class UserIP(db.Model):
    """Adresses IP utilisées par un utilisateur (relevées au login)."""

    __tablename__ = "user_ips"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    ip = db.Column(db.String(64), nullable=False)
    last_seen = db.Column(db.DateTime, default=utcnow, nullable=False)
    # Pays et ville de l'IP (géolocalisation), indépendants du country déclaré.
    country = db.Column(db.String(8), nullable=True)
    city = db.Column(db.String(128), nullable=True)
