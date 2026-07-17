import hmac
import ipaddress
import json
import secrets
import threading
import urllib.request
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from functools import wraps
from zoneinfo import ZoneInfo, available_timezones

from flask import (
    Flask,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from markupsafe import Markup

from config import Config
from countries import COUNTRIES, COUNTRY_NAMES
from models import (
    AppSetting,
    AttemptLog,
    Battle,
    BattlePlayer,
    Flag,
    Submission,
    User,
    UserDevice,
    UserIP,
    db,
    utcnow,
)

DEVICE_COOKIE = "device_id"
DEVICE_COOKIE_MAX_AGE = 60 * 60 * 24 * 365  # 1 an


def create_app(config_object=Config):
    app = Flask(__name__)
    app.config.from_object(config_object)

    _configure_proxy(app)

    db.init_app(app)

    with app.app_context():
        db.create_all()
        run_migrations()

    register_security(app)
    register_routes(app)
    return app


def _configure_proxy(app):
    """Ne fait confiance à X-Forwarded-For / -Proto que si des reverse-proxies
    maîtrisés sont déclarés (TRUSTED_PROXY_COUNT). Sinon, aucun en-tête client
    n'est interprété : remote_addr reste le pair TCP direct."""
    hops = app.config.get("TRUSTED_PROXY_COUNT", 0) or 0
    if hops > 0:
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(
            app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops
        )


# ---------------------------------------------------------------------------
# Sécurité transversale : CSRF + expiration de session
# ---------------------------------------------------------------------------
def register_security(app):
    if not app.config.get("SESSION_COOKIE_SECURE"):
        import sys

        print(
            "WARNING: SESSION_COOKIE_SECURE is disabled. The session cookie and "
            "credentials may travel in clear text. Serve the app behind HTTPS "
            "and set SESSION_COOKIE_SECURE=1 in production.",
            file=sys.stderr,
        )

    @app.after_request
    def _security_headers(response):
        # Durcissement transport / navigateur (défense en profondeur).
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        # CSP : ressources limitées à l'origine, pas de framing, pas d'objets.
        # 'unsafe-inline' reste nécessaire tant que les <script>/handlers inline
        # (ex. onsubmit="confirm(...)") ne sont pas externalisés + nonce.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'",
        )
        # HSTS uniquement quand la connexion est (ou passe par) HTTPS, pour ne
        # pas verrouiller un déploiement HTTP local.
        if app.config.get("SESSION_COOKIE_SECURE") or request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        return response

    @app.before_request
    def _ensure_device_id():
        # Jeton d'appareil persistant (cookie) : identifie « logiciellement »
        # la machine/navigateur, pour repérer le partage de compte.
        g.device_id = request.cookies.get(DEVICE_COOKIE)
        g.device_new = g.device_id is None
        if g.device_new:
            g.device_id = uuid.uuid4().hex

    @app.after_request
    def _set_device_cookie(response):
        if getattr(g, "device_new", False):
            response.set_cookie(
                DEVICE_COOKIE,
                g.device_id,
                max_age=DEVICE_COOKIE_MAX_AGE,
                httponly=True,
                samesite="Lax",
                secure=app.config.get("SESSION_COOKIE_SECURE", False),
            )
        return response

    @app.before_request
    def _ensure_csrf():
        session.permanent = True
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_urlsafe(32)

    @app.before_request
    def _csrf_protect():
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            token = session.get("_csrf")
            sent = request.form.get("csrf_token") or request.headers.get(
                "X-CSRFToken"
            )
            if not token or not sent or not hmac.compare_digest(token, sent):
                abort(400, "CSRF token missing or invalid.")

    @app.context_processor
    def _inject_csrf():
        def csrf_field():
            return Markup(
                '<input type="hidden" name="csrf_token" value="%s">'
                % session.get("_csrf", "")
            )

        return {"csrf_field": csrf_field, "csrf_token": session.get("_csrf", "")}


# ---------------------------------------------------------------------------
# Migration légère au démarrage (create_all ne modifie pas les tables
# existantes : on ajoute les colonnes manquantes puis on backfille).
# ---------------------------------------------------------------------------
def run_migrations():
    inspector = db.inspect(db.engine)

    def columns(table):
        try:
            return [c["name"] for c in inspector.get_columns(table)]
        except Exception:
            return []

    add = {
        "users": {"battle_id": "INTEGER"},
        "flags": {"is_king": "BOOLEAN DEFAULT 0", "battle_id": "INTEGER"},
        "submitted_flags": {
            "battle_id": "INTEGER",
            "first_blood": "BOOLEAN DEFAULT 0",
        },
        "battle": {"king_user_id": "INTEGER", "king_crowned_at": "DATETIME"},
        "user_ips": {"country": "VARCHAR(8)", "city": "VARCHAR(128)"},
    }
    for table, wanted in add.items():
        existing = columns(table)
        if not existing:
            continue
        for column, ddl in wanted.items():
            if column not in existing:
                with db.engine.begin() as conn:
                    conn.execute(
                        db.text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
                    )

    _backfill_battle_ids()
    _create_unique_indexes()


def _backfill_battle_ids():
    """Résout les anciens champs texte `battle` -> battle_id, l'ancienne table
    king -> colonnes de battle, et le flag nommé 'King' -> is_king. Idempotent."""
    inspector = db.inspect(db.engine)

    def has_col(table, col):
        try:
            return col in [c["name"] for c in inspector.get_columns(table)]
        except Exception:
            return False

    name_to_id = {b.name: b.id for b in Battle.query.all()}

    with db.engine.begin() as conn:
        # flags.battle (texte) -> flags.battle_id
        if has_col("flags", "battle"):
            for name, bid in name_to_id.items():
                conn.execute(
                    db.text(
                        "UPDATE flags SET battle_id=:bid "
                        "WHERE battle_id IS NULL AND battle=:name"
                    ),
                    {"bid": bid, "name": name},
                )
        # users.battle (texte) -> users.battle_id
        if has_col("users", "battle"):
            for name, bid in name_to_id.items():
                conn.execute(
                    db.text(
                        "UPDATE users SET battle_id=:bid "
                        "WHERE battle_id IS NULL AND battle=:name"
                    ),
                    {"bid": bid, "name": name},
                )
        # submitted_flags.battle (texte) -> submitted_flags.battle_id
        if has_col("submitted_flags", "battle"):
            for name, bid in name_to_id.items():
                conn.execute(
                    db.text(
                        "UPDATE submitted_flags SET battle_id=:bid "
                        "WHERE battle_id IS NULL AND battle=:name"
                    ),
                    {"bid": bid, "name": name},
                )
        # Flag historiquement nommé "King" -> is_king.
        conn.execute(
            db.text(
                "UPDATE flags SET is_king=1 WHERE is_king=0 AND flag_name=:n"
            ),
            {"n": Config.KING_FLAG_NAME},
        )

    # Ancienne table king -> battle.king_user_id / king_crowned_at.
    if "king" in inspector.get_table_names():
        rows = db.session.execute(
            db.text("SELECT user_id, flag_id, submission_time FROM king")
        ).fetchall()
        for user_id, flag_id, crowned in rows:
            flag = db.session.get(Flag, flag_id)
            if flag and flag.battle_id:
                battle = db.session.get(Battle, flag.battle_id)
                if battle and battle.king_user_id is None:
                    battle.king_user_id = user_id
                    battle.king_crowned_at = crowned
        db.session.commit()

    # battle_players : reconstruit depuis les assignations et les soumissions.
    pairs = set()
    for u in User.query.filter(User.battle_id.isnot(None)):
        pairs.add((u.id, u.battle_id))
    for user_id, battle_id in db.session.query(
        Submission.user_id, Submission.battle_id
    ).filter(Submission.battle_id.isnot(None)).distinct():
        pairs.add((user_id, battle_id))
    for user_id, battle_id in pairs:
        exists = BattlePlayer.query.filter_by(
            user_id=user_id, battle_id=battle_id
        ).first()
        if not exists:
            db.session.add(BattlePlayer(user_id=user_id, battle_id=battle_id))
    db.session.commit()

    # first_blood : UN SEUL par battle = la plus ancienne soumission du battle.
    # (Recalcul idempotent : on repart d'une ardoise propre pour corriger
    # d'éventuels first bloods par-flag hérités d'une version précédente.)
    battle_ids = [
        row[0]
        for row in db.session.query(Submission.battle_id)
        .filter(Submission.battle_id.isnot(None))
        .distinct()
    ]
    for battle_id in battle_ids:
        subs = (
            Submission.query.filter_by(battle_id=battle_id)
            .order_by(Submission.submission_time.asc())
            .all()
        )
        for i, s in enumerate(subs):
            want = i == 0
            if s.first_blood != want:
                s.first_blood = want
    # Une soumission hors battle ne peut pas être first blood.
    Submission.query.filter(Submission.battle_id.is_(None)).update(
        {"first_blood": False}
    )
    db.session.commit()


def _create_unique_indexes():
    statements = [
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_submission_user_flag "
        "ON submitted_flags (user_id, flag_id)",
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_battle_player "
        "ON battle_players (user_id, battle_id)",
    ]
    for stmt in statements:
        try:
            with db.engine.begin() as conn:
                conn.execute(db.text(stmt))
        except Exception:
            # MariaDB < 10.5 ne connaît pas IF NOT EXISTS : index déjà géré par
            # create_all sur base neuve, on ignore l'échec sur base existante.
            pass


# ---------------------------------------------------------------------------
# Décorateurs d'accès
# ---------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if not session.get("is_admin"):
            abort(403)
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Réglages applicatifs + fuseau horaire d'affichage
# ---------------------------------------------------------------------------
def get_setting(key, default=None):
    row = db.session.get(AppSetting, key)
    return row.value if row and row.value is not None else default


def set_setting(key, value):
    row = db.session.get(AppSetting, key)
    if row:
        row.value = value
    else:
        db.session.add(AppSetting(key=key, value=value))
    db.session.commit()


def display_tz_name():
    return get_setting("display_timezone", "UTC") or "UTC"


def event_name():
    return get_setting("event_name", "battleCTF") or "battleCTF"


def _tz():
    try:
        return ZoneInfo(display_tz_name())
    except Exception:
        return ZoneInfo("UTC")


def to_utc_naive(local_str):
    """'YYYY-MM-DDTHH:MM' saisi dans le fuseau configuré -> UTC naïf."""
    if not local_str:
        return None
    try:
        naive = datetime.fromisoformat(local_str)
    except ValueError:
        return None
    return (
        naive.replace(tzinfo=_tz())
        .astimezone(ZoneInfo("UTC"))
        .replace(tzinfo=None)
    )


def to_local(dt):
    """UTC naïf -> datetime naïf dans le fuseau configuré."""
    if not dt:
        return None
    return (
        dt.replace(tzinfo=ZoneInfo("UTC")).astimezone(_tz()).replace(tzinfo=None)
    )


def fmt_local(dt, fmt="%Y-%m-%d %H:%M"):
    local = to_local(dt)
    return local.strftime(fmt) if local else None


# ---------------------------------------------------------------------------
# Helpers métier
# ---------------------------------------------------------------------------
def current_battle():
    """Le battle 'courant' : le plus récent (id max)."""
    return Battle.query.order_by(Battle.id.desc()).first()


def king_of(battle):
    """L'utilisateur King d'un battle (ou None)."""
    if battle and battle.king_user_id:
        return db.session.get(User, battle.king_user_id)
    return None


def client_ip():
    """IP du client. Derrière des reverse-proxies de confiance, ProxyFix a déjà
    résolu remote_addr depuis X-Forwarded-For (voir TRUSTED_PROXY_COUNT). Sans
    proxy de confiance, remote_addr = pair TCP direct. On ne lit JAMAIS
    X-Forwarded-For ici : sinon un client falsifierait son IP et contournerait
    le rate-limiting (clé = IP)."""
    return request.remote_addr or ""


def log_attempt(kind, ip, success, user_id=None, username=None, detail=None):
    db.session.add(
        AttemptLog(
            kind=kind,
            ip=ip or None,
            success=success,
            user_id=user_id,
            username=username,
            detail=(detail or "")[:255] or None,
        )
    )
    db.session.commit()


# Limites : (rafale sur 60 s, soutenu sur 15 min).
RATE_LIMITS = {"login": (5, 20), "submission": (10, 60)}


def is_rate_limited(kind, ip):
    """True si l'IP a dépassé la limite de rafale (60 s) ou soutenue (15 min)."""
    if not ip:
        return False
    burst_max, sustained_max = RATE_LIMITS[kind]
    now = utcnow()

    def count(seconds):
        since = now - timedelta(seconds=seconds)
        return AttemptLog.query.filter(
            AttemptLog.kind == kind,
            AttemptLog.ip == ip,
            AttemptLog.created_at >= since,
        ).count()

    return count(60) >= burst_max or count(900) >= sustained_max


def effective_points(flag_points, first_blood):
    """Points d'une soumission, bonus first blood inclus."""
    if first_blood:
        return flag_points + flag_points * Config.FIRST_BLOOD_BONUS_PCT // 100
    return flag_points


def lookup_ip_geo(ip):
    """(code pays ISO alpha-2, ville) d'une IP publique, (None, None) si
    privée ou échec de la géolocalisation."""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return None, None
    except ValueError:
        return None, None
    try:
        url = f"http://ip-api.com/json/{ip}?fields=countryCode,city"
        with urllib.request.urlopen(url, timeout=3) as resp:
            data = json.load(resp)
            return data.get("countryCode") or None, data.get("city") or None
    except Exception:
        return None, None


def _geolocate_user_ip(app, user_ip_id, ip):
    """Résout la géoloc d'une IP puis met à jour la ligne UserIP. Exécuté dans
    un thread d'arrière-plan : l'appel réseau (jusqu'à 3 s) ne bloque plus le
    thread WSGI qui traite le login."""
    country, city = lookup_ip_geo(ip)
    if country is None and city is None:
        return
    with app.app_context():
        row = db.session.get(UserIP, user_ip_id)
        if row and row.country is None:
            row.country, row.city = country, city
            db.session.commit()


def schedule_geo_update(user_ip_id, ip):
    """Planifie la géoloc hors du chemin de requête (thread démon best-effort)."""
    app = current_app._get_current_object()
    threading.Thread(
        target=_geolocate_user_ip, args=(app, user_ip_id, ip), daemon=True
    ).start()


def battle_remaining_seconds(battle):
    """Secondes restantes du battle (None si pas de durée définie)."""
    if not (battle and battle.duration):
        return None
    elapsed = battle.elapsed_seconds or 0
    if battle.status == "ONGOING" and battle.resumed_at:
        elapsed += int((utcnow() - battle.resumed_at).total_seconds())
    return max(0, battle.duration * 60 - elapsed)


def sync_battle(battle):
    """Transitions automatiques : UPCOMING -> ONGOING (heure de départ atteinte)
    et ONGOING -> END (durée écoulée). Retourne True si le battle a changé."""
    if battle is None:
        return False
    changed = False
    if not battle.status:
        battle.status = "UPCOMING"
        changed = True
    if (
        battle.status == "UPCOMING"
        and battle.start_at
        and utcnow() >= battle.start_at
    ):
        battle.status = "ONGOING"
        battle.resumed_at = battle.start_at
        changed = True
    if battle.status == "ONGOING" and battle.duration:
        if battle_remaining_seconds(battle) <= 0:
            battle.status = "END"
            battle.elapsed_seconds = battle.duration * 60
            battle.resumed_at = None
            changed = True
    return changed


def can_user_submit(user, battle):
    """Un player peut soumettre s'il est assigné au battle courant ET que le
    battle est ONGOING. (L'admin est géré à part : dry-run.)"""
    return bool(
        user
        and not user.is_admin
        and battle
        and battle.status == "ONGOING"
        and user.battle_id == battle.id
    )


def king_rule_error(battle_id):
    """Vérifie les invariants du flag King d'un battle. Retourne un message
    d'erreur si violés, sinon None. (Un seul flag King ; ses points doivent
    dépasser la somme des points des autres flags du battle.)"""
    if battle_id is None:
        return None
    flags = Flag.query.filter_by(battle_id=battle_id).all()
    kings = [f for f in flags if f.is_king]
    if len(kings) > 1:
        return "Only one King flag is allowed per battle."
    if kings:
        others = sum(f.flag_points for f in flags if not f.is_king)
        if kings[0].flag_points <= others:
            return (
                "The King flag points must exceed the sum of the other flags' "
                "points in this battle."
            )
    return None


class _Row:
    """Ligne de scoreboard (accès par attribut dans les templates)."""

    def __init__(self, username, country, points, flags, last_submission):
        self.username = username
        self.country = country
        self.points = points
        self.flags = flags
        self.last_submission = last_submission


def scoreboard_rows(battle):
    """Classement des players assignés au battle courant (jamais les admins).
    Score = somme des points effectifs (bonus first blood inclus) des flags
    soumis DANS ce battle."""
    if battle is None:
        return []
    players = User.query.filter(
        User.is_admin.is_(False), User.battle_id == battle.id
    ).all()
    rows = []
    for u in players:
        subs = (
            db.session.query(Submission.first_blood, Flag.flag_points, Submission.submission_time)
            .join(Flag, Submission.flag_id == Flag.id)
            .filter(Submission.user_id == u.id, Submission.battle_id == battle.id)
            .all()
        )
        pts = sum(effective_points(fp, fb) for fb, fp, _ in subs)
        last = max((t for _, _, t in subs), default=None)
        rows.append(_Row(u.username, u.country, pts, len(subs), last))
    rows.sort(
        key=lambda r: (-r.points, -r.flags, r.last_submission or datetime.max)
    )
    return rows


def graph_series(battle):
    """Séries cumulées de score dans le temps, players du battle courant."""
    if battle is None:
        return []
    players = (
        User.query.filter(User.is_admin.is_(False), User.battle_id == battle.id)
        .all()
    )
    series = []
    for u in players:
        rows = (
            db.session.query(
                Submission.submission_time, Flag.flag_points, Submission.first_blood
            )
            .join(Flag, Submission.flag_id == Flag.id)
            .filter(Submission.user_id == u.id, Submission.battle_id == battle.id)
            .order_by(Submission.submission_time.asc())
            .all()
        )
        if not rows:
            continue
        total = 0
        points = []
        for submission_time, flag_points, first_blood in rows:
            total += effective_points(flag_points, first_blood)
            points.append({"x": submission_time.isoformat(), "y": total})
        series.append({"username": u.username, "points": points})
    # Top 5 par score final.
    series.sort(key=lambda s: s["points"][-1]["y"], reverse=True)
    return series[:5]


def play_state():
    """État complet de la page Play (sérialisable JSON), recalculé à la volée."""
    battle = current_battle()
    if sync_battle(battle):
        db.session.commit()

    king = king_of(battle)
    user = db.session.get(User, session["user_id"]) if "user_id" in session else None

    battle_data = None
    if battle:
        remaining = battle_remaining_seconds(battle)
        start_in = None
        if battle.status == "UPCOMING" and battle.start_at:
            start_in = max(
                0, int((battle.start_at - utcnow()).total_seconds())
            )
        battle_data = {
            "id": battle.id,
            "name": battle.name,
            "machine": battle.machine,
            "author": battle.author,
            "difficulty": battle.difficulty,
            "target": battle.target,
            "status": battle.status or "UPCOMING",
            "remaining": remaining,
            "start_in": start_in,
            "king": king.username if king else None,
            "king_since": fmt_local(battle.king_crowned_at),
        }

    scoreboard = [
        {
            "username": r.username,
            "country": (r.country or "").lower(),
            "flags": r.flags,
            "points": int(r.points or 0),
        }
        for r in scoreboard_rows(battle)
    ]

    return {
        "battle": battle_data,
        "scoreboard": scoreboard,
        "can_submit": can_user_submit(user, battle),
        "is_admin": bool(user and user.is_admin),
        "confetti": bool(king),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
def register_routes(app):

    @app.context_processor
    def inject_globals():
        return {
            "session_username": session.get("username"),
            "session_is_admin": session.get("is_admin", False),
            "is_authenticated": "user_id" in session,
            "display_timezone": display_tz_name(),
            "event_name": event_name(),
        }

    @app.route("/")
    def index():
        return redirect(url_for("play"))

    # ---- Auth -------------------------------------------------------------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if "user_id" in session:
            return redirect(url_for("play"))

        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            ip = client_ip()

            if is_rate_limited("login", ip):
                flash("Too many login attempts. Please wait a minute.", "error")
                return render_template("login.html")

            user = User.query.filter_by(username=username).first()
            ok = bool(user and user.check_password(password))
            log_attempt(
                "login", ip, ok,
                user_id=user.id if user else None, username=username,
            )
            if ok:
                user.last_login = utcnow()
                ip_row = None
                need_geo = False
                if ip:
                    ip_row = UserIP.query.filter_by(
                        user_id=user.id, ip=ip
                    ).first()
                    if ip_row:
                        ip_row.last_seen = utcnow()
                        need_geo = ip_row.country is None
                    else:
                        ip_row = UserIP(user_id=user.id, ip=ip)
                        db.session.add(ip_row)
                        need_geo = True
                # Trace de l'appareil (jeton cookie + user-agent).
                device_id = getattr(g, "device_id", None)
                if device_id:
                    dev = UserDevice.query.filter_by(
                        user_id=user.id, device_id=device_id
                    ).first()
                    ua = (request.user_agent.string or "")[:255]
                    if dev:
                        dev.last_seen = utcnow()
                        dev.user_agent = ua
                    else:
                        db.session.add(
                            UserDevice(
                                user_id=user.id, device_id=device_id, user_agent=ua
                            )
                        )
                db.session.commit()

                # Géoloc best-effort APRÈS commit (ip_row.id disponible), hors
                # du chemin de requête pour ne pas bloquer la réponse au login.
                if need_geo and ip_row is not None:
                    schedule_geo_update(ip_row.id, ip)

                session.clear()
                session["user_id"] = user.id
                session["username"] = user.username
                session["is_admin"] = user.is_admin
                return redirect(url_for("play"))

            flash("Invalid username or password.", "error")

        return render_template("login.html")

    @app.route("/logout")
    def logout():
        user_id = session.get("user_id")
        if user_id:
            user = db.session.get(User, user_id)
            if user:
                user.last_logout = utcnow()
                db.session.commit()
        session.clear()
        return redirect(url_for("play"))

    # ---- Play (public) ----------------------------------------------------
    @app.route("/play", methods=["GET", "POST"])
    def play():
        battle = current_battle()
        if sync_battle(battle):
            db.session.commit()

        user = db.session.get(User, session["user_id"]) if "user_id" in session else None

        if request.method == "POST":
            if user is None:
                flash("You must be logged in to submit a flag.", "error")
                return redirect(url_for("play"))
            flag_code = request.form.get("flag_code", "").strip()
            if user.is_admin:
                # L'admin n'est ni limité ni journalisé (dry-run).
                admin_check_flag(battle, flag_code)
            else:
                ip = client_ip()
                if is_rate_limited("submission", ip):
                    flash("Too many submissions. Slow down.", "error")
                    return redirect(url_for("play"))
                accepted = handle_submission(user, battle, flag_code)
                log_attempt(
                    "submission", ip, accepted,
                    user_id=user.id, username=user.username, detail=flag_code,
                )
            return redirect(url_for("play"))

        king = king_of(battle)
        remaining = battle_remaining_seconds(battle)
        start_in = None
        if battle and battle.status == "UPCOMING" and battle.start_at:
            start_in = max(
                0, int((battle.start_at - utcnow()).total_seconds())
            )

        admin_dryrun = bool(user and user.is_admin)
        # Le formulaire est présent dans le DOM pour l'admin (dry-run) et pour
        # un player assigné au battle courant ; sa visibilité effective suit
        # ensuite le statut (ONGOING) côté serveur et JS.
        input_present = admin_dryrun or bool(
            user and battle and user.battle_id == battle.id
        )

        return render_template(
            "play.html",
            battle=battle,
            scoreboard=scoreboard_rows(battle),
            king_username=king.username if king else None,
            king_since=fmt_local(battle.king_crowned_at) if battle else None,
            show_confetti=king is not None,
            battle_remaining=remaining,
            battle_start_in=start_in,
            can_submit=can_user_submit(user, battle),
            admin_dryrun=admin_dryrun,
            input_present=input_present,
        )

    # ---- API temps réel (public) ------------------------------------------
    @app.route("/api/play/state")
    def api_play_state():
        return jsonify(play_state())

    @app.route("/api/scoreboard-graph")
    def scoreboard_graph():
        return jsonify({"series": graph_series(current_battle())})

    # ---- Profile ----------------------------------------------------------
    @app.route("/profile")
    @login_required
    def profile():
        user = db.session.get(User, session["user_id"])
        submissions = (
            db.session.query(Submission, Flag.flag_name, Battle.name)
            .join(Flag, Submission.flag_id == Flag.id)
            .outerjoin(Battle, Submission.battle_id == Battle.id)
            .filter(Submission.user_id == user.id)
            .order_by(Submission.submission_time.desc())
            .all()
        )
        pts_rows = (
            db.session.query(Submission.first_blood, Flag.flag_points)
            .join(Submission, Submission.flag_id == Flag.id)
            .filter(Submission.user_id == user.id)
            .all()
        )
        stats = {
            "king": Battle.query.filter_by(king_user_id=user.id).count(),
            "points": sum(effective_points(fp, fb) for fb, fp in pts_rows),
            "solved": len(pts_rows),
        }
        return render_template(
            "profile.html", submissions=submissions, user=user, stats=stats
        )

    # ---- Admin ------------------------------------------------------------
    @app.route("/admin")
    @admin_required
    def admin():
        flags = Flag.query.order_by(Flag.flag_points.asc()).all()
        users = User.query.order_by(User.id.asc()).all()
        battles = Battle.query.order_by(Battle.id.asc()).all()

        if any([sync_battle(b) for b in battles]):
            db.session.commit()

        battle_name = {b.id: b.name for b in battles}
        # Valeur de l'input datetime-local (heure du fuseau configuré).
        start_local = {
            b.id: fmt_local(b.start_at, "%Y-%m-%dT%H:%M") or "" for b in battles
        }

        # Points dérivés (lecture seule) par user, bonus first blood inclus.
        points_by_user = defaultdict(int)
        for uid, fb, fp in (
            db.session.query(
                Submission.user_id, Submission.first_blood, Flag.flag_points
            )
            .join(Flag, Submission.flag_id == Flag.id)
            .all()
        ):
            points_by_user[uid] += effective_points(fp, fb)

        # Détection multi-comptes : users partageant une même IP.
        ip_users = defaultdict(set)
        for uid, ip in db.session.query(UserIP.user_id, UserIP.ip).all():
            ip_users[ip].add(uid)
        username_by_id = {u.id: u.username for u in users}
        shared_by_user = defaultdict(set)
        for uid_set in ip_users.values():
            if len(uid_set) > 1:
                for uid in uid_set:
                    shared_by_user[uid] |= uid_set - {uid}

        users_info = {}
        for u in users:
            played = (
                db.session.query(Battle.id, Battle.name)
                .join(BattlePlayer, BattlePlayer.battle_id == Battle.id)
                .filter(BattlePlayer.user_id == u.id)
                .all()
            )
            ip_rows = (
                UserIP.query.filter_by(user_id=u.id)
                .order_by(UserIP.last_seen.desc())
                .all()
            )
            devices = UserDevice.query.filter_by(user_id=u.id).all()

            # Signal "shared account" : un même compte utilisé depuis trop
            # d'endroits/machines différents.
            distinct_ips = {r.ip for r in ip_rows}
            countries = sorted(
                {COUNTRY_NAMES.get(r.country, r.country) for r in ip_rows if r.country}
            )
            shared_reasons = []
            if len(countries) >= 2:
                shared_reasons.append(
                    "connexions depuis %d pays (%s)"
                    % (len(countries), ", ".join(countries))
                )
            if len(devices) >= 3:
                shared_reasons.append("%d appareils distincts" % len(devices))

            users_info[u.id] = {
                "username": u.username,
                "points": int(points_by_user.get(u.id, 0)),
                "is_admin": u.is_admin,
                "battle": battle_name.get(u.battle_id),
                "country": COUNTRY_NAMES.get(u.country, u.country),
                "country_code": (u.country or "").lower(),
                "last_login": fmt_local(u.last_login),
                "last_logout": fmt_local(u.last_logout),
                "ips": [
                    {
                        "text": r.ip,
                        "country": (r.country or "").lower(),
                        "country_name": COUNTRY_NAMES.get(r.country, r.country),
                        "city": r.city,
                    }
                    for r in ip_rows
                ],
                "ip_count": len(distinct_ips),
                "device_count": len(devices),
                "devices": [
                    {"agent": d.user_agent or "unknown",
                     "last_seen": fmt_local(d.last_seen)}
                    for d in devices
                ],
                "battles": [name for _, name in played],
                "shared_ip_with": sorted(
                    username_by_id[o] for o in shared_by_user.get(u.id, set())
                    if o in username_by_id
                ),
                "shared_account": shared_reasons,
            }

        battles_info = {}
        for b in battles:
            participants = (
                db.session.query(User.username, User.country)
                .join(BattlePlayer, BattlePlayer.user_id == User.id)
                .filter(BattlePlayer.battle_id == b.id)
                .order_by(User.username.asc())
                .all()
            )
            king = king_of(b)
            battles_info[b.id] = {
                "name": b.name,
                "machine": b.machine,
                "author": b.author,
                "difficulty": b.difficulty,
                "target": b.target,
                "start_at": fmt_local(b.start_at),
                "duration": b.duration,
                "status": b.status or "UPCOMING",
                "king": king.username if king else None,
                "users": [
                    {"username": name, "country": (country or "").lower()}
                    for name, country in participants
                ],
                "flags": [
                    f.flag_name for f in Flag.query.filter_by(battle_id=b.id)
                ],
            }

        return render_template(
            "admin.html",
            flags=flags,
            users=users,
            battles=battles,
            battle_name=battle_name,
            start_local=start_local,
            points_by_user={k: int(v) for k, v in points_by_user.items()},
            king_by_battle={b.id: (king_of(b).username if king_of(b) else None)
                            for b in battles},
            users_info=users_info,
            battles_info=battles_info,
            countries=COUNTRIES,
            timezones=sorted(available_timezones()),
            current_tz=display_tz_name(),
            current_event=event_name(),
        )

    # ---- Admin : Config ---------------------------------------------------
    @app.route("/admin/config/save", methods=["POST"])
    @admin_required
    def admin_config_save():
        tz = request.form.get("display_timezone", "UTC").strip()
        if tz not in available_timezones():
            flash("Unknown timezone.", "error")
        else:
            set_setting("display_timezone", tz)

        name = request.form.get("event_name", "").strip() or "battleCTF"
        set_setting("event_name", name[:100])

        flash("Configuration saved.", "success")
        return redirect(url_for("admin") + "#config")

    # ---- Admin : CRUD Battles ---------------------------------------------
    @app.route("/admin/battles/create", methods=["POST"])
    @admin_required
    def admin_battle_create():
        name = request.form.get("name", "").strip()
        if not name:
            flash("Battle name is required.", "error")
            return redirect(url_for("admin") + "#battle")
        if Battle.query.filter_by(name=name).first():
            flash("A battle with this name already exists.", "error")
            return redirect(url_for("admin") + "#battle")

        start_at = request.form.get("start_at", "").strip()
        duration = request.form.get("duration", "").strip()
        difficulty = request.form.get("difficulty", "hard").strip()
        db.session.add(
            Battle(
                name=name,
                machine=request.form.get("machine", "").strip(),
                author=request.form.get("author", "").strip(),
                difficulty=difficulty if difficulty in DIFF else "hard",
                target=request.form.get("target", "").strip(),
                start_at=to_utc_naive(start_at),
                duration=int(duration) if duration else None,
            )
        )
        db.session.commit()
        flash(f"Battle '{name}' created.", "success")
        return redirect(url_for("admin") + "#battle")

    @app.route("/admin/battles/<int:battle_id>/edit", methods=["POST"])
    @admin_required
    def admin_battle_edit(battle_id):
        battle = Battle.query.get_or_404(battle_id)
        new_name = request.form.get("name", battle.name).strip()
        if new_name != battle.name and Battle.query.filter_by(name=new_name).first():
            flash("A battle with this name already exists.", "error")
            return redirect(url_for("admin") + "#battle")

        battle.name = new_name
        battle.machine = request.form.get("machine", battle.machine).strip()
        battle.author = request.form.get("author", battle.author).strip()
        difficulty = request.form.get("difficulty", battle.difficulty).strip()
        battle.difficulty = difficulty if difficulty in DIFF else battle.difficulty
        battle.target = request.form.get("target", battle.target).strip()

        start_at = request.form.get("start_at", "").strip()
        duration = request.form.get("duration", "").strip()
        battle.start_at = to_utc_naive(start_at)
        battle.duration = int(duration) if duration else None

        apply_status_change(battle, request.form.get("status", battle.status))

        db.session.commit()
        flash(f"Battle '{battle.name}' updated.", "success")
        return redirect(url_for("admin") + "#battle")

    @app.route("/admin/battles/<int:battle_id>/delete", methods=["POST"])
    @admin_required
    def admin_battle_delete(battle_id):
        battle = Battle.query.get_or_404(battle_id)
        # Détache les FK avant suppression (pas de ON DELETE en base SQLite).
        User.query.filter_by(battle_id=battle.id).update({"battle_id": None})
        Flag.query.filter_by(battle_id=battle.id).update({"battle_id": None})
        Submission.query.filter_by(battle_id=battle.id).update({"battle_id": None})
        BattlePlayer.query.filter_by(battle_id=battle.id).delete()
        db.session.delete(battle)
        db.session.commit()
        flash(f"Battle '{battle.name}' deleted.", "success")
        return redirect(url_for("admin") + "#battle")

    # ---- Admin : CRUD Flags -----------------------------------------------
    @app.route("/admin/flags/create", methods=["POST"])
    @admin_required
    def admin_flag_create():
        code = request.form.get("flag_code", "").strip()
        name = request.form.get("flag_name", "").strip()
        points = request.form.get("flag_points", "0").strip()
        battle_id = _int_or_none(request.form.get("battle_id"))
        is_king = request.form.get("is_king") == "on"

        if not code or not name:
            flash("Flag code and name are required.", "error")
        elif Flag.query.filter_by(flag_code=code).first():
            flash("A flag with this code already exists.", "error")
        else:
            flag = Flag(
                flag_code=code,
                flag_name=name,
                flag_points=int(points or 0),
                is_king=is_king,
                battle_id=battle_id,
            )
            db.session.add(flag)
            db.session.flush()
            error = king_rule_error(battle_id)
            if error:
                db.session.rollback()
                flash(error, "error")
            else:
                db.session.commit()
                flash(f"Flag '{name}' created.", "success")
        return redirect(url_for("admin") + "#flags")

    @app.route("/admin/flags/<int:flag_id>/edit", methods=["POST"])
    @admin_required
    def admin_flag_edit(flag_id):
        flag = Flag.query.get_or_404(flag_id)
        old_battle = flag.battle_id
        new_code = request.form.get("flag_code", flag.flag_code).strip()
        dup = Flag.query.filter_by(flag_code=new_code).first()
        if dup and dup.id != flag.id:
            flash("A flag with this code already exists.", "error")
            return redirect(url_for("admin") + "#flags")
        flag.flag_code = new_code
        flag.flag_name = request.form.get("flag_name", flag.flag_name).strip()
        flag.flag_points = int(request.form.get("flag_points", flag.flag_points) or 0)
        flag.battle_id = _int_or_none(request.form.get("battle_id"))
        flag.is_king = request.form.get("is_king") == "on"

        db.session.flush()
        error = king_rule_error(flag.battle_id) or king_rule_error(old_battle)
        if error:
            db.session.rollback()
            flash(error, "error")
        else:
            db.session.commit()
            flash(f"Flag '{flag.flag_name}' updated.", "success")
        return redirect(url_for("admin") + "#flags")

    @app.route("/admin/flags/<int:flag_id>/delete", methods=["POST"])
    @admin_required
    def admin_flag_delete(flag_id):
        flag = Flag.query.get_or_404(flag_id)
        db.session.delete(flag)
        db.session.commit()
        flash(f"Flag '{flag.flag_name}' deleted.", "success")
        return redirect(url_for("admin") + "#flags")

    # ---- Admin : CRUD Users -----------------------------------------------
    @app.route("/admin/users/create", methods=["POST"])
    @admin_required
    def admin_user_create():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        is_admin = request.form.get("is_admin") == "on"
        battle_id = None if is_admin else _int_or_none(request.form.get("battle_id"))
        country = _valid_country(request.form.get("country"))

        if not username or not password:
            flash("Username and password are required.", "error")
        elif User.query.filter_by(username=username).first():
            flash("This username already exists.", "error")
        else:
            user = User(
                username=username,
                is_admin=is_admin,
                battle_id=battle_id,
                country=country,
            )
            user.set_password(password)
            db.session.add(user)
            db.session.flush()
            _sync_battle_player(user)
            db.session.commit()
            flash(f"User '{username}' created.", "success")
        return redirect(url_for("admin") + "#users")

    @app.route("/admin/users/<int:user_id>/edit", methods=["POST"])
    @admin_required
    def admin_user_edit(user_id):
        user = User.query.get_or_404(user_id)
        user.username = request.form.get("username", user.username).strip()
        user.is_admin = request.form.get("is_admin") == "on"
        # Un admin n'est jamais player : pas d'assignation possible.
        user.battle_id = (
            None if user.is_admin else _int_or_none(request.form.get("battle_id"))
        )
        user.country = _valid_country(request.form.get("country"))

        new_password = request.form.get("password", "")
        if new_password:
            user.set_password(new_password)

        _sync_battle_player(user)
        db.session.commit()
        flash(f"User '{user.username}' updated.", "success")
        return redirect(url_for("admin") + "#users")

    @app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
    @admin_required
    def admin_user_delete(user_id):
        user = User.query.get_or_404(user_id)
        if user.id == session["user_id"]:
            flash("You cannot delete your own account.", "error")
            return redirect(url_for("admin") + "#users")

        # Libère l'éventuelle couronne détenue par ce user.
        Battle.query.filter_by(king_user_id=user.id).update(
            {"king_user_id": None, "king_crowned_at": None}
        )
        BattlePlayer.query.filter_by(user_id=user.id).delete()
        UserDevice.query.filter_by(user_id=user.id).delete()
        db.session.delete(user)
        db.session.commit()
        flash(f"User '{user.username}' deleted.", "success")
        return redirect(url_for("admin") + "#users")


DIFF = ("easy", "medium", "hard", "insane")


def _int_or_none(value):
    value = (value or "").strip()
    return int(value) if value.isdigit() else None


def _valid_country(value):
    """Normalise un code pays et le rejette s'il n'est pas dans la liste ISO
    connue. Empêche le stockage d'une valeur arbitraire (défense anti-XSS,
    le drapeau étant réinjecté côté client)."""
    code = (value or "").strip().upper()
    return code if code in COUNTRY_NAMES else None


def _sync_battle_player(user):
    """Trace l'assignation courante dans l'historique de participation."""
    if user.battle_id:
        exists = BattlePlayer.query.filter_by(
            user_id=user.id, battle_id=user.battle_id
        ).first()
        if not exists:
            db.session.add(
                BattlePlayer(user_id=user.id, battle_id=user.battle_id)
            )


def apply_status_change(battle, new_status):
    """Change le statut d'un battle en figeant/reprenant l'écoulement du temps."""
    if new_status not in ("UPCOMING", "ONGOING", "PAUSED", "END"):
        return
    old_status = battle.status or "UPCOMING"
    if new_status == old_status:
        return
    now = utcnow()
    if old_status == "ONGOING" and battle.resumed_at:
        battle.elapsed_seconds = (battle.elapsed_seconds or 0) + int(
            (now - battle.resumed_at).total_seconds()
        )
        battle.resumed_at = None
    if new_status == "ONGOING":
        battle.resumed_at = now
    elif new_status == "UPCOMING":
        # Remise à zéro complète, y compris la couronne.
        battle.elapsed_seconds = 0
        battle.resumed_at = None
        battle.king_user_id = None
        battle.king_crowned_at = None
    elif new_status == "END":
        battle.resumed_at = None
    battle.status = new_status


# ---------------------------------------------------------------------------
# Soumission de flags
# ---------------------------------------------------------------------------
def admin_check_flag(battle, flag_code):
    """Dry-run admin : indique la validité d'un flag sans rien écrire."""
    if not flag_code:
        flash("Please enter a flag code.", "error")
        return
    flag = Flag.query.filter_by(flag_code=flag_code).first()
    if flag is None:
        flash("Invalid flag code.", "error")
    elif battle and flag.battle_id == battle.id:
        flash("Valid flag for the current battle (dry-run, not recorded).", "success")
    else:
        flash("Valid flag but not linked to the current battle.", "error")


def handle_submission(user, battle, flag_code):
    """Soumission d'un player. Chaîne de validation stricte.
    Retourne True si le flag a été accepté et enregistré."""
    if not flag_code:
        flash("Please enter a flag code.", "error")
        return False
    if battle is None:
        flash("No active battle.", "error")
        return False
    if user.battle_id != battle.id:
        flash("You are not assigned to the current battle.", "error")
        return False
    if battle.status != "ONGOING":
        flash("The battle is not running.", "error")
        return False

    flag = Flag.query.filter_by(flag_code=flag_code).first()
    if flag is None or flag.battle_id != battle.id:
        flash("Invalid flag for this battle.", "error")
        return False

    # Flag King : verrouillé dès qu'un roi est couronné.
    if flag.is_king and battle.king_user_id is not None:
        flash("The King flag has already been claimed.", "error")
        return False

    already = Submission.query.filter_by(user_id=user.id, flag_id=flag.id).first()
    if already:
        flash("You've already submitted this flag.", "error")
        return False

    # First blood : première soumission validée de TOUT le battle (un seul
    # first blood par battle, quel que soit le flag).
    is_first = Submission.query.filter_by(battle_id=battle.id).first() is None
    db.session.add(
        Submission(
            user_id=user.id, flag_id=flag.id, battle_id=battle.id,
            first_blood=is_first,
        )
    )

    if flag.is_king:
        battle.king_user_id = user.id
        battle.king_crowned_at = utcnow()
        db.session.commit()
        flash("Flag submitted. You are now the King!", "success")
        return True

    db.session.commit()
    if is_first:
        flash("Flag submitted. First blood! Bonus points added.", "success")
    else:
        flash("Flag submitted. Points added.", "success")
    return True


app = create_app()


if __name__ == "__main__":
    # `python app.py` sert l'app avec waitress (serveur WSGI de PRODUCTION,
    # cross-platform Windows/Linux). Passer FLASK_DEBUG=1 pour le serveur de
    # développement Flask (auto-reload, debug) - à n'utiliser qu'en local.
    import os

    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "80"))

    if os.environ.get("FLASK_DEBUG") == "1":
        app.run(host=host, port=port, debug=True)
    else:
        from waitress import serve

        print(f"Serving battleCTF (waitress, production) on http://{host}:{port}")
        serve(app, host=host, port=port)
