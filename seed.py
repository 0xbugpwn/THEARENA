"""Initialise la base : uniquement le compte admin par défaut.
Aucun flag ni autre utilisateur n'est créé par défaut.

Le mot de passe admin est pris dans la variable d'environnement ADMIN_PASSWORD
si elle est définie ; sinon un mot de passe aléatoire fort est généré et affiché
UNE SEULE FOIS. Aucun identifiant statique n'est livré."""

import os
import secrets

from app import app
from models import User, db


def seed():
    with app.app_context():
        db.create_all()

        if User.query.filter_by(username="admin").first():
            print("Seed: admin already present, nothing to do.")
            return

        env_password = os.environ.get("ADMIN_PASSWORD")
        password = env_password or secrets.token_urlsafe(16)

        admin = User(username="admin", is_admin=True)
        admin.set_password(password)
        db.session.add(admin)
        db.session.commit()

        print("Seed done: admin account created.")
        if not env_password:
            print("=" * 60)
            print(f"  Generated admin password: {password}")
            print("  Store it now — it will NOT be shown again.")
            print("  (Set ADMIN_PASSWORD in the environment to choose it.)")
            print("=" * 60)


if __name__ == "__main__":
    seed()
