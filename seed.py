"""Initialise la base : uniquement le compte admin par défaut (admin/admin).
Aucun flag ni autre utilisateur n'est créé par défaut."""

from app import app
from models import User, db


def seed():
    with app.app_context():
        db.create_all()

        if not User.query.filter_by(username="admin").first():
            admin = User(username="admin", is_admin=True)
            admin.set_password("admin")
            db.session.add(admin)
            db.session.commit()
            print("Seed done: default admin/admin created.")
        else:
            print("Seed: admin already present, nothing to do.")


if __name__ == "__main__":
    seed()
