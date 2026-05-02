import os


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret")
    DATABASE_URL = os.environ.get(
        "DATABASE_URL",
        "postgresql://vulndb:vulndb_secret@localhost:5432/vulndb",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
