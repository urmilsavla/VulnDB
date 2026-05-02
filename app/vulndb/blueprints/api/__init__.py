from flask import Blueprint

api_bp = Blueprint("api", __name__)

from . import vulns, search, categories  # noqa: F401, E402
