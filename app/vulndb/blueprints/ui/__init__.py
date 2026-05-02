from flask import Blueprint

ui_bp = Blueprint("ui", __name__)

from . import views  # noqa: F401, E402
