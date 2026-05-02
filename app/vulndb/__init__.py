from flask import Flask
from .config import Config
from .database import init_db


def create_app():
    app = Flask(__name__, template_folder="templates")
    app.config.from_object(Config)

    init_db(app)

    from .blueprints.api import api_bp
    from .blueprints.ui import ui_bp

    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(ui_bp)

    return app
