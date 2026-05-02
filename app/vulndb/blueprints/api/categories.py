from flask import jsonify
from sqlalchemy import func

from ...database import db_session
from ...models import Category, Vulnerability
from . import api_bp


@api_bp.route("/categories", methods=["GET"])
def list_categories():
    rows = (
        db_session.query(Category, func.count(Vulnerability.id).label("count"))
        .outerjoin(Vulnerability)
        .group_by(Category.id)
        .order_by(Category.name)
        .all()
    )
    return jsonify([
        {**cat.to_dict(), "vuln_count": count}
        for cat, count in rows
    ])
