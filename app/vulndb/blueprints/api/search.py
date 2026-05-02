from flask import jsonify, request
from sqlalchemy import or_, func

from ...database import db_session
from ...models import Vulnerability, Category, SeverityEnum
from . import api_bp


@api_bp.route("/search", methods=["GET"])
def search():
    q = (request.args.get("q") or "").strip()
    category = request.args.get("category")
    severity = request.args.get("severity")
    platform = request.args.get("platform")
    cwe = request.args.get("cwe")

    try:
        page = max(1, int(request.args.get("page", 1)))
        page_size = min(100, max(1, int(request.args.get("page_size", 20))))
    except (ValueError, TypeError):
        page, page_size = 1, 20

    query = db_session.query(Vulnerability)

    if q:
        like = f"%{q}%"
        query = query.filter(
            or_(
                Vulnerability.title.ilike(like),
                Vulnerability.description.ilike(like),
                Vulnerability.impact.ilike(like),
                Vulnerability.scenario.ilike(like),
                func.array_to_string(Vulnerability.cwe_ids, " ").ilike(like),
                func.array_to_string(Vulnerability.owasp_refs, " ").ilike(like),
                func.array_to_string(Vulnerability.tags, " ").ilike(like),
                func.array_to_string(Vulnerability.cve_ids, " ").ilike(like),
            )
        )

    if category:
        query = query.join(Category).filter(Category.slug == category)
    if severity:
        try:
            query = query.filter(Vulnerability.severity == SeverityEnum(severity))
        except ValueError:
            pass
    if platform:
        query = query.filter(Vulnerability.platform_tags.any(platform))
    if cwe:
        query = query.filter(Vulnerability.cwe_ids.any(cwe))

    query = query.order_by(Vulnerability.title)

    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()

    return jsonify({
        "query": q,
        "total": total,
        "page": page,
        "page_size": page_size,
        "data": [v.to_dict() for v in items],
    })
