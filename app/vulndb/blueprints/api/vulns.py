from flask import jsonify, request
from sqlalchemy import func

from ...database import db_session
from ...models import Vulnerability, Category, SeverityEnum
from . import api_bp


def _parse_pagination():
    try:
        page = max(1, int(request.args.get("page", 1)))
        page_size = min(100, max(1, int(request.args.get("page_size", 20))))
    except (ValueError, TypeError):
        page, page_size = 1, 20
    return page, page_size


@api_bp.route("/vulns", methods=["GET"])
def list_vulns():
    query = db_session.query(Vulnerability)

    category = request.args.get("category")
    severity = request.args.get("severity")
    platform = request.args.get("platform")
    parent_only = request.args.get("parent_only", "false").lower() == "true"
    tag = request.args.get("tag")

    if category:
        query = query.join(Category).filter(Category.slug == category)
    if severity:
        try:
            sev = SeverityEnum(severity)
            query = query.filter(Vulnerability.severity == sev)
        except ValueError:
            pass
    if platform:
        query = query.filter(Vulnerability.platform_tags.any(platform))
    if parent_only:
        query = query.filter(Vulnerability.parent_id.is_(None))
    if tag:
        query = query.filter(Vulnerability.tags.any(tag))

    query = query.order_by(Vulnerability.category_id, Vulnerability.title)

    page, page_size = _parse_pagination()
    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()

    return jsonify({
        "total": total,
        "page": page,
        "page_size": page_size,
        "data": [v.to_dict() for v in items],
    })


@api_bp.route("/vulns/<slug>", methods=["GET"])
def get_vuln(slug):
    vuln = db_session.query(Vulnerability).filter_by(slug=slug).first()
    if not vuln:
        return jsonify({"error": "Not found"}), 404
    return jsonify(vuln.to_dict(include_variants=True))


@api_bp.route("/stats", methods=["GET"])
def stats():
    by_category = (
        db_session.query(Category.name, Category.slug, func.count(Vulnerability.id))
        .join(Vulnerability)
        .group_by(Category.id)
        .all()
    )
    by_severity = (
        db_session.query(Vulnerability.severity, func.count(Vulnerability.id))
        .group_by(Vulnerability.severity)
        .all()
    )
    total = db_session.query(func.count(Vulnerability.id)).scalar()

    return jsonify({
        "total": total,
        "by_category": [{"name": r[0], "slug": r[1], "count": r[2]} for r in by_category],
        "by_severity": [{"severity": r[0].value, "count": r[1]} for r in by_severity],
    })
