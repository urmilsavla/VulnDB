"""initial schema

Revision ID: 001
Revises:
Create Date: 2024-01-01 00:00:00.000000
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ARRAY, TEXT

revision = "001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "categories",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("slug", sa.String(100), unique=True, nullable=False),
        sa.Column("description", sa.Text()),
    )

    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("slug", sa.String(200), unique=True, nullable=False, index=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("category_id", sa.Integer(), sa.ForeignKey("categories.id"), nullable=False),
        sa.Column("parent_id", sa.Integer(), sa.ForeignKey("vulnerabilities.id"), nullable=True),
        sa.Column("severity", sa.Enum("Critical", "High", "Medium", "Low", "Informational", name="severityenum"), nullable=False),
        sa.Column("platform_tags", ARRAY(TEXT), nullable=True),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("impact", sa.Text(), nullable=False),
        sa.Column("mitigations", ARRAY(TEXT), nullable=True),
        sa.Column("cwe_ids", ARRAY(TEXT), nullable=True),
        sa.Column("owasp_refs", ARRAY(TEXT), nullable=True),
        sa.Column("cve_ids", ARRAY(TEXT), nullable=True),
        sa.Column("scenario", sa.Text(), nullable=True),
        sa.Column("references", ARRAY(TEXT), nullable=True),
        sa.Column("tags", ARRAY(TEXT), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
    )


def downgrade():
    op.drop_table("vulnerabilities")
    op.drop_table("categories")
    op.execute("DROP TYPE IF EXISTS severityenum")
