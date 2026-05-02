import enum
from datetime import datetime

from sqlalchemy import (
    Column, Integer, String, Text, ForeignKey,
    DateTime, Enum as SAEnum,
)
from sqlalchemy.dialects.postgresql import ARRAY, TEXT
from sqlalchemy.orm import relationship

from .database import Base


class SeverityEnum(str, enum.Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class Category(Base):
    __tablename__ = "categories"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    slug = Column(String(100), unique=True, nullable=False)
    description = Column(Text)

    vulnerabilities = relationship("Vulnerability", back_populates="category")

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "description": self.description,
        }


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True)
    slug = Column(String(200), unique=True, nullable=False, index=True)
    title = Column(String(300), nullable=False)
    category_id = Column(Integer, ForeignKey("categories.id"), nullable=False)
    parent_id = Column(Integer, ForeignKey("vulnerabilities.id"), nullable=True)
    severity = Column(SAEnum(SeverityEnum, values_callable=lambda obj: [e.value for e in obj]), nullable=False)
    platform_tags = Column(ARRAY(TEXT), default=[])
    description = Column(Text, nullable=False)
    impact = Column(Text, nullable=False)
    mitigations = Column(ARRAY(TEXT), default=[])
    cwe_ids = Column(ARRAY(TEXT), default=[])
    owasp_refs = Column(ARRAY(TEXT), default=[])
    cve_ids = Column(ARRAY(TEXT), default=[])
    scenario = Column(Text, nullable=True)
    references = Column(ARRAY(TEXT), default=[])
    tags = Column(ARRAY(TEXT), default=[])
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    category = relationship("Category", back_populates="vulnerabilities")
    parent = relationship("Vulnerability", remote_side=[id], back_populates="variants")
    variants = relationship("Vulnerability", back_populates="parent", order_by="Vulnerability.title")

    def to_dict(self, include_variants=False):
        d = {
            "id": self.id,
            "slug": self.slug,
            "title": self.title,
            "category": self.category.slug if self.category else None,
            "category_name": self.category.name if self.category else None,
            "severity": self.severity.value if self.severity else None,
            "platform_tags": self.platform_tags or [],
            "description": self.description,
            "impact": self.impact,
            "mitigations": self.mitigations or [],
            "cwe_ids": self.cwe_ids or [],
            "owasp_refs": self.owasp_refs or [],
            "cve_ids": self.cve_ids or [],
            "scenario": self.scenario,
            "references": self.references or [],
            "tags": self.tags or [],
            "parent_slug": self.parent.slug if self.parent else None,
            "parent_title": self.parent.title if self.parent else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
        if include_variants:
            d["variants"] = [v.to_dict() for v in self.variants]
        return d
