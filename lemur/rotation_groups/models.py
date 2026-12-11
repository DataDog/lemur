"""
.. module: lemur.rotation_groups.models
    :platform: unix
    :synopsis: Certificates that Lemur renews together in the same scheduled run.
    :license: Apache, see LICENSE for more details.
"""

from sqlalchemy import Column, DefaultClause, Integer, String, func
from sqlalchemy.orm import relationship
from sqlalchemy_utils.types.arrow import ArrowType

from lemur.database import db


class RotationGroup(db.Model):
    __tablename__ = "rotation_groups"
    id = Column(Integer, primary_key=True)
    name = Column(String(128), unique=True, nullable=False)
    description = Column(String(1024))
    date_created = Column(ArrowType, DefaultClause(func.now()), nullable=False)

    certificates = relationship("Certificate", back_populates="rotation_group")

    def __repr__(self):
        return f"RotationGroup(name={self.name})"
