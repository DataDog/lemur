"""
.. module: lemur.rotation_groups.schemas
    :platform: unix
    :license: Apache, see LICENSE for more details.
"""

from marshmallow import fields

from lemur.common.fields import ArrowDateTime
from lemur.common.schema import LemurInputSchema, LemurOutputSchema
from lemur.schemas import AssociatedCertificateSchema


class RotationGroupMemberOutputSchema(LemurOutputSchema):
    __envelope__ = False
    id = fields.Integer()
    name = fields.String()
    cn = fields.String()
    key_type = fields.String()
    rotation = fields.Boolean()
    not_after = ArrowDateTime()


class RotationGroupOutputSchema(LemurOutputSchema):
    id = fields.Integer()
    name = fields.String()
    description = fields.String()
    date_created = ArrowDateTime()
    certificates = fields.Nested(RotationGroupMemberOutputSchema, many=True)


class RotationGroupNestedOutputSchema(LemurOutputSchema):
    __envelope__ = False
    id = fields.Integer()
    name = fields.String()


class RotationGroupInputSchema(LemurInputSchema):
    name = fields.String(required=True)
    description = fields.String(allow_none=True)
    certificates = fields.Nested(AssociatedCertificateSchema, many=True)


rotation_group_input_schema = RotationGroupInputSchema()
rotation_group_output_schema = RotationGroupOutputSchema()
rotation_groups_output_schema = RotationGroupOutputSchema(many=True)
