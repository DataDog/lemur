"""
.. module: lemur.rotation_groups.views
    :platform: unix
    :license: Apache, see LICENSE for more details.
"""

from flask import Blueprint
from flask_restful import Api

from lemur.auth.service import AuthenticatedResource
from lemur.common.schema import validate_schema
from lemur.common.utils import paginated_parser
from lemur.rotation_groups import service
from lemur.rotation_groups.schemas import (
    rotation_group_input_schema,
    rotation_group_output_schema,
    rotation_groups_output_schema,
)

mod = Blueprint("rotation_groups", __name__)
api = Api(mod)


class RotationGroupsList(AuthenticatedResource):
    """Defines the 'rotation_groups' endpoint"""

    @validate_schema(None, rotation_groups_output_schema)
    def get(self):
        """
        .. http:get:: /rotation_groups

           The current list of rotation groups and their certificates.

           :query sortBy: field to sort on
           :query sortDir: asc or desc
           :query page: int default is 1
           :query filter: key value pair format is k;v
           :query count: count number default is 10
           :statuscode 200: no error
        """
        parser = paginated_parser.copy()
        args = parser.parse_args()
        return service.render(args)

    @validate_schema(rotation_group_input_schema, rotation_group_output_schema)
    def post(self, data=None):
        """
        .. http:post:: /rotation_groups

           Create a rotation group. Certificates in it are renewed together: when one is due,
           the others with autorotation enabled and no replacement are renewed in the same run.

           :reqjson name: unique group name
           :reqjson description: optional description
           :reqjson certificates: list of {"id": <certificate id>}
           :statuscode 200: no error
        """
        return service.create(data["name"], data.get("description"), data.get("certificates"))


class RotationGroups(AuthenticatedResource):
    """Defines the 'rotation_groups/<id>' endpoint"""

    @validate_schema(None, rotation_group_output_schema)
    def get(self, rotation_group_id):
        group = service.get(rotation_group_id)
        if not group:
            return dict(message="Rotation group not found"), 404
        return group

    @validate_schema(rotation_group_input_schema, rotation_group_output_schema)
    def put(self, rotation_group_id, data=None):
        """
        .. http:put:: /rotation_groups/1

           Update a rotation group. Sending certificates replaces the member list.
        """
        if not service.get(rotation_group_id):
            return dict(message="Rotation group not found"), 404
        return service.update(
            rotation_group_id, data["name"], data.get("description"), data.get("certificates")
        )

    def delete(self, rotation_group_id):
        if not service.get(rotation_group_id):
            return dict(message="Rotation group not found"), 404
        service.delete(rotation_group_id)
        return {"result": True}


api.add_resource(RotationGroupsList, "/rotation_groups", endpoint="rotation_groups")
api.add_resource(
    RotationGroups, "/rotation_groups/<int:rotation_group_id>", endpoint="rotation_group"
)
