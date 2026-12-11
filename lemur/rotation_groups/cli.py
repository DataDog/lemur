"""
.. module: lemur.rotation_groups.cli
    :platform: unix
    :license: Apache, see LICENSE for more details.
"""

import sys

from flask_script import Manager

from lemur.rotation_groups import service

manager = Manager(usage="Rotation group helpers")


@manager.command
def check():
    """Read-only: list certificates whose [rotation-group:...] description tag disagrees with
    their rotation_group_id. Exits 1 when any are found."""
    found = service.mismatches()
    for certificate_id, tagged, stored in found:
        print(f"certificate {certificate_id}: tag={tagged} table={stored}")
    print(f"[+] {len(found)} mismatched certificates")
    if found:
        sys.exit(1)
