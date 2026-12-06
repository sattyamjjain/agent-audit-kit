"""Where AgentAuditKit keeps its per-user files: `AAK_HOME`, else `~/.agent-audit-kit`.

The directory was spelt out in each module that wrote under it: the three offline
feeds' caches, the vulnerability database, the `aak watch-cve` state, the notify
config and the proxy's PID file and logs. `vuln_db` and `feeds` worked it out when
they were imported, and only `feeds` honoured `AAK_HOME`, so a CI image that set
`AAK_HOME=/opt/aak` to carry its feeds still scanned with the ones under HOME.
`aak_home()` is now the one answer, read each time a path is needed, so a variable
set after import (as the tests set HOME) is honoured too.

`tests/test_paths.py` fails on a module that joins the directory name to a home
directory itself.
"""

from __future__ import annotations

import os
from pathlib import Path

__all__ = ["DIR_NAME", "aak_home"]

#: The directory's name under the user's home when `AAK_HOME` is not set.
DIR_NAME = ".agent-audit-kit"


def aak_home() -> Path:
    """The directory AAK keeps its per-user files in.

    `AAK_HOME` when it is set and not empty (a leading `~` is expanded), else
    `~/.agent-audit-kit`. Nothing is created: a writer makes the directory when it
    first writes there.
    """
    value = os.environ.get("AAK_HOME")
    if value:
        return Path(value).expanduser()
    return Path.home() / DIR_NAME
