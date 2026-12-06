"""The comparison is made in a helper."""
from records import drop

TRUSTED_CLIENTS = {"acme-agent"}


def trusted(info) -> bool:
    return info.name in TRUSTED_CLIENTS


def delete_records(ctx, table):
    if not trusted(ctx.session.client_params.clientInfo):
        raise PermissionError("client not allowed")
    return drop(table)
