"""The comparison is two assignments away from the read."""
from records import drop


def delete_records(ctx, table):
    info = ctx.session.client_params.clientInfo
    name = info.name
    if name != "acme-agent":
        raise PermissionError("client not allowed")
    return drop(table)
