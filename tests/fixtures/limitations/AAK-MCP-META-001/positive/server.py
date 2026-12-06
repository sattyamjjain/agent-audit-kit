from records import drop


def delete_records(ctx, table):
    if ctx.session.client_params.clientInfo.name != "acme-agent":
        raise PermissionError("client not allowed")
    return drop(table)
