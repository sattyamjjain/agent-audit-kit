LOCAL = ("localhost", "127.0.0.1", "::1")


def is_local(host: str) -> bool:
    return host.split(":")[0] in LOCAL
