from db import open_conn


def handle(request):
    user, _, password = request.headers.get("authorization", "").partition(":")
    return open_conn(user, password)
