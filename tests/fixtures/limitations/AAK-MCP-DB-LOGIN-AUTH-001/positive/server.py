import psycopg


def handle(request):
    user, _, password = request.headers.get("authorization", "").partition(":")
    return psycopg.connect(host="/run/postgresql", user=user, password=password)
