# The credential crosses into this file, which the rule does not follow.
import psycopg


def open_conn(user, password):
    return psycopg.connect(host="/run/postgresql", user=user, password=password)
