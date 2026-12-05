"""No JOSE library imported here, so an alg-shaped literal is not read."""


def options():
    return dict(algorithm="RS512")
