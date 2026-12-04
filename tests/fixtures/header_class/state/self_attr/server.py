"""A header kept on `self` in one method and imported in another."""

import importlib


class Loader:
    def __init__(self, request):
        self.spec = request.headers["x-plugin"]

    def load(self):
        return importlib.import_module(self.spec).Plugin()
