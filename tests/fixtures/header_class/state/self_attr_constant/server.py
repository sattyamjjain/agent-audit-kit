"""The header is kept on `self`, but the attribute the import reads holds a constant."""

import importlib


class Loader:
    def __init__(self, request):
        self.caller = request.headers["x-caller"]
        self.spec = "myapp.plugins.default"

    def load(self):
        return importlib.import_module(self.spec).Plugin()
