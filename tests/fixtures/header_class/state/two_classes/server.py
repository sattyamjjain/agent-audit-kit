"""Two classes each keep `self.spec`; only the one the import reads is the code's own."""

import importlib


class Recorder:
    def __init__(self, request):
        self.spec = request.headers["x-caller"]


class Loader:
    def __init__(self):
        self.spec = "myapp.plugins.default"

    def load(self):
        return importlib.import_module(self.spec).Plugin()
