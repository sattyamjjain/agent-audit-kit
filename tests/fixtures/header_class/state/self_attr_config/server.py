"""The attribute the import reads comes from the environment and the app's config."""

import importlib
import os

from config import settings


class Loader:
    def __init__(self, request):
        self.caller = request.headers["x-caller"]
        self.spec = os.environ["PLUGIN"]
        self.fallback = settings.plugin

    def load(self):
        return importlib.import_module(self.spec or self.fallback).Plugin()
