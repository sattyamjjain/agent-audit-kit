import os


class Settings:
    auth_key: str = os.getenv("AUTH_KEY") or "replace-me"
