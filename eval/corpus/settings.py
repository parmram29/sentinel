import os

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DATABASE_PASSWORD = os.environ.get("DB_PASSWORD")
ALLOWED_HOSTS = ["acme.com", "www.acme.com"]
DEBUG = os.environ.get("DEBUG", "false").lower() == "true"
