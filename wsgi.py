"""
WSGI entry point.

Development:  flask --app wsgi run
Production:   waitress-serve --host 127.0.0.1 --port 8000 --call wsgi:create_production_app
              (always behind an HTTPS reverse proxy, see docs/06_Deployment_Guide.md)
"""
from app import create_app

# "flask --app wsgi ..." looks for an object called "app" in this module.
app = create_app()


def create_production_app():
    """Used by waitress with --call, so that production settings are always used."""
    return create_app("production")
