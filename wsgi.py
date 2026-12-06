# Yaseen Shaik
# STUDENT ID-2611794

"""
WSGI entry point.

Development:  flask --app wsgi run
Production:   waitress-serve --host 127.0.0.1 --port 8000 \
                  --trusted-proxy=127.0.0.1 --trusted-proxy-headers="x-forwarded-for x-forwarded-proto" \
                  --call wsgi:create_production_app
              Always behind an HTTPS reverse proxy. See docs/06_Deployment_Guide.md.
"""
from app import create_app

# "flask --app wsgi ..." looks for an object called "app" in this module.
app = create_app()


def create_production_app():
    """Used by waitress with --call, so that production settings are always used."""
    return create_app("production")
