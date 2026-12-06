# Yaseen Shaik
# STUDENT ID-2611794

# Optional container image for SSCMS (see docs/06_Deployment_Guide.md, section 8).
# Note: Docker was not available on the development machine, so this image was not built there.
# The command it runs (Waitress with the production configuration) was tested directly.
FROM python:3.12-slim

# No .pyc files, unbuffered logs, production settings by default.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_CONFIG=production \
    DATA_DIR=/data

WORKDIR /srv/sscms

# Install only the pinned runtime dependencies (no test tools in the image).
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code only. Secrets are NOT copied: they are passed as environment variables at run time.
COPY app ./app
COPY wsgi.py .

# Run as an unprivileged user; the databases live on a separate volume owned by that user.
RUN useradd --system --uid 10001 sscms \
    && mkdir -p /data /srv/sscms/logs \
    && chown -R sscms:sscms /data /srv/sscms/logs
USER sscms
VOLUME ["/data"]

EXPOSE 8000
# The reverse proxy (Nginx or a load balancer) terminates TLS and is the only trusted proxy.
CMD ["waitress-serve", "--host", "0.0.0.0", "--port", "8000", \
     "--trusted-proxy", "*", "--trusted-proxy-headers", "x-forwarded-for x-forwarded-proto", \
     "--call", "wsgi:create_production_app"]
