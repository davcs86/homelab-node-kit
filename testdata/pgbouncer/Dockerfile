# The platform's PgBouncer (PGDG package on Debian 13) for CI; the base digest and package version are pinned here only.
# pgdg.asc is PGDG's signing key, fingerprint B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8.
FROM debian:13.7-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
COPY pgdg.asc /usr/share/keyrings/pgdg.asc
RUN echo "deb [signed-by=/usr/share/keyrings/pgdg.asc] http://apt.postgresql.org/pub/repos/apt trixie-pgdg main" \
      >/etc/apt/sources.list.d/pgdg.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends pgbouncer=1.26.0-4.pgdg13+1 \
 && rm -rf /var/lib/apt/lists/*
USER postgres
ENTRYPOINT ["pgbouncer"]
CMD ["/etc/pgbouncer/ci/pgbouncer.ini"]
