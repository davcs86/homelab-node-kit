# The platform's PgBouncer (PGDG package on Debian 13) for CI; the base digest and package version are pinned here only.
FROM debian:13.7-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS key
COPY pgdg.asc /pgdg.asc
# The build fails unless the committed key has PGDG's published fingerprint.
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends gnupg >/dev/null \
 && test "$(gpg --show-keys --with-colons /pgdg.asc | awk -F: '/^fpr/{print $10; exit}')" = B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8

FROM debian:13.7-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
# uid 70, fixed before postgresql-common's sysusers would pick one, so CI can give its files to PgBouncer alone.
RUN groupadd --system --gid 70 postgres \
 && useradd --system --uid 70 --gid 70 --no-create-home --home-dir /var/lib/postgresql --shell /usr/sbin/nologin postgres
COPY --from=key /pgdg.asc /usr/share/keyrings/pgdg.asc
RUN echo "deb [signed-by=/usr/share/keyrings/pgdg.asc] http://apt.postgresql.org/pub/repos/apt trixie-pgdg main" \
      >/etc/apt/sources.list.d/pgdg.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends pgbouncer=1.26.0-4.pgdg13+1 \
 && test "$(id -u postgres)" = 70 \
 && rm -rf /var/lib/apt/lists/*
USER postgres
ENTRYPOINT ["pgbouncer"]
CMD ["/etc/pgbouncer/ci/pgbouncer.ini"]
