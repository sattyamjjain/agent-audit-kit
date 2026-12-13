# AAK-DB-DEFAULT-CRED-001

**Database published beyond loopback with a password anyone can guess**

| Field | Value |
|---|---|
| Severity | CRITICAL for a guessable superuser; HIGH for a guessable application user |
| Category | `TRUST_BOUNDARY` |
| Shipped | v0.7.5 |
| Scanner | `agent_audit_kit/scanners/database_default_creds.py` |
| Table | `agent_audit_kit/data/database_default_creds.yaml` |
| CVE | CVE-2026-150649 (Letta's `compose.yaml` through 0.16.8, NVD CVSS 4.0 9.3) |
| CWE | CWE-1393 (Use of Default Password), CWE-521 (Weak Password Requirements) |
| OWASP Agentic | ASI03 (Identity and Privilege Abuse) |

## What the images do

The official database images create their accounts on the container's first
start, from its environment. Read on 2026-12-13 from each image's own page:

| Engine | Images | Superuser | Application user | Empty password |
|---|---|---|---|---|
| [PostgreSQL](https://hub.docker.com/_/postgres) | `postgres`, `pgvector/pgvector`, `ankane/pgvector`, `timescale/timescaledb`, `timescale/timescaledb-ha`, `postgis/postgis` | `POSTGRES_USER` (default `postgres`), `POSTGRES_PASSWORD`; the database `POSTGRES_DB` defaults to the user name | none | refused: the image does not start |
| [MySQL](https://hub.docker.com/_/mysql) | `mysql` | `root`, `MYSQL_ROOT_PASSWORD`, reachable from any host unless `MYSQL_ROOT_HOST` is `localhost` | `MYSQL_USER`, `MYSQL_PASSWORD` | root only, when `MYSQL_ALLOW_EMPTY_PASSWORD` has any non-empty value |
| [MariaDB](https://hub.docker.com/_/mariadb) ([its variables](https://mariadb.com/kb/en/mariadb-server-docker-official-image-environment-variables/)) | `mariadb` | `root`, `MARIADB_ROOT_PASSWORD` or `MYSQL_ROOT_PASSWORD` | `MARIADB_USER` / `MYSQL_USER`, `MARIADB_PASSWORD` / `MYSQL_PASSWORD` | root only, with `MARIADB_ALLOW_EMPTY_ROOT_PASSWORD` or `MYSQL_ALLOW_EMPTY_PASSWORD` |
| [MongoDB](https://hub.docker.com/_/mongo) | `mongo` | `MONGO_INITDB_ROOT_USERNAME`, `MONGO_INITDB_ROOT_PASSWORD` | none | no account is created |

The pgvector, TimescaleDB and PostGIS images are the Postgres image with an
extension added, and their pages say to run them the same way. Every image reads
a `<NAME>_FILE` variable in place of `<NAME>` to take the value from a file, and
MariaDB a `_HASH` variable for a password hash. A random root password
(`MYSQL_RANDOM_ROOT_PASSWORD`, `MARIADB_RANDOM_ROOT_PASSWORD`) replaces any root
password the environment sets.

## What it catches

A compose service running one of these images whose environment gives an
account a password anyone can guess, while the service publishes a port beyond
loopback or runs on the host's network:

- the password is the account's user name, or its database name;
- the password is on the table's short list of stock passwords (`postgres`,
  `password`, `changeme`, `secret`, `admin`, `root`, `example`, `test`, the
  images' documented examples `mysecretpassword` and `my-secret-pw`, and the
  engines' names), compared case-insensitively;
- MySQL's or MariaDB's root password is empty or unset and the allow-empty
  switch is set.

Values are read as Compose reads them. `${VAR:-x}` and `${VAR-x}` count as `x`,
since Compose uses `x` whenever `VAR` is unset: Letta's
`POSTGRES_PASSWORD=${LETTA_PG_PASSWORD:-letta}` is the password `letta` on any
machine that has not set `LETTA_PG_PASSWORD`, the same as its user
`${LETTA_PG_USER:-letta}`. A port entry that names only the container port
(`"3306"`) counts as published, since Docker then publishes it on a random host
port on every interface.

A guessable superuser (Postgres' `POSTGRES_USER`, MySQL's and MariaDB's `root`,
MongoDB's root user) is CRITICAL: a Postgres superuser runs operating-system
commands through `COPY ... FROM PROGRAM`. A guessable application user is HIGH.
A service with both is reported once, for the superuser, on the line of the
published port.

## What it leaves alone

- A port published on `127.0.0.1`, `[::1]` or `localhost`, or only `expose:`d.
- A password that needs a variable with no fallback (`${VAR}`, `$VAR`,
  `${VAR:?message}`), a key with no value (Compose takes it from the shell), a
  `_FILE` variable, or a MariaDB password hash: the file does not decide them.
- An empty password the image refuses (Postgres), and an account the image does
  not create (an application user or a MongoDB root user with no password).
- A random root password, and a MySQL or MariaDB root user kept to `localhost`.
- A Postgres service with `POSTGRES_HOST_AUTH_METHOD=trust`, which asks for no
  password at all: AAK-PG-HBA-NOPASS-001 reports it.

## What it does not see

- `env_file` files and `.env` files: a weak password set there is not read.
- Kubernetes manifests and Helm values.
- A YAML merge key (`<<:`) in a service's `environment`.
- Fallbacks nested more than eight deep.
- An image built on one of these that is not in the table (Bitnami's, Supabase's).
- An init script in `/docker-entrypoint-initdb.d` that changes a password after
  the first start: the service is still reported.

## Fix

Give each account a long random password from a secret store, read through the
image's `_FILE` variable (`POSTGRES_PASSWORD_FILE: /run/secrets/db_password`) or
a variable with no fallback (`${DB_PASSWORD:?set DB_PASSWORD}`), and publish the
port on `127.0.0.1` or not at all, so only the services that need the database
reach it.
