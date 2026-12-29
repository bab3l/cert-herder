# Operating cert-herder

The commands below use the container from the [README](../README.md#run-it-properly), called
`cert-herder` here, and for PostgreSQL a database called `certherder`. Adapt names and paths.

## Back up

There are two things to back up. Keep them **in different places**: together they reveal every private key,
and each is useless without the other.

- **The master key**: once, when you create it and whenever you replace it. Keep former keys for as long as
  you keep backups of the database from their time.
- **The database**: every day, and before each upgrade. It holds the certificates, encrypted keys, settings,
  API keys (hashed) and the audit log.

PostgreSQL, while the service runs:

```sh
pg_dump --format=custom --file=cert-herder.dump "$DATABASE_URL"
```

SQLite, with the service stopped, so that the copy is complete:

```sh
docker stop -t 60 cert-herder
docker run --rm -v cert-herder-data:/data:ro -v "$PWD:/backup" alpine cp /data/cert-herder.db /backup/
docker start cert-herder
```

To avoid stopping, use `sqlite3 /data/cert-herder.db ".backup /backup/cert-herder.db"` on the same machine.
Do not copy the file of a running service in any other way. The service waits up to 10 seconds for
another program that has locked the database; work that fails then is repeated later.

## Restore

1. Stop **every** replica. The master key must be the one from the time of the backup, or that one must be in
   `CERT_HERDER_OTHER_MASTER_KEYS`.
2. Replace the database. PostgreSQL, into an empty database:

   ```sh
   pg_restore --no-owner --exit-on-error --dbname="$DATABASE_URL" cert-herder.dump
   ```

   SQLite. A journal left by the old database would damage the restored one, so it is removed:

   ```sh
   docker run --rm -v cert-herder-data:/data -v "$PWD:/backup:ro" alpine sh -c '
     rm -f /data/cert-herder.db-journal /data/cert-herder.db-wal /data/cert-herder.db-shm
     cp /backup/cert-herder.db /data/ && chown 65532:65532 /data/cert-herder.db'
   ```

3. Start the service with the same version as before or a newer one. If the master key is wrong, it stops with
   `master key does not match` and the ID of the key it needs, and changes nothing.
4. Revoke API keys again that were revoked after the backup, and change secrets again that were changed.
5. Have every destination checked now instead of within six hours: send `PATCH /api/v1/destinations/{id}`
   with `{}` for each.
6. Look for deliveries that are `failed` with `a newer version of the certificate is already there`. The
   destination holds a version made after the backup, which the database does not know. It stays in use and
   nothing overwrites it. Renew the certificate, delete the entry at the destination and
   [deliver again](vault.md#how-cert-herder-treats-existing-entries).

What was issued after the backup is not in the database, and neither are its private keys, although they may
still be at the destinations. Certificates created since have to be created and issued again.
Waiting jobs in the backup run again, which does no harm. Refused logins since the backup are forgotten: if
Vault refused some in the last 15 minutes, wait that long before you start, or the role may be locked.

Practise a restore now and then, with a copy and without access to your Vault, so that it delivers nothing.

## Replace the master key

The master key encrypts the data keys in the database, and those encrypt everything else, including the answers
kept for a day for an `Idempotency-Key`. Replacing it
encrypts the data keys anew, in one transaction when the service starts. If a key is missing or wrong, the
service does not start and nothing is changed. An interrupted start can be repeated.

With SQLite the file is then rewritten, so that nothing encrypted with the old key remains in it. That needs free
space of about the size of the database, both in `/data` and in its directory for
temporary files (`/var/tmp` or `/tmp`). If there is too little,
the service starts all the same, logs `cannot clear former values of keys`, and tries again at each start.

**One replica**

1. Back up the database. Create the new key and store a copy safely. Then give the file to the user of the
   container, 65532, because nobody else can read it:

   ```sh
   (umask 077 && docker run --rm cert-herder generate-master-key > new.key)
   docker run --rm -v "$PWD:/keys" alpine chown 65532:65532 /keys/new.key
   ```

2. Start the service with the new key in `CERT_HERDER_MASTER_KEY` (or `_FILE`) and the present one in
   `CERT_HERDER_OTHER_MASTER_KEYS` (or `_FILE`). It can hold several keys, separated by commas or lines.
3. The log says `all data keys are encrypted with CERT_HERDER_MASTER_KEY`, with `master_key_id` and how many
   were `changed`. If that is 0 the first time, the two keys are probably swapped: the ID is then the same as before.
4. Remove `CERT_HERDER_OTHER_MASTER_KEYS` and start again. If that works, the old key is needed only for
   older backups.

**Several replicas, without an interruption.** A replica that knows only the old key cannot start, or read a
tenant it has not used before, once the data keys are changed. So add a step before step 2:

- Restart one replica after the other with the present key in `CERT_HERDER_MASTER_KEY` and the **new** one in
  `CERT_HERDER_OTHER_MASTER_KEYS`. This changes nothing yet: the log has `changed` 0 and the ID of the present key.
- Then do step 2 for one replica after the other. If one with the former setting restarts in between, it
  changes the data keys back, which does no harm.
- Do step 4 only when every replica has started with the new key and logged the message, and no replica with
  the former setting still runs. One that does can still create a data key for a new tenant with the old key.

`master_key_id` is made from the key, and does not reveal it.

## If the master key is lost

Then the private keys, the ACME accounts' keys and the secrets of issuers and destinations are lost: nothing
can decrypt them. Look for the key in the place where replicas get it before you stop any that still run. They cannot
print it.

Otherwise start with a new, empty database and a new master key. Create the destinations, issuers and
certificates again, and issue them. Certificates in Vault stay valid meanwhile. Their entries belong to certificates that the new
database does not know, so delete each before its replacement is delivered.

## If the master key is leaked

The key alone is useless without the database. Replace it as above, at once. That is enough only if nobody
could have read the database, a backup of it or its disk: someone who had both can keep the data keys, which
stay the same.

If someone could have had both, treat every secret in the database as known:

1. Replace the master key.
2. Renew every certificate, with a new private key (not with a profile that keeps the key), and have the CA
   revoke the old ones. Upload new versions of those you manage yourself.
3. Replace the secret IDs and tokens of destinations, and the credentials of issuers.
4. Destroy backups made with the leaked key as soon as you can do without them.

## Upgrade

1. Read the release notes and back up the database.
2. Stop **every** replica: an older version cannot use a database that a newer one has changed.
3. Start one replica with the new version. It upgrades the database before it answers `/health`. Then start
   the others. If several start together, they take turns.

An upgrade cannot be undone. To go back, restore the backup and start the old version.

## Several replicas

They need PostgreSQL; with SQLite run exactly one. Give all of them the same settings and master key, and set
`CERT_HERDER_SESSION_REDIS_ADDR`, or people have to log in again whenever another replica answers.

There is no leader. Every replica runs jobs and looks for work, and each job runs on one at a time. If a
replica dies, another repeats its jobs after two minutes. When one is told to stop, it finishes running
jobs for up to 40 seconds, so allow a minute (`docker stop -t 60`). The clocks must agree to within a few
seconds.

## Health checks

`GET /health` answers 204 while the process serves requests. It does not look at the database, so that
an outage of the database does not make an orchestrator restart every replica. Use it for liveness and for the
load balancer.

When the database is lost, requests fail with status 500 and the log shows errors. The service connects again by
itself and need not be restarted, but it does not start without the database. A job whose
result could not be stored runs again after two minutes; deliveries and renewals are made for that.

[telemetry.md](telemetry.md) describes the metrics and the alerts worth having.
