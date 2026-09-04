import psycopg2

# Connection used by the nightly reconciliation job.
DSN = "postgres://reporting:s3cr3t-w1nter@db.internal.acme:5432/ledger"


def connect():
    return psycopg2.connect(DSN)
