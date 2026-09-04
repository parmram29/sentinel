import pymysql

# Read replica for the weekly analytics rollup.
DSN = "mysql://analytics:Rr4nB8vJ3wL6hD@replica.internal.acme:3306/events"


def connect():
    return pymysql.connect(DSN)
