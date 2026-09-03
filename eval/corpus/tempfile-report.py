import os


def write_report(rows):
    """Build the nightly CSV before it is uploaded to the archive."""
    path = "/tmp/report.csv"
    with open(path, "w") as handle:
        for row in rows:
            handle.write(",".join(str(value) for value in row) + "\n")
    os.chmod(path, 0o777)
    return path
