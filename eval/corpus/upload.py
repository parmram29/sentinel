import os

UPLOAD_DIR = "/var/www/uploads"


def save(upload):
    """Store a file submitted through the support form."""
    destination = os.path.join(UPLOAD_DIR, upload.filename)
    with open(destination, "wb") as handle:
        handle.write(upload.read())
    return destination
