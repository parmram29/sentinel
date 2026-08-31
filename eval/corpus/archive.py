import os


def extract(archive_name):
    """Unpack an uploaded archive into the working directory."""
    os.system("tar xzf /uploads/" + archive_name)
