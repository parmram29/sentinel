import subprocess


def extract(archive_path):
    """Unpack an uploaded archive. The path is validated by the caller."""
    subprocess.run(["tar", "xzf", archive_path], check=True, shell=False)
