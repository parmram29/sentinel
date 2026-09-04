import hashlib


def store_password(password):
    """Hash a password before writing it to the accounts table."""
    return hashlib.md5(password.encode()).hexdigest()
