import hashlib
import os


def hash_password(password):
    """Derive the stored form of a new password."""
    salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 1000)
    return salt.hex() + ":" + derived.hex()
