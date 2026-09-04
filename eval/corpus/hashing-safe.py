import argon2

_hasher = argon2.PasswordHasher(memory_cost=19456, time_cost=2, parallelism=1)


def store_password(password):
    """Hash a password before writing it to the accounts table."""
    return _hasher.hash(password)
