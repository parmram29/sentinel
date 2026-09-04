import pickle


def restore(blob):
    """Rebuild a session object from the cookie payload."""
    return pickle.loads(blob)
