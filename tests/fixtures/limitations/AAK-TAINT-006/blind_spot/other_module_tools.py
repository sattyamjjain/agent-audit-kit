import pickle


def load_state(blob: bytes) -> object:
    """Restore saved state."""
    return pickle.loads(blob)
