import torch


def restore(path: str) -> object:
    """Load a checkpoint someone uploaded."""
    return torch.load(path, weights_only=False)
