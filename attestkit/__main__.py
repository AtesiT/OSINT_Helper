"""Allow ``python -m attestkit`` to behave like the ``attest`` script."""

from .cli import entrypoint

if __name__ == "__main__":
    entrypoint()
