"""One exception type, so a caller can tell 'the inputs are wrong' from a bug."""


class LoaderError(Exception):
    """An input is missing, malformed, unapproved or inconsistent. The message says which and where."""
