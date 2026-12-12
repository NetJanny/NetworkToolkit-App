"""Errors with a message that can be shown to the user as it is."""


class CameraError(Exception):
    """The camera refused, didn't answer, or answered with something unexpected."""


class LoginError(CameraError):
    """Wrong user name or password. Never retried: cameras lock the account after a few tries."""
