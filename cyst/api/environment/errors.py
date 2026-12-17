from deprecated.sphinx import versionadded


@versionadded(version="0.7.0")
class ConfigurationError(ValueError):
    """
    Raised when an environment can't be created or configured from what it was given: its plugins, its runtime settings,
    or its configuration items, e.g., an ID used twice or a reference to an item that doesn't exist. Nothing has run
    then, so the configuration can be fixed and the environment created again.

    It is a ValueError, so that the code catching the ValueErrors raised before 0.7.0 keeps working.
    """


@versionadded(version="0.7.0")
class InvalidKeyError(ValueError):
    """
    Raised when a key given to open something sealed doesn't open it, e.g., when data are read or decrypted with a wrong
    key (see :class:`cyst.api.environment.configuration.DataConfiguration`), as a failed decryption.
    """
