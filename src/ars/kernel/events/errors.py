class EventKernelError(Exception):
    """Base class for durable event failures."""


class ReplayIntegrityError(EventKernelError):
    """The retained event log is not a continuous sequence."""


class ResyncRequiredError(ReplayIntegrityError):
    """The requested replay starts before the retained log."""


class StalePublisherError(EventKernelError):
    """A publisher lease was replaced before its marker write."""
