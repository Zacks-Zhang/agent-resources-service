"""Domain errors raised by the durable task kernel."""


class TaskKernelError(Exception):
    """Base class for expected task kernel failures."""


class IdempotencyConflictError(TaskKernelError):
    """An idempotency key was already used for a different request."""


class StaleLeaseError(TaskKernelError):
    """The caller no longer owns the exact task lease and fencing epochs."""


class InvalidTaskStateError(TaskKernelError):
    """The requested task transition is not allowed."""


class InvalidAttemptStateError(TaskKernelError):
    """The requested external attempt transition is not allowed."""


class ResolutionConflictError(TaskKernelError):
    """An unknown outcome already has different reconciliation evidence."""


class RevisionConflictError(TaskKernelError):
    """A command was based on a stale task revision."""


class ScopeViolationError(TaskKernelError):
    """The command identity differs from the transaction-local caller scope."""
