"""
Combined retention policy for :class:`axes.models.AccessFailureLog` records.

The policy combines three independent limits, each of which can be disabled
by setting it to ``None``:

* ``retention_days`` removes records older than the given number of days,
* ``per_user_limit`` keeps at most that many records for each username,
* ``total_limit`` keeps at most that many records in the whole table.

Only positive integers are accepted as limits. Configuration values are
validated both by the Django system check framework (see ``axes.checks``)
and at pruning time, so an invalid policy can never silently delete an
unexpected set of records.
"""

from dataclasses import dataclass, field
from typing import Optional


class FailureLogRetentionError(ValueError):
    """Raised when a failure log retention setting has an invalid value."""


# Stable ordering used both for selecting the records to keep and for
# deleting deterministic batches: newest attempts first, with the primary
# key as a tie breaker for identical attempt times.
RETENTION_ORDERING = ("-attempt_time", "-pk")


@dataclass(frozen=True)
class FailureLogRetentionPolicy:
    """The enabled retention limits for access failure logs."""

    retention_days: Optional[int] = None
    per_user_limit: Optional[int] = None
    total_limit: Optional[int] = None

    @classmethod
    def from_settings(cls, settings) -> "FailureLogRetentionPolicy":
        return cls(
            retention_days=getattr(
                settings, "AXES_ACCESS_FAILURE_LOG_RETENTION_DAYS", None
            ),
            per_user_limit=getattr(
                settings, "AXES_ACCESS_FAILURE_LOG_PER_USER_LIMIT", None
            ),
            total_limit=getattr(settings, "AXES_ACCESS_FAILURE_LOG_TOTAL_LIMIT", None),
        )

    def is_enabled(self) -> bool:
        return (
            self.retention_days is not None
            or self.per_user_limit is not None
            or self.total_limit is not None
        )

    def validate(self) -> None:
        """Raise :class:`FailureLogRetentionError` on invalid limit values."""

        for setting_name, value in (
            ("AXES_ACCESS_FAILURE_LOG_RETENTION_DAYS", self.retention_days),
            ("AXES_ACCESS_FAILURE_LOG_PER_USER_LIMIT", self.per_user_limit),
            ("AXES_ACCESS_FAILURE_LOG_TOTAL_LIMIT", self.total_limit),
        ):
            if value is None:
                continue
            # ``bool`` is a subclass of ``int``; True/False are not valid limits.
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise FailureLogRetentionError(
                    f"{setting_name} must be a positive integer or None, "
                    f"got {value!r}"
                )


@dataclass
class FailureLogPruneResult:
    """
    Outcome of a retention run.

    The per-stage counts let administrators see which limit actually removed
    records. ``removed`` is always the sum of the stage counts and therefore
    reflects exactly what was deleted, even when a later stage fails.
    """

    policy: FailureLogRetentionPolicy
    removed_by_age: int = 0
    removed_by_per_user_limit: int = 0
    removed_by_total_limit: int = 0
    error: Optional[str] = field(default=None)

    @property
    def removed(self) -> int:
        return (
            self.removed_by_age
            + self.removed_by_per_user_limit
            + self.removed_by_total_limit
        )

    @property
    def succeeded(self) -> bool:
        return self.error is None
