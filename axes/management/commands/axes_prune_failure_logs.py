from typing import Optional

from django.core.management.base import BaseCommand, CommandError

from axes.conf import settings
from axes.handlers.proxy import AxesProxyHandler
from axes.retention import FailureLogRetentionPolicy


class Command(BaseCommand):
    help = (
        "Prune access failure logs with the combined retention policy: "
        "maximum age in days, per username record limit and total record "
        "limit. Limits left unset on the command line are read from the "
        "AXES_ACCESS_FAILURE_LOG_* settings; use 0 to disable a limit."
    )

    def add_arguments(self, parser):
        policy = FailureLogRetentionPolicy.from_settings(settings)
        parser.add_argument(
            "--age-days",
            type=int,
            default=policy.retention_days,
            help="Remove records older than this many days. 0 disables the limit.",
        )
        parser.add_argument(
            "--per-user-limit",
            type=int,
            default=policy.per_user_limit,
            help="Keep at most this many records per username. 0 disables the limit.",
        )
        parser.add_argument(
            "--total-limit",
            type=int,
            default=policy.total_limit,
            help="Keep at most this many records in total. 0 disables the limit.",
        )

    @staticmethod
    def _normalize(value: Optional[int]) -> Optional[int]:
        return None if value in (None, 0) else value

    def handle(self, *args, **options):
        policy = FailureLogRetentionPolicy(
            retention_days=self._normalize(options["age_days"]),
            per_user_limit=self._normalize(options["per_user_limit"]),
            total_limit=self._normalize(options["total_limit"]),
        )

        if not policy.is_enabled():
            self.stdout.write(
                "No retention limits enabled, no access failure logs removed."
            )
            return

        result = AxesProxyHandler.prune_failure_logs(
            retention_days=policy.retention_days,
            per_user_limit=policy.per_user_limit,
            total_limit=policy.total_limit,
        )

        if result is None:
            raise CommandError(
                "The configured Axes handler does not support pruning "
                "access failure logs."
            )

        self.stdout.write(
            "Access failure logs removed: "
            f"{result.removed} "
            f"(age: {result.removed_by_age}, "
            f"per user limit: {result.removed_by_per_user_limit}, "
            f"total limit: {result.removed_by_total_limit})."
        )

        if not result.succeeded:
            raise CommandError(f"Failure log retention pruning failed: {result.error}")
