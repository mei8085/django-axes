from datetime import timedelta
from io import StringIO
from unittest.mock import patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import override_settings
from django.utils import timezone

from axes.handlers.proxy import AxesProxyHandler
from axes.models import AccessFailureLog
from axes.retention import (
    FailureLogRetentionError,
    FailureLogRetentionPolicy,
)
from tests.base import AxesTestCase


class FailureLogRetentionPolicyTestCase(AxesTestCase):
    def test_policy_is_disabled_by_default(self):
        policy = FailureLogRetentionPolicy()
        self.assertFalse(policy.is_enabled())

    def test_policy_is_enabled_with_any_limit(self):
        self.assertTrue(FailureLogRetentionPolicy(retention_days=30).is_enabled())
        self.assertTrue(FailureLogRetentionPolicy(per_user_limit=10).is_enabled())
        self.assertTrue(FailureLogRetentionPolicy(total_limit=100).is_enabled())

    def test_validate_accepts_none_and_positive_integers(self):
        FailureLogRetentionPolicy().validate()
        FailureLogRetentionPolicy(
            retention_days=1, per_user_limit=2, total_limit=3
        ).validate()

    def test_validate_rejects_non_positive_values(self):
        for kwargs in (
            {"retention_days": 0},
            {"retention_days": -1},
            {"per_user_limit": 0},
            {"total_limit": -5},
        ):
            with self.assertRaises(FailureLogRetentionError):
                FailureLogRetentionPolicy(**kwargs).validate()

    def test_validate_rejects_wrong_types(self):
        for kwargs in (
            {"retention_days": "30"},
            {"per_user_limit": 1.5},
            {"total_limit": True},
        ):
            with self.assertRaises(FailureLogRetentionError):
                FailureLogRetentionPolicy(**kwargs).validate()

    def test_policy_reads_settings(self):
        from axes.conf import settings

        with override_settings(
            AXES_ACCESS_FAILURE_LOG_RETENTION_DAYS=7,
            AXES_ACCESS_FAILURE_LOG_PER_USER_LIMIT=3,
            AXES_ACCESS_FAILURE_LOG_TOTAL_LIMIT=42,
        ):
            policy = FailureLogRetentionPolicy.from_settings(settings)
        self.assertEqual(
            policy,
            FailureLogRetentionPolicy(
                retention_days=7, per_user_limit=3, total_limit=42
            ),
        )


@override_settings(AXES_HANDLER="axes.handlers.database.AxesDatabaseHandler")
class PruneFailureLogsTestCase(AxesTestCase):
    def _create_failure_logs(self, username, count, *, days_ago=0):
        attempt_time = timezone.now() - timedelta(days=days_ago)
        with patch("django.utils.timezone.now", return_value=attempt_time):
            for _ in range(count):
                self.create_failure_log(username=username)

    def test_no_limits_enabled_removes_nothing(self):
        self._create_failure_logs("alice", 3)
        result = AxesProxyHandler.prune_failure_logs()
        self.assertTrue(result.succeeded)
        self.assertEqual(result.removed, 0)
        self.assertEqual(AccessFailureLog.objects.count(), 3)

    def test_retention_days_removes_only_old_records(self):
        self._create_failure_logs("alice", 2, days_ago=10)
        self._create_failure_logs("alice", 3, days_ago=1)
        result = AxesProxyHandler.prune_failure_logs(retention_days=7)
        self.assertEqual(result.removed_by_age, 2)
        self.assertEqual(result.removed, 2)
        self.assertEqual(AccessFailureLog.objects.count(), 3)

    def test_per_user_limit_keeps_newest_records(self):
        self._create_failure_logs("alice", 4, days_ago=10)
        self._create_failure_logs("bob", 1, days_ago=10)
        result = AxesProxyHandler.prune_failure_logs(per_user_limit=2)
        self.assertEqual(result.removed_by_per_user_limit, 2)
        self.assertEqual(AccessFailureLog.objects.count(), 3)
        self.assertEqual(AccessFailureLog.objects.filter(username="alice").count(), 2)
        self.assertEqual(AccessFailureLog.objects.filter(username="bob").count(), 1)

    def test_per_user_limit_survivors_are_the_newest(self):
        self._create_failure_logs("alice", 3, days_ago=30)
        self._create_failure_logs("alice", 2, days_ago=1)
        AxesProxyHandler.prune_failure_logs(per_user_limit=2)
        survivors = AccessFailureLog.objects.filter(username="alice")
        self.assertEqual(survivors.count(), 2)
        for survivor in survivors:
            self.assertLessEqual(survivor.attempt_time, timezone.now())
            self.assertGreater(
                survivor.attempt_time, timezone.now() - timedelta(days=2)
            )

    def test_total_limit_keeps_newest_records(self):
        self._create_failure_logs("alice", 3, days_ago=30)
        self._create_failure_logs("bob", 3, days_ago=1)
        result = AxesProxyHandler.prune_failure_logs(total_limit=4)
        self.assertEqual(result.removed_by_total_limit, 2)
        self.assertEqual(AccessFailureLog.objects.count(), 4)
        self.assertEqual(AccessFailureLog.objects.filter(username="alice").count(), 1)
        self.assertEqual(AccessFailureLog.objects.filter(username="bob").count(), 3)

    def test_combined_limits_are_all_enforced(self):
        # Two old records for alice, one recent record per user.
        self._create_failure_logs("alice", 2, days_ago=30)
        self._create_failure_logs("alice", 1, days_ago=1)
        self._create_failure_logs("bob", 1, days_ago=1)
        result = AxesProxyHandler.prune_failure_logs(
            retention_days=7, per_user_limit=1, total_limit=1
        )
        self.assertTrue(result.succeeded)
        self.assertEqual(result.removed_by_age, 2)
        # After age pruning both users have one record, so the per user
        # limit removes nothing; the total limit then removes one more.
        self.assertEqual(result.removed_by_per_user_limit, 0)
        self.assertEqual(result.removed_by_total_limit, 1)
        self.assertEqual(result.removed, 3)
        self.assertEqual(AccessFailureLog.objects.count(), 1)

    def test_invalid_policy_does_not_delete_anything(self):
        self._create_failure_logs("alice", 3)
        result = AxesProxyHandler.prune_failure_logs(retention_days=0)
        self.assertFalse(result.succeeded)
        self.assertIn("AXES_ACCESS_FAILURE_LOG_RETENTION_DAYS", result.error)
        self.assertEqual(result.removed, 0)
        self.assertEqual(AccessFailureLog.objects.count(), 3)

    def test_database_error_is_reported_without_hiding_prior_stages(self):
        self._create_failure_logs("alice", 2, days_ago=30)
        self._create_failure_logs("bob", 5, days_ago=1)
        with patch(
            "axes.handlers.database.AxesDatabaseHandler._prune_per_user_limit",
            side_effect=Exception("boom"),
        ):
            result = AxesProxyHandler.prune_failure_logs(
                retention_days=7, per_user_limit=1
            )
        # The failing stage is reported truthfully and the age stage had
        # already committed, so its removals are not rolled back or hidden.
        self.assertFalse(result.succeeded)
        self.assertEqual(result.error, "boom")
        self.assertEqual(result.removed_by_age, 2)
        self.assertEqual(result.removed_by_per_user_limit, 0)
        self.assertEqual(result.removed, 2)
        self.assertEqual(AccessFailureLog.objects.count(), 5)


class RemoveOutOfLimitFailureLogsTestCase(AxesTestCase):
    def test_keeps_newest_records_and_deletes_oldest(self):
        now = timezone.now()
        old_ids = []
        for days_ago in (30, 20, 10):
            with patch(
                "django.utils.timezone.now", return_value=now - timedelta(days=days_ago)
            ):
                old_ids.append(self.create_failure_log(username="alice").pk)
        new_ids = []
        with patch("django.utils.timezone.now", return_value=now):
            for _ in range(2):
                new_ids.append(self.create_failure_log(username="alice").pk)

        removed = AxesProxyHandler.remove_out_of_limit_failure_logs(
            username="alice", limit=2
        )
        self.assertEqual(removed, 3)
        surviving = set(AccessFailureLog.objects.values_list("pk", flat=True))
        self.assertEqual(surviving, set(new_ids))
        self.assertTrue(surviving.isdisjoint(old_ids))

    def test_none_limit_is_a_noop(self):
        self.create_failure_log(username="alice")
        self.assertEqual(
            0,
            AxesProxyHandler.remove_out_of_limit_failure_logs(
                username="alice", limit=None
            ),
        )


@override_settings(AXES_HANDLER="axes.handlers.database.AxesDatabaseHandler")
class PruneFailureLogsCommandTestCase(AxesTestCase):
    def _create_old_records(self, count):
        attempt_time = timezone.now() - timedelta(days=30)
        with patch("django.utils.timezone.now", return_value=attempt_time):
            for _ in range(count):
                self.create_failure_log(username="alice")

    def test_command_reports_per_stage_counts(self):
        self._create_old_records(2)
        out = StringIO()
        call_command(
            "axes_prune_failure_logs",
            age_days=7,
            per_user_limit=0,
            total_limit=0,
            stdout=out,
        )
        output = out.getvalue()
        self.assertIn("Access failure logs removed: 2", output)
        self.assertIn("age: 2", output)
        self.assertIn("per user limit: 0", output)
        self.assertIn("total limit: 0", output)

    @override_settings(
        AXES_ACCESS_FAILURE_LOG_PER_USER_LIMIT=None,
        AXES_ACCESS_FAILURE_LOG_RETENTION_DAYS=None,
        AXES_ACCESS_FAILURE_LOG_TOTAL_LIMIT=None,
    )
    def test_command_without_limits_is_a_noop(self):
        self._create_old_records(1)
        out = StringIO()
        call_command("axes_prune_failure_logs", stdout=out)
        self.assertIn("No retention limits enabled", out.getvalue())
        self.assertEqual(AccessFailureLog.objects.count(), 1)

    def test_command_raises_on_invalid_policy(self):
        self._create_old_records(1)
        with self.assertRaises(CommandError):
            call_command(
                "axes_prune_failure_logs",
                age_days=-1,
                stdout=StringIO(),
            )
        self.assertEqual(AccessFailureLog.objects.count(), 1)

    @override_settings(AXES_ACCESS_FAILURE_LOG_RETENTION_DAYS=7)
    def test_command_uses_settings_by_default(self):
        self._create_old_records(1)
        out = StringIO()
        call_command("axes_prune_failure_logs", stdout=out)
        self.assertIn("Access failure logs removed: 1", out.getvalue())
        self.assertEqual(AccessFailureLog.objects.count(), 0)

    @override_settings(
        AXES_HANDLER="axes.handlers.base.AxesHandler",
        AXES_ACCESS_FAILURE_LOG_PER_USER_LIMIT=None,
        AXES_ACCESS_FAILURE_LOG_TOTAL_LIMIT=5,
    )
    def test_command_reports_unsupported_handler(self):
        with self.assertRaises(CommandError):
            call_command("axes_prune_failure_logs", stdout=StringIO())


@override_settings(
    AXES_HANDLER="axes.handlers.database.AxesDatabaseHandler",
    AXES_ENABLE_ACCESS_FAILURE_LOG=True,
    AXES_ACCESS_FAILURE_LOG_PER_USER_LIMIT=2,
    AXES_ACCESS_FAILURE_LOG_RETENTION_DAYS=None,
    AXES_ACCESS_FAILURE_LOG_TOTAL_LIMIT=None,
)
class FailureLogWriteAndPruneInterleavingTestCase(AxesTestCase):
    def test_quota_holds_when_pruning_is_interleaved_with_new_failures(self):
        # Simulate another process running the combined retention policy
        # between two failed logins for the same username.
        self.create_failure_log(username="alice")
        self.create_failure_log(username="alice")
        self.create_failure_log(username="alice")
        AxesProxyHandler.prune_failure_logs(per_user_limit=2)
        self.assertEqual(AccessFailureLog.objects.filter(username="alice").count(), 2)

        # A new failure interleaves after the prune; the per user quota
        # enforced on the write path brings the account back to the limit.
        self.create_failure_log(username="alice")
        removed = AxesProxyHandler.remove_out_of_limit_failure_logs(username="alice")
        self.assertEqual(removed, 1)
        self.assertEqual(AccessFailureLog.objects.filter(username="alice").count(), 2)

    def test_total_limit_pruning_does_not_touch_access_attempts(self):
        from axes.models import AccessAttempt

        self.create_attempt(username="alice", ip_address="10.0.0.1")
        self.create_failure_log(username="alice")
        self.create_failure_log(username="bob")

        result = AxesProxyHandler.prune_failure_logs(total_limit=1)

        self.assertEqual(result.removed, 1)
        self.assertEqual(AccessFailureLog.objects.count(), 1)
        # Audit pruning and lockout bookkeeping stay separate: the
        # AccessAttempt rows used for authentication limits are untouched.
        self.assertEqual(AccessAttempt.objects.count(), 1)
