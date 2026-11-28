"""
Integration tests for targeted unlocking of database-backed lockouts.

Login protection can accumulate failures independently by username, by IP
address and by their combination. A manual unlock must only lift the
restriction which was targeted while every other still-valid restriction
keeps participating in the same login decision and the failure history of
unrelated subjects is left untouched.

The tests run the whole request chain (the admin login view, the
``user_login_failed`` signal, the database handler, the authentication
backend and the middleware) and use permanent lockouts without a cool-off
period, so the results do not depend on the time actually elapsed.
"""

from io import StringIO

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import RequestFactory, override_settings
from django.urls import reverse

from axes.handlers.proxy import AxesProxyHandler
from axes.models import AccessAttempt, AccessFailureLog
from axes.utils import reset
from tests.base import AxesTestCase


class TargetedResetTestCase(AxesTestCase):
    """Shared helpers driving the full login chain over the test client."""

    FAILURE_LIMIT = 3
    BLOCKED = 429
    NOT_BLOCKED = 200
    ALLOWED = 302
    WRONG_PASSWORD = "wrong-password"

    def create_user(self, username):
        return get_user_model().objects.create_superuser(
            username=username,
            email=f"{username}@example.com",
            password=self.VALID_PASSWORD,
        )

    def login(self, username, ip_addr, password=None):
        if password is None:
            password = self.WRONG_PASSWORD
        return self.client.post(
            reverse("admin:login"),
            {"username": username, "password": password},
            REMOTE_ADDR=ip_addr,
            headers={"user-agent": self.VALID_USER_AGENT},
        )

    def lockout(self, username, ip_addr):
        """Fail enough times to lock the subject and assert the last denial."""
        for _ in range(self.FAILURE_LIMIT):
            response = self.login(username, ip_addr)
        self.assertEqual(self.BLOCKED, response.status_code)
        return response

    def failures(self, username, ip_addr):
        return AccessAttempt.objects.get(
            username=username, ip_address=ip_addr
        ).failures_since_start

    def assertSubjectAllowed(self, username, ip_addr):
        self.assertEqual(self.NOT_BLOCKED, self.login(username, ip_addr).status_code)

    def assertSubjectBlocked(self, username, ip_addr):
        self.assertEqual(self.BLOCKED, self.login(username, ip_addr).status_code)


@override_settings(
    AXES_HANDLER="axes.handlers.database.AxesDatabaseHandler",
    AXES_LOCKOUT_PARAMETERS=["ip_address", "username"],
    AXES_FAILURE_LIMIT=3,
    AXES_COOLOFF_TIME=None,
    AXES_ENABLE_ACCESS_FAILURE_LOG=True,
)
class TargetedResetIndependentSubjectsTestCase(TargetedResetTestCase):
    """Failures are tracked separately by IP address and by username."""

    IP_1 = "10.9.0.1"
    IP_2 = "10.9.0.2"
    IP_3 = "10.9.0.3"
    USER_1 = "reset-user-1"
    USER_2 = "reset-user-2"
    USER_3 = "reset-user-3"
    USER_4 = "reset-user-4"

    def setUp(self):
        super().setUp()
        self.create_user(self.USER_1)
        self.create_user(self.USER_2)
        self.create_user(self.USER_3)
        self.create_user(self.USER_4)

    def test_reset_ip_only_lifts_ip_restriction(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_2, self.IP_2)
        self.assertEqual(2, AccessAttempt.objects.count())

        removed = reset(ip=self.IP_1)
        self.assertEqual(1, removed)

        # Only the targeted record was removed; the other subject's failure
        # history is not cleared as a side effect.
        self.assertEqual(1, AccessAttempt.objects.count())
        self.assertFalse(AccessAttempt.objects.filter(ip_address=self.IP_1).exists())
        self.assertEqual(3, self.failures(self.USER_2, self.IP_2))

        # The surviving independent username restriction still denies the
        # original owner on a source whose own record was never locked. The
        # request matches the surviving username record and is blocked.
        self.assertSubjectBlocked(self.USER_1, self.IP_2)

    def test_reset_ip_restores_authentication_on_unlocked_source(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_2, self.IP_2)

        reset(ip=self.IP_1)

        # A subject with a clean username gets its authentication chances back
        # on the unlocked IP, and a correct password really authenticates.
        self.assertSubjectAllowed(self.USER_3, self.IP_1)
        response = self.login(self.USER_3, self.IP_1, password=self.VALID_PASSWORD)
        self.assertEqual(self.ALLOWED, response.status_code)

    def test_surviving_ip_restriction_keeps_blocking_after_other_reset(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_2, self.IP_2)

        reset(username=self.USER_1)

        # The independent IP restriction still blocks a clean username on the
        # source whose history was never reset.
        self.assertSubjectBlocked(self.USER_3, self.IP_2)

    def test_reset_username_only_lifts_username_restriction(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_2, self.IP_2)

        removed = reset(username=self.USER_1)
        self.assertEqual(1, removed)

        # The other subject's failure history and restrictions are untouched.
        self.assertEqual(1, AccessAttempt.objects.count())
        self.assertFalse(AccessAttempt.objects.filter(username=self.USER_1).exists())
        self.assertEqual(3, self.failures(self.USER_2, self.IP_2))

        # The surviving independent IP restriction still blocks the other
        # subject. Its locked record on the surviving source was not reset.
        self.assertSubjectBlocked(self.USER_2, self.IP_2)

    def test_reset_username_restores_authentication_from_clean_source(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_2, self.IP_2)

        reset(username=self.USER_1)

        # The targeted username is allowed again from an unrelated source.
        self.assertSubjectAllowed(self.USER_1, self.IP_3)

    def test_failures_after_reset_accumulate_on_remaining_state(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_2, self.IP_2)

        reset(ip=self.IP_1)

        # New failures on the unlocked IP start a fresh record at one and
        # accumulate until the limit locks the subject again.
        self.assertSubjectAllowed(self.USER_3, self.IP_1)
        self.assertEqual(1, self.failures(self.USER_3, self.IP_1))

        self.assertSubjectAllowed(self.USER_3, self.IP_1)
        self.assertEqual(2, self.failures(self.USER_3, self.IP_1))

        response = self.login(self.USER_3, self.IP_1)
        self.assertEqual(self.BLOCKED, response.status_code)
        self.assertEqual(3, self.failures(self.USER_3, self.IP_1))

        # Audit material matches the actual admission decisions of the
        # post-reset failures: allowed twice, locked on the third one.
        post_reset_logs = AccessFailureLog.objects.filter(
            username=self.USER_3, ip_address=self.IP_1
        ).order_by("pk")
        self.assertEqual(3, post_reset_logs.count())
        self.assertFalse(post_reset_logs[0].locked_out)
        self.assertFalse(post_reset_logs[1].locked_out)
        self.assertTrue(post_reset_logs[2].locked_out)

        # The surviving independent restriction never stopped blocking. A
        # request matching only its IP still reports the accumulated failures
        # and is denied, without touching the freshly created record above.
        blocked_request = RequestFactory().post(
            reverse("admin:login"), REMOTE_ADDR=self.IP_2
        )
        credentials = {"username": self.USER_4}
        self.assertEqual(
            self.FAILURE_LIMIT,
            AxesProxyHandler.get_failures(blocked_request, credentials),
        )
        self.assertFalse(AxesProxyHandler.is_allowed(blocked_request, credentials))
        self.assertEqual(3, self.failures(self.USER_3, self.IP_1))
        self.assertTrue(
            AccessFailureLog.objects.filter(
                username=self.USER_2, ip_address=self.IP_2, locked_out=True
            ).exists()
        )


@override_settings(
    AXES_HANDLER="axes.handlers.database.AxesDatabaseHandler",
    AXES_LOCKOUT_PARAMETERS=[["username", "ip_address"]],
    AXES_FAILURE_LIMIT=3,
    AXES_COOLOFF_TIME=None,
    AXES_ENABLE_ACCESS_FAILURE_LOG=True,
)
class TargetedResetCombinationTestCase(TargetedResetTestCase):
    """Failures are tracked on the username and IP address combination."""

    IP_1 = "10.9.1.1"
    IP_2 = "10.9.1.2"
    USER_1 = "combo-user-1"
    USER_2 = "combo-user-2"

    def setUp(self):
        super().setUp()
        self.create_user(self.USER_1)
        self.create_user(self.USER_2)

    def test_reset_username_and_ip_only_removes_targeted_combination(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_1, self.IP_2)
        self.lockout(self.USER_2, self.IP_1)
        self.assertEqual(3, AccessAttempt.objects.count())

        removed = reset(ip=self.IP_1, username=self.USER_1)
        self.assertEqual(1, removed)

        # The unrelated combination records and their failure history remain.
        self.assertEqual(2, AccessAttempt.objects.count())
        self.assertFalse(
            AccessAttempt.objects.filter(
                username=self.USER_1, ip_address=self.IP_1
            ).exists()
        )
        self.assertEqual(3, self.failures(self.USER_1, self.IP_2))
        self.assertEqual(3, self.failures(self.USER_2, self.IP_1))

    def test_targeted_combination_is_unlocked(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_1, self.IP_2)
        self.lockout(self.USER_2, self.IP_1)

        reset(ip=self.IP_1, username=self.USER_1)

        self.assertSubjectAllowed(self.USER_1, self.IP_1)

    def test_unrelated_combinations_keep_blocking_after_targeted_reset(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_1, self.IP_2)
        self.lockout(self.USER_2, self.IP_1)

        reset(ip=self.IP_1, username=self.USER_1)

        # Same username, different source combination: still locked.
        self.assertSubjectBlocked(self.USER_1, self.IP_2)

    def test_other_subject_combination_keeps_blocking_after_targeted_reset(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_1, self.IP_2)
        self.lockout(self.USER_2, self.IP_1)

        reset(ip=self.IP_1, username=self.USER_1)

        # Same source, different username combination: still locked.
        self.assertSubjectBlocked(self.USER_2, self.IP_1)

    def test_reset_ip_or_username_removes_every_matching_combination(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_1, self.IP_2)
        self.lockout(self.USER_2, self.IP_1)
        self.lockout(self.USER_2, self.IP_2)
        self.assertEqual(4, AccessAttempt.objects.count())

        removed = reset(ip=self.IP_1, username=self.USER_1, ip_or_username=True)
        self.assertEqual(3, removed)

        # Only the combination sharing neither the IP nor the username remains,
        # with its failure history intact.
        self.assertEqual(1, AccessAttempt.objects.count())
        self.assertEqual(3, self.failures(self.USER_2, self.IP_2))

    def test_ip_or_username_unlock_allows_a_matching_combination(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_1, self.IP_2)
        self.lockout(self.USER_2, self.IP_1)
        self.lockout(self.USER_2, self.IP_2)

        reset(ip=self.IP_1, username=self.USER_1, ip_or_username=True)

        self.assertSubjectAllowed(self.USER_1, self.IP_2)

    def test_ip_or_username_unlock_keeps_unrelated_combination_blocked(self):
        self.lockout(self.USER_1, self.IP_1)
        self.lockout(self.USER_1, self.IP_2)
        self.lockout(self.USER_2, self.IP_1)
        self.lockout(self.USER_2, self.IP_2)

        reset(ip=self.IP_1, username=self.USER_1, ip_or_username=True)

        self.assertSubjectBlocked(self.USER_2, self.IP_2)

    def test_relock_accumulates_fresh_failures_with_matching_audit_log(self):
        self.lockout(self.USER_1, self.IP_1)
        last_audit_pk = AccessFailureLog.objects.latest("pk").pk

        reset(ip=self.IP_1, username=self.USER_1)
        self.assertFalse(
            AccessAttempt.objects.filter(
                username=self.USER_1, ip_address=self.IP_1
            ).exists()
        )

        first = self.login(self.USER_1, self.IP_1)
        second = self.login(self.USER_1, self.IP_1)
        third = self.login(self.USER_1, self.IP_1)

        # Failures accumulate from one until the lockout is reached again.
        self.assertEqual(self.NOT_BLOCKED, first.status_code)
        self.assertEqual(self.NOT_BLOCKED, second.status_code)
        self.assertEqual(self.BLOCKED, third.status_code)
        self.assertEqual(3, self.failures(self.USER_1, self.IP_1))

        # The audit trail of the new failures matches the admission decisions.
        logs = AccessFailureLog.objects.filter(
            pk__gt=last_audit_pk,
            username=self.USER_1,
            ip_address=self.IP_1,
        ).order_by("pk")
        self.assertEqual(
            [False, False, True],
            list(logs.values_list("locked_out", flat=True)),
        )


@override_settings(
    AXES_HANDLER="axes.handlers.database.AxesDatabaseHandler",
    AXES_LOCKOUT_PARAMETERS=["ip_address", "username"],
    AXES_FAILURE_LIMIT=3,
    AXES_COOLOFF_TIME=None,
)
class TargetedResetManagementCommandTestCase(TargetedResetTestCase):
    """The management commands honour the same manual unlock contract."""

    IP_1 = "10.9.2.1"
    IP_2 = "10.9.2.2"
    USER_1 = "command-user-1"
    USER_2 = "command-user-2"

    def setUp(self):
        super().setUp()
        self.create_user(self.USER_1)
        self.create_user(self.USER_2)
        for username, ip_addr in (
            (self.USER_1, self.IP_1),
            (self.USER_2, self.IP_2),
        ):
            AccessAttempt.objects.create(
                username=username,
                ip_address=ip_addr,
                user_agent=self.VALID_USER_AGENT,
                get_data="",
                post_data="",
                http_accept="<unknown>",
                path_info=reverse("admin:login"),
                failures_since_start=3,
            )

    def callCommand(self, name, *args):
        out = StringIO()
        call_command(name, *args, stdout=out)
        return out.getvalue()

    def test_axes_reset_ip_targets_only_the_given_ip(self):
        output = self.callCommand("axes_reset_ip", self.IP_1)
        self.assertEqual("1 attempts removed.\n", output)
        self.assertFalse(AccessAttempt.objects.filter(ip_address=self.IP_1).exists())
        self.assertTrue(
            AccessAttempt.objects.filter(
                username=self.USER_2, ip_address=self.IP_2
            ).exists()
        )

    def test_axes_reset_username_targets_only_the_given_username(self):
        output = self.callCommand("axes_reset_username", self.USER_2)
        self.assertEqual("1 attempts removed.\n", output)
        self.assertFalse(AccessAttempt.objects.filter(username=self.USER_2).exists())
        self.assertTrue(
            AccessAttempt.objects.filter(
                username=self.USER_1, ip_address=self.IP_1
            ).exists()
        )

    @override_settings(AXES_LOCKOUT_PARAMETERS=[["username", "ip_address"]])
    def test_axes_reset_ip_username_targets_only_the_combination(self):
        output = self.callCommand("axes_reset_ip_username", self.IP_1, self.USER_1)
        self.assertEqual("1 attempts removed.\n", output)
        self.assertEqual(1, AccessAttempt.objects.count())
        self.assertTrue(
            AccessAttempt.objects.filter(
                username=self.USER_2, ip_address=self.IP_2
            ).exists()
        )
