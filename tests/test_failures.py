from axes.models import AccessFailureLog
from tests.base import AxesTestCase
from django.test import override_settings

@override_settings(AXES_ENABLE_ACCESS_FAILURE_LOG=True)
class FailureLogTestCase(AxesTestCase):
    def test_failure_log(self):
        self.login(is_valid_username=True, is_valid_password=False)
        self.assertEqual(AccessFailureLog.objects.count(), 1)
        self.assertTrue(AccessFailureLog.objects.filter(username=self.VALID_USERNAME).exists())
        self.assertTrue(AccessFailureLog.objects.filter(ip_address=self.ip_address).exists())

    def test_failure_locked_out(self):
        self.check_lockout()
        self.assertEqual(AccessFailureLog.objects.filter(locked_out=True).count(), 1)


@override_settings(
    AXES_ENABLE_ACCESS_FAILURE_LOG=True,
    AXES_ACCESS_FAILURE_LOG_PER_USER_LIMIT=2,
)
class FailureLogPerUserLimitTestCase(AxesTestCase):
    def test_failed_logins_keep_only_the_newest_records(self):
        for _ in range(5):
            self.login(is_valid_username=True, is_valid_password=False)

        logs = AccessFailureLog.objects.filter(username=self.VALID_USERNAME)
        self.assertEqual(logs.count(), 2)
        # The two written last (highest primary keys) survive, so the
        # remaining audit trail keeps a stable newest-first order.
        latest_pks = set(
            AccessFailureLog.objects.order_by("-pk").values_list("pk", flat=True)[:2]
        )
        self.assertEqual(set(logs.values_list("pk", flat=True)), latest_pks)
