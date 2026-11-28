from hashlib import sha256

from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.contrib.sessions.backends.db import SessionStore
from django.test import Client, RequestFactory, override_settings
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes

from axes.models import AccessAttempt, AccessLog
from tests.base import AxesTestCase


class SessionAuditTestCase(AxesTestCase):
    """
    Session audit association tests.

    The same account can hold several concurrent authentication sessions;
    each session keeps its own traceable start/end evidence and the logout
    of one session must not close the others.
    """

    def login_client(self, client):
        return client.post(
            reverse("admin:login"),
            {"username": self.VALID_USERNAME, "password": self.VALID_PASSWORD},
            REMOTE_ADDR=self.ip_address,
            headers={"user-agent": self.user_agent},
        )

    def logout_client(self, client):
        return client.post(
            reverse("admin:logout"),
            REMOTE_ADDR=self.ip_address,
            headers={"user-agent": self.user_agent},
        )

    def session_hash(self, client):
        return sha256(force_bytes(client.session.session_key)).hexdigest()

    def signal_request(self, session_key):
        """Request carrying a session with the given key for signal dispatch."""
        request = RequestFactory().post(reverse("admin:login"))
        request.session = SessionStore(session_key=session_key)
        return request

    def send_login(self, session_key):
        user_logged_in.send(
            sender=self.user.__class__,
            request=self.signal_request(session_key),
            user=self.user,
        )

    def send_logout(self, session_key):
        user_logged_out.send(
            sender=self.user.__class__,
            request=self.signal_request(session_key),
            user=self.user,
        )

    def test_login_creates_open_observed_session_log(self):
        response = self.login(is_valid_username=True, is_valid_password=True)
        self.assertEqual(response.status_code, self.ALLOWED)

        log = AccessLog.objects.get()
        self.assertTrue(log.start_observed)
        self.assertFalse(log.end_observed)
        self.assertIsNone(log.logout_time)
        self.assertTrue(log.is_open)
        self.assertTrue(log.session_hash)

    def test_concurrent_sessions_are_tracked_independently(self):
        first = Client()
        second = Client()

        self.login_client(first)
        self.login_client(second)

        first_hash = self.session_hash(first)
        second_hash = self.session_hash(second)
        self.assertNotEqual(first_hash, second_hash)
        self.assertEqual(AccessLog.objects.count(), 2)

        # Logging out of one session leaves the other one open.
        self.logout_client(first)

        first_log = AccessLog.objects.get(session_hash=first_hash)
        second_log = AccessLog.objects.get(session_hash=second_hash)

        self.assertIsNotNone(first_log.logout_time)
        self.assertTrue(first_log.end_observed)
        self.assertTrue(first_log.start_observed)
        self.assertFalse(first_log.is_open)

        self.assertIsNone(second_log.logout_time)
        self.assertFalse(second_log.end_observed)
        self.assertTrue(second_log.is_open)

    def test_open_session_survives_other_session_logout_for_same_user(self):
        first = Client()
        second = Client()
        self.login_client(first)
        self.login_client(second)

        self.logout_client(second)

        first_log = AccessLog.objects.get(session_hash=self.session_hash(first))
        self.assertIsNone(first_log.logout_time)
        self.assertTrue(first_log.is_open)

    def test_repeated_logout_signal_does_not_create_another_history(self):
        client = Client()
        self.login_client(client)
        session_key = client.session.session_key
        session_hash = sha256(force_bytes(session_key)).hexdigest()

        self.send_logout(session_key)
        # A duplicate logout signal for the same, now closed, session.
        self.send_logout(session_key)

        logs = AccessLog.objects.filter(session_hash=session_hash)
        self.assertEqual(logs.count(), 1)
        self.assertTrue(logs.get().end_observed)

    def test_repeated_login_signal_keeps_single_open_session(self):
        client = Client()
        self.login_client(client)
        session_key = client.session.session_key
        session_hash = sha256(force_bytes(session_key)).hexdigest()

        # A duplicate login signal for the same still-open session.
        self.send_login(session_key)

        logs = AccessLog.objects.filter(session_hash=session_hash)
        self.assertEqual(logs.count(), 1)
        self.assertTrue(logs.get().is_open)

    def test_logout_closes_all_open_logs_of_the_same_session(self):
        # Legacy data can contain several unclosed logs for one session hash.
        client = Client()
        self.login_client(client)
        session_key = client.session.session_key
        session_hash = sha256(force_bytes(session_key)).hexdigest()
        duplicate = AccessLog.objects.get(session_hash=session_hash)
        duplicate.pk = None
        duplicate.save()
        self.assertEqual(
            AccessLog.objects.filter(
                session_hash=session_hash, logout_time__isnull=True
            ).count(),
            2,
        )

        self.send_logout(session_key)

        closed = AccessLog.objects.filter(session_hash=session_hash)
        self.assertEqual(closed.count(), 2)
        self.assertTrue(all(not log.is_open for log in closed))
        self.assertTrue(all(log.end_observed for log in closed))

    def test_logout_without_login_evidence_records_inferred_start(self):
        # A session that exists without any Axes login evidence.
        session = SessionStore()
        session.save()
        session_key = session.session_key
        session_hash = sha256(force_bytes(session_key)).hexdigest()
        self.assertFalse(AccessLog.objects.filter(session_hash=session_hash).exists())

        self.send_logout(session_key)

        log = AccessLog.objects.get(session_hash=session_hash)
        self.assertFalse(log.start_observed)
        self.assertTrue(log.end_observed)
        self.assertIsNotNone(log.logout_time)
        # The inferred start is stamped at the observed logout time.
        self.assertAlmostEqual(
            log.attempt_time, log.logout_time, delta=timezone.timedelta(seconds=1)
        )
        self.assertFalse(log.is_open)

    def test_observed_logout_distinct_from_inferred_start(self):
        session = SessionStore()
        session.save()
        session_hash = sha256(force_bytes(session.session_key)).hexdigest()

        self.send_logout(session.session_key)

        inferred = AccessLog.objects.get(session_hash=session_hash)
        self.assertEqual(
            (inferred.start_observed, inferred.end_observed), (False, True)
        )

        # A normal login in another session keeps the observed markers.
        other = Client()
        self.login_client(other)
        observed = AccessLog.objects.exclude(session_hash=session_hash).get()
        self.assertEqual(
            (observed.start_observed, observed.end_observed), (True, False)
        )

    def test_inferred_start_logout_is_idempotent(self):
        session = SessionStore()
        session.save()
        session_key = session.session_key
        session_hash = sha256(force_bytes(session_key)).hexdigest()

        self.send_logout(session_key)
        self.send_logout(session_key)

        self.assertEqual(AccessLog.objects.filter(session_hash=session_hash).count(), 1)

    def test_session_key_is_never_stored_in_plaintext(self):
        client = Client()
        self.login_client(client)

        session_key = client.session.session_key
        log = AccessLog.objects.get()
        self.assertNotEqual(log.session_hash, session_key)
        self.assertEqual(log.session_hash, sha256(force_bytes(session_key)).hexdigest())
        self.assertEqual(len(log.session_hash), 64)

    @override_settings(AXES_DISABLE_ACCESS_LOG=True)
    def test_lockout_protection_still_works_with_access_log_disabled(self):
        from axes.helpers import get_failure_limit

        AccessLog.objects.all().delete()

        for _ in range(get_failure_limit(None, None)):
            self.login()

        response = self.login()
        self.assertEqual(response.status_code, self.BLOCKED)
        # Failure monitoring uses AccessAttempt, not AccessLog.
        self.assertTrue(AccessAttempt.objects.exists())
        self.assertFalse(AccessLog.objects.exists())
