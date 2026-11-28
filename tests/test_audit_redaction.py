"""
Integration tests for credential redaction in failed login auditing.

Values configured with ``AXES_SENSITIVE_PARAMETERS``, the field named by
``AXES_PASSWORD_FORM_FIELD`` and the always-sensitive ``password`` field must
not be recoverable from the persisted request material or from Axes text logs,
while the account and the source of the request remain available for
investigation. Auditing does not modify the request or the credentials that
later authentication uses.
"""

from contextlib import contextmanager
from logging import Handler, getLogger
from secrets import token_hex
from urllib.parse import urlencode

from django.contrib.auth import authenticate, get_user_model
from django.http import HttpRequest
from django.test import override_settings
from django.urls import reverse

from axes.handlers.proxy import AxesProxyHandler
from axes.models import AccessAttempt, AccessFailureLog, AccessLog
from tests.base import AxesTestCase

MASK = "********************"


class RecordingHandler(Handler):
    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


@contextmanager
def capture_axes_logs():
    handler = RecordingHandler()
    logger = getLogger("axes")
    logger.addHandler(handler)
    try:
        yield handler.messages
    finally:
        logger.removeHandler(handler)


@override_settings(AXES_VERBOSE=True)
class CredentialRedactionTestCase(AxesTestCase):
    def make_secret(self, label):
        return f"{label}-{token_hex(16)}"

    def make_request(self, post=None):
        request = HttpRequest()
        request.method = "POST"
        request.META["REMOTE_ADDR"] = self.ip_address
        request.META["HTTP_USER_AGENT"] = self.user_agent
        request.META["PATH_INFO"] = self.path_info
        if post is not None:
            request.POST = post
        return request

    def post_login(self, post, url=None):
        return self.client.post(
            url or reverse("admin:login"),
            post,
            REMOTE_ADDR=self.ip_address,
            headers={"user-agent": self.user_agent},
        )

    def persisted_texts(self):
        texts = []
        for model in (AccessAttempt, AccessFailureLog, AccessLog):
            for instance in model.objects.all():
                for field in instance._meta.concrete_fields:
                    value = getattr(instance, field.attname)
                    if isinstance(value, str):
                        texts.append(value)
        return texts

    def assert_not_stored(self, *secrets):
        stored = "\n".join(self.persisted_texts())
        for secret in secrets:
            self.assertNotIn(secret, stored)

    def test_failed_login_hides_password_from_records_and_logs(self):
        password = self.make_secret("password")

        with capture_axes_logs() as messages:
            response = self.post_login(
                {"username": self.VALID_USERNAME, "password": password}
            )

        self.assertEqual(self.STATUS_SUCCESS, response.status_code)
        attempt = AccessAttempt.objects.get()
        self.assertEqual(self.VALID_USERNAME, attempt.username)
        self.assertEqual(self.ip_address, attempt.ip_address)
        self.assertEqual(self.user_agent, attempt.user_agent)
        self.assertIn(f"username={MASK}", attempt.post_data)
        self.assertIn(f"password={MASK}", attempt.post_data)
        self.assertNotIn(password, attempt.post_data)
        self.assert_not_stored(password)

        logs = "\n".join(messages)
        self.assertNotIn(password, logs)
        self.assertNotIn(self.VALID_USERNAME, logs)
        self.assertIn(f'{{username: "{MASK}"', logs)
        self.assertIn('path_info: "/admin/login/"', logs)

    @override_settings(
        AXES_SENSITIVE_PARAMETERS=["username", "ip_address", "security_code"],
        AXES_ENABLE_ACCESS_FAILURE_LOG=True,
    )
    def test_configured_sensitive_parameter_is_redacted(self):
        password = self.make_secret("password")
        code = self.make_secret("code")

        with capture_axes_logs() as messages:
            self.post_login(
                {
                    "username": self.VALID_USERNAME,
                    "password": password,
                    "security_code": code,
                    "next": "/admin/",
                }
            )

        attempt = AccessAttempt.objects.get()
        self.assertIn(f"security_code={MASK}", attempt.post_data)
        self.assertIn("next=/admin/", attempt.post_data)
        self.assertNotIn(code, attempt.post_data)
        self.assertNotIn(password, attempt.post_data)
        self.assert_not_stored(password, code)
        self.assertNotIn(code, "\n".join(messages))

    @override_settings(
        AXES_SENSITIVE_PARAMETERS=["username", "ip_address", "security_code"]
    )
    def test_sensitive_get_parameters_are_redacted(self):
        password = self.make_secret("password")
        code = self.make_secret("code")
        query = urlencode(
            {"security_code": code, "password": password, "next": "/admin/"}
        )

        with capture_axes_logs() as messages:
            self.post_login(
                {
                    "username": self.VALID_USERNAME,
                    "password": self.make_secret("other-password"),
                },
                url=f"{reverse('admin:login')}?{query}",
            )

        attempt = AccessAttempt.objects.get()
        self.assertIn(f"security_code={MASK}", attempt.get_data)
        self.assertIn(f"password={MASK}", attempt.get_data)
        self.assertIn("next=/admin/", attempt.get_data)
        self.assertNotIn(code, attempt.get_data)
        self.assertNotIn(password, attempt.get_data)
        self.assert_not_stored(password, code)
        self.assertNotIn(code, "\n".join(messages))

    @override_settings(
        AXES_USERNAME_FORM_FIELD="login-username",
        AXES_PASSWORD_FORM_FIELD="login-password",
    )
    def test_prefixed_form_fields_are_redacted(self):
        password = self.make_secret("password")
        post = {
            "login-username": self.VALID_USERNAME,
            "login-password": password,
            "next": "/admin/",
        }
        request = self.make_request(post)

        with capture_axes_logs() as messages:
            self.assertIsNone(authenticate(request, **post))

        self.assertEqual(post, request.POST)
        attempt = AccessAttempt.objects.get()
        self.assertEqual(self.VALID_USERNAME, attempt.username)
        self.assertIn(f"login-username={MASK}", attempt.post_data)
        self.assertIn(f"login-password={MASK}", attempt.post_data)
        self.assertIn("next=/admin/", attempt.post_data)
        self.assertNotIn(password, attempt.post_data)
        self.assert_not_stored(password)
        self.assertNotIn(password, "\n".join(messages))

    def test_audit_leaves_request_and_credentials_usable(self):
        username = self.make_secret("account")
        password = self.make_secret("password")
        otp = self.make_secret("otp")
        get_user_model().objects.create_user(username=username, password=password)

        post = {"username": username, "password": password, "otp": otp}
        request = self.make_request(post)
        credentials = {"username": username, "password": password}
        reference_post = request.POST.copy()
        reference_credentials = credentials.copy()

        AxesProxyHandler.user_login_failed(
            sender=None, request=request, credentials=credentials
        )

        self.assertEqual(reference_post, request.POST)
        self.assertEqual(reference_credentials, credentials)
        attempt = AccessAttempt.objects.get()
        self.assertEqual(username, attempt.username)
        self.assertEqual(self.ip_address, attempt.ip_address)
        self.assertIn(f"password={MASK}", attempt.post_data)
        self.assertIn(f"otp={otp}", attempt.post_data)
        self.assertNotIn(password, attempt.post_data)
        self.assert_not_stored(password)

        user = authenticate(self.make_request(), **credentials)
        self.assertEqual(username, user.get_username())

    @override_settings(AXES_USERNAME_FORM_FIELD="login-username", AXES_FAILURE_LIMIT=2)
    def test_prefixed_and_plain_forms_share_one_redacted_audit_chain(self):
        prefixed_password = self.make_secret("prefixed")
        plain_password = self.make_secret("plain")
        prefixed_post = {
            "login-username": self.VALID_USERNAME,
            "login-password": prefixed_password,
            "next": "/admin/",
        }

        with capture_axes_logs() as messages:
            authenticate(self.make_request(prefixed_post), **prefixed_post)
            response = self.post_login(
                {"username": self.VALID_USERNAME, "password": plain_password}
            )

        self.assertEqual(self.BLOCKED, response.status_code)
        attempt = AccessAttempt.objects.get()
        self.assertEqual(self.VALID_USERNAME, attempt.username)
        self.assertEqual(self.ip_address, attempt.ip_address)
        self.assertEqual(2, attempt.failures_since_start)
        self.assertIn(f"login-password={MASK}", attempt.post_data)
        self.assertIn(f"password={MASK}", attempt.post_data)
        self.assertIn("next=/admin/", attempt.post_data)
        self.assert_not_stored(prefixed_password, plain_password)

        logs = "\n".join(messages)
        self.assertIn("AXES: Locking out", logs)
        self.assertNotIn(self.VALID_USERNAME, logs)
        self.assertNotIn(prefixed_password, logs)
        self.assertNotIn(plain_password, logs)

    @override_settings(AXES_SENSITIVE_PARAMETERS=[])
    def test_unconfigured_parameters_remain_available(self):
        password = self.make_secret("password")

        self.post_login({"username": self.VALID_USERNAME, "password": password})

        attempt = AccessAttempt.objects.get()
        self.assertIn(f"username={self.VALID_USERNAME}", attempt.post_data)
        self.assertIn(f"password={MASK}", attempt.post_data)
        self.assertNotIn(password, attempt.post_data)
