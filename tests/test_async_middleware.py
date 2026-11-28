"""
Integration tests for the asynchronous lockout response contract.

Axes maps a lockout into a response by calling ``AXES_LOCKOUT_CALLABLE`` with
the current request, the response the application produced for that request
and the credentials Axes normalized for it. The callable's response replaces
the application response for a locked out request, while a request that is not
locked out keeps its original response.

The tests drive the whole request chain through the middleware configured in
``tests.settings``. Each request must carry its own authentication context,
also when asynchronous requests are processed by the same middleware instance
concurrently. Synchronous requests follow the same contract.
"""

import asyncio

from asgiref.sync import sync_to_async
from django.contrib import admin
from django.contrib.auth import authenticate, get_user_model
from django.http import HttpResponse
from django.test import override_settings
from django.urls import path

from tests.base import AxesTestCase

# Django masks password-like values before handing the credentials to the
# ``user_login_failed`` signal, and Axes passes those credentials on unchanged.
CLEANSED_PASSWORD = "********************"

LOCKOUT_CALLS = []

# Set by the concurrency test so that overlapping requests reach the
# middleware before any of them has returned.
BARRIER = None


# The credentials are read from the query string so that the same views can be
# used with both the synchronous and the asynchronous test client without
# touching the POST body, which Django cannot parse outside of a thread.
def sync_login_view(request):
    authenticate(
        request,
        username=request.GET["username"],
        password=request.GET["password"],
        otp=request.GET["otp"],
    )
    return HttpResponse(f"original:{request.GET['username']}")


async def async_login_view(request):
    await sync_to_async(authenticate, thread_sensitive=True)(
        request,
        username=request.GET["username"],
        password=request.GET["password"],
        otp=request.GET["otp"],
    )
    if BARRIER is not None:
        await BARRIER.wait()
    return HttpResponse(f"original:{request.GET['username']}")


urlpatterns = [
    # The shared test base reverses the admin login URL in its setup.
    path("admin/", admin.site.urls),
    path("login/", sync_login_view),
    path("async-login/", async_login_view),
]


def record_lockout_response(request, original_response, credentials):
    """Lockout callable that makes the arguments it receives observable."""
    LOCKOUT_CALLS.append(
        {
            "request": request,
            "original_response": original_response,
            "credentials": credentials,
        }
    )
    return HttpResponse(
        f"locked:{credentials['username']}|{original_response.content.decode()}",
        status=403,
    )


@override_settings(
    ROOT_URLCONF="tests.test_async_middleware",
    AXES_LOCKOUT_CALLABLE="tests.test_async_middleware.record_lockout_response",
    AXES_FAILURE_LIMIT=3,
    AXES_LOCKOUT_PARAMETERS=["username"],
    AXES_COOLOFF_TIME=None,
)
class AsyncLockoutResponseTestCase(AxesTestCase):
    LOCKED_USER = "locked-user"
    OTHER_LOCKED_USER = "other-locked-user"
    NOT_LOCKED_USER = "not-locked-user"
    WRONG_PASSWORD = "wrong-password"

    def setUp(self):
        super().setUp()
        for username in (
            self.LOCKED_USER,
            self.OTHER_LOCKED_USER,
            self.NOT_LOCKED_USER,
        ):
            get_user_model().objects.create_user(
                username=username, password=self.VALID_PASSWORD
            )

        self.lock_out(self.LOCKED_USER)
        self.lock_out(self.OTHER_LOCKED_USER)

    def login_data(self, username):
        return {
            "username": username,
            "password": self.WRONG_PASSWORD,
            "otp": f"otp-{username}",
        }

    def lock_out(self, username):
        for _ in range(3):
            response = self.sync_login(username)
        self.assertEqual(403, response.status_code)
        LOCKOUT_CALLS.clear()

    async def async_login(self, username):
        return await self.async_client.get(
            "/async-login/",
            self.login_data(username),
            REMOTE_ADDR=self.ip_address,
            headers={"user-agent": self.user_agent},
        )

    def sync_login(self, username):
        return self.client.get(
            "/login/",
            self.login_data(username),
            REMOTE_ADDR=self.ip_address,
            headers={"user-agent": self.user_agent},
        )

    def assert_lockout_call(self, call, username, request):
        self.assertIs(request, call["request"])
        self.assertEqual(200, call["original_response"].status_code)
        self.assertEqual(
            f"original:{username}", call["original_response"].content.decode()
        )
        self.assertEqual(
            {
                "username": username,
                "password": CLEANSED_PASSWORD,
                "otp": f"otp-{username}",
            },
            call["credentials"],
        )

    async def test_async_lockout_uses_the_material_of_the_current_request(self):
        first = await self.async_login(self.LOCKED_USER)
        second = await self.async_login(self.OTHER_LOCKED_USER)

        self.assertEqual(403, first.status_code)
        self.assertEqual(
            f"locked:{self.LOCKED_USER}|original:{self.LOCKED_USER}",
            first.content.decode(),
        )
        self.assertEqual(403, second.status_code)
        self.assertEqual(
            f"locked:{self.OTHER_LOCKED_USER}|original:{self.OTHER_LOCKED_USER}",
            second.content.decode(),
        )

        # Two sequential requests must not share or reuse authentication
        # material either.
        self.assertEqual(2, len(LOCKOUT_CALLS))
        self.assert_lockout_call(LOCKOUT_CALLS[0], self.LOCKED_USER, first.asgi_request)
        self.assert_lockout_call(
            LOCKOUT_CALLS[1], self.OTHER_LOCKED_USER, second.asgi_request
        )

    async def test_async_authentication_failure_returns_the_original_response(self):
        response = await self.async_login(self.NOT_LOCKED_USER)

        self.assertEqual(200, response.status_code)
        self.assertEqual(f"original:{self.NOT_LOCKED_USER}", response.content.decode())
        self.assertEqual([], LOCKOUT_CALLS)

    async def test_concurrent_async_requests_keep_their_own_authentication_context(
        self,
    ):
        global BARRIER

        BARRIER = asyncio.Barrier(3)
        try:
            # The timeout keeps a broken request that never reaches the
            # barrier from stalling the test run.
            first, second, third = await asyncio.wait_for(
                asyncio.gather(
                    self.async_login(self.LOCKED_USER),
                    self.async_login(self.OTHER_LOCKED_USER),
                    self.async_login(self.NOT_LOCKED_USER),
                ),
                timeout=10,
            )
        finally:
            BARRIER = None

        self.assertEqual(403, first.status_code)
        self.assertEqual(
            f"locked:{self.LOCKED_USER}|original:{self.LOCKED_USER}",
            first.content.decode(),
        )
        self.assertEqual(403, second.status_code)
        self.assertEqual(
            f"locked:{self.OTHER_LOCKED_USER}|original:{self.OTHER_LOCKED_USER}",
            second.content.decode(),
        )
        self.assertEqual(200, third.status_code)
        self.assertEqual(f"original:{self.NOT_LOCKED_USER}", third.content.decode())

        self.assertEqual(2, len(LOCKOUT_CALLS))
        calls = {call["credentials"]["username"]: call for call in LOCKOUT_CALLS}
        self.assert_lockout_call(
            calls[self.LOCKED_USER], self.LOCKED_USER, first.asgi_request
        )
        self.assert_lockout_call(
            calls[self.OTHER_LOCKED_USER],
            self.OTHER_LOCKED_USER,
            second.asgi_request,
        )

    def test_sync_lockout_uses_the_material_of_the_current_request(self):
        first = self.sync_login(self.LOCKED_USER)
        second = self.sync_login(self.OTHER_LOCKED_USER)

        self.assertEqual(403, first.status_code)
        self.assertEqual(
            f"locked:{self.LOCKED_USER}|original:{self.LOCKED_USER}",
            first.content.decode(),
        )
        self.assertEqual(403, second.status_code)
        self.assertEqual(
            f"locked:{self.OTHER_LOCKED_USER}|original:{self.OTHER_LOCKED_USER}",
            second.content.decode(),
        )

        # Two sequential requests must not share or reuse authentication
        # material either.
        self.assertEqual(2, len(LOCKOUT_CALLS))
        self.assert_lockout_call(LOCKOUT_CALLS[0], self.LOCKED_USER, first.wsgi_request)
        self.assert_lockout_call(
            LOCKOUT_CALLS[1], self.OTHER_LOCKED_USER, second.wsgi_request
        )

    def test_sync_authentication_failure_returns_the_original_response(self):
        response = self.sync_login(self.NOT_LOCKED_USER)

        self.assertEqual(200, response.status_code)
        self.assertEqual(f"original:{self.NOT_LOCKED_USER}", response.content.decode())
        self.assertEqual([], LOCKOUT_CALLS)
