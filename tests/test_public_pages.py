import os
import unittest
from urllib.parse import urlencode

from jstu_passkey.app import create_app


class PublicPageTest(unittest.TestCase):
    def setUp(self):
        self.previous_home_auth = os.environ.get("PASSKEY_HOME_AUTH_ENABLED")
        os.environ["PASSKEY_DATABASE"] = ":memory:"
        os.environ["PASSKEY_HOME_AUTH_ENABLED"] = "false"
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        os.environ.pop("PASSKEY_DATABASE", None)
        if self.previous_home_auth is None:
            os.environ.pop("PASSKEY_HOME_AUTH_ENABLED", None)
        else:
            os.environ["PASSKEY_HOME_AUTH_ENABLED"] = self.previous_home_auth
        os.environ.pop("PASSKEY_TELEMETRY_TOKEN_URL", None)
        os.environ.pop("PASSKEY_TELEMETRY_API_KEY", None)

    def test_index_is_static_jason_studio_logo_page(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"<title>Jason Studio</title>", response.data)
        self.assertIn(b"jason-logo-black.png", response.data)
        self.assertNotIn(b"main.js", response.data)
        self.assertNotIn(b"telemetry.js", response.data)
        self.assertNotIn(b"id=\"logo-button\"", response.data)

    def test_index_enables_passkey_interactions_when_configured(self):
        os.environ["PASSKEY_HOME_AUTH_ENABLED"] = "true"
        app = create_app()
        client = app.test_client()

        response = client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"/static/main.js", response.data)
        self.assertIn(b"id=\"logo-button\"", response.data)
        self.assertIn(b"id=\"status\"", response.data)

    def test_renders_only_the_browser_language_on_html_and_script_routes(self):
        self.app.config["PASSKEY_HOME_AUTH_ENABLED"] = True
        english = self.client.get("/", headers={"Accept-Language": "fr, en-GB;q=0.8, zh;q=0.5"})
        chinese = self.client.get("/", headers={"Accept-Language": "zh-CN, en;q=0.5"})
        self.assertEqual(english.headers["Content-Language"], "en")
        self.assertIn("Accept-Language", english.vary)
        self.assertIn(b'<html lang="en">', english.data)
        self.assertIn(b'src="/static/en/main.js"', english.data)
        self.assertNotIn(b'src="/static/main.js"', english.data)
        self.assertEqual(chinese.headers["Content-Language"], "zh-CN")
        self.assertIn(b'src="/static/main.js"', chinese.data)
        script = self.client.get("/static/en/main.js")
        self.assertIn(b"Passkey sign-in was canceled", script.data)
        self.assertNotIn("Passkey 登录已取消".encode(), script.data)
        missing = self.client.get("/static/en/styles.css")
        self.assertEqual(missing.status_code, 404)

    def test_me_returns_signed_in_username_and_logout_clears_session(self):
        store = self.app.extensions["passkey_store"]
        user = store.create_user("af01", b"a" * 32)
        with self.client.session_transaction() as session:
            session["signed_in_user_id"] = user.id
            session["signed_in_session_version"] = user.session_version

        response = self.client.get("/api/me")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.get_json(),
            {"authenticated": True, "user": {"username": "af01"}},
        )

        logout_response = self.client.post("/api/logout")

        self.assertEqual(logout_response.status_code, 200)
        self.assertEqual(
            self.client.get("/api/me").get_json(),
            {"authenticated": False},
        )

    def test_main_script_only_shows_session_status_on_home(self):
        response = self.client.get("/static/main.js")
        body = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn('window.location.pathname === "/"', body)
        self.assertIn("window.location.reload()", body)
        self.assertIn("refreshSession({ refreshNonHome: true })", body)

    def test_home_script_starts_passkey_on_current_page(self):
        response = self.client.get("/static/main.js")
        body = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn('postJson("/auth/passkey/flow?options=1", { username })', body)
        self.assertIn('flow.publicKey ? flow : await postJson("/auth/passkey/options"', body)
        self.assertIn("navigator.credentials.get", body)
        self.assertIn("redirectToPasskeyPage();", body)

    def test_oauth_authorize_script_still_auto_starts_passkey(self):
        response = self.client.get("/static/oauth_authorize.js")
        body = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn("authorizeWithPasskey();", body)

    def test_oauth_authorize_uses_jason_passkey_title(self):
        query = urlencode(
            {
                "response_type": "code",
                "client_id": "jstu-passkey-client",
                "redirect_uri": "http://localhost/demo/oauth/callback",
                "state": "state-value",
            }
        )

        response = self.client.get(f"/oauth/authorize?{query}")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"<title>Jason Passkey</title>", response.data)
        self.assertIn(b"oauth_authorize.js", response.data)

    def test_standard_passkey_page_rejects_external_return_url(self):
        response = self.client.get(
            "/auth/passkey?return_to=https://evil.example/callback"
        )

        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn('data-oauth-mode="login"', body)
        self.assertIn('data-return-to="/"', body)
        self.assertIn("data-auth-flow-token=", body)

    def test_passkey_flow_token_starts_auth_options(self):
        flow_response = self.client.post("/auth/passkey/flow", json={})

        self.assertEqual(flow_response.status_code, 200)
        auth_flow_token = flow_response.get_json()["authFlowToken"]
        with self.client.session_transaction() as session:
            self.assertEqual(session["auth_flow_token"], auth_flow_token)

        options_response = self.client.post(
            "/auth/passkey/options",
            json={
                "mode": "login",
                "username": "",
                "authFlowToken": auth_flow_token,
            },
        )

        self.assertEqual(options_response.status_code, 200)
        self.assertIn("publicKey", options_response.get_json())

    def test_legacy_login_api_is_removed(self):
        self.assertEqual(self.client.post("/api/login/options").status_code, 404)
        self.assertEqual(self.client.post("/api/login/verify").status_code, 404)

    def test_global_logo_size_stays_small(self):
        response = self.client.get("/static/styles.css")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"width: 30vw", response.data)
        self.assertIn(b"max-width: 220px", response.data)
        self.assertIn(b"width: 46vw", response.data)
        self.assertIn(b"max-width: 180px", response.data)
        self.assertNotIn(b"width: min(38vw, 300px)", response.data)
        self.assertNotIn(b"width: min(54vw, 240px)", response.data)

    def test_browser_telemetry_script_is_injected_when_configured(self):
        os.environ["PASSKEY_TELEMETRY_TOKEN_URL"] = "http://127.0.0.1:15000/v12/key/browser-token"
        os.environ["PASSKEY_TELEMETRY_API_KEY"] = "abcd-abcd-abcd-abcd"
        app = create_app()
        client = app.test_client()

        response = client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"/static/telemetry.js", response.data)
        self.assertIn(b"data-passkey-telemetry-endpoint", response.data)
        self.assertIn(b"data-passkey-telemetry-token", response.data)
        self.assertIn(b"data-passkey-telemetry-features", response.data)
        self.assertNotIn(b"abcd-abcd-abcd-abcd", response.data)


if __name__ == "__main__":
    unittest.main()
