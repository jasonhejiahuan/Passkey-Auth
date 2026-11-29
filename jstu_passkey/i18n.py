"""Request-local translations shared with the Workers build."""

from functools import lru_cache
import json
from pathlib import Path
import re

from flask import abort, g, has_request_context, request


DEFAULT_LOCALE = "zh-CN"
CLIENT_SCRIPTS = frozenset({
    "main.js", "oauth_authorize.js", "account_passkeys.js",
    "admin_recovery.js", "management.js",
})
_LOCALE_ROOT = Path(__file__).with_name("locales")
_CLIENT_MESSAGE = re.compile(r'\bmsg\(("(?:[^"\\]|\\.)*")\)')


@lru_cache(maxsize=None)
def _catalog(locale):
    return json.loads((_LOCALE_ROOT / f"{locale}.json").read_text(encoding="utf-8"))


def request_locale():
    if not has_request_context():
        return DEFAULT_LOCALE
    if "passkey_locale" not in g:
        g.passkey_locale = DEFAULT_LOCALE
        for language, quality in request.accept_languages:
            primary = language.lower().split("-", 1)[0]
            if quality > 0 and primary in {"en", "zh"}:
                g.passkey_locale = "en" if primary == "en" else DEFAULT_LOCALE
                break
    return g.passkey_locale


def translate(message, locale=None):
    if not isinstance(message, str):
        return message
    locale = locale or request_locale()
    return _catalog(locale).get(message, message) if locale != DEFAULT_LOCALE else message


def localize_script(source, locale):
    def substitute(match):
        message = json.loads(match[1])
        if locale != DEFAULT_LOCALE:
            message = _catalog(locale)[message]
        return json.dumps(message, ensure_ascii=False)

    return _CLIENT_MESSAGE.sub(substitute, source)


def client_script_path(filename):
    return (
        f"/static/{filename}"
        if request_locale() == DEFAULT_LOCALE
        else f"/static/en/{filename}"
    )


def install_localization(app):
    @app.context_processor
    def passkey_language():
        return {
            "locale": request_locale(),
            "t": translate,
            "client_script": client_script_path,
        }

    @lru_cache(maxsize=2 * len(CLIENT_SCRIPTS))
    def browser_script(filename, locale):
        source = (Path(app.static_folder) / filename).read_text(encoding="utf-8")
        return localize_script(source, locale)

    def script_response(filename, locale):
        response = app.response_class(
            browser_script(filename, locale), mimetype="application/javascript"
        )
        response.headers["Content-Language"] = locale
        response.cache_control.public = True
        response.cache_control.max_age = 0
        response.cache_control.must_revalidate = True
        response.add_etag()
        return response.make_conditional(request)

    @app.get("/static/en/<filename>")
    def english_script(filename):
        if filename not in CLIENT_SCRIPTS:
            abort(404)
        return script_response(filename, "en")

    # Preserve the existing unprefixed asset URLs for the default language.
    serve_static = app.view_functions["static"]

    def static_asset(filename):
        if filename in CLIENT_SCRIPTS:
            return script_response(filename, DEFAULT_LOCALE)
        return serve_static(filename=filename)

    app.view_functions["static"] = static_asset

    @app.after_request
    def language_headers(response):
        if response.mimetype == "text/html" and not request.path.startswith("/static/"):
            response.headers["Content-Language"] = request_locale()
            response.vary.add("Accept-Language")
        return response
