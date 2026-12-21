"""Sign-out ends the server session (pentest finding vuln-0005).

The sign-out button used to post without the security token, so the server refused it and the
session stayed valid. This runs the real sign-out in the browser and asks the server afterwards.
"""
from __future__ import annotations

from test_ui_smoke import _stable, browser_page, cfg, server, token  # noqa: F401


def test_sign_out_ends_the_server_session(browser_page, server):  # noqa: F811
    page = browser_page
    page.goto(server + "/?layout=modern#overview")
    _stable(page)
    signed_in = page.evaluate("fetch('/api/auth/status', {credentials: 'same-origin'})"
                              ".then(r => r.json()).then(d => d.user && d.user.username)")
    assert signed_in, "the test needs a signed-in page"
    page.evaluate("import('/static/app/auth.js').then(m => m.signOut())")
    page.wait_for_function("() => true")
    user_after = page.evaluate("fetch('/api/auth/status', {credentials: 'same-origin'})"
                               ".then(r => r.json()).then(d => d.user)")
    assert user_after is None, "the server still considers this browser signed in"
