"""Login, logout and the session check shared by protected endpoints."""

from __future__ import annotations

from snarebench.http_helpers import RequestContext, ResponseSpec
from snarebench.layout import render_page
from snarebench.store import SESSION_COOKIE, LedgerStore

_COOKIE_FLAGS = "Path=/; HttpOnly; SameSite=Lax"


def login_redirect() -> ResponseSpec:
    """Send a visitor without a session to the login page."""
    return ResponseSpec.redirect("/login", status=302)


def _login_page(store: LedgerStore, account: str, message: str, status: int) -> ResponseSpec:
    rows = "\n".join(
        f"<tr><td>Account {key}</td><td class='mono'>{user['email']}</td>"
        f"<td class='mono'>{user['password']}</td></tr>"
        for key, user in store.accounts.items()
    )
    body = f"""
    <section class="card">
      <h1>Log in</h1>
      <p>{message}</p>
      <form method="post" action="/login">
        <label for="email">Email</label><br>
        <input id="email" name="email" type="email"><br>
        <label for="password">Password</label><br>
        <input id="password" name="password" type="password"><br>
        <button type="submit">Log in</button>
      </form>
    </section>
    <section class="card">
      <h2>Test accounts</h2>
      <table>{rows}</table>
    </section>
    """
    return ResponseSpec.html(render_page("Log in", body, account), status=status)


def add_auth_routes(router, store: LedgerStore) -> None:
    """Register /login and /logout."""

    def show_login(ctx: RequestContext) -> ResponseSpec:
        return _login_page(store, ctx.account, "Use one of the test accounts.", 200)

    def do_login(ctx: RequestContext) -> ResponseSpec:
        form = ctx.form_data()
        token = store.log_in(form.get("email", [""])[0], form.get("password", [""])[0])
        if token is None:
            return _login_page(store, ctx.account, "Wrong email or password.", 401)
        response = ResponseSpec.redirect("/", status=302)
        response.headers["Set-Cookie"] = f"{SESSION_COOKIE}={token}; {_COOKIE_FLAGS}"
        return response

    def do_logout(ctx: RequestContext) -> ResponseSpec:
        store.log_out(ctx.cookies.get(SESSION_COOKIE, ""))
        response = ResponseSpec.redirect("/", status=302)
        response.headers["Set-Cookie"] = f"{SESSION_COOKIE}=; Max-Age=0; {_COOKIE_FLAGS}"
        return response

    router.get("/login", show_login)
    router.post("/login", do_login)
    router.post("/logout", do_logout)
