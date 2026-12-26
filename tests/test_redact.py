"""The redactor on its own: what it removes, and that its time grows with the text, not faster."""

import time
from pathlib import Path

import pytest

from monaitoring.redact import Redactor, read_redact_file

PASSWORD = "correct-horse-battery"
JWT = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12

SLOW_SHAPES = [
    "a-",
    "a.",
    "password ",
    "password=",
    "x://a:",
    "eyJ",
    "eyJ-",
    "Authorization: ",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN ",
    " ",
    "password" + " " * 50,
    "Authorization:" + " " * 500,
    "bearer ",
    "token.",
    "passwordpassword",
    "key=",
    "://a:",
    "QUJDRA-",
    # one for every rule of #73
    "glpat-",
    "AIza",
    "hf_",
    "sk_live_",
    "SG.",
    "tskey-",
    "123456789:A",
    "hooks.slack.com/services/",
    "/api/webhooks/11111/",
    "ntfy.sh/",
    "hc-ping.com/",
    "api.telegram.org/bot",
    "pass:",
    "pass=",
    "auth: ",
    "a_pass: ",
    "cookie: ",
    "Cookie:" + " " * 500,
    "session_id=",
    "compass",
    "pass" + " " * 500,
    "token=a,",
    "token=a,b",
    'password="',
    "password='",
    'password="\\',
    "--password ",
    "--a-",
    "mysql ",
    "mysql -p ",
    "curl -u ",
    "curl -u a:",
    "redis-cli -a ",
    "sshpass -p ",
    "requirepass ",
    "requirepass x ",
    "identified by '",
    "a@",
    "a@a@a@",
    "a.a@a.",
    "a@a.a.",
    "name@x.service ",
    '\\"',
    'password=\\"',
    '{\\"password\\": \\"',
    "password=\\\\",
    'password=\\"\\\\\\"',
    'token=a,\\"b\\":',
    "tokenizer",
    "token = 1 ",
    "pass.",
    "a_session_id=",
    "auth_key=",
    "PWD=/",
    "pwd=/a",
    "/a/a",
]


@pytest.mark.parametrize("shape", SLOW_SHAPES, ids=lambda s: repr(s[:20]))
def test_time_grows_with_the_length_of_the_text(shape: str) -> None:
    text = (shape * (200_000 // len(shape) + 1))[:200_000]
    redact = Redactor(emails=True)
    started = time.perf_counter()
    redact(text)
    # A few milliseconds on a desktop, minutes if a pattern is quadratic. CI is slow.
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize(
    "text",
    [
        f"password={PASSWORD}",
        f"passwordpassword={PASSWORD}",
        f"password: token={PASSWORD}",
        f"paſsword={PASSWORD}",
        f"my.secret.value = '{PASSWORD}'",
        f"Authorization: Basic {PASSWORD}",
        f"authorİzation={PASSWORD}",
        f"Bearer {PASSWORD}",
        f"postgres://bob:{PASSWORD}@192.0.2.1/db",
        f"x://a:b x://bob:{PASSWORD}@192.0.2.1",
        f"-----BEGIN PRIVATE KEY-----\n{PASSWORD}",
        f"-----BEGIN RSA PRIVATE KEY-----\n{PASSWORD}\n-----END RSA PRIVATE KEY-----",
    ],
)
def test_usual_shapes_are_removed(text: str) -> None:
    assert PASSWORD not in Redactor()(text)


@pytest.mark.parametrize(
    "token",
    [
        "sk-" + "a" * 30,
        "ghp_" + "A" * 36,
        "xoxb-123456789012",
        "AKIA" + "A" * 16,
        "tk_" + "a" * 25,
        JWT,
        f"eyJ-{JWT}",
        # One kind inside another: both ways round, nothing of either may stay.
        "eyJ" + "a" * 12 + "-sk-" + "z" * 25 + "." + "b" * 12 + "." + "c" * 12,
        "sk-" + "z" * 25 + "-" + JWT,
    ],
)
def test_known_tokens_are_removed(token: str) -> None:
    out = Redactor()(f"got {token} back")
    assert out.endswith("«redacted:token» back")
    assert "bbbb" not in out and "zzzz" not in out and token not in out


@pytest.mark.parametrize("before", [0, 4095, 47_000, 199_000])
def test_a_secret_anywhere_in_a_very_long_line_is_found(before: int) -> None:
    filler = "x " * (before // 2)
    for secret in (f"password={PASSWORD}", f"ftp://bob:{PASSWORD}@h", f"Bearer {PASSWORD}"):
        assert PASSWORD not in Redactor()(f"{filler}{secret} {filler}")


def test_text_without_a_secret_is_unchanged() -> None:
    text = "password required; token expired; see http://192.0.2.1/eyJ and sk-short, key = ?"
    assert Redactor()(text) == text


# -- the table: what is removed, and what stays (issue #73) -------------------------------


# Every fake key is put together at run time, so that no scanner takes this file for a leak.
def fake(*parts: str) -> str:
    return "".join(parts)


GLPAT = fake("glpat", "-", "a" * 20)
GLRT = fake("glrt", "-t1_", "a" * 27, ".01", "a" * 7)
GOOGLE = fake("AI", "za", "B" * 35)
HF = fake("hf", "_", "c" * 34)
STRIPE = fake("sk", "_live_", "d" * 24)
STRIPE_R = fake("rk", "_live_", "d" * 24)
NPM = fake("npm", "_", "e" * 36)
SENDGRID = fake("SG", ".", "f" * 22, ".", "g" * 43)
TAILSCALE = fake("tskey", "-auth-", "kAbC123", "CNTRL-", "h" * 24)
TELEGRAM = fake("123456789", ":AA", "i" * 33)
SLACK = fake("T", "0" * 8, "/B", "0" * 8, "/", "j" * 24)
DISCORD = fake("1" * 18, "/", "k" * 60)
UUID = "0b1c2d3e-1111-2222-3333-444455556666"
M = "«redacted:secret»"
T = "«redacted:token»"
W = "«redacted:webhook»"
PW = "hunter2"

REMOVED = [
    # keys with a fixed beginning
    ("gitlab", f"got {GLPAT} back", f"got {T} back"),
    ("gitlab-runner", f"got {GLRT} back", f"got {T} back"),
    ("google", f"url ?k={GOOGLE}&v=1", f"url ?k={T}&v=1"),
    ("huggingface", f"use {HF}", f"use {T}"),
    ("stripe", f"use {STRIPE}.", f"use {T}."),
    ("stripe-restricted", f"use {STRIPE_R}", f"use {T}"),
    ("npm", f"use {NPM}", f"use {T}"),
    ("sendgrid", f"use {SENDGRID}", f"use {T}"),
    ("tailscale", f"use {TAILSCALE}", f"use {T}"),
    ("telegram-bare", f"bot {TELEGRAM} failed", f"bot {T} failed"),
    # addresses that are secrets: the host stays
    (
        "telegram-url",
        f"POST https://api.telegram.org/bot{TELEGRAM}/sendMessage failed",
        f"POST https://api.telegram.org/bot{T}/sendMessage failed",
    ),
    (
        "slack-webhook",
        f"POST https://hooks.slack.com/services/{SLACK} 404",
        f"POST https://hooks.slack.com/services/{W} 404",
    ),
    (
        "discord-webhook",
        f"POST https://discord.com/api/webhooks/{DISCORD} 404",
        f"POST https://discord.com/api/webhooks/{W} 404",
    ),
    ("healthchecks", f"GET https://hc-ping.com/{UUID}/fail", f"GET https://hc-ping.com/{W}/fail"),
    (
        "ntfy-topic",
        "POST https://ntfy.sh/mon-abc123def456 429",
        "POST https://ntfy.sh/«redacted:topic» 429",
    ),
    # names
    ("smtp-pass", f"SMTP_PASS={PW}", f"SMTP_PASS={M}"),
    ("pass-yaml", f"  pass: {PW}", f"  pass: {M}"),
    ("pass-compound-yaml", f"env smtp_pass: {PW} set", f"env smtp_pass: {M} set"),
    ("camel", f"dbPass={PW}", f"dbPass={M}"),
    ("passphrase", f"passphrase={PW}", f"passphrase={M}"),
    ("psk", 'psk="my wifi password"', f'psk="{M}"'),
    ("wireguard", "PresharedKey = " + "A" * 43 + "=", f"PresharedKey = {M}"),
    ("encryption-key", "ENCRYPTION_KEY=abc123", f"ENCRYPTION_KEY={M}"),
    ("auth", "auth=dXNlcjpwYXNz", f"auth={M}"),
    ("auth-key", "AUTH_KEY=k3J9xQ2mZ7pL", f"AUTH_KEY={M}"),
    ("auth-salt", "AUTH_SALT='k3J9 xQ2m Z7pL'", f"AUTH_SALT='{M}'"),
    ("session-camel", "sessionId=9f8e7d6c5b4a", f"sessionId={M}"),
    ("pass-short", "pass=c2", f"pass={M}"),
    ("session-id", "session_id=9f8e7d6c5b4a", f"session_id={M}"),
    ("sessionid", "?sessionid=9f8e7d6c&page=2", f"?sessionid={M}&page=2"),
    ("json-pass", f'{{"pass": "{PW}", "u": 1}}', f'{{"pass": "{M}", "u": 1}}'),
    ("cookie", "Cookie: sid=abc123; theme=dark", "Cookie: «redacted:cookie»"),
    ("set-cookie", "< Set-Cookie: id=a3fWa; Secure", "< Set-Cookie: «redacted:cookie»"),
    ("cookie-quoted", "-H 'Cookie: a=b c' -v", "-H 'Cookie: «redacted:cookie»' -v"),
    # program options
    ("opt-password", f"run --password {PW} -v", f"run --password {M} -v"),
    ("opt-password-eq", f"run --password={PW} -v", f"run --password={M} -v"),
    ("opt-token", "run --auth-token abc123", f"run --auth-token {M}"),
    ("opt-secret", "run --client-secret 'a b'", f"run --client-secret '{M}'"),
    ("opt-api-key", "run --api-key k1", f"run --api-key {M}"),
    ("mysql", f"/usr/bin/mysql -u root -p{PW} db", f"/usr/bin/mysql -u root -p{M} db"),
    ("mysqldump", "mysqldump -p'a b' db", f"mysqldump -p'{M}' db"),
    ("sshpass", f"sshpass -p {PW} ssh bob@myhost", f"sshpass -p {M} ssh bob@myhost"),
    ("sshpass-attached", f"sshpass -p{PW} scp a b", f"sshpass -p{M} scp a b"),
    ("requirepass", f"requirepass {PW}", f"requirepass {M}"),
    ("sql", "CREATE USER a IDENTIFIED BY 'a b''c';", f"CREATE USER a IDENTIFIED BY '{M}';"),
    (
        "curl-u",
        f"(cron) CMD (curl -fsS -u bob:{PW} http://x)",
        f"(cron) CMD (curl -fsS -u bob:{M} http://x)",
    ),
    ("curl-user", "curl --user 'bob:pa ss' http://x", f"curl --user 'bob:{M}' http://x"),
    ("redis-cli", f"redis-cli -h db -a {PW} ping", f"redis-cli -h db -a {M} ping"),
    # the form of the value
    ("short", "password=x1", f"password={M}"),
    ("one-character", "password=7", f"password={M}"),
    ("quoted-space", 'password="ab cd" next', f'password="{M}" next'),
    ("single-quoted", "password: 'ab cd', x", f"password: '{M}', x"),
    ("quoted-escape", r'{"password": "a\"b c"}', f'{{"password": "{M}"}}'),
    ("quote-never-closes", 'password="ab cd', f'password="{M}'),
    ("comma", "password=ab,cdefgh", f"password={M}"),
    ("semicolon", "password=ab;cdefgh done", f"password={M} done"),
    ("next-name-comma", "user=a,password=b,host=db", f"user=a,password={M},host=db"),
    ("next-name-semi", "Server=x;Password=y;Database=z", f"Server=x;Password={M};Database=z"),
    ("next-name-amp", "?token=a&page=2", f"?token={M}&page=2"),
    ("number-ends-with-word", "password: 123", f"password: {M}"),
    ("long-token-number", "api_token: 123456", f"api_token: {M}"),
    ("state-and-more", "password=expired2024!", f"password={M}"),
    ("real-password-words", "password=admin token: default", f"password={M} token: {M}"),
    ("not-a-path", "PWD=hunter2", f"PWD={M}"),
    ("password-that-is-a-path", "db_password=/abc/def", f"db_password={M}"),
    (
        "escaped-json",
        r'body="{\"token\":\"abc123\",\"page\":2}"',
        r'body="{\"token\":\"' + M + r'\",\"page\":2}"',
    ),
    ("escaped-space", r"{\"password\": \"a b\"}", r"{\"password\": \"" + M + r"\"}"),
    ("escaped-quote-inside", r"{\"password\": \"a\\\"b c\"}", r"{\"password\": \"" + M + r"\"}"),
    ("escaped-pass", r"{\"pass\":\"hunter2\"}", r"{\"pass\":\"" + M + r"\"}"),
    ("numbered-password", "password2=123456", f"password2={M}"),
    # e-mail addresses
    ("email", "mail to bob.b+x@example.org.", "mail to «redacted:email»@example.org."),
    ("email-url", "smtp://bob@mail.example.org", "smtp://«redacted:email»@mail.example.org"),
]

STAYS = [
    "token expired",
    "password changed for user",
    "password required; authentication failure",
    "pass 3 of 5",
    "n_tokens = 2048",
    "max_tokens: 8192",
    "prompt_tokens=1234, total_tokens=99",
    "token_limit: 4096",
    "tokens: 5",
    "dovecot: auth: Error: passwd-file /etc/dovecot/users: no such file",
    "pam_unix(sshd:auth): authentication failure; logname= uid=0",
    "auth: ok",
    "basic auth: disabled",
    "pass: 12 fail: 3",
    "PASS=3 FAIL=0",
    "session=closed",
    "auth=none",
    "bypass=true",
    "compass: heading 5",
    "passed: 12",
    "disconnect from unknown ehlo=1 auth=0/1 quit=1",
    "OAUTH_PROVIDERS: 2 loaded",
    "cookie: disabled",
    "pam_unix(sshd:session): session opened for user root(uid=0)",
    "Started user@1000.service - User Manager for UID 1000.",
    "wg-quick@wg0.service: Failed with result 'exit-code'.",
    "getty@tty1.service getty@tty1.socket a@b.device c@d.mount e@f.timer",
    "g@h.path i@j.slice k@l.scope m@n.target o@p.swap q@r.automount",
    "fatal: could not read from git@github.com:org/repo.git",
    "npm ERR! @types/node package@1.2.3 react@18.3.1-rc.0",
    "pulling image@sha256:" + "0" * 64,
    "GET /static/logo@2x.png 200",
    "mysql -u root -P 3306 --protocol=tcp",
    "mariadb.service: Main process exited, code=exited, status=1/FAILURE",
    "curl -u bob http://x && curl -s -o /dev/null http://x:80",
    "redis-cli -h db -p 6379 ping",
    "psql --no-password mydb; app --ask-password --password-stdin unit.service",
    "app --token-file /run/x --tokens 512 --bypass cache",
    "requirepass is not set",
    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
    "SSH_AUTH_SOCK=/run/user/1000/x DESKTOP_SESSION=gnome SESSION_DRIVER=redis",
    "AUTH_URL=https://sso.test/x",
    "connection authorized: auth-method=trust auth-user=bob",
    "return self.send(request, auth=auth, follow_redirects=x)",
    "Emby.Server.Implementations.Session.SessionManager: Current/Max sessions for user bob: 0/0",
    "control: authRoutine: exiting",
    "SESSION=c2 auth=self.auth session=/run/systemd/sessions/c2",
    "auth=https://sso.test/login session=db.example.org:5432 cookie=/var/lib/app/jar",
    "llm_load_print_meta: BOS token = 11 '<s>'",
    "llm_load_print_meta: LF token = 198; EOT token = 32000",
    "token: 5 --token 12345",
    "invalid token: expired at 12:00",
    "password: incorrect",
    "api_key: missing",
    "credentials: invalid",
    "secret=none password=null token=(unset) secret=<empty> password='rejected'",
    "api_key: revoked, token: denied; password=failed. token=true secret=false",
    "PWD=/home/x ; USER=root ; COMMAND=/bin/ls",
    "OLDPWD=/tmp PWD=/",
    "password_file=/run/secrets/db token_path: ~/x/y secrets_dir=/run/secrets --token-file=/run/x",
    "tokenizer: qwen tokenizer=x tokenization=fast tokenizer.ggml.model: gpt2",
    r'body="{\"page\":2,\"password\":null,\"max_tokens\":8192,\"n\":1}"',
    "see https://ntfy.sh/docs/publish and https://ntfy.sh/v1/health",
    "GET /api/webhooks/list 200; hooks.slack.com is unreachable",
    "warning: connection to database lost (production)",
    'msg="bad password:" user=bob',
    'msg="no token=" host="myhost"',
    "XDG_SESSION_TYPE=tty XDG_SESSION_ID=3",
]


@pytest.mark.parametrize(("name", "text", "expected"), REMOVED, ids=[r[0] for r in REMOVED])
def test_removed(name: str, text: str, expected: str) -> None:
    redact = Redactor(emails=True)
    assert redact(text) == expected
    assert redact(expected) == expected  # never marked twice


@pytest.mark.parametrize("text", STAYS)
def test_stays(text: str) -> None:
    assert Redactor(emails=True)(text) == text


def test_email_addresses_stay_unless_asked_for() -> None:
    assert Redactor()("mail bob@example.org") == "mail bob@example.org"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ({"smtp_pass": "x", "session_id": "9f8e7d6c"}, {"smtp_pass": M, "session_id": M}),
        ({"Set-Cookie": "a=b", "psk": "abcdef"}, {"Set-Cookie": M, "psk": M}),
        ({"auth": "none", "session": "closed", "pass": 3}, None),
        ({"auth": {"method": "password"}, "compass": "north"}, None),
        ({"max_tokens": "8192", "tokens": 5, "password": "on"}, None),
        ({"password": "7", "passphrase": 12}, {"password": M, "passphrase": M}),
        ({"token": 11, "bos_token": "198", "password": "expired", "key_file": "/x"}, None),
        ({"token": 123456}, {"token": M}),
        ({"session": "c2", "auth_url": "https://sso.test/x", "DESKTOP_SESSION": "gnome"}, None),
    ],
)
def test_structured_data(data: object, expected: object) -> None:
    assert Redactor().data(data) == (data if expected is None else expected)


# -- files in redact.files -----------------------------------------------------------------


def test_an_ordinary_settings_file_does_not_damage_the_log(tmp_path: Path) -> None:
    env = tmp_path / "app.env"
    env.write_text(
        "LOG_LEVEL=warning\nDB_HOST=database\nNODE_ENV=production\n"
        "DB_PASSWORD=production2\nPORT=8080\n"
    )
    line = "warning: connection to database lost (production)"
    redact = Redactor.from_files([env])
    assert redact(line) == line
    assert redact("x production2 y") == "x «redacted:DB_PASSWORD» y"
    strict = Redactor.from_files([env], all_keys=True)
    assert strict(line) == (
        "«redacted:LOG_LEVEL»: connection to «redacted:DB_HOST» lost («redacted:NODE_ENV»)"
    )


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("LOG_LEVEL", "warning"),
        ("WORKERS", "100000"),
        ("TIMEOUT", "3600ms"),
        ("MAX_TOKENS", "100000"),
        ("DATA_DIR", "/var/lib/app/data"),
        ("DB_HOST", "db.internal.example.org:5432"),
        ("LISTEN", "192.0.2.10:8080"),
        ("TZ", "Europe/Prague"),
        ("LANG_SETTING", "en_US.UTF-8"),
        ("PUBLIC_URL", "https://app.example.org/dashboard"),
        ("REDIS_URL", "redis://db.internal:6379/0"),
        ("AUTH_METHOD", "password"),
        ("PASSWORD_FILE", "/run/secrets/db"),
    ],
)
def test_harmless_values_stay_readable(tmp_path: Path, name: str, value: str) -> None:
    env = tmp_path / "app.env"
    env.write_text(f"{name}={value}\nOTHER=1\n")
    found = read_redact_file(env)
    assert found.pairs == [] and name in found.readable


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ADMIN", "correct!7horse"),
        ("LICENSE", "8F3K-22PQ-90ZZ"),
        ("DB_PASSWORD", "production"),
        ("SMTP_PASS", "warning"),
        ("APP_KEY", "database"),
        ("SALT", "database"),
        ("NOTIFY_WEBHOOK", "https://example.org/in"),
        ("DATABASE_URL", "postgres://bob:pw@db/app"),
        ("CALLBACK", "https://example.org/in?key=abc"),
        ("CALLBACK_URL", "https://example.org/in/a1b2c3d4e5f6a7b8c9"),
        ("NAME", "two words"),
        ("BLOB", "aB3dE6gH9jK2mN5p"),
        ("PASSWORD_PIN", "123456"),
    ],
)
def test_other_values_are_secrets(tmp_path: Path, name: str, value: str) -> None:
    env = tmp_path / "app.env"
    env.write_text(f"{name}={value}\nOTHER=1\n")
    assert read_redact_file(env).pairs == [(name, value)]


@pytest.mark.parametrize(
    "content",
    [
        "correct-horse-battery",
        "production",
        "c2VjcmV0dmFsdWVzZWNyZXQ=",
        "c2VjcmV0dmFsdWVzZWNyZQ==",
        "https://example.org/hook",
        "bob:hunter22",
    ],
)
def test_a_file_with_one_bare_value_is_a_secret_as_a_whole(tmp_path: Path, content: str) -> None:
    path = tmp_path / "secret"
    path.write_text(content + "\n")
    assert Redactor.from_files([path])(f"<{content}>") == "<«redacted:secret»>"


# -- a password with a slash in a URL ----------------------------------------------------


def test_url_password_with_a_slash_is_redacted() -> None:
    from monaitoring.redact import Redactor

    out = Redactor()("connect postgres://app:pa/ss+w0rd@db:5432/x failed")
    assert "pa/ss+w0rd" not in out and "@db:5432/x" in out
