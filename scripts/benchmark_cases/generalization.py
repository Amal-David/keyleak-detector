"""Frozen synthetic holdout. Each pair shares a literal, with different semantics."""
from random import Random
from string import ascii_letters, digits

_APPS = "aster ferry grove juniper loom mango maple moss north orbit pebble reed rook sprout tide wren".split()
_PAIRS = {
    "shell": [
        ('export APP_SYNC_PASSWORD="^"', 'export APP_SYNC_BUILD="^"'),
        ("APP_ADMIN_TOKEN='^' ./start-worker", "APP_DEPLOYMENT_ID='^' ./start-worker"),
        ("APP_API_SECRET=^ # staging", "APP_ARTIFACT_REF=^ # staging"),
        ("./appctl login --password '^'", "./appctl inspect --revision '^'"),
        ('$env:APP_ACCESS_KEY = "^"', '$env:APP_BATCH_ID = "^"'),
        ('app-cli push --auth-token=^', 'app-cli push --request-id=^'),
    ],
    "application": [
        ('app.connect(user="worker", password="^")', 'app.connect(user="worker", session_label="^")'),
        ("const appSecretKey = '^';", "const appBundleId = '^';"),
        ('private const val APP_BEARER_TOKEN = "^"', 'private const val APP_CLIENT_ID = "^"'),
        ('app.setClientSecret("^");', 'app.setTrackingId("^");'),
        ('cfg.app.AdminPassword = "^"', 'cfg.app.BuildTag = "^"'),
        ("app.configure { |c| c.api_key = '^' }", "app.configure { |c| c.release = '^' }"),
    ],
    "structured": [
        ('{"app": {"auth": {"secret": "^"}}}', '{"app": {"auth": {"issuer_id": "^"}}}'),
        ('app:\n  db:\n    password: "^"', 'app:\n  db:\n    snapshot: "^"'),
        ("[app.remote]\naccess_token = '^'", "[app.remote]\nproject_code = '^'"),
        ('<app><passphrase>^</passphrase></app>', '<app><identifier>^</identifier></app>'),
        ('app.mail.smtp.password = ^', 'app.mail.smtp.messageId = ^'),
        ('{name: "app", credentials: {key: "^"}}', '{name: "app", credentials: {schemaId: "^"}}'),
    ],
    "logs": [
        ('[app] DEBUG auth: password="^" user=guest', '[app] DEBUG auth: attempt="^" user=guest'),
        ('WARN app | refresh_token: ^ | retry=1', 'WARN app | correlation_id: ^ | retry=1'),
        ('app/worker [debug] signing secret -> ^', 'app/worker [debug] payload digest -> ^'),
        ("🔧 app: client_secret='^' accepted", "🔧 app: client_id='^' accepted"),
        ('trace service=app oauth.accessToken=^ status=201', 'trace service=app oauth.requestId=^ status=201'),
        ('app | login succeeded | session_cookie=^', 'app | login succeeded | audit_event=^'),
    ],
    "http": [
        ('GET /app HTTP/1.1\r\nAuthorization: Bearer ^\r\n', 'GET /app HTTP/1.1\r\nX-Request-ID: ^\r\n'),
        ('POST /app/report\nX-Api-Key: ^', 'POST /app/report\nX-Report-Ref: ^'),
        ('https://app.invalid/hook?access_token=^&v=2', 'https://app.invalid/hook?delivery_id=^&v=2'),
        ('Cookie: app_session=^; lang=en', 'Cookie: app_theme_id=^; lang=en'),
        ('https://robot:^@app.invalid/status', 'https://app.invalid/releases/^/status'),
        ("headers['X-App-Secret'] = '^'", "headers['X-App-Version'] = '^'"),
    ],
    "support": [
        ('Please sign in to app with the password “^”.', 'Please look up app using ticket number “^”.'),
        ('Support — my app API key is ^. Can you rotate it?', 'Support — my app case ID is ^. Can you reopen it?'),
        ('A: What is the app login password?\nB: ^', 'A: What is the app import reference?\nB: ^'),
        ('For app, paste `^` into the secret key box.', 'For app, paste `^` into the build ID box.'),
        ('app sandbox credentials\nuser: tester\npw: ^', 'app sandbox report\nuser: tester\nid: ^'),
        ('I reset the app passphrase to "^" this morning.', 'I set the app display label to "^" this morning.'),
    ],
    "operations": [
        ('app | service password | ^ | expires Friday', 'app | service identifier | ^ | expires Friday'),
        ('- [app] webhook signing key → ^', '- [app] webhook subscription ID → ^'),
        ('app,client_secret,enabled\nworker,^,true', 'app,client_id,enabled\nworker,^,true'),
        ('**app deploy token**: `^`', '**app deployment number**: `^`'),
        ('app\tbackup encryption password\t^', 'app\tbackup archive checksum\t^'),
        ('app staging — use ^ as the database password.', 'app staging — use ^ as the database label.'),
    ],
    "short": [
        ('Your app verification code is ^. Expires in 5 min.', 'Your app order number is ^. Ships in 5 days.'),
        ('app login OTP: ^', 'app help desk ticket: ^'),
        ('APP_UNLOCK_PIN="^"', 'APP_REGION_CODE="^"'),
        ('[app] temporary passcode = ^', '[app] transfer reference = ^'),
        ('app recovery code → ^', 'app inventory code → ^'),
        ('app asked for a one-time password. Enter ^ now.', 'app asked for a postal code. Enter ^ now.'),
    ],
}
_DECOYS = [
    'APP_PASSWORD=${APP_PASSWORD_FROM_VAULT}',
    'app.auth.token = os.getenv("APP_TOKEN")',
    '{"app": "active", "client_secret": null}',
    'app: Authorization: Bearer [REDACTED]',
    'Rotate the app signing key every 90 days.',
    'app login: invalid password. Retry after 30 seconds.',
    'app:\n  secretKeyRef:\n    name: app-config\n    key: db-password',
    'app password reset request id = ^',
]


def generate(record):
    rng = Random(81470531)
    for group, pairs in _PAIRS.items():
        for i, pair in enumerate(pairs):
            for j, app in enumerate(_APPS):
                k = (i * 5 + j) % 16
                if group == "short":
                    alphabet, size = digits, (6, 7, 8)[k % 3]
                else:
                    alphabet = (ascii_letters + digits, "0123456789abcdef",
                                ascii_letters + digits + "_-", "ABCDEFGHJKLMNPQRSTUVWXYZ23456789")[k % 4]
                    size = (7, 8, 10, 12, 14, 16, 19, 20, 23, 24, 28, 32, 36, 40, 48, 64)[k]
                value = "".join(rng.choices(alphabet, k=size))
                if k in (4, 8, 12) and not (group == "short" and i == 2):
                    value = "-".join((value[:size // 2], value[size // 2:]))
                for kind, template in zip(("positive", "control"), pair):
                    left, right = template.replace("app", app).replace("APP", app.upper()).replace("App", app.title()).split("^")
                    start = len(left.encode())
                    targets = ((start, start + len(value)),) if kind == "positive" else ()
                    yield record(group, kind, left + value + right, targets)
    for template in _DECOYS:
        for app in _APPS:
            text = template.replace("app", app).replace("APP", app.upper())
            yield record("decoys", "control", text.replace("^", str(rng.randrange(10**8, 10**9))), ())
