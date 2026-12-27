"""Deterministic synthetic developer text. A caret marks one credential."""
import random
import string


_APPS = "relay marten atlas loft cobalt forge gallery sprig lumen orbit fable ripple oak".split()
_WORDS = "arrow brook canyon cherry cloud dune elm frost garnet gull lake lilac mesa moon nectar olive peach pearl pine quill quartz rain ridge sage silk snow stem tea tide vault violet willow".split()

# Each section pairs literal disclosures with unrelated identifiers, indirect
# credentials, instructions, and other non-secret text in the same setting.
_CASES = {
    "settings": (
        'services:\n  <app>:\n    db:\n      user: writer\n      password: "^"\n    retries: 3',
        'APP=<app>\r\nexport CACHE_PASS=\'^\'  # pool B\r\n',
        '{"client_id":"<app>-worker","client_secret":"^","scope":"export"}',
        '  [<app>.transport]\nendpoint = "https://bridge.invalid"\nbearer = "^"',
        'redis.url=redis://<app>:^@cache.invalid:6379/1',
        'proxy_set_header Authorization "Bearer ^";  # <app> ingress',
        'mail.<app>.smtpAuth = {login: "sender", pass: "^", tls: true};',
        '  <connection name="<app>" value="Server=store.invalid;UID=svc;PWD=^;Timeout=4"/>',
        'defaults["<app>"]["cookies"]["signing_key"] = b"^"',
        'location /<app>/ {\n  proxy_set_header X-Api-Key "^";\n}',
        'env:\n- name: <APP>_ADMIN_PASSWORD\n  value: "^"\n- name: PORT\n  value: "8088"',
        'Config override — <app>\n  webhooks.hmacSecret: "^"\n  retries: 0',
        '[<app>]\nusername = sync\npassword = ^\nverify_tls = yes',
        '  --set-string <app>.auth.token=\'^\' --wait',
        '{"app":"<app>", "primary":{"password":"^"}, "standby":{"password":"^"}}',
        'services:\n  <app>:\n    db:\n      user: writer\n      password: "${DB_PASSWORD}"',
        'APP=<app>\r\nexport CACHE_PASS="$<APP>_CACHE_PASSWORD"\r\n',
        '{"client_id":"<app>-worker","client_secret":null,"scope":"export"}',
        '[<app>.transport]\nendpoint = "https://bridge.invalid"\nbearer = "[REDACTED]"',
        'redis.url=redis://<app>@cache.invalid:6379/1',
        'proxy_set_header Authorization $http_authorization;  # <app> ingress',
        'mail.<app>.smtpAuth = {login: "sender", pass: process.env.SMTP_PASSWORD, tls: true};',
        '<connection name="<app>" value="Server=store.invalid;Integrated Security=true;Timeout=4"/>',
        'defaults["<app>"]["cookies"]["signing_key"] = secrets.token_bytes(32)',
        'location /<app>/ {\n  proxy_set_header X-Request-ID "<id>";\n}',
        'env:\n- name: <APP>_ADMIN_PASSWORD\n  valueFrom:\n    secretKeyRef: {name: <app>, key: password}',
        'Config override — <app>\n  webhooks.hmacSecretFile: /run/secrets/<app>\n  retries: 0',
        '[<app>]\nusername = sync\npassword = ********\nverify_tls = yes',
        '  --set-file <app>.auth.token=/run/secrets/token --wait',
        '{"app":"<app>", "primary":{"password":""}, "standby":{"password":""}}',
        '<APP>_CLIENT_ID=<id>\n<APP>_CALLBACK=https://login.invalid/cb',
        'auth.<app>.passwordResetTimeout = 3600\n# seconds',
        '<app>:\n  password-policy:\n    min-length: 14\n    require-symbol: true',
        'map $http_cookie $<app>_has_session { default 1; "" 0; }',
        'settings["<app>"] = dict(assets_digest="<hash>", require_login=True)',
        '    image: registry.invalid/<app>@sha256:<hash>',
    ),
    "build": (
        '+ set -x\n+ export <APP>_DEPLOY_TOKEN=^\n+ make deploy',
        '[09:23:51] <app>/package\tregistry password: ^\n[09:23:52] upload ok',
        '##[debug] <app> job <id>\n> Authorization: Bearer ^\n< 204 No Content',
        'running: backup --role <app> --password "^" --quiet\nexit 0',
        '→ <app> smoke\r\n  POST /login\r\n  payload={"password":"^","remember":false}\r\n  200',
        'WARN <app> launcher leaked an argument: --api-key=^',
        'auth trace [<app>]\n   header X-Auth-Token: ^\n   Content-Length: 0',
        'step 4/8 (<app>)\n  creating local operator…\n  initial password is ^\n  ready',
        'db check <id> | connecting as <app> via postgres://<app>:^@db.invalid/main',
        'runner.<app> | daemon env: USER=agent; PWD=/build; REPO_PASSWORD=^; LANG=C',
        'curl -fsS -u \'<app>:^\' https://repo.invalid/files/a.tar',
        'ok: [<app>-02] => {"changed": true, "generated_password": "^"}',
        '+ <app> migrate\nTRACE config: { authToken: \'^\', requestId: \'<id>\' }',
        '<app> integration suite\n  using shared secret "^" to sign test callbacks\n  24 passed',
        'step: <app> seed\n  reader password -> ^\n  writer password -> ^\n  OK',
        '+ set -x\n+ export <APP>_DEPLOY_TOKEN=***\n+ make deploy',
        '[09:23:51] <app>/package\tregistry password: (hidden)\n[09:23:52] upload ok',
        '##[debug] <app> job <id>\n> Authorization: Bearer [MASKED]\n< 204 No Content',
        'running: backup --role <app> --password-stdin --quiet\nexit 0',
        '→ <app> smoke\r\n  POST /login\r\n  payload={"password":null,"remember":false}\r\n  400',
        'WARN <app> launcher missing required argument: --api-key',
        'auth trace [<app>]\n   header X-Correlation-Id: <id>\n   Content-Length: 0',
        'step 4/8 (<app>)\n  creating local operator…\n  initial password stored in keychain\n  ready',
        'db check <id> | connecting as <app> via postgres://db.invalid/main',
        'runner.<app> | daemon env: USER=agent; PWD=/build/<app>; LANG=C',
        'curl -fsS -u \'<app>\' https://repo.invalid/files/a.tar',
        'ok: [<app>-02] => {"changed": true, "generated_password": "[redacted]"}',
        '+ <app> migrate\nTRACE config: { authToken: undefined, requestId: \'<id>\' }',
        '<app> integration suite\n  ✓ rejects invalid shared secret\n  24 passed',
        'step: <app> seed\n  reader password -> skipped\n  writer password -> skipped',
        'sha256sum <app>.tar.gz\n<hash>  <app>.tar.gz',
        '[<app>] cache key: <hash>\n→ HIT',
        '<app> /auth | trace_id=<id> error=TOKEN_EXPIRED',
        'packaging <app> from commit <rev> (detached HEAD)',
        'ERROR [<app>] expected env var <APP>_ACCESS_TOKEN is empty',
        '+ echo "password reset" | grep -i password\npassword reset\n[<app>: ok]',
    ),
    "files": (
        'machine <app>.invalid login deploy password ^',
        'Host <app>.invalid\nCookie: language=en; sessionid=^; theme=dark\n',
        '// <app> client\nreturn connect({user: "bot", password: "^"});',
        'def start_<app>():\n    return Client(token="^", timeout=15)',
        'INSERT INTO <app>_credentials (username, plaintext_password) VALUES (\'sync\', \'^\');',
        'service,user,password,role\r\n<app>,reader,"^",viewer\r\n',
        'diff --git a/<app>.ini b/<app>.ini\n@@ -2 +2 @@\n-pass = ^\n+pass = ${APP_PASS}',
        'fun build<APP>() = RpcClient("worker", password = "^")',
        'POST /<app>/session HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nlogin=ops&password=^&local=1',
        'package <app>\n\nconst webhookSecret = "^"\n',
        '  <input name="password" type="password" value="^" id="<app>-pwd">',
        'echo \'^\' | <app> login --password-stdin',
        '/// <app> bootstrap\nlet administratorPassword: String = "^"',
        'GET /<app>/reports?api_key=^&format=json HTTP/1.1',
        'vault["<app>"] = { "api_key": "^", "refresh_token": "^" }',
        'machine <app>.invalid login deploy',
        'Host <app>.invalid\nCookie: language=en; theme=dark\n',
        '// <app> client\nreturn connect({user: "bot", password: readSecret("db-password")});',
        'def start_<app>():\n    return Client(token=os.environ["TOKEN"], timeout=15)',
        'INSERT INTO <app>_credentials (username, password_hash) VALUES (\'sync\', \'<hash>\');',
        'service,user,password,role\r\n<app>,reader,,viewer\r\n',
        'diff --git a/<app>.ini b/<app>.ini\n@@ -2 +2 @@\n-pass = ${OLD_PASS}\n+pass = ${APP_PASS}',
        'fun build<APP>() = RpcClient("worker", password = config.password)',
        'POST /<app>/session HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nlogin=ops&password=&local=1',
        'package <app>\n\nconst webhookSecretEnv = "WEBHOOK_SECRET"\n',
        '  <input name="password" type="password" value="" id="<app>-pwd">',
        'cat /run/secrets/<app> | <app> login --password-stdin',
        '/// <app> bootstrap\nlet administratorPassword: String = try loadFromKeychain()',
        'GET /<app>/reports?request_id=<id>&format=json HTTP/1.1',
        'vault["<app>"] = { "api_key": None, "refresh_token": None }',
        'assert_equal "invalid password", <app>.errors.first',
        '{"<app>": {"token_type": "Bearer", "expires_in": 900, "kid": "<id>"}}',
        'const <app>Token = lexer.nextToken(); // parse quoted string',
        '<app>.passwordField.placeholder = "Enter your password"',
        'SELECT id FROM <app>_users WHERE password IS NULL;',
        'set(<APP>_SHA256 "<hash>")',
    ),
    "discussion": (
        'I just reset the <app> staging password to `^`. Try signing in now.',
        '<app> handoff\n- login: demo\n- pass: ^\n- port: 9443',
        'the bearer token for <app> is ^ — can you retest?',
        'For <app>, use "^" as the shared secret on both sides.',
        'FYI the <app> admin login is operator / ^ (user / password)',
        'Re: <app> sandbox\n> API key below\n> ^\nThanks, that worked.',
        '🔐 <app> · temporary password → ^\nExpires Friday',
        'connect to <app> as reader, the password is \'^\' for this week',
        'Can you rotate the <app> deploy key? I pasted it here by mistake: `^`',
        'Just tried <app> with username sync and password ^ and got a 200.',
        'Heads up, <app> still accepts this access token:\n\n    ^\n\nPlease revoke it.',
        'On the <app> login screen put ^ in the password box.',
        'Restarted <app>. New password for the local account = ^',
        'Notes — <app> QA\nThe API secret we configured yesterday was “^”.',
        'Two logins for <app>:\nowner password: ^\nguest password: ^',
        'I just reset the <app> staging password. Try signing in now.',
        '<app> handoff\n- login: demo\n- pass: see vault\n- port: 9443',
        'the bearer token for <app> is missing — can you retest?',
        'For <app>, use the same shared secret on both sides.',
        'FYI the <app> admin login is disabled until Friday.',
        'Re: <app> sandbox\n> API key below\n> [removed]\nThanks, that worked.',
        '🔐 <app> · temporary password → see private note\nExpires Friday',
        'connect to <app> as reader, the password is in the team vault',
        'Can you rotate the <app> deploy key? The ticket ID is `<id>`.',
        'Just tried <app> with username sync and password auth disabled and got a 200.',
        'Heads up, <app> still accepts expired access tokens. See trace <id>.',
        'On the <app> login screen put the cursor in the password box.',
        'Restarted <app>. New password for the local account required.',
        'Notes — <app> QA\nThe API secret we configured yesterday was revoked.',
        'Two logins for <app>:\nowner password: [hidden]\nguest password: [hidden]',
        'The <app> API key field should say “Paste your token here”.',
        'Does <app> use a password or a client certificate?',
        'Please review the <app> token fix in <rev>.',
        'This is the SHA-256 of the <app> auth library: <hash>',
        'Why does <app> reject passphrases over 64 characters?',
        'The key to reproducing this in <app> is to clear cookies before login.',
    ),
}


def generate(record):
    rng = random.Random(627031)
    letters = string.ascii_letters + string.digits
    hex_chars = "0123456789abcdef"
    for scenario, patterns in _CASES.items():
        for pattern in patterns:
            for app in rng.sample(_APPS, len(_APPS)):
                raw = pattern.replace("<app>", app).replace("<APP>", app.upper())
                for tag, size in (("<id>", 32), ("<hash>", 64), ("<rev>", 40)):
                    if tag in raw:
                        raw = raw.replace(tag, "".join(rng.choices(hex_chars, k=size)))
                text, *tails = raw.split("^")
                targets = []
                for tail in tails:
                    form = rng.randrange(5)
                    if form == 0:
                        value = "-".join(rng.sample(_WORDS, 3)) + str(rng.randrange(10, 999))
                    elif form == 1:
                        value = rng.choice(_WORDS).title() + str(rng.randrange(100, 9999)) + rng.choice(_WORDS)
                    else:
                        alphabet = (hex_chars, letters, letters + "-_")[form - 2]
                        value = "".join(rng.choices(alphabet, k=rng.choice((12, 16, 22, 28, 32, 40))))
                    start = len(text.encode())
                    text += value
                    targets.append((start, len(text.encode())))
                    text += tail
                yield record(scenario, "positive" if targets else "control", text, tuple(targets))
