import random
import string


def generate(record):
    rng = random.Random(43276129)
    names = ('elm', 'currant', 'sedge', 'opal', 'mist', 'cairn', 'cliff', 'umber')
    roles = ('render', 'cache', 'jobs', 'metrics', 'events', 'queue', 'export', 'mirror')
    words = ('amber', 'clock', 'pear', 'frost', 'stone', 'rain', 'raven', 'sky',
             'poppy', 'tree', 'hill', 'marble', 'ferry', 'brick', 'salt', 'river')
    alphabet = string.ascii_letters + string.digits
    hex_digits = '0123456789abcdef'

    def draw(pool, count):
        return ''.join(rng.choices(pool, k=count))

    for group, positives, controls in _CASES:
        for kind, templates in (('positive', positives), ('control', controls)):
            for template in templates:
                for i, stem in enumerate(rng.sample(names, len(names))):
                    service = stem + '_' + rng.choice(roles)
                    number = str(rng.randrange(1000, 10000))
                    line = (template.replace('|s|', service)
                            .replace('|S|', service.upper())
                            .replace('|h|', service.replace('_', '-'))
                            .replace('|n|', number))
                    if '§' not in line:
                        assert kind == 'control'
                        yield record(group, kind, line, ())
                        continue
                    prefix, suffix = line.split('§')
                    if i == 0:
                        value = draw(alphabet, 16)
                    elif i == 1:
                        value = draw(alphabet, 32)
                    elif i == 2:
                        value = draw(hex_digits, 40)
                    elif i == 3:
                        value = '-'.join(rng.sample(words, 3)) + draw(string.digits, 3)
                    elif i == 4:
                        value = rng.choice(words).capitalize() + draw(string.digits, 5) + rng.choice(words)
                    elif i == 5:
                        value = draw(alphabet, 9) + '_' + draw(alphabet, 14) + '-' + draw(alphabet, 16)
                    elif i == 6:
                        value = draw(alphabet, 52)
                    else:
                        sep = '.' if '://' in line or 'curl ' in line else '!'
                        value = rng.choice(words).capitalize() + sep + draw(alphabet, 11)
                    start = len(prefix.encode('utf-8'))
                    targets = ((start, start + len(value.encode('utf-8'))),) if kind == 'positive' else ()
                    yield record(group, kind, prefix + value + suffix, targets)


_CASES = (
    ('workstation', (
        "export |S|_PASSWORD='§'",
        '|S|_CLIENT_SECRET=§',
        "set -gx |S|_PASS '§'",
        '$env:|S|_AUTH_TOKEN = "§"',
        '[|s|.development]\nuser = svc_|s|\npasswd = §',
        '{"|s|": {"login": "builder", "password": "§"}}',
        '|s|:\n  host: |h|.test\n  access_key: "§"',
        '[profiles.|s|]\napi_key = "§"',
        'machine |h|.test login batch password §',
        'DATABASE_URL=postgresql:' + '//svc:§@|h|.test:5432/archive',
        "redis-cli -h |h|.test -a '§' ping",
        'curl --user sync:§ https://|h|.test/v1/health',
        "docker login |h|.test -u build --password '§'",
        'registry=https://|h|.test/\n//|h|.test/:_authToken=§',
        'connectionString="Server=|h|.test;User Id=app;Pwd=§;Timeout=5;"',
        '# réglages locaux — |s|\nservicePassword = "§"',
        'Environment="|S|_SHARED_SECRET=§"',
        '<server id="|s|"><username>runner</username><password>§</password></server>',
        '|s|:\n  environment:\n    - BASIC_AUTH_PASSWORD=§',
        "alias |s|_sync='syncctl --account svc --token § pull'",
    ), (
        'export |S|_PASSWORD="${LOCAL_DB_PASSWORD:?missing}"',
        'export |S|_PASSWORD_FILE="/run/secrets/|s|_db_§"',
        '|S|_CLIENT_ID=§',
        'set -gx |S|_PASS (security find-generic-password -s |s| -w)',
        '$env:|S|_AUTH_TOKEN = Get-Secret -Name "|s|-ci" -AsPlainText',
        '[|s|.development]\nuser = svc_|s|\npassword_hint_id = §',
        '{"|s|": {"password": null, "revision": "§"}}',
        '|s|:\n  password:\n    valueFrom:\n      secretKeyRef:\n        name: |h|-db\n        key: password',
        '[profiles.|s|]\napi_key_id = "§"',
        'machine |h|.test login batch password <redacted>',
        'DATABASE_URL=postgresql://svc:${DB_PASSWORD}@|h|.test:5432/archive',
        'redis-cli -h |h|.test --askpass ping',
        'curl -H "X-Request-Id: §" https://|h|.test/v1/health',
        'docker login |h|.test -u build --password-stdin < /run/secrets/registry',
        'registry=https://|h|.test/\n//|h|.test/:_authToken=${REGISTRY_TOKEN}',
        'connectionString="Server=|h|.test;Integrated Security=true;Application Name=§;"',
        '# réglages locaux — |s|\nservicePassword = "{{ vault_password }}"',
        'Environment="|S|_SECRET_VERSION=§"',
        '<server id="|s|"><password>${env.REPO_PASSWORD}</password></server>',
        '|s|:\n  environment:\n    - BASIC_AUTH_PASSWORD',
        "alias |s|_sync='syncctl --account svc --token-file /run/keys/|s| pull'",
        '|S|_PROJECT_ID=§',
        'cache_namespace = "§"  # |h| password manager integration',
        'export |S|_BUILD_CACHE_KEY="§"',
        '|S|_CREDENTIALS_PATH=/opt/creds/§.json',
        '|S|_PUBLIC_KEY_FINGERPRINT=§',
    )),
    ('application', (
        'const |s| = { host: "|h|.test", password: "§" };',
        "db.connect(user='batch', passwd='§', database='|s|')",
        'String |s|Password = "§";',
        'let |s|ApiKey = "§"',
        'client.SetBasicAuth("|s|", "§")',
        'req.Header.Set("Authorization", "Bearer §") // |s|',
        "fetch('/|s|', { headers: { 'X-API-Key': '§' } });",
        "config[:|s|][:secret_key] = '§'",
        'private const string |S|_CLIENT_SECRET = "§";',
        'val |s| = AuthConfig(token = "§")',
        "os.getenv('|S|_DB_PASSWORD', '§')",
        'const pwd = process.env.|S|_PASSWORD ?? "§";',
        'let |s| = Credentials::new("sync", "§");',
        "params = dict(client_id='|s|', client_secret='§')",
        "set_config('|s|', 'api_secret', '§');",
        '/* accès à |s| */\nconfig.auth.password = "§";',
        "transport = SMTP('|h|.test')\ntransport.login('app', '§')",
        'private readonly |s|AccessToken = "§";',
        "connect('amqp://worker:§@|h|.test:5672/jobs')",
        "headers['Authorization'] = 'Token §'  # |s|",
    ), (
        'const |s| = { id: "§", password: form.password };',
        "db.connect(user='batch', passwd=os.environ['|S|_PASS'])",
        'String |s|PasswordId = "§";',
        'let |s|ApiKey = Keychain.read("app.|h|.access")',
        'client.SetBasicAuth("|s|", cfg.Password)',
        'req.Header.Set("Authorization", "Bearer " + token) // |s|',
        "fetch('/|s|', { headers: { 'X-Trace-Id': '§' } });",
        "config[:|s|][:secret_key] = ENV.fetch('SECRET_KEY')",
        'private const string |S|_CLIENT_SECRET_NAME = "vault/|h|/§";',
        'val |s| = AuthConfig(token = loadCredential("worker-|n|"))',
        "os.getenv('|S|_DB_PASSWORD', '')",
        'const pwd = process.env.|S|_PASSWORD ?? getSecret("db/|s|/password");',
        'let |s| = Credentials::new("sync", &password);',
        "params = dict(client_id='§', client_secret=|s|.secret)",
        "set_config('|s|', 'password_policy_id', '§');",
        '/* accès à |s| */\nconfig.auth.password = decryptSecret(encrypted);',
        "transport = SMTP('|h|.test')\ntransport.login('app', getpass())",
        'private readonly |s|AccessTokenField = "access_token";',
        "connect('amqp://|h|.test:5672/jobs?connection_name=§')",
        "headers['Authorization'] = f'Bearer {token}'  # |s|",
        'const |s|CacheKey = "§";',
        "assert lookup_secret('|s|').version_id == '§'",
        'let |s| = PasswordResetView(experimentID: "§")',
        'logger.info("password updated for record §", "|s|")',
        "const |s| = { auth: { enabled: true }, installationId: '§' };",
        "const |s| = new Map([['§', 'password_required']]);",
    )),
    ('testlog', (
        'DEBUG |s| connect user=ci password=§ port=|n|',
        'E    AssertionError: |s| login failed with passwd "§"',
        '[|n|] POST /|s|/login\n{"user":"auto","password":"§"}',
        'TRACE |s| request headers:\nAuthorization: Bearer §\nAccept: */*',
        "captured stdout |s|\n{'client_secret': '§', 'grant_type': 'client_credentials'}",
        '[|s|] running: sync --api-key=§ --dry-run',
        'integration/|s| > 🔑 temporary password: §',
        'session for |s| started\nSet-Cookie: sessionid=§; HttpOnly; Secure',
        'FAIL |s| expected status 200, got 403\n> X-Auth-Token: §',
        '[worker-|n|] |s|.env loaded: |S|_DB_PASS=§',
        'test_|s|.py:81 INFO credentials=Credentials(username="qa", password="§")',
        'test |s| failed: cannot open mysql://ci:§@localhost:|n|/main',
        '[|s|] response body: {"access_token":"§","expires_in":7200}',
        '--- |s| config diff\n+ webhook_secret: "§"',
        '|s| > login form submitted: login=qa&pwd=§&remember=false',
        'test/|s| run |n|: auth header was "Token §"',
        '[|s|] env dump: SIGNING_KEY=§\nCI=true',
        'setup |s|, attempt 2: assigned admin password = §',
        'WARN |s| authentication failed for svc: invalid API key "§"',
        'DEBUG |s|: OAuth refresh_token=§ scope=read',
    ), (
        'DEBUG |s| connect user=ci password=***** trace=§ port=|n|',
        'E    AssertionError: |s| login failed with error id "§"',
        '[|n|] POST /|s|/login\n{"user":"auto","password":"[MASKED]","clientId":"§"}',
        'TRACE |s| request headers:\nAuthorization: Bearer <redacted>\nX-Correlation-ID: §',
        "captured stdout |s|\n{'client_secret': None, 'client_id': '§'}",
        '[|s|] running: sync --api-key-file=/mnt/creds/§ --dry-run',
        'integration/|s| > 🔑 temporary password: [REDACTED]',
        'session for |s| expired\nSet-Cookie: sessionid=; Max-Age=0; Secure',
        'FAIL |s| expected status 200, got 403\n> X-Request-ID: §',
        '[worker-|n|] |s|.env missing: |S|_DB_PASS',
        'test_|s|.py:81 INFO secrets backend selected version=§',
        'test |s| failed: cannot open mysql://ci@localhost:|n|/main',
        '[|s|] response body: {"access_token":null,"error_reference":"§"}',
        '--- |s| config diff\n+ webhook_secret: !vault_ref |s|/§',
        '|s| > login form submitted: login=qa&pwd=&request_id=§',
        'test/|s| run |n|: auth header was absent, span=§',
        '[|s|] env dump: SIGNING_KEY_ID=§\nCI=true',
        'setup |s|, attempt 2: assigned admin account id = §',
        'WARN |s| authentication failed for svc: invalid API key, incident "§"',
        'DEBUG |s|: OAuth refresh_token=[filtered] client_id=§',
        'PASS |s| password_reset_flow suite, screenshot artifact=§.webp',
        'INFO |s| token cache miss, lookup key=§',
        '[|s|] GET /assets/§.js 304',
        'fixture |s|: password policy ruleset revision=§',
        '--- FAIL: TestLogin_|s| (0.1s)\n    request.go:38: trace_id=§',
        'WARN |s| missing credentials. See run https://ci.test/runs/§',
    )),
    ('support', (
        'The password for the |s| staging user is §. Can you try it again?',
        'Ticket |n| — |s|: I used "§" as my password and still got a 403.',
        'To sign into |h|.test, use username admin and password §',
        'For the overnight |s| job, set the client secret to § and restart.',
        'We rotated the |s| API key yesterday. The new key is §.',
        'Here is my |s| access token: §',
        'Handoff |n|: |s| temporary credentials\nUser: support\nPass: §',
        'I pasted § into the |s| password box and it worked.',
        'The |s| connector asks for a shared secret. Enter "§" there.',
        'Re: |s| setup\n> Password = §\n> Region = west',
        'For |h|.test the database login is svc / § (user / password).',
        'In |s|, the value of |S|_PASSWORD should be §.',
        'On the |s| dashboard, my API credential reads “§”.',
        'Local |s| setup: the passphrase to unlock the backup is §',
        'The |s| administrator changed the password to § last Friday.',
        'Ticket |n|: my curl command for |s| has -H "Authorization: Bearer §".',
        '🔐 |s| credentials for QA\nlogin: qa\npwd: "§"',
        'Does |s| accept this API key? §',
        '|s| login details attached below.\n| Account | Password |\n| svc | § |',
        'I left |s| running with the old auth token (§) for now.',
    ), (
        'The password reset request for |s| has tracking ID §. Can you try it again?',
        'Ticket |n| — |s|: I used "§" as my username and still got a 403.',
        'To sign into |h|.test, use username admin and password from the team vault.',
        'For the overnight |s| job, set the client secret to the value in |S|_SECRET.',
        'We rotated the |s| API key yesterday. The change request is §.',
        'Here is my |s| access token ID: §',
        'Handoff |n|: |s| temporary credentials\nUser: support\nPass: ********',
        'I pasted § into the |s| project ID box and it worked.',
        'The |s| connector asks for a shared secret. Which field should I use?',
        'Re: |s| setup\n> Password = [removed]\n> Region = west',
        'For |h|.test the database login is managed by the OS. Device ID: §',
        'In |s|, the value of |S|_PASSWORD should be read from a file.',
        'On the |s| dashboard, my API credential reference reads “§”.',
        'Local |s| setup: the backup archive is named §.tar',
        'The |s| administrator changed the password policy in release § last Friday.',
        'Ticket |n|: my curl command for |s| has -H "Authorization: Bearer $TOKEN".',
        '🔐 |s| credentials for QA\nlogin: qa\npwd: <ask the administrator>',
        'Does |s| accept this API key format? See screenshot §.png',
        '|s| login details attached below.\n| Account | Password |\n| svc | (hidden) |',
        'I left |s| running with the old auth token. Log bundle (§) attached.',
        'The password field is blank. Please check |s| transaction §.',
        'After updating the |s| secret, I see error code §.',
        'The name of our |s| password store entry is vault://local/§.',
        'Public build § fixes the |s| credential dialog.',
        'The |s| help article about getting an API key is https://docs.test/kb/§',
        'Which |s| workspace is linked to client ID §? Please omit the password.',
    )),
)
