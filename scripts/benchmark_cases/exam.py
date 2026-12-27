"""Deterministic, entirely synthetic documents for a held-out literal-secret evaluation."""
import random
import re
import string

_SERVICES = (
    "roster", "cobbler", "turntable", "kiosk", "pond", "forms", "conduit",
    "spindle", "vaulting", "facets", "lantern", "taxi", "notices", "tray",
    "basket", "sprout", "spigot", "radar", "weaver", "galley", "journal",
)
_PURPOSES = (
    "billing", "export", "cache", "queue", "migration", "dispatch", "mirror",
    "media", "remote", "worker", "support", "reports", "upload", "cluster",
    "audit", "intake", "admin", "search", "archive", "package", "origin",
)
_PEOPLE = (
    "Leonie", "Ruiz", "Mara", "Ishan", "Davin", "Ruby", "Milan",
    "Max", "Simone", "Pia", "Raquel", "Asha", "Viktor", "Ines",
    "Eli", "Soren", "Mina", "Wes", "Tara", "Hazel", "Bryn",
)
_WORDS = (
    "mint coral denim archer ribbon harbor meadow bobbin almond night mango "
    "slate cactus canopy chalk bucket skater telescope latch yarn saddle manor "
    "winter canvas yellow tulip zinc birch maroon novel chair lunar patio ash "
    "spade small boat muffin willow lake basil linen lever kettle autumn melon"
).split()
_ALNUM = string.ascii_letters + string.digits
_HEX = "0123456789abcdef"
_TAG = re.compile(r"@([a-zA-Z]+)@")


def _literal(rng, shape, portable):
    def draw(chars, n):
        return "".join(rng.choices(chars, k=n))

    def packed(chars, n):
        return draw(_ALNUM, 1) + draw(chars, n - 2) + draw(_ALNUM, 1)

    shape %= 21
    if shape < 5:
        return draw(_ALNUM, [10, 15, 24, 33, 54][shape])
    if shape < 9:
        return draw(_HEX, [16, 32, 40, 64][shape - 5])
    if shape < 12:
        return packed(_ALNUM + "_-_.-", [18, 30, 72][shape - 9])
    if shape == 12:
        return draw(string.ascii_lowercase, 22)
    if shape == 13:
        return draw(string.ascii_uppercase + string.digits, 26)
    if shape == 14:
        return rng.choice(_WORDS).capitalize() + str(rng.randrange(100, 1000)) + rng.choice(_WORDS)
    if shape == 15:
        return rng.choice(("-", ".", "_")).join(rng.sample(_WORDS, 4))
    if shape == 16:
        return draw(string.ascii_letters, 4) + "-" + draw(string.digits, 3) + "-" + draw(_ALNUM, 5)
    if shape == 17:
        return draw(_ALNUM, 4) + rng.choice("._-" if portable else "!@%") + draw(string.digits, 3)
    if portable:
        return packed(_ALNUM + "._-", rng.randrange(16, 37))
    if shape == 18:
        return rng.choice(_WORDS).title() + rng.choice("!@#%") + draw(_ALNUM, 8) + "!"
    if shape == 19:
        return draw(_ALNUM, 9) + "/" + draw(_ALNUM, 10) + "+" + draw(_ALNUM, 10) + "M="
    return packed(_ALNUM + "!%+-_./@^*=", rng.randrange(16, 37))


# Each row has three independent snippets. A single diamond locates a target.
_POS = (
    ("source.python", False, (
        'def start_@app@():\n    return Pool(user="svc_@app@", password="◇", retries=2)',
        "from engine import @role@\n@role@.configure(api_key='◇', read_only=False)",
        'def sync_@app@(endpoint: str, access_token: str = "◇") -> None:\n    sync(endpoint, access_token)',
    )),
    ("source.javascript", False, (
        "const opts = { name: '@app@', clientSecret: '◇', keepAlive: true };\nconnect(opts);",
        'export const @role@Auth = {\n  username: "@app@",\n  password: "◇"\n} as const;',
        "ctx.setHeader('Authorization', 'Bearer ◇'); // @role@ service",
    )),
    ("source.typed", False, (
        'var @app@ = new NetworkCredential("@role@", "◇");\nclient.Credentials = @app@;',
        'private static final String @APP@_SIGNING_SECRET = "◇";\nprivate int ttl = 3600;',
        'func sign@Title@(_ data: Data) -> Data {\n    return mac(data, secret: "◇")\n}',
    )),
    ("source.builders", False, (
        'client := New@Title@(WithToken("◇"), WithTimeout(20*time.Second))',
        'let agent = Session::new("@app@")\n    .with_password("◇")\n    .connect()?;',
        'val @app@ = Connector.builder().host("@role@.internal")\n    .apiKey("◇").build()',
    )),
    ("source.other", False, (
        "client = @Title@.new(user: '@role@', password: '◇')\nclient.refresh!",
        "$@app@ = [\n    'api_token' => '◇',\n    'region' => '@zone@',\n];",
        'local opts = { user = "@app@", auth_secret = "◇" }\nreturn boot(opts)',
    )),
    ("source.query", False, (
        "ALTER ROLE @app@_jobs WITH LOGIN PASSWORD '◇';\nGRANT CONNECT ON DATABASE @app@ TO @app@_jobs;",
        "UPDATE integrations SET client_secret = '◇' WHERE service = '@app@';",
        "INSERT INTO credentials (user_name, password, active)\nVALUES ('@role@', '◇', TRUE);",
    )),
    ("source.defaults", False, (
        'const @role@Pwd = process.env.@APP@_PASSWORD ?? "◇";',
        'auth_key = os.environ.get("@APP@_API_KEY", "◇")\nclient = Client(key=auth_key)',
        "@role@_secret = ENV.fetch('@APP@_SECRET') { '◇' }",
    )),
    ("source.requests", True, (
        'fetch("https://@app@.example.invalid/v1/?api_key=◇&limit=5");',
        'const dsn = "sql://@role@:◇@@app@.internal:9001/main";',
        'service = URL("https://@app@.example.invalid/@role@?access_token=◇")',
    )),
    ("source.scripts", False, (
        "export @APP@_TOKEN='◇'\nexec @app@ run --jobs 4",
        "$env:@APP@_PASSPHRASE = '◇'\nStart-Job -ScriptBlock { @app@ }",
        "printf '%s' '◇' | @app@ login --user @role@ --password-stdin",
    )),
    ("source.comments", False, (
        "// @name@ left the @app@ deploy password here: ◇\n// Remove after rollout.",
        "# @role@ token = ◇\n# Monthly rotation on the @app@ node.",
        "/* @app@ still uses this shared secret: ◇ */\nreturn readConfiguration();",
    )),
    ("config.env", False, (
        'LANG=C.UTF-8\n@APP@_@ROLE@_API_KEY="◇"\nWORKERS=2',
        "@ROLE@_PASS='◇' # @app@ service user",
        'SERVICE=@app@\r\n@APP@_ACCESS_TOKEN=◇\r\nLOG_LEVEL=warn\r\n',
    )),
    ("config.json", False, (
        '{"@app@":{"token":"◇","cache":true}}',
        '{\n  "account": "svc_@app@",\n  "secretKey": "◇",\n  "endpoint": "@role@.internal"\n}',
        '"credentials": [{"name":"@app@", "password" : "◇"}],',
    )),
    ("config.yaml", False, (
        'name: @app@\nconnections:\n  - user: @role@\n    password: "◇"',
        "env:\n  - name: @APP@_AUTH_TOKEN\n    value: '◇'\n  - name: PORT\n    value: '6000'",
        '@app@:\n  @role@:\n    signing_secret: ◇\n    ttl: 300',
    )),
    ("config.ini", False, (
        '[@app@.client]\napi-key = "◇"\ntimeout = 25\n',
        '[remote "@role@"]\nurl = https://@app@.example.invalid\naccess_token = ◇',
        '; @app@ service\n[authentication]\nlogin: @role@\npasswd: ◇',
    )),
    ("config.xml", False, (
        '<server id="@app@" username="@role@" password="◇" />',
        '<properties>\n  <entry key="@app@.clientSecret">◇</entry>\n</properties>',
        '<account>\n  <name>@app@</name>\n  <authToken>◇</authToken>\n</account>',
    )),
    ("config.containers", False, (
        'FROM @app@-base:2\nENV @ROLE@_PASSWORD="◇"\nCMD ["serve"]',
        "services:\n  @app@:\n    environment:\n      - '@APP@_SECRET_KEY=◇'\n    restart: always",
        'pod "@app@" {\n  env { @ROLE@_API_TOKEN = "◇" }\n}',
    )),
    ("config.credentials", True, (
        'machine @app@.example.invalid login @role@ password ◇',
        'host=@app@.lan port=5300 dbname=@role@ user=agent password=◇',
        '@app@.internal:9010:@role@:svc_@app@:◇\n',
    )),
    ("config.automation", False, (
        'job: package-@app@\nvariables:\n  @APP@_PUBLISH_TOKEN: "◇"\nscript: ./publish',
        'variable "@app@_password" {\n  type = string\n  sensitive = true\n  default = "◇"\n}',
        '- name: Mirror @app@\n  env:\n    @ROLE@_SECRET: "◇"\n  run: ./mirror',
    )),
    ("config.properties", True, (
        '@app@.@role@.password=◇\n@app@.connections=24',
        'auth.@app@.client-secret = ◇\nusername = @role@',
        '@APP@_UPLOAD_TOKEN := ◇\nexport @APP@_UPLOAD_TOKEN',
    )),
    ("config.tables", False, (
        'account,service,password,role\nsvc_@app@,@app@,◇,@role@',
        '| Agent | API key | Updated by |\n|---|---|---|\n| @app@ | ◇ | @name@ |',
        'scope\tusername\tclient_secret\n@app@\t@role@\t◇\n',
    )),
    ("build.environment", False, (
        '[job @job@] Running @app@ release …\n+ export @ROLE@_API_TOKEN=◇\n+ ./release --quiet',
        'runner-@job@ | environment dump:\n  TASK=@app@\n  @APP@_SECRET=◇\n  SHELL=/bin/sh',
        '##[debug] step @role@\n##[debug]   @APP@_PASSWORD: ◇\n##[debug] using pool @zone@',
    )),
    ("build.cli", False, (
        "+ @app@ login --username @role@ --password '◇' --quiet",
        'Step 6/9 : RUN @role@ publish --token="◇" --channel @app@',
        "$ ./@app@-admin --api-key '◇' sync\n[ok] synced @job@ entries",
    )),
    ("build.requests", False, (
        '> GET /@app@/jobs HTTP/1.1\n> Authorization: Bearer ◇\n> Accept: */*\n< HTTP/1.1 204',
        '[outgoing] POST /@role@\nX-API-Key: ◇\nContent-Type: application/json\n\n{}',
        'debug @app@: sending headers {"x-auth-token":"◇","x-trace-id":"@trace@"}',
    )),
    ("build.connections", True, (
        'Connecting to redis:' + '//@role@:◇@@app@.internal:6001/3 … connected',
        'DEBUG @app@ loader\n    adapter=sql;User ID=@role@;Password=◇;Connect Timeout=30;',
        '12:@minute@:20 [@app@] INFO dsn=postgres:' + '//svc:◇@@role@.lan/reporting?sslmode=require',
    )),
    ("build.object", False, (
        '{"level":"debug","job":@job@,"ctx":{"user":"@role@","apiKey":"◇"},"msg":"sending"}',
        "WARN @app@ worker @job@: retrying with Options(uid='@role@', password='◇')",
        'TRACE [@role@] resolved settings = { region: "@zone@", token: "◇", dryRun: false }',
    )),
    ("build.diffs", False, (
        'diff --git a/@app@.conf b/@app@.conf\n@@ -6 +6 @@\n-threads = 8\n+password = ◇',
        '+    config.@app@.clientSecret = "◇";\n+    config.save();',
        "Updated @app@ variables\n+ @ROLE@_DEPLOY_TOKEN='◇'\n  RELEASE=@job@",
    )),
    ("build.form", True, (
        'DEBUG [@app@] POST /login body: username=@role@&password=◇&remember=true',
        'Received 200 from @app@: {"access_token":"◇","expires_in":3600,"scope":"@role@"}',
        'GET /v2/@role@?page=1&apiKey=◇ HTTP/1.1\nHost: @app@.internal',
    )),
    ("build.console", False, (
        '@app@ > settings.get("auth.password")\n=> "◇"\n@app@ > exit',
        '>>> client_@app@.api_key\n\'◇\'\n>>> client_@app@.close()',
        'svc-@app@@node-@job@$ printenv @APP@_AUTH_SECRET\n◇\n',
    )),
    ("build.output", False, (
        '@app@: bootstrap done ✔\nGenerated admin password: ◇\nSave this value before closing.',
        'Created user @role@ on @app@.\nNew API key = ◇\nPermissions: read',
        '[OK] @app@ installed in @zone@\nYour initial login password is "◇".',
    )),
    ("build.warnings", False, (
        'WARNING! Passing --password=◇ via CLI to @app@ is insecure.',
        'WARN [@app@] Old signing secret (◇) still active until next deployment.',
        "[deprecated] @role@: switch from token='◇' to a credentials file by build @job@",
    )),
    ("message.people", False, (
        '@name@, the password for @app@ is ◇. Let me know once you get in.',
        "FYI @name@ — I set the @role@ bot's token to `◇` for this run.",
        'I’m away until lunch. Use ◇ as the @app@ admin password if you need it.',
    )),
    ("message.notes", False, (
        'Handoff for @app@\n• Region @zone@\n• Shared secret — ◇\n• Page @name@ on failure.',
        '@app@ manual sync (night shift)\n  Login: @role@\n  Password: ◇\n  Click Sync.',
        '### @Title@ setup\nThe API key is **◇**. Paste it in the first field.',
    )),
    ("message.email", False, (
        'Subject: @app@ access\n\nHello @name@,\n\nHere is your access token: ◇\nPlease confirm receipt.',
        'Re: @role@ account\n> What did you use as a password?\n\n◇\n\nThat should work on @app@.',
        'Hi @name@,\nI changed the password on @app@ to “◇” this morning. Try again now.',
    )),
    ("message.chat", False, (
        '@name@ [10:@minute@] @app@ password? after the restore?\n[10:59] ◇\n[11:02] thanks!',
        '🚧 @app@ rollout — API key: ◇ (works from the office).',
        'try logging in again @name@, pw is ◇ now',
    )),
    ("message.ticket", False, (
        '@APP@-@job@ | Unable to publish\nCurrent token: ◇\nExpected: artifact visible in @zone@.',
        'Steps to reproduce on @app@\n1. Choose @role@.\n2. Enter ◇ in Password.\n3. Press Return.',
        'Resolved by @name@. Reset the @app@ service account password to `◇` and restarted.',
    )),
    ("message.rotation", False, (
        'New signing secret for @app@ → ◇\nSwitch the @role@ workers over first.',
        'The @app@ webhook now uses ◇ as its shared key. Can you update @role@?',
        'Just rotated @app@. New client secret below:\n\n    ◇\n\nPlease remove this comment.',
    )),
    ("message.offhand", False, (
        '@name@ can you check whether the @app@ API key (◇) still works?',
        'The @role@ importer uses the same password as @app@: ◇.',
        'Oops, I sent @name@ the wrong one. The right @app@ token is "◇".',
    )),
    ("message.runbook", False, (
        'After a restart, sign into @app@ as @role@ with the password `◇`.',
        'To rebuild @app@: choose @zone@, then enter the deploy key ◇ and approve.',
        '## @Title@ recovery\n\nUse this access token only if the worker is down:\n```\n◇\n```',
    )),
    ("message.mobile", False, (
        'From my phone — @app@ user @role@ / pwd ◇',
        '🔑 @Title@ passcode: ◇\nExpires tonight.',
        '@name@ btw for @app@ the api token is ◇, copied it from settings',
    )),
    ("message.multilingual", False, (
        'Hola @name@. La contraseña de @app@ es «◇».',
        'Compte @role@, service @app@\nMot de passe : ◇\nÀ modifier après connexion.',
        '@name@，@app@ 的登录密码是「◇」。请在今天更新。',
    )),
)

_NEG = (
    ("source.env-ref", (
        'opt = Client("@app@", password=os.environ["@APP@_PASSWORD"])',
        'const cfg = { clientSecret: process.env.@APP@_SECRET, token: getToken("@role@") };',
        'String authToken = System.getenv("@APP@_AUTH_TOKEN");',
    )),
    ("source.identifiers", (
        'val passwordField = findViewById(R.id.@app@_password_input)',
        'type @Title@Credentials = { apiKey: string; secretKey?: string; };',
        'def set_@role@_token(@app@_token):\n    cache.update(token=@app@_token)',
    )),
    ("source.vault-ref", (
        'svc.password = readSecret("systems/@app@/@role@/password");',
        'api_key = vault.lookup("@APP@_SERVICE_KEY", version=@job@)',
        'val token by lazy { store.getSecret("@app@-@role@-api-token") }',
    )),
    ("source.ui-label", (
        'const @app@ = <TextField name="@role@Password" type="password" label="Enter your password" />;',
        '<input type="password" id="@app@-secret" autocomplete="current-password" placeholder="Access token">',
        'strings["@app@.secretKey"] = "Secret access key";',
    )),
    ("source.fake", (
        'def test_@app@_redaction():\n    fake_password = "@v@"  # random dummy input\n    assert hide(fake_password) == "***"',
        'const @app@Fixture = { apiKey: "fake-@v@" }; // mock value, never issued',
        'describe("@app@ validator", () => {\n  const dummy = { password: "dummy_@role@_password" };\n});',
    )),
    ("source.flags", (
        'opts = {"apiKeyRequired": True, "secret": None, "account": "@app@"}',
        'if (@app@.password == null) throw new Error("Password is required");',
        'let @app@ = Config(useToken: false, password: nil, allowEmptyPassword: true)',
    )),
    ("source.hash", (
        'const @app@SchemaDigest = "@hash@"; // SHA-256, after removing the password field',
        '@role@_asset_hash = "@hash@"\nassert check_file("secret.png", @role@_asset_hash)',
        'private const string @Title@PasswordResetPageETag = "@trace@";',
    )),
    ("source.parameters", (
        'q = "SELECT id FROM @app@ WHERE token = ?"\ndb.execute(q, (token,))',
        'SELECT * FROM @app@_jobs WHERE password_ref = :secret_name AND team = \'@role@\';',
        'UPDATE @app@ SET access_token = $1, expiry = $2 WHERE id = $3;',
    )),
    ("source.lexer", (
        'class @Title@Lexer:\n    token_type = "KEYWORD_IDENTIFIER"\n    token_value = "@role@_keyword"',
        'expect(nextToken("@app@")).toEqual({kind:"IDENTIFIER", value:"@app@"});',
        'public static final String @APP@_TOKEN_SEPARATOR = "::";',
    )),
    ("source.key-name", (
        'static let apiKeyName = "@APP@_@ROLE@_API_KEY"',
        'const SECRET_KEY = "@app@.settings.secret";\nreturn preferences.read(SECRET_KEY);',
        'password_var = "@APP@_DB_PASSWORD"\nos.environ.pop(password_var, None)',
    )),
    ("source.resources", (
        'cfg.passwordResetUrl = "https://@app@.example.invalid/@role@/reset-password";',
        'const tokenEndpoint = "/v2/@app@/@role@/token";',
        'API_KEY_DOCS = "docs/@app@/how-to-create-an-api-key.md"',
    )),
    ("source.ids", (
        'const @app@ = {clientId: "@trace@", clientSecret: null};',
        'credential_id = "@uuid@"\nfetch_password(credential_id, team="@app@")',
        'auth = TokenMetadata(public_key_id="@trace@", name="@role@")',
    )),
    ("config.env-ref", (
        'SERVICE=@app@\n@APP@_API_KEY=$@ROLE@_TOKEN\nLOG_LEVEL=warn',
        '@APP@_SECRET="${@ROLE@_SECRET:?please export @ROLE@_SECRET}"',
        'PASSWORD=%@APP@_DB_PASSWORD%\r\nUSER=@role@',
    )),
    ("config.template", (
        '@app@:\n  apiKey: "{{ .Values.@role@.apiKey }}"',
        "env:\n  @APP@_TOKEN: ${{ secrets.@ROLE@_DEPLOY_TOKEN }}\n  APP: @app@",
        '[@role@]\npassword = <%= ENV.fetch("@APP@_PASSWORD") %>',
    )),
    ("config.mounted", (
        '@APP@_PASSWORD_FILE=/run/secrets/@role@_password',
        'auth:\n  token_path: /etc/@app@/identity/@role@.token',
        '[@app@]\nclientSecretFile = "C:\\\\ProgramData\\\\@app@\\\\secret.txt"',
    )),
    ("config.keyref", (
        '- name: @APP@_API_KEY\n  valueFrom:\n    secretKeyRef:\n      name: @app@-svc\n      key: api-token',
        'password:\n  from_secret: @app@-@role@-credentials',
        'client_secret = "vault://@role@/data/@app@#clientSecret"',
    )),
    ("config.placeholder", (
        '@APP@_PASSWORD=<insert-your-password-here>\n@APP@_HOST=@role@.lan',
        'apiKey: YOUR_@APP@_API_KEY_HERE',
        '{"service":"@app@","token":"REPLACE_WITH_ACCESS_TOKEN"}',
    )),
    ("config.fake-example", (
        '# EXAMPLE ONLY: invented data for @app@ docs\n@APP@_TOKEN=@v@',
        '[@app@.demo]\npassword = "not-a-real-password" # a placeholder',
        '// illustrative dummy @role@ API key\n{"api_key": "example-@v@"}',
    )),
    ("config.masks", (
        '@app@.password = ************\n@app@.auth = required',
        '@APP@_CLIENT_SECRET=[REDACTED]\n@APP@_USER=@role@',
        '[@app@]\naccess_token = "••••••••••••"  # masked',
    )),
    ("config.paths", (
        '[@app@]\npassword_command = "keyring get @app@ @role@"',
        'TOKEN=$(cat "$HOME/.config/@app@/token")',
        'entrypoint: ["/bin/@app@", "--password-file", "/secrets/@role@-db"]',
    )),
    ("config.policy", (
        '@app@:\n  password:\n    min_length: 16\n    complexity: uppercase_and_number',
        '@APP@_TOKEN_LIFETIME_SECONDS=86400\n@APP@_AUTH_STRATEGY=client_credentials',
        '{"namespace":"@app@","secretRotation":"every-30-days","allowPassword":false}',
    )),
    ("config.names", (
        '[user]\nname = @name@\nusername = @app@_@role@\npassword =',
        'secrets:\n  @app@_password:\n    name: @role@-db-password\n    external: true',
        'fields: ["@app@.@role@.username", "@app@.@role@.secretKey"]',
    )),
    ("config.connection", (
        'DATABASE_URL=sql://@app@:${@APP@_PASSWORD}@@role@.lan/main',
        '@app@:\n  login: @role@\n  password: null\n  use_agent: true',
        'dsn = "Driver=@app@;Integrated Security=true;Database=@role@;Password="',
    )),
    ("config.registry", (
        '{"@app@":{"artifact":"@role@","sha256":"@hash@"}}',
        '@APP@_ASSET_REV=@trace@\nENVIRONMENT=@zone@\nAUTH_REQUIRED=true',
        '[[bundles]]\nname = "@app@-auth"\nchecksum = "@hash@"',
    )),
    ("config.discovery", (
        '[@app@]\ntoken_endpoint = "https://auth.example.invalid/@role@/token"',
        '{"authorization_uri":"/@app@/authorize","access_token_type":"Bearer","issuer":"@role@"}',
        'auth:\n  audience: urn:@app@:@role@\n  public_client_id: @uuid@',
    )),
    ("build.ids", (
        'Auth failed in @app@. request_id=@uuid@ token_status=expired',
        '2026-04-01T04:@minute@:53Z Password reset requested. correlationId="@trace@"',
        'DEBUG @app@ login user_id=@uuid@ token_present=false',
    )),
    ("build.vcs", (
        'commit @commit@\n\n    @app@: stop logging client_secret on retry',
        '+ git checkout @commit@\n+ make @app@-password-check',
        'Building @app@/auth-token at revision @commit@ (detached HEAD)',
    )),
    ("build.cache", (
        'Restored cache key=@app@-@hash@ (read only)',
        'Generating @app@-secret-file-validator …\nArtifact digest: sha256:@hash@',
        'Loaded @app@ from cache. key: @trace@, size: @job@ KB',
    )),
    ("build.masks", (
        '+ @app@ login --user @role@ --password ********\nLogin successful',
        '*** masked ***\n@APP@_TOKEN=***\nBUILD_ID=@job@',
        'DEBUG: @app@ outbound request\nAuthorization: Bearer [FILTERED]\nX-Request-ID: @trace@',
    )),
    ("build.required", (
        'Missing @APP@_SECRET_KEY. Set this in your @role@ environment.',
        "ERROR @app@: option '--access-token' requires an argument",
        'job @job@: build failed\nValueError: @app@ password must not be empty',
    )),
    ("build.args", (
        'usage: @app@ login [--password PASSWORD] [--api-key KEY]',
        'Executing @app@ upload --token "$@ROLE@_TOKEN" --env @zone@',
        'Step 3/6: RUN --mount=type=secret,id=@app@_token ./@role@',
    )),
    ("build.metrics", (
        'INFO @app@ request=@trace@ input_tokens=41028 output_tokens=1559',
        'Rate limiter @app@ bucket_key=@role@ tokens_remaining=@job@',
        '@app@ cache result=hit key="@trace@" ttl=900',
    )),
    ("build.headers", (
        'GET /@app@/token/status HTTP/1.1\nIf-None-Match: "@trace@"',
        '< HTTP/1.1 401 Unauthorized\n< WWW-Authenticate: Bearer realm="@app@"\n< X-Trace: @uuid@',
        'OPTIONS /@app@/api\nAccess-Control-Allow-Headers: Authorization, X-API-Key, Content-Type',
    )),
    ("build.rotation", (
        'Rotating password for @app@ … complete. New version ID: @uuid@',
        'AUDIT secret read: key=@app@-@role@-token actor=svc-@role@',
        'INFO @app@ signing key fingerprint: @hash@',
    )),
    ("build.errors", (
        'Traceback (most recent call last):\n  File "@app@.py", line 24, in login\nKeyError: "@ROLE@_PASSWORD"',
        'at @app@.auth.TokenStore.refresh(TokenStore.java:@job@)\nCaused by: InvalidAccessTokenException',
        'WARN password lookup failed for user=@role@ service=@app@ status=NOT_FOUND',
    )),
    ("build.tests", (
        'PASS @app@.spec.ts > fake access token "@v@" rejected as expected',
        'tests/@app@/test_password.py::test_disallows_default[changeme] PASSED',
        'mock log for @app@: api_key=FAKE_@v@ (dummy value)',
    )),
    ("build.bundle", (
        'Compiled @app@/resetPassword.@trace@.js  @job@ KiB',
        'Asset /@app@/token.svg?rev=@commit@ was not found',
        'SOURCE MAP: @app@/assets/secret-input-@trace@.css.map',
    )),
    ("build.notification", (
        'job @job@ notification: @app@ password expires in 3 days',
        '🔐 @app@ secret sync complete. Keys: @APP@_DB_PASSWORD, @APP@_API_TOKEN',
        'Provisioning @app@ | Generated login password stored at /run/secrets/@app@_bootstrap',
    )),
    ("message.names", (
        '@name@ is the new owner of @app@ passwords. Please send requests to them.',
        'User: @name@\nTeam: @role@\nPassword: ask the team lead',
        'The name of the secret is @APP@_@ROLE@_TOKEN, all caps.',
    )),
    ("message.instructions", (
        'To get into @app@, paste your own token into the “API key” field.',
        'Run @app@ login, select @role@, then enter the password when prompted.',
        'Make sure @name@ has permission to read @app@ credentials before release.',
    )),
    ("message.fake", (
        'For @app@ screenshots use a made-up password like “@v@”.',
        'Example only, no real account: @app@ API key = @v@',
        'Docs feedback from @name@: replace the placeholder token YOUR_TOKEN_HERE with an empty field.',
    )),
    ("message.ticket", (
        '@APP@-@job@ | Password reset broken\nSteps: go to Account → Password and press Save.',
        'Token refresh issue in @app@ — request ID @trace@. Can someone check the logs?',
        'Use the ticket key @APP@-@job@ for the password manager migration.',
    )),
    ("message.words", (
        'Our @app@ UI uses the color token "color.secret.input.border".',
        'This is a key requirement for @app@. @name@ will take it.',
        'The secret to speeding up the @role@ build is to cache @app@ dependencies.',
    )),
    ("message.links", (
        'To rotate your @app@ API key see https://help.example.invalid/@app@/api-key',
        'Where do I find @role@ secrets? See docs/@app@/credentials.md, section 4.',
        'Visit https://@app@.example.invalid/account/reset-password to request an email.',
    )),
    ("message.negation", (
        'I don’t have the @app@ password. Can you reset it for @name@?',
        'There is no shared key for @app@. Each @role@ worker gets its own identity.',
        '@name@, do not paste the @app@ access token into this chat.',
    )),
    ("message.ids", (
        'That’s the public client ID for @app@ (@uuid@), not the client secret.',
        'The checksum of @app@-keys.zip is @hash@. @name@ verified it.',
        'I tracked the token bug down to @commit@ on @app@ main.',
    )),
    ("message.fields", (
        'Can you rename @app@.secret_key to @app@.client_secret in the next release?',
        'On @app@ the password placeholder should say “Minimum 12 characters”.',
        'Handoff: @name@ to add an optional apiToken parameter to @app@.',
    )),
    ("message.refs", (
        'The value of @APP@_PASSWORD is in the @role@ vault under “@Title@ database”.',
        'For @app@ use the credentials in ~/.config/@app@/credentials. Don’t copy them here.',
        'The token reference for @app@ is secret://@zone@/@role@/token.',
    )),
    ("message.localized", (
        'Hola @name@, falta la contraseña de @app@ en la configuración.',
        'Il faut remplacer le mot de passe de @app@ avant la livraison.',
        '@name@，请勿在聊天中发送 @app@ 的登录密码。',
    )),
    ("message.redacted", (
        '@name@ removed the @app@ password: [hidden for security]',
        'The @app@ API key ends in …@suffix@. Are you using that one?',
        'From yesterday’s @role@ incident:\nPassword = [REDACTED]\nOwner = @name@',
    )),
)


def generate(record):
    rng = random.Random(49380717)
    docs = []
    seen = set()
    literals = set()
    rows = list(_POS) + [(name, False, variants) for name, variants in _NEG]
    for index, (name, portable, variants) in enumerate(rows):
        positive = index < len(_POS)
        shapes = list(range(21))
        rng.shuffle(shapes)
        for i, shape in enumerate(shapes):
            app = _SERVICES[(i + 5 * index) % 21]
            role = _PURPOSES[(5 * i + 4 * index) % 21]
            value = _literal(rng, shape, portable)
            context = {
                "app": app, "APP": app.upper(), "Title": app.title(),
                "role": role, "ROLE": role.upper(),
                "name": _PEOPLE[(11 * i + index) % 21],
                "zone": rng.choice(("north-1", "west-3", "east-2", "south-4")),
                "v": value, "minute": f"{rng.randrange(59):02d}",
                "job": str(3000 + index * 100 + i),
                "trace": f"{rng.getrandbits(128):032x}",
                "commit": f"{rng.getrandbits(160):040x}",
                "hash": f"{rng.getrandbits(256):064x}",
                "uuid": "-".join(f"{rng.getrandbits(4 * n):0{n}x}" for n in (8, 4, 4, 4, 12)),
                "suffix": value[-4:],
            }
            template = _TAG.sub(lambda m: context[m[1]], variants[i % 3])
            assert template.count("◇") == int(positive)
            text = template.replace("◇", value)
            assert text not in seen, (name, i)
            seen.add(text)
            targets = ()
            if positive:
                prefix, suffix = template.split("◇")
                start = len(prefix.encode("utf-8"))
                end = start + len(value.encode("utf-8"))
                encoded = text.encode("utf-8")
                assert 0 <= start < end <= len(encoded)
                assert encoded[:start].decode() == prefix
                assert encoded[start:end].decode() == value
                assert encoded[end:].decode() == suffix
                assert value not in literals and text.count(value) == 1
                literals.add(value)
                targets = ((start, end),)
            docs.append(record(name, "positive" if positive else "control", text, targets))
    assert len(literals) == 840 and len(docs) == 1890
    rng.shuffle(docs)
    return docs
