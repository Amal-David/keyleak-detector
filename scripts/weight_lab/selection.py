"""Synthetic development examples. § marks a credential and ¤ a benign literal."""

import random
import re
import string


_PAIRS = {
    "environment": (
        ("export %APP_PRIVATE_TOKEN='§'", "export %APP_PRIVATE_TOKEN_ID='¤'"),
        ("# %env worker\n%APP_PASSWORD=§", "# %env worker\n%APP_PASSWORD_RULESET=¤"),
        ('%APP_ACCESS_KEY_SECRET="§"  # ingest', '%APP_ACCESS_KEY_LABEL="¤"  # ingest'),
        ("set %APP_SERVICE_ACCOUNT_PASSWORD=§", "set %APP_SERVICE_ACCOUNT_NAME=¤"),
        ("$env:%APP_SIGNING_SECRET = '§'", "$env:%APP_SIGNING_KEY_VERSION = '¤'"),
        ("[Service]\nEnvironment=%APP_CLIENT_SECRET=§", "[Service]\nEnvironment=%APP_CLIENT_ID=¤"),
        ("set -gx %APP_BEARER_TOKEN §", "set -gx %APP_BEARER_TOKEN_CACHE_TAG ¤"),
        ("# restored by %team\nSESSION_ENCRYPTION_KEY=§", "# restored by %team\nSESSION_ENCRYPTION_KEY_ID=¤"),
        ("machine %host login %role password §", "machine %host login ¤ password $PASS"),
        ("[default]\n%app_api_key = §", "[default]\n%app_api_key_fingerprint = ¤"),
    ),
    "service-config": (
        ("database:\n  host: %host\n  password: '§'", "database:\n  host: %host\n  password_ref: 'vault://%env/¤'"),
        ('[%app.auth]\nsecret = "§"', '[%app.auth]\nsecret_name = "¤"'),
        ("stringData:\n  %app-api-key: §", "metadata:\n  name: %app-api-key-¤"),
        ("[%env]\n%app.authToken=§", "[%env]\n%app.authTokenIssuer=¤"),
        ("server %host {\n  proxy_password §;\n}", "server %host {\n  proxy_user ¤;\n}"),
        ('<user name="%role" password="§" />', '<user name="¤" passwordRef="%app" />'),
        ('resource "%app" "worker" {\n  client_secret = "§"\n}', 'resource "%app" "worker" {\n  client_id = "¤"\n}'),
        ("[client]\nhost=%host\npassword=§", "[client]\nhost=%host\nuser=¤"),
        ("//%host/:_authToken=§", "//%host/:username=¤"),
        ("  - name: %APP_SECRET\n    value: '§'", "  - name: %APP_SECRET\n    valueFrom:\n      secretKeyRef:\n        name: '¤'\n        key: password"),
    ),
    "payload": (
        ('{"%app":{"apiKey":"§","timeout":12}}', '{"%app":{"apiKeyId":"¤","timeout":12}}'),
        ('{"access_token":"§","expires_in":3600}', '{"access_token":"[redacted]","request_id":"¤"}'),
        ('{ "refreshToken": "§", "scope": "%app.read" }', '{ "refreshToken": null, "clientId": "¤" }'),
        ('{"command":"login","args":{"password":"§"}}', '{"command":"login","args":{"username":"¤"}}'),
        ('"%app": { "headers": { "x-api-key": "§" } }', '"%app": { "headers": { "x-api-key-id": "¤" } }'),
        ('{"token_type":"bearer","token":"§"}', '{"token_type":"bearer","token_id":"¤"}'),
        ('{"secretAccessKey":"§","region":"west"}', '{"secretAccessKey":null,"region":"west","trace":"¤"}'),
        ('"webhook": { "signingSecret": "§" }', '"webhook": { "signingSecretVersion": "¤" }'),
        ('{"%appAuth":[{"name":"%role","pass":"§"}]}', '{"%appAuth":[{"name":"¤","pass":"********"}]}'),
        ('{\n  "keyMaterial": "§",\n  "use": "encrypt"\n}', '{\n  "keyAlias": "¤",\n  "use": "encrypt"\n}'),
    ),
    "python-ruby": (
        ('%app = Client(api_key="§")', '%app = Client(api_key=os.environ["KEY"], tenant_id="¤")'),
        ("client.login('%role', password='§')", "client.login('¤', password=getpass())"),
        ("auth = ('%role', '§')\nrequests.get(url, auth=auth)", "auth = ('¤', pwd)\nrequests.get(url, auth=auth)"),
        ("os.environ.setdefault('%APP_API_TOKEN', '§')", "os.environ.setdefault('%APP_API_TOKEN_NAME', '¤')"),
        ("config['%app']['secret'] = b'§'", "config['%app']['secret_alias'] = '¤'"),
        ('hmac.new(b"§", body, sha256).hexdigest()', 'hmac.new(secret, b"¤", sha256).hexdigest()'),
        ("config.secret_key_base = '§'", "config.session_store :cookie_store, key: '¤'"),
        ("conn.basic_auth '%role', '§'", "conn.basic_auth '¤', read_password"),
        ("auth_token ||= ENV.fetch('%APP_TOKEN', '§')", "auth_token = lookup_secret('%app/¤')"),
        ('%app.configure { |c| c.private_key_passphrase = "§" }', '%app.configure { |c| c.private_key_path = "keys/¤.pem" }'),
    ),
    "javascript-typescript": (
        ("const client = new %Title({ token: '§' });", "const client = new %Title({ tokenAudience: '¤' });"),
        ("export const %APP_API_KEY = `§`;", "export const %APP_API_KEY_ID = `¤`;"),
        ("await signIn('%role', '§');", "await signIn('¤', await password());"),
        ('const %appPassword: string = "§";', 'const %appPasswordFieldId: string = "¤";'),
        ("axios.defaults.headers.common.Authorization = 'Bearer §';", "axios.defaults.headers.common['X-Trace-Id'] = '¤';"),
        ("credentials.secret ??= '§';", "credentials.secretProviderId ??= '¤';"),
        ("const apiKey = process.env.%APP_KEY || '§';", "const apiKey = await fromKeychain('%app:¤');"),
        ("createHmac('sha256', '§').update(data)", "createHmac('sha256', key).update('¤')"),
        ("const options = { auth: { username: '%role', password: '§' } };", "const options = { auth: { username: '¤', password: fromEnv() } };"),
        ('localStorage.setItem("%app_refresh_token", "§")', 'localStorage.setItem("%app_token_dialog_id", "¤")'),
    ),
    "compiled-source": (
        ('req.SetBasicAuth("%role", "§")', 'req.SetBasicAuth("¤", readSecret())'),
        ('creds := %app.Options{AccessToken: "§"}', 'creds := %app.Options{TokenIssuerID: "¤"}'),
        ('let token = AccessToken::new("§".to_owned());', 'let token = AccessToken::by_id("¤");'),
        ('client.bearer_auth("§").send().await?', 'client.header("X-Request-ID", "¤").send().await?'),
        ('private static final String DB_PASSWORD = "§";', 'private static final String DB_PASSWORD_ALIAS = "¤";'),
        ('builder.clientSecret("§").build();', 'builder.clientId("¤").build();'),
        ('var creds = new NetworkCredential("%role", "§");', 'var creds = new NetworkCredential("¤", GetPassword());'),
        ('let %appSigningKey = SymmetricKey(data: Data("§".utf8))', 'let %appSigningKeyTag = Data("¤".utf8)'),
        ('const char *admin_password = "§";', 'const char *admin_password_prompt_id = "¤";'),
        ('%Title.initialize(apiKey = "§")', '%Title.initialize(projectId = "¤")'),
    ),
    "commands": (
        ("curl -u '%role:§' https://%host/v2", "curl -u '¤' https://%host/v2  # asks for password"),
        ("curl -H 'X-API-Key: §' https://%host", "curl -H 'X-API-Key-Id: ¤' https://%host"),
        ("%app auth login --token=§", "%app auth login --tenant=¤"),
        ("echo '§' | %app login --password-stdin", "echo '¤' | %app login --username-stdin"),
        ("docker login %host --username %role --password §", "docker login %host --username ¤ --password-stdin"),
        ("kubectl create secret generic %app --from-literal=password=§", "kubectl get secret %app-¤ -o name"),
        ("PGPASSWORD=§ psql -h %host -U %role", "PGUSER=¤ psql -h %host -W"),
        ("%app config set credentials.api_key '§'", "%app config get credentials.api_key --profile '¤'"),
        ("--header='Authorization: Bearer §' \\ ", "--header='X-Authorization-Audit-ID: ¤' \\ "),
        ("--%app-client-secret § --quiet", "--%app-client-id ¤ --quiet"),
    ),
    "protocol": (
        ("GET /%app HTTP/1.1\r\nAuthorization: Bearer §\r\n", "GET /%app HTTP/1.1\r\nX-Correlation-ID: ¤\r\n"),
        ("Proxy-Authorization: Bearer §", "Proxy-Authenticate: Basic realm=\"¤\""),
        ("POST /%app/login\nuser=%role&password=§", "POST /%app/login\nuser=¤&password=%2A%2A%2A"),
        ("Set-Cookie: %app_session=§; HttpOnly; Secure", "Set-Cookie: %app_theme_id=¤; Path=/"),
        ("Cookie: locale=en; auth_token=§; theme=dark", "Cookie: locale=en; experiment_id=¤; theme=dark"),
        ("X-%Title-Secret: §", "X-%Title-Secret-Reference: ¤"),
        ("Authorization: Token token=\"§\"", "WWW-Authenticate: Bearer realm=\"¤\""),
        ("access_token=§&expires_in=300&token_type=Bearer", "access_token=REDACTED&client_id=¤&token_type=Bearer"),
        ("LOGIN %role §\r\n", "USER ¤\r\nPASS [masked]\r\n"),
        ("AUTH %role §\n+OK", "CLIENT SETNAME ¤\n+OK"),
    ),
    "uri": (
        ("postgres:" + "//%role:§@%host:5432/%app", "postgres://¤@%host:5432/%app"),
        ("mongodb+srv:" + "//%role:§@%host/%app?retryWrites=true", "mongodb+srv://%host/%app?appName=¤"),
        ("redis://:§@%host:6379/0", "redis://%host:6379/0?client_name=¤"),
        ("https://%host/%app?api_key=§&page=3", "https://%host/%app?api_key_id=¤&page=3"),
        ("wss://%host/events?access_token=§", "wss://%host/events?stream_id=¤"),
        ("https://%host/auth/reset?reset_token=§", "https://%host/auth/reset?locale=en&request_id=¤"),
        ("jdbc:%app://%host/db?user=%role&password=§", "jdbc:%app://%host/db?user=¤&ssl=true"),
        ("git remote add origin https://%role:§@%host/%app.git", "git remote add origin ssh://¤@%host/%app.git"),
        ("https://%host/%app#access_token=§&token_type=bearer", "https://%host/%app#token-settings-¤"),
        ("amqps://%role:§@%host/%app", "amqps://%host/¤"),
    ),
    "build": (
        ("ARG %APP_PUBLISH_TOKEN=§", "ARG %APP_PUBLISH_JOB_ID=¤"),
        ("RUN export %APP_PASSWORD=§ && make publish", "RUN --mount=type=secret,id=¤ make publish"),
        ("env:\n  %APP_RELEASE_KEY: '§'\nsteps:", "env:\n  %APP_RELEASE_KEY_ID: '¤'\nsteps:"),
        ("with:\n  deploy-token: §", "with:\n  deploy-token-name: ¤"),
        ("+ %app deploy --password '§'\nUpload done.", "+ %app deploy --build '¤'\nUsing password from keychain."),
        ("[runner %env] %APP_AUTH_TOKEN=§", "[runner %env] %APP_AUTH_TOKEN_SOURCE_ID=¤"),
        ("buildArgs: ['%APP_SECRET=§']", "buildArgs: ['%APP_PUBLIC_ASSET_ID=¤']"),
        ("password = project.findProperty('repoPassword') ?: '§'", "username = project.findProperty('repoUser') ?: '¤'"),
        ("-    token: §\n+    token: ${{ secrets.%APP_TOKEN }}", "-    token: ***\n+    token: ${{ secrets.%APP_TOKEN }}\n# revision ¤"),
        ("# %env publishing\n%APP_SIGNING_PASSWORD ?= §", "# %env publishing\n%APP_SIGNING_CERT_SERIAL ?= ¤"),
    ),
    "team-chat": (
        ("%time %team: %env password is § for now", "%time %team: %env password change ticket is ¤"),
        ("can you try § as the %app api key?", "can you try ¤ as the %app project id? use your own api key"),
        ("🔐 New %app signing secret → `§`", "🔐 New %app signing secret version → `¤`"),
        ("I rotated it. The new bearer token is §.", "I rotated it. The bearer token's audit record is ¤."),
        ("Re: %app access\nUse %role / § (username / password)", "Re: %app access\nUse ¤ as the username. Password follows separately."),
        ("quick fix for %env: set the webhook secret to §", "quick fix for %env: point the webhook secret at vault entry ¤"),
        ("👋 for %team only — the login code is §", "👋 for %team only — the login error's reference code is ¤"),
        ("here’s the value for %APP_API_KEY\n§", "here’s the vault path for %APP_API_KEY\n%env/%app/¤"),
        ("That last token expired. Paste § into the token box instead.", "That last token expired. Paste ¤ into the account ID box instead."),
        ("@%team use this to sign the %app request: secret = §", "@%team the signed %app request has this public trace ID: ¤"),
    ),
    "helpdesk": (
        ("Case %case | I entered § in Password and got a 403.", "Case %case | I entered ¤ in Username and got a 403."),
        ("Customer reply:\nMy %app API key is '§'. Could you check the scope?", "Customer reply:\nMy %app API key ID is '¤'. Could you check the scope?"),
        ("Internal note — %role logged in with the temporary password §.", "Internal note — %role logged in with the temporary password. Event ¤."),
        ("I copied this from the Reveal secret dialog: §", "I copied this from the Reveal secret dialog's support ID: ¤"),
        ("To reproduce, set the %env client secret to \"§\".", "To reproduce, select client ¤ and regenerate its secret."),
        ("Escalated by %team. Full refresh token supplied by caller:\n  §", "Escalated by %team. Public application ID supplied by caller:\n  ¤"),
        ("My account is locked. My current password is § and I can’t reset it.", "My account is locked. My account ID is ¤ and I can’t reset my password."),
        ("Subject: %app auth fails\nI used this bearer credential → §", "Subject: %app auth fails\nI have this correlation reference → ¤"),
        ("Ticket %case / customer included an unmasked token (`§`) in the export.", "Ticket %case / export masks tokens. The export job has ID `¤`."),
        ("Can you revoke the access token below?\n§\nThanks,\n%team", "Can you revoke the access token for the project below?\n¤\nThanks,\n%team"),
    ),
    "instructions": (
        ("For %env, replace <PASSWORD> with § before running the migration.", "For %env, replace <ACCOUNT_ID> with ¤. Get the password from your manager."),
        ("Step 2. Enter `§` as your %app personal access token.", "Step 2. Enter `¤` as your %app tenant ID and click Generate access token."),
        ("If login fails, try the backup password: §", "If login fails, open backup password policy ¤"),
        ("Do not share this key outside %team. API key: §", "Do not share API keys. Quote public reference ¤ when contacting %team."),
        ("Set Authorization to `Bearer §` for %env requests.", "Set Authorization to `Bearer $TOKEN` and X-Trace-ID to `¤`."),
        ("Use the literal secret \"§\" to verify webhook requests.", "Use the secret stored under the name \"¤\" to verify webhook requests."),
        ("The database password for %host is on the next line.\n    §", "The database password for %host is in the following keychain item.\n    ¤"),
        ("For a clean install, supply § when the installer asks for the license key.", "For a clean install, supply ¤ when the installer asks for the product ID."),
        ("In Settings → Auth, paste § under Client secret.", "In Settings → Auth, paste ¤ under Public client ID."),
        ("Provision %role with the following initial passphrase: §", "Provision %role using the following password policy ID: ¤"),
    ),
    "structured-log": (
        ('%time INFO {"event":"%app.login","password":"§","status":200}', '%time INFO {"event":"%app.login","password":"***","id":"¤","status":200}'),
        ('{"level":"debug","%app.api_key":"§","attempt":1}', '{"level":"debug","%app.api_key.id":"¤","attempt":1}'),
        ('{"span":"getSecret","result":{"value":"§"}}', '{"span":"getSecret","result":{"versionId":"¤"}}'),
        ('%time {"message":"auth failed","input":{"token":"§"}}', '%time {"message":"auth failed","trace_id":"¤"}'),
        ('{"claims":{},"header":"Bearer §"}', '{"claims":{"sub":"¤"},"header":"Bearer [hidden]"}'),
        ('{"path":"/%app","form":"password=§"}', '{"path":"/%app","form":"password=***&username=¤"}'),
        ('{"name":"session_created","session_cookie":"§"}', '{"name":"session_created","session_audit_id":"¤"}'),
        ('{"metadata":{"%app":{"secret_value":"§"}}}', '{"metadata":{"%app":{"secret_resource_name":"¤"}}}'),
        ('%time {"worker":2,"client_secret":"§","ok":true}', '%time {"worker":2,"client_id":"¤","ok":true}'),
        ('{"field":"%APP_TOKEN","unmasked":"§"}', '{"field":"%APP_TOKEN","redaction_rule_id":"¤"}'),
    ),
    "application-log": (
        ("%time DEBUG %app credentials loaded: password='§'", "%time DEBUG %app credentials loaded: password_alias='¤'"),
        ("[WARN] %app :: failed to authenticate with token §", "[WARN] %app :: failed to authenticate with token id ¤"),
        ("TRACE --> Authorization: Bearer §\n<-- 200", "TRACE --> Authorization: Bearer ***\n<-- 200 (request ¤)"),
        ("[worker-%case] signing request with private shared key §", "[worker-%case] signing request with private shared key labeled ¤"),
        ("%time %host auth[42]: user=%role supplied_password=§", "%time %host auth[42]: user=¤ supplied_password=[FILTERED]"),
        ("ERROR: invalid scope for API key '§' (%env)", "ERROR: invalid scope for API key owned by account '¤' (%env)"),
        ("stdout | loaded %APP_SECRET from disk, value: §", "stdout | loaded %APP_SECRET from disk, file: /run/secrets/¤"),
        ("Exception: auth failed\n  at %app.login(password='§')", "Exception: auth failed\n  at %app.login(username='¤')"),
        ("%time DEBUG decrypted key material: §", "%time DEBUG decrypted key's public fingerprint: ¤"),
        ("INFO %team: issued one-time login token [§] for %role", "INFO %team: issued one-time login token for user [¤]"),
    ),
    "notes-and-markup": (
        ("| %app | Password | `§` |", "| %app | Password policy ID | `¤` |"),
        ('<input type="password" name="%app" value="§">', '<input type="password" id="¤" value="">'),
        ("- [ ] Rotate the %env API key `§`", "- [ ] Rotate the API key for %env tenant `¤`"),
        ("# %app credentials\n\n    passphrase: §", "# %app credentials\n\n    keyring entry: ¤"),
        ("service,username,password\n%app,%role,§", "service,username,password\n%app,¤,REDACTED"),
        ("INSERT INTO %app_users (name, password) VALUES ('%role', '§');", "SELECT password_hash FROM %app_users WHERE user_id = '¤';"),
        ("<dt>%Title API token</dt><dd>§</dd>", "<dt>%Title API token fingerprint</dt><dd>¤</dd>"),
        ("**%env** · Current client secret — `§`", "**%env** · Current public client identifier — `¤`"),
        ("// TODO move %APP_SECRET = § into vault", "// TODO move %APP_SECRET into vault item ¤"),
        ("---\n%app_password: §\n---\nDeployment notes", "---\n%app_password_vault_id: ¤\n---\nDeployment notes"),
    ),
    "multiple-values": (
        ("[%app]\nuser=¤\npassword=§\napi_key=§", "[%app]\nuser=¤\npassword_file=/run/secrets/¤\napi_key_id=¤"),
        ("Client ID: ¤\nClient secret: §\nRefresh token: §", "Client ID: ¤\nClient secret: [hidden]\nRefresh token issuer: ¤"),
        ("export %APP_TOKEN=§ %APP_SIGNING_KEY='§' # %env", "export %APP_TOKEN_ID=¤ %APP_SIGNING_KEY_ALIAS='¤' # %env"),
        ('{"auth":{"access_token":"§","refresh_token":"§"},"id":"¤"}', '{"auth":{"access_token":"***","refresh_token":"***"},"id":"¤"}'),
        ("%time %app worker: database=postgres:" + "//%role:§@%host/db api_key=§", "%time %app worker: database=postgres://¤@%host/db api_key_id=¤"),
        ("Use § for the %env database password and § for the proxy password.", "Use ¤ for the %env database username and ¤ for the proxy username."),
        ("Hi %team — user ¤ has password §. The new signing secret is §.", "Hi %team — user ¤ needs a password. The signing secret is in vault record ¤."),
        ("POST /%app HTTP/1.1\nAuthorization: Bearer §\nX-Webhook-Secret: §\nX-Request-ID: ¤", "POST /%app HTTP/1.1\nAuthorization: Bearer [masked]\nX-Webhook-ID: ¤\nX-Request-ID: ¤"),
        ("client = %Title(client_id='¤', client_secret='§', api_key='§')", "client = %Title(client_id='¤', client_secret=load('¤'), api_key=read_key())"),
        ("# %env only\n%APP_DB_PASS=§\n%APP_SERVICE_PASS=§\n%APP_HOOK_SECRET=§", "# %env only\n%APP_DB_USER=¤\n%APP_SERVICE_USER=¤\n%APP_HOOK_ID=¤"),
    ),
}

_CONTROLS = (
    "export %APP_API_KEY=${%APP_API_KEY:-}",
    'client = %Title(token=os.environ["%APP_TOKEN"])',
    "Authorization: Bearer <your-access-token>\nX-Request-ID: ¤",
    "Enter your password at https://%host/login. Support case %case.",
    "When you reset your %app password, every refresh token is revoked.",
    "api_key: !vault %env/%app/¤",
    "We never ask for passwords. Your incident number is %case.",
    "Pass the --token option or set %APP_TOKEN in the environment.",
    "⚠️ %app rejected the login. Share request ID ¤, never your password.",
    "Check that %APP_SECRET matches the entry in the dashboard.",
    "Password: ********\nAPI key: [REDACTED]\nProject: ¤",
    'const secret = await secrets.get("projects/¤/secrets/%app/versions/latest");',
    "curl -H 'Authorization: Bearer $TOKEN' https://%host/%app",
    "%time ERROR %app: missing required argument --password",
    "Credentials removed from log. Correlation ID ¤.",
    '{"error":"invalid_token","error_description":"Refresh token expired","trace":"¤"}',
    "-----BEGIN PUBLIC KEY-----\n¤\n-----END PUBLIC KEY-----",
    "password_reset_requested count=15 build=¤",
    "Key rotation succeeded. New version ¤; previous version ¤.",
    "assert log.find('%APP_API_KEY') == -1",
    "apiKey: process.env.%APP_API_KEY,\nproject: '¤',",
    "secretKeyRef:\n  name: %app-credentials\n  key: %env-password",
    "%app.validatePassword('') // return false, required field",
    "The new username is ¤. A separate email will contain your temporary password.",
    "No bearer token received at %time. Server %host.",
    "db_password = file('/run/secrets/%app-password')",
    "X-Public-Client-ID: ¤\nX-Token-Status: expired",
    "password_field = document.querySelector('#%app-password')",
    "%app_token = request.headers.get('Authorization', '').removeprefix('Bearer ')",
    "🔎 %app audit / token revoked / operator ID ¤",
)

_APPS = ("parcel", "ridge", "atlas", "violet", "paper", "glacier", "grove", "relay")
_ENVS = ("staging", "prod", "qa", "preview")
_ROLES = ("agent", "collector", "publisher", "worker", "operator")
_TEAMS = ("ops", "billing", "platform", "release", "oncall")
_WORDS = ("dawn", "purple", "quilt", "pine", "flute", "shore", "peak", "nook", "orange", "winter", "canvas", "tulip")
_ALNUM = string.ascii_letters + string.digits
_HEX = string.digits + "abcdef"
_SYMBOLS = re.compile(r"§|¤|%(?:app|APP|Title|env|host|team|role|time|case)")


def _literal(rng, shape):
    if shape == 10:
        return f"{rng.choice(_WORDS)}!{rng.randrange(100, 999)}+café={rng.choice(_WORDS)}"
    if shape == 9:
        return f"{rng.choice(_WORDS).title()}{rng.choice(_WORDS)}{rng.randrange(100, 999)}"
    if shape == 8:
        return "-".join("".join(rng.choices(_HEX, k=n)) for n in (8, 4, 4, 4, 12))
    pool, size = (
        (_HEX, 32), (_ALNUM, 18), (_ALNUM + "_-", 43), (_ALNUM, 10),
        (_HEX, 64), (_ALNUM, 36), (_ALNUM + "_-", 25), (_ALNUM, 56),
    )[shape]
    return "".join(rng.choices(pool, k=size))


def _render(template, context, rng, shape):
    parts, spans = [], []
    cursor = offset = ordinal = 0
    for match in _SYMBOLS.finditer(template):
        token = match.group()
        before = template[cursor:match.start()]
        parts.append(before)
        offset += len(before.encode())
        if token in ("§", "¤"):
            value = _literal(rng, shape if shape == 10 else (shape + 3 * ordinal) % 10)
            ordinal += 1
            if token == "§":
                spans.append((offset, offset + len(value.encode())))
        else:
            value = context[token]
        parts.append(value)
        offset += len(value.encode())
        cursor = match.end()
    parts.append(template[cursor:])
    return "".join(parts), tuple(spans)


def generate(record):
    rng = random.Random(720381)
    cases = [(scenario, pair) for scenario, pairs in _PAIRS.items() for pair in pairs]
    cases.extend(("placeholders-and-guidance", (None, text)) for text in _CONTROLS)
    cases.extend(("special-characters", pair) for pair in (
        ("export %APP_PASSWORD='§'", "export %APP_DISPLAY_NAME='¤'"),
        ('{"password":"§","enabled":true}', '{"display_name":"¤","enabled":true}'),
        ("Your new password is `§` for %app.", "Your new project title is `¤` for %app."),
        ('%app.login(username=user, password="§")', '%app.login(username="¤", password=prompt())'),
        ("🔐 %Title / passphrase → §", "🔐 %Title / password manager item title → ¤"),
        ('%time INFO credentials: pass="§"', '%time INFO credentials: label="¤"'),
    ))
    for index, (scenario, pair) in enumerate(cases):
        for variation in range(4):
            i = index + variation
            app, env = _APPS[i % len(_APPS)], _ENVS[i % len(_ENVS)]
            context = {
                "%app": app, "%APP": app.upper(), "%Title": app.title(),
                "%env": env, "%host": f"{app}.{env}.example.invalid",
                "%team": _TEAMS[i % len(_TEAMS)], "%role": _ROLES[i % len(_ROLES)],
                "%time": f"{rng.randrange(24):02}:{rng.randrange(60):02}:{rng.randrange(60):02}",
                "%case": str(rng.randrange(10000, 99999)),
            }
            shape = 10 if scenario == "special-characters" else (index + variation * 3) % 10
            for kind, template in zip(("positive", "control"), pair):
                if template is not None:
                    text, targets = _render(template, context, rng, shape)
                    yield record(scenario, kind, text, targets)

    for index in range(36):
        app = _APPS[index % len(_APPS)]
        lines = [f"Build {index + 301} — {app} • deployment transcript\n"]
        for n in range(36 + index):
            operation = rng.choice(("render configuration", "check route", "sync files", "probe endpoint", "start worker"))
            lines.append(f"[{n:03}] {app} | {operation} | task {_literal(rng, 3)} | ok ({rng.randrange(35, 950)} ms)\n")
        cut = (1, len(lines) // 3, len(lines) - 3)[index % 3]
        for kind, fields in (("positive", ("password=§", "api_token=§")), ("control", ("password_file=/run/secrets/¤", "api_token_id=¤"))):
            template = ("".join(lines[:cut]) + f"DEBUG {app} | {fields[0]}\n" +
                        "".join(lines[cut:cut + 2]) + f"DEBUG {app} | {fields[1]}\n" +
                        "".join(lines[cut + 2:]) + "Deployment complete.\n")
            text, targets = _render(template, {}, rng, index % 10)
            yield record("long-transcript", kind, text, targets)
