"""Deterministic synthetic records. Pass benchmark_context.Record to generate."""
from base64 import b32encode, urlsafe_b64encode
from hashlib import sha256

# The field and literal have separate markers. A benign twin carries the same literal.
PAIRS = (
    ('clojure', '(assoc conn :FIELD "VALUE")', 'database-pass', 'connection-tag'),
    ('elixir', 'config :worker, FIELD: "VALUE", retries: 2', 'secret_key_base', 'release_build_id'),
    ('dart', "prefs.setString('FIELD', 'VALUE');", 'access_token', 'access_log_index'),
    ('objc', '[options setObject:@"VALUE" forKey:@"FIELD"];', 'loginPassword', 'loginPanelID'),
    ('fsharp', 'let FIELD : string = "VALUE"', 'mailboxPassword', 'mailboxIdentifier'),
    ('perl', "$settings->{'FIELD'} = 'VALUE';", 'upload_secret', 'upload_batch_id'),
    ('cplusplus', 'client.FIELD(R"(VALUE)");', 'setServiceToken', 'setRequestTag'),
    ('groovy', "credentials { FIELD = 'VALUE' }", 'password', 'credentialId'),
    ('conf', 'storage.FIELD = "VALUE"  # cold tier', 'secretKey', 'keyAlias'),
    ('manifest', 'spec:\n  agent:\n    FIELD: "VALUE"\n  active: true', 'bootstrapToken', 'serviceAccountId'),
    ('plist', 'FIELD = "VALUE";\nTimeout = 45;', 'SigningPassword', 'SigningCertificateSerial'),
    ('ini', '[notifications]\r\nFIELD=VALUE\r\n', 'webhook_secret', 'webhook_event_id'),
    ('xml', '<property name="FIELD" value="VALUE" />', 'ldap.bindPassword', 'ldap.directoryId'),
    ('cli', "worker --FIELD='VALUE' --pool=batch", 'auth-token', 'artifact-revision'),
    ('telemetry', '⚙️  retry=2 identity.FIELD=[VALUE] state=ready', 'refreshSecret', 'operationId'),
    ('support', 'Shift handoff | FIELD → «VALUE» | expires tonight', 'temporary vault password', 'incident reference'),
    ('it', 'Intervento completato. FIELD: «VALUE».', 'Password di emergenza', 'Codice intervento'),
    ('nl', 'Melding — FIELD is “VALUE”.', 'het tijdelijke wachtwoord', 'het ticketnummer'),
    ('de', 'Wartung beendet. FIELD: „VALUE“.', 'Passwort für das Gerät', 'Seriennummer des Geräts'),
    ('sv', 'För driftsgruppen\nFIELD: VALUE\nKlart.', 'Tillfälligt lösenord', 'Ärendenummer'),
    ('pl', 'Dyżur nocny. FIELD → VALUE.', 'Hasło do sejfu', 'Identyfikator zadania'),
    ('id', 'Catatan operasi: FIELD adalah "VALUE".', 'kata sandi sementara', 'nomor permintaan'),
    ('ko', '작업 완료 · FIELD: 「VALUE」', '임시 비밀번호', '작업 식별자'),
    ('zh', '运维交接：FIELD为“VALUE”。', '临时登录密码', '工单编号'),
)

REFERENCES = (
    ('node', 'const password = process.env.NAME_PASSWORD;'),
    ('ruby', "api_secret = ENV.fetch('NAME_API_SECRET')"),
    ('shell', 'export SESSION_SECRET="${NAME_SESSION_SECRET:?missing variable}"'),
    ('ini', '[gateway]\nadmin_password = %(NAME_PASSWORD)s'),
    ('actions', 'env:\n  PACKAGE_TOKEN: ${{ secrets.NAME_REGISTRY_TOKEN }}'),
    ('compose', 'environment:\n  - DB_PASSWORD=${NAME_DATABASE_PASSWORD}'),
    ('java', 'builder.password(System.getenv("NAME_DATABASE_PASSWORD"));'),
    ('dotnet', 'var token = Environment.GetEnvironmentVariable("NAME_AUTH_TOKEN");'),
    ('rust', 'let client_secret = std::env::var("NAME_CLIENT_SECRET")?;'),
    ('powershell', '$sessionKey = $env:NAME_SESSION_KEY'),
    ('python', "options['password'] = os.getenv('NAME_MAIL_PASSWORD')"),
    ('go', 'cfg.Secret = os.Getenv("NAME_SIGNING_KEY")'),
)


def generate(record):
    for scenario, template, credential, identifier in PAIRS:
        for repeat in range(3):
            for shape in ('compact', 'wide', 'base32', 'hex', 'dashes', 'colon', 'symbols', 'ends'):
                entropy = sha256(f'station-3927/{scenario}/{repeat}/{shape}'.encode()).digest()
                token = urlsafe_b64encode(entropy).decode().rstrip('=')
                literal = {
                    'compact': token[:13],
                    'wide': token,
                    'base32': b32encode(entropy[:15]).decode(),
                    'hex': entropy[:18].hex(),
                    'dashes': '-'.join(token[i:i+6] for i in range(0, 24, 6)),
                    'colon': token[:7] + ':.' + token[7:19],
                    'symbols': token[:6] + '+?=~' + token[6:15],
                    'ends': '!' + token[:18] + '%',
                }[shape]
                scenario_id = scenario + '/' + shape
                prefix, suffix = template.replace('FIELD', credential).split('VALUE')
                begin = len(prefix.encode())
                span = begin, begin + len(literal.encode())
                yield record(scenario_id, 'positive', prefix + literal + suffix, (span,))
                twin = template.replace('FIELD', identifier).replace('VALUE', literal)
                yield record(scenario_id, 'control', twin, ())
    for language, template in REFERENCES:
        for index in range(12):
            raw = sha256(f'env-4821/{language}/{index}'.encode()).digest()
            name = 'OPS_' + b32encode(raw[:5]).decode()
            yield record('ref/' + language, 'control', template.replace('NAME', name), ())
