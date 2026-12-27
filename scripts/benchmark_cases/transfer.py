"""Independent, wholly synthetic text records. Do not export example strings."""
import random
from dataclasses import dataclass
from string import ascii_letters, digits

SEED = 627148993
DRAWS = 12
MARK = '«literal»'


@dataclass(frozen=True)
class Case:
    family: str
    scenario: str
    document: str
    # Empty for controls, otherwise half-open offsets in UTF-8 bytes.
    span: tuple[int, int] | None


def generate():
    rng = random.Random(SEED)
    alphabet = ascii_letters + digits
    vocab = 'chisel moth violin quartz orchard mandarin saffron moss engine twine planet atlas'.split()

    def pick(n, chars=alphabet):
        return ''.join(rng.choice(chars) for _ in range(n))

    for _ in range(DRAWS):
        opaque = pick(42, alphabet + '_-')
        signed = pick(8) + pick(2, digits) + '$' + pick(7) + '%'
        complex_pw = pick(5) + '?=+' + pick(7) + '|~' + pick(6)
        pathlike = pick(7) + '/' + pick(11) + '.' + pick(13)
        words = '-'.join(rng.sample(vocab, 3)) + pick(3, digits)
        phrase = ' '.join(rng.sample(vocab, 5))
        grouped = '-'.join(pick(4, 'ABCDEFGHJKLMNPQRSTUVWX2346789') for _ in range(4))
        plain = pick(20)
        glyphs = pick(9) + 'äπ' + pick(4) + '@' + pick(7)
        hexcode = pick(64, '0123456789abcdef')
        serial = pick(8, digits)
        tag = pick(10, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
        dynamic = pick(12, 'abcdefghijklmnopqrstuvwxyz')
        # Markers keep the label independent of regex rules and classifier behavior.
        contrasts = {
            'source': [
                ('java', signed, 'pool.setPassword("«literal»");', 'pool.setApplicationName("«literal»");'),
                ('rust', complex_pw, 'auth.basic_auth("daemon", Some(r#"«literal»"#));', 'auth.header("X-Run-Label", r#"«literal»"#);'),
                ('go', opaque, 'opts := AuthOptions{RefreshToken: `«literal»`}', 'opts := SyncOptions{ResumeCursor: `«literal»`}'),
                ('php', pathlike, "$pdo = new PDO($dsn, $role, '«literal»');", "$stmt->bindValue(':mediaRef', '«literal»');"),
                ('ruby', plain, "ENV['RACK_SESSION_SECRET'] ||= '«literal»'", "ENV['RACK_RELEASE_LABEL'] ||= '«literal»'"),
                ('csharp', signed, 'var b = new SqlConnectionStringBuilder { Password = @"«literal»" };', 'var b = new SqlConnectionStringBuilder { WorkstationID = @"«literal»" };'),
                ('swift', words, 'settings.set("«literal»", forKey: "unlockPassword")', 'settings.set("«literal»", forKey: "unlockAnimationName")'),
                ('kotlin', opaque, 'prefs.edit().putString("refresh_token", "«literal»").apply()', 'prefs.edit().putString("refresh_job_id", "«literal»").apply()'),
                ('powershell', complex_pw, "$p = ConvertTo-SecureString '«literal»' -AsPlainText -Force", "$p = Write-Output '«literal»'"),
                ('lua', glyphs, 'redis:auth([[«literal»]])', 'redis:select_label([[«literal»]])'),
                ('c', plain, 'curl_easy_setopt(h, CURLOPT_PASSWORD, "«literal»");', 'curl_easy_setopt(h, CURLOPT_USERAGENT, "«literal»");'),
                ('scala', phrase, 'val vault = Vault.withPassphrase("""«literal»""")', 'val task = Prompt.withCaption("""«literal»""")'),
            ],
            'configuration': [
                ('properties', pathlike, 'spring.datasource.password=«literal»', 'spring.mvc.static-path-pattern=«literal»'),
                ('hcl', plain, 'resource "service" "batch" {\n  master_password = "«literal»"\n}', 'resource "service" "batch" {\n  job_label = "«literal»"\n}'),
                ('ini', words, '[wireless]\nssid=visitor\npsk=«literal»', '[wireless]\nssid=«literal»\nauto=1'),
                ('registry', opaque, '//packages.invalid/:_authToken=«literal»', '//packages.invalid/:registryRevision=«literal»'),
                ('netrc', signed, 'machine mirror.invalid login robot password «literal»', 'machine mirror.invalid login «literal»'),
                ('docker', signed, "RUN export REPOSITORY_PASSWD='«literal»' && bundle install", "RUN export BUILD_DESCRIPTOR='«literal»' && bundle install"),
                ('kube', opaque, 'kind: Secret\nstringData:\n  tlsUnlockKey: "«literal»"', 'kind: ConfigMap\ndata:\n  deploymentDigest: "«literal»"'),
                ('compose', complex_pw, "environment:\n  - 'REDIS_PASSWORD=«literal»'", "environment:\n  - 'REDIS_SEARCH_FILTER=«literal»'"),
                ('gitconfig', plain, '[http]\n  extraHeader = X-Api-Key: «literal»', '[http]\n  extraHeader = X-Build-Tag: «literal»'),
                ('file_transfer', signed, 'open sftp://batch@cache.invalid -password="«literal»"', 'open sftp://batch@cache.invalid -hostlabel="«literal»"'),
                ('oidc', hexcode, 'OIDCClientSecret «literal»', 'OIDCClientMetadataSHA256 «literal»'),
                ('plist', glyphs, '<key>ProxyPassword</key>\n<string>«literal»</string>', '<key>ProxyDisplayTitle</key>\n<string>«literal»</string>'),
            ],
            'messages': [
                ('handoff', phrase, 'For the night shift, type “«literal»” into the passphrase box.', 'For the night shift, type “«literal»” into the headline box.'),
                ('chat', words, '🔐 ops room — Wi-Fi password → «literal» (expires tonight)', '📌 ops room — Wi-Fi name → «literal» (new router)'),
                ('support', complex_pw, 'Please replace the temporary password [«literal»] on first use.', 'Please reference the shipment label [«literal»] in any reply.'),
                ('recovery', grouped, '🔑 Recovery key for the encrypted backup:\n    «literal»\nStore offline.', '📄 Catalog number for the encrypted backup:\n    «literal»\nFile with receipt.'),
                ('mfa', serial, 'Sign-in verification code «literal». It expires in one minute.', 'Sign-in incident number «literal». Quote it to support.'),
                ('voice_note', plain, 'Use «literal» as the password for the guest console, then change it.', 'Use «literal» as the window title for the guest console, then save it.'),
                ('portuguese', signed, 'A senha provisória é «literal». Troque após entrar.', 'A referência do envio é «literal». Guarde o comprovante.'),
                ('japanese', plain, '仮パスワードは「«literal»」です。', 'お問い合わせ番号は「«literal»」です。'),
                ('french', glyphs, 'Mot de passe du coffre : «literal» — à renouveler.', 'Référence du coffre : «literal» — à conserver.'),
                ('markdown', pathlike, '| Admin password | `«literal»` | rotate weekly |', '| Admin portrait | `«literal»` | refresh weekly |'),
                ('mail', opaque, 'Reset link for your account:\nhttps://portal.invalid/redeem/«literal»\nExpires in 15 min.', 'Public documentation link:\nhttps://portal.invalid/releases/«literal»\nVersion history.'),
                ('sms', grouped, 'To approve this device enter the pairing code: «literal»', 'Device model code: «literal». Pairing has finished.'),
            ],
            'operations': [
                ('diagnostic', plain, 'connection options { user=runner; pwd=«literal»; encrypt=yes }', 'connection options { user=runner; app=«literal»; encrypt=yes }'),
                ('trace', opaque, '2026-01-01T00:00Z DEBUG grpc metadata [x-access-token=«literal»]', '2026-01-01T00:00Z DEBUG grpc metadata [x-trace-parent=«literal»]'),
                ('csv', complex_pw, 'cluster,db_password,region\ncore,"«literal»",west', 'cluster,match_filter,region\ncore,"«literal»",west'),
                ('audit', hexcode, 'vault unlocked using master key «literal» (hex)', 'vault restored from snapshot sha256 «literal» (hex)'),
                ('terminal', glyphs, '🔧 provision completed\nroot password:\t«literal»\nexit 0', '🔧 provision completed\nroot volume label:\t«literal»\nexit 0'),
                ('rotation', words, 'ROTATE | password changed to «literal» | status ok', 'ROTATE | password job id «literal» | status ok'),
            ],
        }
        for family, batch in contrasts.items():
            for scenario, value, sensitive, harmless in batch:
                left, right = sensitive.split(MARK)
                body = left + value + right
                begin = len(left.encode())
                yield Case(family, scenario, body, (begin, begin + len(value.encode())))
                yield Case(family, scenario, harmless.replace(MARK, value), None)
        controls = {
            'env': 'export TOKEN_VALUE="${' + tag + '_ACCESS_TOKEN:?must be set}"',
            'template': 'dbPassword: "{{ .Values.' + dynamic + '.secrets.dbPassword }}"',
            'vault': 'spring.datasource.password=${vault:kv/' + dynamic + '/db#password}',
            'ci': 'with:\n  api-token: ${{ secrets.' + tag + '_API_TOKEN }}',
            'python': 'signing_secret = os.environ.get("' + tag + '_SIGNING_SECRET")',
            'shell': 'secret_key="$(cat /run/secrets/' + dynamic + '_signing_key)"',
            'kube_ref': 'name: ACCESS_TOKEN\nvalueFrom:\n  secretKeyRef:\n    name: ' + dynamic + '\n    key: api-token',
            'shell_ref': 'read -rs ' + tag + '_PASSWORD < "$CREDENTIALS_DIRECTORY/password"',
            'terraform': 'database_password = data.secret_store.' + dynamic + '.result["password"]',
            'spring': 'security.jwt.secret=${' + tag + '_JWT_SECRET}',
            'policy': 'passwordPolicy.allowedSymbols = "' + complex_pw + '"',
            'docs': 'See /docs/how-to-reset-password/' + dynamic + '/index.html',
            'locale_key': 'i18n.lookup("errors.password.reset.' + dynamic + '")',
            'lexer': 'parser.token_name = "KEYWORD_' + tag + '"',
            'ui': 'PasswordResetView(accessibilityIdentifier: "control-' + dynamic + '")',
            'cert': 'Public key fingerprint (SHA-256): ' + hexcode,
            'redis': 'Cache key: auth:login:count:' + dynamic,
            'metrics': 'auth_token_age_seconds{deployment="' + dynamic + '"} 120',
        }
        for scenario, line in controls.items():
            yield Case('controls', scenario, line, None)
