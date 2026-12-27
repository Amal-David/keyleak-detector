"""Synthetic paired examples. Targets are half-open UTF-8 byte ranges."""

from random import Random
from string import ascii_letters, ascii_uppercase, digits


# Each pair uses the very same generated value in two different roles.
_PAIRS = (
    ("env", 'BATCH_DB_PASSWORD="§"\nRETRIES=3\n',
     'BATCH_DATABASE_BUILD_ID="§"\nRETRIES=3\n'),
    ("json", '{"locale":"français","clientSecret":"§","mode":"fast"}',
     '{"locale":"français","clientId":"§","mode":"fast"}'),
    ("yaml", "sync:\n  api_key: '§'  # nightly\n  enabled: true\n",
     "sync:\n  api_key_fingerprint: '§'  # nightly\n  enabled: true\n"),
    ("toml", '[auth]\r\nrefresh_token = "§"\r\ntimeout = 5\r\n',
     '[auth]\r\nrequest_id = "§"\r\ntimeout = 5\r\n'),
    ("properties", '# región oeste\narchive.sftp.password=§\narchive.sftp.port=22\n',
     '# región oeste\narchive.sftp.folder=§\narchive.sftp.port=22\n'),
    ("compose", "environment:\n  - WORKER_AUTH_TOKEN=§\n  - LANG=C\n",
     "environment:\n  - WORKER_AUTH_TOKEN_LABEL=§\n  - LANG=C\n"),
    ("xml", '<service name="café"><password>§</password></service>',
     '<service name="café"><deploymentId>§</deploymentId></service>'),
    ("shell", "export MIRROR_ACCESS_KEY='§' # staging\n",
     "export MIRROR_CACHE_KEY='§' # staging\n"),
    ("python", 'client = Client(region="eu", password="§", retries=2)\n',
     'client = Client(region="eu", trace_id="§", retries=2)\n'),
    ("typescript", "const apiToken: string = '§';\nconnect(apiToken);",
     "const cssToken: string = '§';\napplyTheme(cssToken);"),
    ("go", 'c := Credentials{User: "batch", Password: "§"}',
     'c := Credentials{User: "batch", KeyID: "§"}'),
    ("ruby", 'connect(host: "archive.test", access_token: "§")',
     'connect(host: "archive.test", correlation_id: "§")'),
    ("php", "<?php\n$options['api_secret'] = '§';\n",
     "<?php\n$options['api_version_label'] = '§';\n"),
    ("kotlin", 'private val servicePassword: String = "§"\n',
     'private val serviceVersion: String = "§"\n'),
    ("csharp", 'settings.ConnectionPassword = "§";',
     'settings.PasswordResourceName = "§";'),
    ("sql", """ALTER USER "job_runner" WITH PASSWORD '§';""",
     """COMMENT ON ROLE "job_runner" IS '§';"""),
    ("bearer", "GET /v2/list HTTP/1.1\r\nAuthorization: Bearer §\r\nAccept: */*\r\n",
     "GET /v2/list HTTP/1.1\r\nX-Request-ID: §\r\nAccept: */*\r\n"),
    ("query", "https://sync.test/export?limit=20&api_key=§&format=csv",
     "https://sync.test/export?limit=20&sort_key=§&format=csv"),
    ("userinfo", "postgresql://reporter:§@warehouse.test:5432/sales?sslmode=require",
     "postgresql://reporter@warehouse.test:5432/sales?application_name=§"),
    ("cli", "backup push --password '§' --jobs 4\n",
     "backup push --snapshot-id '§' --jobs 4\n"),
    ("custom_header", "curl -H 'X-API-Key: §' https://queue.test/status\n",
     "curl -H 'X-Build-Id: §' https://queue.test/status\n"),
    ("cookie", "Cookie: lang=en; session_token=§; view=compact\r\n",
     "Cookie: lang=en; theme_id=§; view=compact\r\n"),
    ("markdown", "| Service | Admin password |\n| --- | --- |\n| Queue | `§` |\n",
     "| Service | Release digest |\n| --- | --- |\n| Queue | `§` |\n"),
    ("json_log", '{"event":"login","user":"robot","password":"§","ok":true}\n',
     '{"event":"login","user":"robot","password_policy_id":"§","ok":true}\n'),
    ("handover", "On call → the current password for the reporting account is “§”.",
     "On call → the ticket for the reporting account password change is “§”."),
    ("support", "Temporary login password for the kiosk user:\n    §\nExpires at noon.",
     "Tracking number for the kiosk password reset:\n    §\nExpires at noon."),
    ("incident", "⚠️ Rotated the deployment token. New value: `§`\n",
     "⚠️ Rotated the deployment token. Change ID: `§`\n"),
    ("settings", "Advanced settings\n• Proxy server: proxy.test\n• Proxy password: §\n",
     "Advanced settings\n• Proxy server: proxy.test\n• Proxy profile name: §\n"),
    ("es", "Acceso al panel. La contraseña temporal es «§».",
     "Acceso al panel. El número de la solicitud es «§»."),
    ("fr", "Serveur de test — mot de passe administrateur : «§».",
     "Serveur de test — identifiant du déploiement : «§»."),
    ("de", "Für den Import gilt ab heute das Passwort „§“.",
     "Für den Import gilt ab heute die Auftragsnummer „§“."),
    ("pt", "Suporte técnico\nSenha de acesso: §\nTrocar no primeiro acesso.",
     "Suporte técnico\nNúmero do chamado: §\nAguardar resposta."),
    ("ja", "管理画面の仮パスワードは「§」です。",
     "管理画面の問い合わせ番号は「§」です。"),
    ("zh", "同步服务的 API 密钥为：『§』。请妥善保管。",
     "同步服务的版本编号为：『§』。请记录。"),
    ("ar", "إعدادات الخادم\nكلمة المرور المؤقتة: «§»\n",
     "إعدادات الخادم\nرقم طلب الدعم: «§»\n"),
    ("hi", "सेवा खाते का नया पासवर्ड “§” है।",
     "सेवा खाते की अनुरोध संख्या “§” है।"),
)

_REFERENCES = (
    ("env_ref", 'password = os.environ["WORKER_PASSWORD_§"]'),
    ("template_ref", 'clientSecret: "${CLIENT_SECRET_§}"'),
    ("file_ref", 'api_token_file = "/run/secrets/queue_§"'),
    ("redaction", 'request_id=§ password="[REDACTED]"'),
    ("placeholder", 'worker_§:\n  api_key: "<replace-with-your-api-key>"\n'),
    ("schema", '{"title":"§","password":{"type":"string","format":"password"}}'),
)


def generate(record):
    rng = Random(8291314)
    letters = ascii_letters + digits
    for scenario, positive, control in _PAIRS:
        for i, size in enumerate((12, 15, 16, 18, 21, 24, 28, 32, 40, 48, 16, 24, 32, 40, 18, 22, 26, 33)):
            alphabet = "abcdef0123456789" if 10 <= i < 14 else letters
            value = "".join(rng.choice(alphabet) for _ in range(size))
            if i >= 14:
                value = value[:6] + "-_~."[i - 14] + value[6:]
            prefix, suffix = positive.split("§")
            start = len(prefix.encode())
            yield record(scenario, "positive", prefix + value + suffix, ((start, start + len(value.encode())),))
            yield record(scenario, "control", control.replace("§", value), ())
    for scenario, template in _REFERENCES:
        for _ in range(18):
            handle = "".join(rng.choice(ascii_uppercase + digits) for _ in range(14))
            yield record(scenario, "control", template.replace("§", handle), ())
