"""Deterministic synthetic operational correspondence and logs."""

import base64
import random
import string


# Each row pairs a disclosure with a benign message. § marks each secret.
_CASES = {
    "operations_support": (
        ("I changed the relay password to «§» yesterday. Is there a delay before the change takes effect?",
         "I changed the relay password yesterday. The confirmation email mentions delivery reference «<id>»."),
        ("Following up on the failing configuration.\n\n    user: importer\n    pass: '§'\n\nThe client retries forever.",
         "Following up on the failing configuration.\n\n    user: importer\n    pass: '\u0024{IMPORT_PASSWORD}'\n\nDoes the app expand variables?"),
        ("RE: Access to the preview\nI used the temporary sign-in code § for the night shift. Can you extend the session?",
         "My password reset failed again. The receipt number was <id>. Can you trace it?"),
        ("The application still rejects my API key. Copying it here on its own line.\n\n§\n\nPlease check the permissions.",
         "We keep the API key in the credentials manager under integrations/<app>/<id>. The field here only contains that path."),
        ('Please remove the attachment. The first line reads <credential name="upload">§</credential>.',
         'The last line of the report reads <credential ref="<id>"/>. The value itself is blank.'),
        ("Depuis la mise à jour, le mot de passe « § » ne fonctionne plus sur le terminal.",
         "Le ticket « <id> » concerne le mot de passe du terminal. Je n’ai jamais reçu le lien."),
        ("No consigo conectar el segundo equipo. La clave de acceso que nos dieron es §. ¿Podéis revisarlo?",
         "La clave se entrega por teléfono. El número de serie que figura en la caja es <id>."),
        ("Im Feld „Kennwort“ steht bei uns „§“. Trotzdem kommt die Meldung, dass das Konto gesperrt ist.",
         "Kennwort vergessen. Meine Bestellnummer lautet „<id>“. Können Sie den Zugang entsperren?"),
        ("昨日発行した認証トークンは「§」です。再発行が必要でしょうか？",
         "認証トークンを再発行しました。受付番号は「<id>」です。"),
        ("A senha de integração é § e a sincronização só funciona no modo manual.",
         "A senha não aparece no relatório. O identificador do cliente é <id>."),
        ("My export job uses the following login address.\nhttps://worker:§@relay.example.invalid/incoming\nShould the path end with a slash?",
         "The callback address is https://relay.example.invalid/incoming/<id>. Our login is managed by the operating system."),
        ("Can the team confirm the expected header? Our current request has\n> Authorization: Bearer §\n> Accept: text/plain",
         "Can the team confirm the expected header?\n> Authorization: Bearer <redacted>\n> X-Request-Id: <id>"),
        ("I have two records for this connection.\nPrimary password | §\nBackup password  | §\nWhich environment is offline?",
         "We can see both public key fingerprints in the UI. The primary one begins with <id>."),
        ("附件没有传上来。这里是客户端密钥：§。请帮忙查一下超时原因。",
         "密钥已经通过另一个渠道发送。这次上传的任务编号是 <id>。"),
        ("The file is encrypted. To open it, enter § when the archive asks for a password.",
         "I checked the archive checksum against the release notes. I got <sum>. Is this the current build?"),
        ("In reply to the migration ticket, the shared secret on our end is still \u0060§\u0060. Has the other end been rotated?",
         "Our shared secret is never displayed. The panel shows the version ID \u0060<id>\u0060."),
        ("Il valore completo del token di autenticazione è «§». Non vedo i dati di oggi.",
         "La password non è inclusa. Il codice di spedizione è «<id>»."),
        ("أعدت تشغيل الخدمة مرتين. كلمة المرور الحالية هي «§» وما زالت المشكلة قائمة.",
         "أرسلت الطلب مرة أخرى. رقم المتابعة هو «<id>»."),
        ("Here is the last row from the installer report.\naccount,client_secret,active\nscheduler,§,yes\nCan I delete the old installation now?",
         "The installer report looks wrong.\naccount,client_secret,active,record_id\nscheduler,,yes,<id>"),
        ("Reopening this issue. The kiosk unlock password is § and the supervisor override password is §. Both work locally.",
         "Product search returns no matches for the keyboard model <id>. Is this the correct part number?"),
        (None, "Does the policy permit spaces? My log only shows password_length=18 and correlation_id=<id>."),
        (None, "I attached a translation draft. It says PASSWORD = Enter the password supplied by your administrator."),
    ),
    "operations_chat": (
        ("can you try the staging password § on the spare terminal? i'm still getting a timeout",
         "can you try the staging password again? the error id this time was <id>"),
        ("🔐 new shared key for <app> → \u0060§\u0060\nplease pin until handover",
         "🔐 moved the shared key to vault://team/<app>/<id>\nplease unpin the old instructions"),
        ("ops: is the signing secret in the new config?\nshift: yep, copied it from the console\nshift: §",
         "ops: is the signing secret in the new config?\nshift: nope, only the signing key ID\nshift: <id>"),
        ("se me olvidó avisar, cambié la contraseña del robot a § esta mañana",
         "cambié la contraseña del robot, el número de la incidencia es <id>"),
        ("clé API pour les essais : § — supprime ce message après la démo stp",
         "clé API à renouveler demain — voir la tâche <id> stp"),
        ("パスワードは § に変更したよ。端末を再起動してみて。",
         "パスワードの変更は完了したよ。端末の管理番号は <id> だよ。"),
        ("on call here. use § as the admin password while the directory is down",
         "on call here. the admin password expires at noon. track the change under <id>"),
        ("the credential pair for that runner is job-reader / § (username / password)",
         "the credential pair for that runner is in the shared store. folder name is <id>"),
        ("do we still pass --api-key=§ or did that move to the config?",
         'do we still pass --api-key="$SERVICE_KEY" or did that move to the config?'),
        ('just got this from the operator 👇\n    [auth]\n    secret = "§"',
         'just got this from the operator 👇\n    [auth]\n    secret_file = "/run/secrets/<app>-<id>"'),
        ("새 인증 토큰은 ‘§’입니다. 오전 배포에 사용하세요.",
         "인증 토큰은 지웠어요. 작업 번호는 ‘<id>’입니다."),
        ("हैंडओवर के लिए नए पासवर्ड की ज़रूरत होगी। पासवर्ड है §",
         "पासवर्ड बदल दिया है। अनुरोध संख्या है <id>"),
        ("quick handoff\n• read token: §\n• write token: §\nlet me know once the job starts",
         "quick handoff\n• read token: [hidden]\n• write token: [hidden]\n• deployment: <id>"),
        ("Ребята, пароль для входа на стенд — «§». Проверьте очередь, пожалуйста.",
         "Пароль поменяли утром. Номер заявки — «<id>»."),
        ("got it working! exported SERVICE_PASSWORD='§' in the runner shell",
         'got it working! exported SERVICE_PASSWORD="$(cat /run/secrets/service)" in the runner shell'),
        ("for the sealed snapshot, use the passphrase below\n\n    §\n\nthen select restore",
         "for the sealed snapshot, check the digest below\n\n    <sum>\n\nthen select restore"),
        ("✅ vpn psk is § for the lab only. main office hasn't changed",
         "✅ vpn psk updated. device inventory tag is <id>"),
        ("dal turno prima: il segreto del webhook è §, non quello della console",
         "dal turno prima: il segreto del webhook è stato rimosso dalla chat, pratica <id>"),
        ("the pairing screen asks for a setup password. paste § into the second box",
         "the pairing screen asks for a setup password. can someone change the label to 'Device password'?"),
        ("the two client secrets are different! east is § and west is §",
         "the two client IDs are different! east is <id> and west is <other>"),
        (None, "clipboard history is off. paste the build hash <sum> into the release notes please"),
        (None, "anyone know why the tokenizer splits <id> into three tokens? 🧩"),
    ),
    "operations_ci": (
        ("+ export DEPLOY_PASSWORD='§'\n+ ./publish --dry-run\nartifact already exists",
         '+ export DEPLOY_PASSWORD="$CI_SECRET"\n+ ./publish --dry-run\nartifact already exists'),
        ('Resolving integration config…\n  gateway.clientSecret = "§"\n  gateway.timeout = 30',
         'Resolving integration config…\n  gateway.clientSecret = "\u0024{CREDENTIAL_REF}"\n  gateway.timeout = 30'),
        ("+ ./release --user builder --password § --target staging\nexit code 2",
         "+ ./release --user builder --password-file /run/keys/<id> --target staging\nexit code 2"),
        ("  - name: ARTIFACT_AUTH_TOKEN\n    value: '§'\n  - name: RETRIES\n    value: '3'",
         "  - name: ARTIFACT_AUTH_TOKEN\n    valueFrom:\n      secretKeyRef:\n        name: <app>-credentials\n        key: auth-token"),
        ("RUN ./package -Drepo.username=ci -Drepo.password=§\n ---> Using cache",
         "RUN ./package -Drepo.username=ci -Drepo.password=$REPO_PASS\n ---> Using cache"),
        ("Trace: GET /status\n> X-API-Key: §\n< 503 Service Unavailable",
         "Trace: GET /status\n> X-API-Key: ********\n> X-Trace-ID: <id>\n< 503 Service Unavailable"),
        ("🔧 Attempting restore\n+ dbtool 'db://build:§@cache.example.invalid/db' --reset",
         "🔧 Attempting restore\n+ dbtool 'db://cache.example.invalid/db?run=<id>' --reset"),
        ("Comparing deployment files\n- admin_password: §\n+ admin_password: §\nDiff exited 1",
         "Comparing deployment files\n- admin_password: null\n+ admin_password: !include secrets/password.txt\nDiff exited 1"),
        ('pwsh> $env:ServicePassword = "§"\npwsh> Invoke-Check -Verbose',
         "pwsh> $env:ServicePassword = Get-Secret -Name '<app>-service'\npwsh> Invoke-Check -Verbose"),
        ("Failed to parse generated settings\n  41 |   <password>§</password>\n  42 |   <retries>3</retry>",
         'Failed to parse generated settings\n  41 |   <password ref="<id>"/>\n  42 |   <retries>3</retry>'),
        ('Running integration test\nAssertionError: expected password to be masked\n  Expected: "***"\n  Received: "§"',
         'Running integration test\nAssertionError: expected password to be masked\n  Expected: "***"\n  Received: null'),
        ('🧪 Worker configuration\n{"auth":{"username":"builder","password":"§"},"maxAttempts":4}',
         '🧪 Worker configuration\n{"auth":{"username":"builder","password":null,"keyId":"<id>"},"maxAttempts":4}'),
        ("Variable                     Value\n---------------------------- ----------------\nRUNNER_SHARED_SECRET         §\nRUNNER_SLOTS                 4",
         "Variable                     Value\n---------------------------- ----------------\nRUNNER_SHARED_SECRET         [MASKED]\nRUNNER_REVISION              <id>"),
        ("+ printf '%s' '§' | ./register --token-stdin\nregistration failed (timeout)",
         "+ cat /run/secrets/register | ./register --token-stdin\nregistration failed (timeout)"),
        ("Prüfe Testumgebung …\nZugangsdaten geladen: Benutzer=build Kennwort=§",
         "Prüfe Testumgebung …\nZugangsdaten fehlen: Benutzer=build Kennwort=<leer> Referenz=<id>"),
        ("Préparation du conteneur\n+ echo 'mot_de_passe=§' >> config.ini",
         "Préparation du conteneur\n+ echo 'mot_de_passe=\u0024{APP_PASSWORD}' >> template.ini"),
        ('runner> set "REGISTRY_PASS=§"\nrunner> build.cmd /restore',
         'runner> set "REGISTRY_PASS=%DEPLOY_PASS%"\nrunner> build.cmd /restore'),
        ("WARNING build arguments are retained\n--build-arg AUTH_SECRET=§ --build-arg API_PASSWORD=§",
         "WARNING build arguments are retained\n--build-arg SOURCE_REVISION=<id> --build-arg CONTENT_HASH=<sum>"),
        ("Running configuration checks\n    proxy_passphrase := '§'\n    proxy_port := 8081",
         "Running configuration checks\n    proxy_passphrase := getenv('PROXY_PASSPHRASE')\n    proxy_port := 8081"),
        ("部署日志：开始部署\n服务密码：§\n连接超时，重试中",
         "部署日志：开始部署\n无法获取服务密码，任务编号：<id>\n连接超时，重试中"),
        (None, "Cache miss for dependency key <id>\nPublishing layer sha256:<sum>\nUpload finished"),
        (None, "+ verify --public-key-id <id> --manifest manifest.json\nmanifest checksum=<sum> status=ok"),
    ),
    "operations_logs": (
        ("INFO session.open account=monitor password=§ interactive=false",
         "INFO session.open account=monitor password=******** interactive=false session_id=<id>"),
        ('DEBUG auth middleware :: {"headers":{"authorization":"Bearer §"},"method":"HEAD"}',
         'DEBUG auth middleware :: {"headers":{"authorization":"Bearer [REDACTED]"},"method":"HEAD"}'),
        ("WARN outbound response=429 url=https://sync.example.invalid/push?api_key=§&page=2",
         "WARN outbound response=429 url=https://sync.example.invalid/push?request_id=<id>&page=2"),
        ("DEBUG config refreshed | client-id=<id> | client-secret=§ | expires=3600",
         "DEBUG config refreshed | client-id=<id> | client-secret-ref=vault://apps/<app>/current | expires=3600"),
        ("ERROR login failed for operator with supplied password '§' (account disabled)",
         "ERROR login failed for operator with supplied password (account disabled) event='<id>'"),
        ("INFO connexion au serveur — utilisateur : service ; mot de passe : §",
         "INFO connexion au serveur — utilisateur : service ; mot de passe : [masqué] ; opération : <id>"),
        ('TRACE secrets.load\tpath=signing/<app>\tvalue="§"\tversion=7',
         'TRACE secrets.load\tpath=signing/<app>\tversion_id="<id>"\tversion=7'),
        ("DEBUG received POST /login\nContent-Type: application/x-www-form-urlencoded\n\nusername=reader&password=§&remember=no",
         "DEBUG received POST /login\nContent-Type: application/x-www-form-urlencoded\n\nusername=reader&password=&remember=no"),
        ("WARN nodo secundario sin conexión, contraseña de replicación: «§»",
         "WARN nodo secundario sin conexión, falta contraseña de replicación, referencia «<id>»"),
        ("DEBUG rotate keys old_api_key='§' new_api_key='§' reason=scheduled",
         "DEBUG rotate keys old_key_id='<id>' new_key_id='<other>' reason=scheduled"),
        ("INFO 端末接続設定を読み込みました。接続パスワード=§、再試行=2",
         "INFO 端末接続設定を読み込みました。接続パスワード未設定、端末番号=<id>"),
        ("NOTICE auth backend reply\n  status: ok\n  access_token: §\n  refresh_token: §\n  expires_in: 600",
         "NOTICE auth backend reply\n  status: failed\n  access_token: null\n  refresh_token: null\n  transaction: <id>"),
        ('TRACE [config] <property name="db.password" value="§" />',
         'TRACE [config] <property name="db.password" value="\u0024{DB_PASSWORD}" />'),
        ("DEBUG Proxy-Authorization: Bearer §\nTRACE upstream connect 120ms",
         "DEBUG Proxy-Authorization: <omitted>\nTRACE upstream connect 120ms span=<id>"),
        ("WARNING encrypted volume mount retried with passphrase [§] after 3s",
         "WARNING encrypted volume mount retried without passphrase after 3s volume_uuid=<id>"),
        ("INFO загружена конфигурация: логин=service пароль=§ режим=чтение",
         "INFO загружена конфигурация: логин=service пароль=*** режим=чтение процесс=<id>"),
        ("TRACE worker settings: {'credentials': {'secret': '§'}, 'queue': '<app>'}",
         "TRACE worker settings: {'credentials': {'secret': None}, 'queue': '<app>', 'run': '<id>'}"),
        ("ERROR credential rejected\n  user     : worker\n  password : §\n  cause    : expired",
         "ERROR credential rejected\n  user     : worker\n  password : (not provided)\n  cause    : expired"),
        ("DEBUG request headers {X-Auth-Token=[§], Accept=[application/json]}",
         "DEBUG request headers {X-Request-Id=[<id>], Accept=[application/json]}"),
        ('WARN webhook registration retry endpoint=/hooks/<id> signing_secret="§"',
         "WARN webhook registration retry endpoint=/hooks/<id> signing_secret_set=true"),
        (None, "INFO index write partition_key=<id> payload_sha256=<sum> accepted=true"),
        (None, "TRACE template expansion failed field=password expression={{ credentials.password }} position=14"),
    ),
}


def generate(record):
    rng = random.Random(691827341)
    letters = string.ascii_letters + string.digits

    def literal(style):
        if style == 0:
            return rng.randbytes(rng.choice((8, 12, 16, 20, 32))).hex()
        if style == 1:
            return base64.urlsafe_b64encode(rng.randbytes(24)).decode()
        if style == 2:
            return base64.b32encode(rng.randbytes(15)).decode()
        if style in (3, 4):
            words = rng.sample("frost ferry anvil plume coral cairn delta pearl amber oak dune willow coast elm hill spark".split(), 3)
            return rng.choice(("-", "_", ".", "")).join(words).capitalize() + str(rng.randrange(10, 999))
        if style == 5:
            return "".join(rng.choices(letters, k=5)) + rng.choice("._-") + "".join(rng.choices(letters, k=7))
        return "".join(rng.choices(letters, k=rng.choice((8, 10, 13, 17, 23, 30, 40, 48))))

    for scenario, pairs in _CASES.items():
        for pair in pairs:
            for kind, template in zip(("positive", "control"), pair):
                if template is None:
                    continue
                for style in rng.sample(range(10), 10):
                    app = rng.choice(("relay", "ledger", "dispatch", "console", "bridge", "archive", "catalog"))
                    ref = rng.randrange(100000, 999999)
                    stamp = f"{rng.randrange(24):02}:{rng.randrange(60):02}:{rng.randrange(60):02}"
                    header = {
                        "operations_support": f"[{app} #{ref}]\n",
                        "operations_chat": f"[{stamp}] #{app} · ",
                        "operations_ci": f"[{app} job {ref}] {stamp}\n",
                        "operations_logs": f"2031-04-{rng.randrange(1, 29):02}T{stamp}Z {app}[{ref}] ",
                    }[scenario]
                    body = template.replace("<app>", app).replace("<sum>", rng.randbytes(32).hex())
                    for name in ("<id>", "<other>"):
                        body = body.replace(name, literal(rng.randrange(10)))
                    first, *tails = body.split("§")
                    text = header + first
                    targets = []
                    for i, tail in enumerate(tails):
                        value = literal((style + i * 3) % 10)
                        start = len(text.encode())
                        targets.append((start, start + len(value.encode())))
                        text += value + tail
                    yield record(scenario, kind, text, tuple(targets))
