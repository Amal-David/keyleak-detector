"""Deterministic, inert project excerpts. Each @@ denotes a complete secret literal."""

from base64 import b64encode, urlsafe_b64encode
from hashlib import shake_256
from string import ascii_letters, digits


_POSITIVE = (
    ("worker_env", 'SERVICE_NAME=@app\nSERVICE_CLIENT_ID=@id\nSERVICE_CLIENT_SECRET=@@\nLOG_LEVEL=info\n'),
    ("python_job", '# Reprise après échec\njob = Job(name="@app", password="@@", run_id="@uuid")\njob.resume()'),
    ("go_options", 'cfg := Options{\n    ClientID: "@id",\n    ClientSecret: "@@",\n    Retry: 3,\n}'),
    ("web_client", 'const client = new Client({ projectId: "@uuid", apiKey: "@@", version: "@rev" });'),
    ("java_builder", 'return connection.builder()\n    .username("@app")\n    .password("@@")\n    .build();'),
    ("rust_agent", 'let agent = Agent { label: "@app", access_token: "@@", region: "west" };'),
    ("ruby_runner", 'runner = Runner.new("@app", auth_token: "@@", request_id: "@id")'),
    ("php_plugin", "return ['project' => '@app', 'api_key' => '@@', 'enabled' => true];"),
    ("json_pair", '{"id":"@uuid","credentials":{"client_secret":"@@","refresh_token":"@@"},"retries":2}'),
    ("toml_publish", '[publish.@app]\nchannel = "canary"\napi_token = "@@"\nartifact_sha256 = "@hash"\n'),
    ("yaml_callback", 'callbacks:\n  # 接続先\n  - name: @app\n    signing_secret: "@@"\n    event_id: @uuid\n'),
    ("properties", 'app.build=@rev\r\ndatasource.username=@app\r\ndatasource.password=@@\r\n'),
    ("deploy_shell", 'export DEPLOY_PASSWORD="@@"\n./deploy --service @app --revision @rev'),
    ("compose", 'services:\n  @app:\n    image: local/@app:@rev\n    environment:\n      DB_PASSWORD: "@@"\n      DB_USER: worker\n'),
    ("dotnet", 'var settings = new Settings { TenantId = "@uuid", ApiKey = "@@", SecretKey = "@@" };'),
    ("xml_options", '<settings name="@app">\n  <add key="ApiKey" value="@@" />\n  <add key="BuildId" value="@id" />\n</settings>'),
    ("ini_relay", '[relay]\nname = @app\nuser = bot\npassword = @@\njob_id = @uuid\n'),
    ("typescript", 'const webhookSecret: string = "@@";\nexport const verifier = makeVerifier("@app", webhookSecret);'),
    ("http_request", 'GET /v2/jobs/@app HTTP/1.1\r\nHost: worker.invalid\r\nX-Request-Id: @uuid\r\nX-API-Key: @@\r\n\r\n'),
    ("bootstrap", 'credentials["@app"] = {\n    "username": "build",\n    "password": "@@",\n    "api_token": "@@",\n}'),
)

_CONTROL = (
    ("worker_env", 'SERVICE_NAME=@app\nSERVICE_CLIENT_ID=@id\nSERVICE_CLIENT_SECRET=${CLIENT_SECRET}\nLOG_LEVEL=info\n'),
    ("python_job", 'job = Job(name="@app", password=os.environ["JOB_PASSWORD"], run_id="@uuid")\njob.resume()'),
    ("go_options", 'cfg := Options{ClientID: "@id", ClientSecret: readSecret("@app/client"), Retry: 3}'),
    ("web_client", 'const client = new Client({ projectId: "@uuid", apiKey: process.env.API_KEY, version: "@rev" });'),
    ("java_builder", 'return connection.builder().username("@app").password(keyring.get("@uuid")).build();'),
    ("rust_agent", 'let agent = Agent { label: "@app", access_token: env::var("ACCESS_TOKEN")?, trace_id: "@id" };'),
    ("ruby_runner", 'runner = Runner.new("@app", auth_token: ENV.fetch("AUTH_TOKEN"), request_id: "@id")'),
    ("php_plugin", "return ['project' => '@app', 'api_key' => getenv('API_KEY'), 'plugin_id' => '@uuid'];"),
    ("json_pair", '{"id":"@uuid","credentials":{"client_secret":null,"refresh_token":null},"content_hash":"@hash"}'),
    ("toml_publish", '[publish.@app]\napi_token_file = "/run/secrets/publish"\nartifact_sha256 = "@hash"\n'),
    ("yaml_callback", 'callbacks:\n  # 接続先\n  - name: @app\n    signing_secret_ref: vault/@app\n    event_id: @uuid\n'),
    ("properties", 'app.build=@rev\r\ndatasource.username=@app\r\ndatasource.password=${DB_PASSWORD}\r\n'),
    ("deploy_shell", 'export DEPLOY_PASSWORD="$(cat /run/secrets/deploy)"\n./deploy --service @app --revision @rev'),
    ("compose", 'services:\n  @app:\n    image: local/@app:@rev\n    environment:\n      DB_PASSWORD_FILE: /run/secrets/db\n'),
    ("dotnet", 'var settings = new Settings { TenantId = "@uuid", ApiKey = config["ApiKey"], BuildId = "@id" };'),
    ("xml_options", '<settings name="@app">\n  <add key="ApiKey" value="" />\n  <add key="BuildId" value="@id" />\n</settings>'),
    ("ini_relay", '[relay]\nname = @app\npassword_command = read-password\njob_id = @uuid\n'),
    ("typescript", 'const webhookSecret = await keyring.resolve("@app");\nconst schemaHash = "@hash";'),
    ("http_request", 'GET /v2/jobs/@app HTTP/1.1\r\nHost: worker.invalid\r\nX-Request-Id: @uuid\r\nIf-None-Match: "@id"\r\n\r\n'),
    ("bootstrap", 'credentials["@app"] = {"password": None, "api_token": None}\nmanifest_sha256 = "@hash"'),
    ("lockfile", '{"name":"@app","version":"1.0.1","integrity":"sha512-@sri"}'),
    ("schema", '{"properties":{"password":{"type":"string","writeOnly":true}},"$id":"urn:uuid:@uuid"}'),
    ("rotation_log", 'INFO rotation complete service=@app secret_id=@uuid key_fingerprint=@hash'),
    ("fixtures", 'def test_password_reset():\n    user_id = "@uuid"\n    assert reset_password(user_id).trace_id == "@id"'),
)


def _literal(seed, index):
    data = shake_256(seed).digest(64)
    size = (12, 17, 24, 32, 46)[index // 6]
    variant = index % 6
    if variant == 0:
        return data[:size].hex()
    if variant == 1:
        return b64encode(data[:size]).decode()
    if variant == 2:
        return urlsafe_b64encode(data[:size]).decode().rstrip("=")
    alphabet = ascii_letters + digits
    if variant == 3:
        alphabet += "-_.+"
    value = "".join(alphabet[n % len(alphabet)] for n in data[:size])
    if variant == 4:
        return "-".join(value[i:i+5] for i in range(0, size, 5))
    return value


def generate(record):
    for kind, cases in (("positive", _POSITIVE), ("control", _CONTROL)):
        for case, (scenario, template) in enumerate(cases):
            for index in range(30):
                seed = f"projects/{scenario}/{index}".encode()
                raw = shake_256(seed).digest(116)
                uid = raw[:16].hex()
                text = (template.replace("@app", ("mail", "sync", "audit")[index % 3] + str(index))
                        .replace("@id", urlsafe_b64encode(raw[16:40]).decode())
                        .replace("@uuid", f"{uid[:8]}-{uid[8:12]}-4{uid[13:16]}-a{uid[17:20]}-{uid[20:]}")
                        .replace("@rev", raw[40:60].hex())
                        .replace("@hash", raw[60:92].hex())
                        .replace("@sri", b64encode(raw[52:]).decode()))
                head, *parts = text.encode().split(b"@@")
                spans = []
                for slot, tail in enumerate(parts):
                    literal = _literal(seed + bytes([slot]), (index + case + slot * 11) % 30).encode()
                    spans.append((len(head), len(head) + len(literal)))
                    head += literal + tail
                yield record(scenario, kind, head.decode(), tuple(spans))
