"""Synthetic development documents. [credential|metadata] selects a field by class.
@v and @w are opaque values. @p may also be a human-chosen password.
"""
import base64
import random
import re
import string


PAIRS = {
    "python": (
        'from workers import Client\n\n@svc = Client(\n    base_url="https://@host",\n    [api_key|tenant_id]="@v",\n    retry=3,\n)\n',
        "def @svc_settings():\n    return {\n        'region': '@region',\n        '[auth_token|deployment_id]':\n            '@v',\n        'api_version': 'v2',\n    }",
        '# @note\n@SVC_[PASSWORD|BUILD_ID]: str = "@p"\n@SVC_USER = "worker_@svc"\n@SVC_PORT = @port\n',
        'class @SvcConfig(BaseSettings):\n    [client_secret|client_id]: str = Field(default="@v")\n    timeout: int = 15\n',
        'options.update(host="@host", user="svc_@svc", [password|instance_id]="@p")\nconnect(**options)',
    ),
    "javascript": (
        'export const @svc = {\n  baseUrl: "https://@host/v1",\n  [accessToken|trackingId]: "@v",\n  keepAlive: true,\n};',
        "const @svc[SigningSecret|ReleaseId]: string =\n    '@v';\nconst @svcRequestId = '@id';",
        "configure('@svc', {\n  [apiKey|appId] : '@v',\n  retryLimit : 4,\n  [webhookSecret|buildRef] : '@w',\n});",
        'const settings = load("@svc");\nsettings["[refresh_token|installation_id]"] = "@v";\nsettings["region"] = "@region";',
        "const @svc = new Map<string, string>([\n  ['endpoint', 'https://@host'],\n  ['[api-token|revision]', '@v'],\n]);\n",
        '// @note\nprocess.env.@SVC_[DB_PASSWORD|DEPLOYMENT_REF] = "@p";\nprocess.env.@SVC_DB_HOST = "@host";',
    ),
    "compiled": (
        'package @svc\n\nvar cfg = Config{\n\tHost: "@host",\n\t[APIKey|AccountID]: "@v",\n\tTimeout: 10,\n}\n',
        'fn @svc_config() -> Options {\n    Options {\n        [access_token|device_id]: "@v".to_string(),\n        host: "@host".into(),\n    }\n}',
        'internal class @SvcSettings {\n    public string [ClientSecret|ClientId] { get; init; } = "@v";\n    public string BaseUrl => "https://@host";\n}\n',
        'class @SvcDefaults {\n  private static final String [PASSWORD|SCHEMA_VERSION_ID] =\n      "@p";\n  static final int PORT = @port;\n}',
        'object @SvcConfig {\n    const val [AUTH_TOKEN|INSTANCE_ID] = "@v"\n    const val TRACE = "@id"\n}',
        'struct @SvcDefaults {\n    static let endpoint = "https://@host"\n    static let [clientSecret|clientID]: String = "@v"\n}',
        '#define @SVC_HOST "@host"\n#define @SVC_[API_KEY|FIRMWARE_ID]   "@v"\n#define @SVC_PORT @port\n',
    ),
    "scripts": (
        "<?php\nreturn [\n    'name' => '@svc',\n    '[password|connection_id]' => '@p',\n    'host' => '@host',\n];\n",
        'Rails.application.config.x.@svc.[secret_key_base|release_id] = "@v"\nRails.application.config.x.@svc.zone = "@region"',
        "local @svc = {\n    host = '@host',\n    [access_token|dataset_id] = '@v',\n    port = @port,\n}\nreturn @svc",
        "$@SvcSettings = @{\r\n    Endpoint = 'https://@host'\r\n    [ApiKey|ProjectId] = '@v'\r\n    Channel = 'stable'\r\n}\r\n",
        "#!/bin/sh\nset -eu\nexport @SVC_[API_TOKEN|APP_ID]='@v'\nexport @SVC_URL=https://@host\nexec ./bin/@svc --region @region\n",
        "# @note\n@svc() {\n  local [db_password|snapshot_id]='@p'\n  local db_host='@host'\n  local db_user='svc_@svc'\n}\n",
    ),
    "environment": (
        '# @note\r\n@SVC_HOST=@host\r\n@SVC_[PASSWORD|INSTANCE_ID]=@p\r\n@SVC_USER=svc_@svc\r\n',
        'APP_ENV=staging\n[OAUTH_CLIENT_SECRET|OAUTH_CLIENT_ID]="@v"\n[SESSION_SECRET|RELEASE_ID]=@w\nSERVICE=@svc\n',
        'FROM scratch\nLABEL app="@svc"\nENV @SVC_URL=https://@host \\\n    @SVC_[ACCESS_TOKEN|TENANT_ID]=@v\nCOPY @svc /app\n',
        '[Unit]\nDescription=@Svc queue\n[Service]\nEnvironment="@SVC_[API_KEY|VERSION_ID]=@v"\nExecStart=/opt/@svc --region @region\n',
        'export @SVC_ENDPOINT := https://@host\nexport @SVC_[DEPLOY_TOKEN|ARTIFACT_ID] := @v\n\nrelease:\n\t./publish @svc\n',
    ),
    "structured": (
        '{"name":"@svc","connection":{"host":"@host","[password|poolId]":"@p","port":@port}}',
        '{\n  "@Svc": {\n    "ClientId": "@id",\n    "[ClientSecret|TenantId]": "@v",\n    "[ApiKey|TraceId]": "@w"\n  }\n}\n',
        '{\n  "service": "@svc",\n  "defaults": [\n    { "name": "[API_TOKEN|PROJECT_ID]", "value": "@v" },\n    { "name": "ENDPOINT", "value": "https://@host" }\n  ]\n}',
        '# @note\n@svc:\n  baseURL: https://@host\n  [authToken|workspaceId]: >-\n    @v\n  port: @port\n',
        "services:\n  @svc:\n    image: registry.example.invalid/@svc@sha256:@digest\n    environment:\n      [DATABASE_PASSWORD|SCHEMA_REVISION]: '@p'\n      DB_USER: svc_@svc\n",
        'steps:\n  - name: Publish @svc\n    env:\n      [PUBLISH_TOKEN|ARTIFACT_ID]: "@v"\n      TARGET: @region\n    run: ./publish\n',
        'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: @svc-defaults\ndata:\n  "@svc.[api-key|client-id]": "@v"\n  "endpoint": "https://@host"\n',
    ),
    "properties": (
        '[@svc.database]\nhost = "@host"\n[password|deployment_id] = "@p"\nport = @port\n',
        "[@svc]\n[api_key|project_id] = '@v'\nendpoint = 'https://@host'\n[signing_secret|bundle_id] = '@w'\n",
        '! @note\n@svc.endpoint=https\\://@host\n@svc.oauth.[clientSecret|clientId]=@v\n@svc.timeout=30\n',
        '[@svc]\nserver = @host\n[access_token|workspace_id] = @v\nretry_count = 2\n',
        'locals {\n  @svc = {\n    [api_token|project_id] = "@v"\n    url = "https://@host"\n  }\n}\n',
        '<configuration>\n  <appSettings>\n    <add key="@Svc[Password|BuildId]" value="@p" />\n    <add key="@SvcHost" value="@host" />\n  </appSettings>\n</configuration>',
        '<server id="@svc">\n    <url>https://@host</url>\n    <[apiKey|tenantId]>@v</[apiKey|tenantId]>\n</server>',
    ),
    "operations": (
        "INSERT INTO @svc_connections (host, [api_token|tenant_id], port)\nVALUES ('@host', '@v', @port);\n",
        "ALTER ROLE svc_@svc SET search_path TO @svc;\n[ALTER ROLE svc_@svc PASSWORD|COMMENT ON ROLE svc_@svc IS] '@p';\n",
        "# @note\n./bin/@svc sync --host @host \\\n  [--access-token|--trace-id] '@v' \\\n  --timeout 10\n",
        "machine @host\n  login [svc_@svc|@v]\n  [password @p|# build @id]\n",
        'location /@svc/ {\n    proxy_set_header [X-Api-Key|X-Request-ID] "@v";\n    proxy_pass http://@host:@port;\n}\n',
    ),
}

CONTROLS = (
    'const @svc = { clientId: "@id", clientSecret: process.env.@SVC_CLIENT_SECRET, buildSha: "@digest" };',
    '[@svc]\npassword_file=/run/secrets/@svc-@id\nhost=@host\npassword_hash_algorithm=argon2id\n',
    'export @SVC_PASSWORD="$DB_PASSWORD"\nexport @SVC_BUILD_ID="@id"\nexport @SVC_SIGNING_KEY_PATH="/etc/keys/@svc.pem"\n',
    '{"token_type":"Bearer","scope":"@svc:read","access_token":"${ACCESS_TOKEN}","request_id":"@id"}',
    "def @svc_client():\n    return Client(api_key=os.environ['@SVC_API_KEY'], project_id='@id')\n",
    'const @svc = { tokenEndpoint: "https://@host/oauth/token", tokenCachePrefix: "@id", tokenExpirySeconds: 3600 };',
    'containers:\n  - name: @svc\n    env:\n      - name: API_KEY\n        valueFrom:\n          secretKeyRef:\n            name: @svc-@id\n            key: api_key\n',
    'security:\n  @svc:\n    apiKeyHeader: X-API-Key\n    publicKeyFingerprint: "@digest"\n    passwordPolicyId: "@id"\n',
    'CREATE TABLE @svc_users (id UUID PRIMARY KEY, password_hash TEXT NOT NULL);\n-- migration checksum: @digest',
    'const fixture = { name: "@svc", password: "<insert-password-here>", clientId: "@id" };',
    '# @note\n@SVC_AUTH_TOKEN=\n@SVC_PASSWORD=\n@SVC_PUBLIC_CLIENT_ID=@id\n@SVC_CHECKSUM=@digest\n',
    'resource "local_file" "@svc" {\n  filename = "/etc/@svc/@id"\n  content = var.@svc_api_token\n}\n',
    'test("@svc login error", () => {\n  expect(response.code).toBe("INVALID_API_KEY");\n  expect(response.requestId).toBe("@id");\n});',
    'package @svc\n\nconst tokenKey = "Authorization"\nconst releaseID = "@id"\nconst schemaChecksum = "@digest"\n',
    '<settings name="@svc"><property name="password" value="${DB_PASSWORD}"/><property name="applicationId" value="@id"/></settings>',
)


def generate(record):
    services = 'ledger inbox jobs billing console events reports search media audit relay catalog'.split()
    notes = ('Vérification locale', 'Queue worker', 'Region override', '同期ジョブ', 'Reindex nightly', 'Réglages du service')
    letters = string.ascii_letters + string.digits
    words = 'parcel lake window pebble spring amber velvet raven hill olive birch kiln ink cobalt'.split()
    templates = [(group, template) for group, items in PAIRS.items() for template in items]
    templates.extend(('references', template) for template in CONTROLS)

    for group, template in templates:
        rng = random.Random('application-v4/' + template)
        order = rng.sample(services, len(services))
        for i, service in enumerate(order):
            region = rng.choice(('west-1', 'eu-2', 'east-2', 'south-3'))
            data = {
                'svc': service, 'Svc': service.title(), 'SVC': service.upper(),
                'region': region, 'host': f'{service}.{region}.example.invalid',
                'port': str(rng.randrange(3000, 9900)), 'note': rng.choice(notes),
                'id': rng.randbytes(12).hex(), 'digest': rng.randbytes(32).hex(),
            }
            for kind in (('control',) if group == 'references' else ('positive', 'control')):
                side = 1 if kind == 'positive' else 2
                selected = re.sub(r'\[([^][]+?)\|([^][]+?)\]', lambda m: m[side], template)
                values = {}
                for token in re.findall(r'@(v|w|p)\b', selected):
                    if token == 'p' and kind == 'positive' and i % 3:
                        left, right = rng.sample(words, 2)
                        value = f'{left.title()}{rng.choice("-!_")}{right}{rng.randrange(10, 10000)}'
                    elif i % 4 == 0:
                        value = rng.randbytes(rng.choice((12, 16, 20, 32))).hex()
                    elif i % 4 == 1:
                        value = base64.urlsafe_b64encode(rng.randbytes(rng.choice((16, 24, 32)))).decode().rstrip('=')
                    elif i % 4 == 2 and kind == 'positive':
                        value = base64.b64encode(rng.randbytes(rng.choice((16, 20, 32)))).decode()
                    else:
                        value = ''.join(rng.choices(letters, k=rng.choice((14, 18, 22, 28, 36))))
                    values[token] = value

                fields = dict(data, **values)
                marker = r'@(svc|Svc|SVC|region|host|port|note|id|digest|v|w|p)'
                text = re.sub(marker, lambda m: fields[m[1]], selected)
                raw = text.encode('utf-8')
                targets = []
                if kind == 'positive':
                    for value in values.values():
                        literal = value.encode('utf-8')
                        assert raw.count(literal) == 1
                        start = raw.index(literal)
                        targets.append((start, start + len(literal)))
                    assert targets
                yield record(group, kind, text, tuple(targets))
