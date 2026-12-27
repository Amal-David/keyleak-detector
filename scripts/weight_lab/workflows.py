"""Synthetic operational documents. No filesystem, process or network inputs."""

from random import Random
from string import ascii_letters, digits

# The third and fourth columns replace one fragment of an otherwise shared document.
_CASES = (
    ("cli", "↳ rerun @svc sync --batch @id % --expected-etag '@tag'\n",
     "--password '@a'", "--object-key '@a'"),
    ("incident", "INC-@n • @svc: canary still red\nrequest=@tag\n%\ncheck again at 17:30 UTC",
     "Basic auth for the job is runner:@a", "The last successful job carried build label @a"),
    ("trace", "2026-04-11T08:05:00Z [@svc] trace=@tag\n> POST /refresh/@n HTTP/1.1\n> %\n> X-Request-Id: @id\n< HTTP/1.1 204",
     "Authorization: Bearer @a", "If-None-Match: \"@a\""),
    ("db", "ops/run-@n.log\nRestoring archive @tag\nsource=postgresql://%db-@svc.invalid:5432/events?sslmode=require&application_name=@id\n",
     "repair:@a@", ""),
    ("script", "#!/bin/sh\n# staging @svc / ref @tag\n%\nexec ./report --run @n --region local\n",
     "export REPORT_AUTH_TOKEN='@a'", "export REPORT_TEMPLATE_ID='@a'"),
    ("http", "▶ @svc status check / probe @n\nGET /health?nonce=@id HTTP/1.1\nHost: @svc.invalid\nCookie: theme=dark; %; experiment=@tag\n",
     "sessionid=@a", "last_search_id=@a"),
    ("chat", "[09:@m] oncall: I can reproduce with task @id\n[09:@m] dev: for @svc %\n[09:@m] oncall: thanks!",
     "use this password → @a", "try looking up this task instead → @a"),
    ("handoff", "### @svc — Friday handoff\n* last commit: `@tag`\n* %\n* queue length: @n\n",
     "Temporary login password: `@a`", "Upstream queue identifier: `@a`"),
    ("email", "Subject: Re: @svc cutover (@n)\n\n> Which deployment?\nIt's @id.\n\n%\n\nPlease confirm by lunch.",
     "I've set the service account passphrase to @a for the move.",
     "I've set the service account display label to @a for the move."),
    ("ticket", "| @svc field | current value |\n| --- | --- |\n| release | @tag |\n| % |\n| build | @n |",
     "OAuth client secret | @a", "OAuth client ID | @a"),
    ("review", "review @svc#@n (@tag)\n> Is this the right value?\n\n%\n\nI'll update the rollout notes.",
     "Yes, the webhook signing secret is `@a`.", "Yes, the webhook delivery ID is `@a`."),
    ("runbook", "🔧 @svc recovery / @id\n1. Open the admin page.\n2. %\n3. Confirm the job ID is @n.\n",
     "Sign in as operator with password `@a`.", "Pick the workspace with slug `@a`."),
    ("diff", "diff --git a/@svc.env b/@svc.env\n@@ -8,2 +8,2 @@\n%\n BUILD=@tag\n",
     "-SYNC_PASSWORD='@a'\n+SYNC_PASSWORD='@b'",
     "-SYNC_BUILD_ID='@a'\n+SYNC_BUILD_ID='@b'"),
    ("yaml", "jobs:\n  @svc:\n    release: '@tag'\n    connection:\n      endpoint: https://job.invalid/v1/@n\n      %\n",
     "api_key: '@a'", "resource_id: '@a'"),
    ("toml", "[profiles.@svc]\n# déploiement @n\nclient_id = \"@id\"\n%\ntimeout_ms = 9000\n",
     "client_secret = \"@a\"", "release_channel = \"@a\""),
    ("jsonpatch", "[{\"op\":\"test\",\"path\":\"/revision\",\"value\":\"@tag\"},\n {\"op\":\"replace\",\"path\":\"/@svc/%\",\"value\":\"@a\"}]",
     "connection/password", "connection/displayName"),
    ("ini", "; @svc stage @n\r\n[agent]\r\nfingerprint=@tag\r\n%\r\nretry=3\r\n",
     "access_token=@a", "last_checkpoint=@a"),
    ("xml", "<integration name=\"@svc\" build=\"@n\">\n  <clientId>@id</clientId>\n  %\n</integration>",
     "<clientSecret>@a</clientSecret>", "<projectId>@a</projectId>"),
    ("py", "def connect_@svc():\n    # build @tag\n    return Transport(\n        host='@svc.invalid',\n        %,\n        request_id='@id',\n    )",
     "password='@a'", "client_name='@a'"),
    ("ts", "// @svc @n\nconst headers = new Headers();\nheaders.set('X-Trace', '@id');\nheaders.set(%);\n",
     "'X-API-Key', '@a'", "'X-Deployment-Id', '@a'"),
    ("go", "func configure(c *Client) {\n\tc.Region = \"@svc\"\n\tc.Build = \"@tag\"\n\tc.% = \"@a\"\n}\n",
     "AuthToken", "ProjectID"),
    ("java", "// integration @n\nreturn new Config.Builder(\"@svc\")\n    .clientId(\"@id\")\n    .%(\"@a\")\n    .build();",
     "clientSecret", "displayName"),
    ("ruby", "# エクスポート @n\n@svc = Exporter.new(\n  trace: '@tag',\n  %,\n  retries: 1\n)\n",
     "access_token: '@a', refresh_token: '@b'", "batch_id: '@a', template_id: '@b'"),
    ("sql", "-- @svc import @tag\nUPDATE integrations\nSET % = '@a', updated_at = CURRENT_TIMESTAMP\nWHERE id = '@n';",
     "api_secret", "external_ref"),
)

_WORDS = "sable orchid switch pebble sunset gravel comet kestrel mulberry attic drum violet leaf fox maple beacon".split()
_SERVICES = "renderer digest mirror ingest thumbprint inbox scheduler calendar archive ledger".split()


def _value(rng, style):
    if style == 0:
        return "-".join(rng.sample(_WORDS, 3)) + str(rng.randrange(10, 100))
    alphabet, sizes = (
        ("0123456789abcdef", (24, 32, 48, 64)),
        (ascii_letters + digits, (12, 16, 21, 28)),
        (ascii_letters + digits + "_-", (18, 26, 32, 43)),
        (ascii_letters + digits + ".-_~", (10, 14, 19, 25)),
    )[style - 1]
    return rng.choice(alphabet[:16]) + "".join(rng.choices(alphabet, k=rng.choice(sizes) - 1))


def generate(record):
    rng = Random(86462743)
    seen = set()
    for scenario, frame, live, inert in _CASES:
        for row in range(25):
            for kind, fragment in (("positive", live), ("control", inert)):
                template = frame.replace("%", fragment)
                for name, value in (
                    ("@svc", rng.choice(_SERVICES)),
                    ("@n", str(rng.randrange(10000, 999999))),
                    ("@m", str(rng.randrange(10, 60))),
                    ("@id", _value(rng, 3)),
                    ("@tag", _value(rng, 1)),
                ):
                    template = template.replace(name, value)
                targets = []
                for idx, marker in enumerate(("@a", "@b")):
                    if marker not in template:
                        continue
                    value = _value(rng, (row + 2 * idx) % 5)
                    assert template.count(marker) == 1 and value not in template
                    start = len(template.partition(marker)[0].encode())
                    template = template.replace(marker, value)
                    if kind == "positive":
                        end = start + len(value.encode())
                        assert template.encode()[start:end] == value.encode()
                        targets.append((start, end))
                assert "@" not in template.replace("@db-", "").replace("@@", "")
                assert bool(targets) == (kind == "positive")
                assert template not in seen
                seen.add(template)
                yield record(scenario, kind, template, tuple(targets))
