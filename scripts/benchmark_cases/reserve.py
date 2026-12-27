"""Synthetic development artifacts. No external inputs or service fixtures."""
import base64
from random import Random
from string import ascii_letters, digits

_APPS = "bridge atlas kiln parcel sail tide splice cobalt wicket flint paper spindle willow hearth forge reed orbit depot fable drift".split()
_LANES = "nightly démo preview QA canary β staging café local prerelease CI sandbox".split()
_FIELDS = (
    "api_key", "password", "access_token", "client_secret", "auth_token",
    "api_secret", "refresh_token", "service_password", "bearer_token",
    "database_password", "webhook_secret", "session_token", "signing_secret",
    "admin_password", "deploy_token", "private_token", "encryption_key",
    "registry_password", "app_secret", "integration_token",
)
_WORDS = "Basin Sparrow Flint Dusk Hearth Quilt Rain Tide Shale Grain Cobalt Shade Comet Arch Juniper Creek Fennel Loop Poppy Elm Dune Marble Kite Wind Bud Bell Moss Larch Hazel Cabin Brisk Fox Tram Otter Mint".split()


def _literal(rng, style):
    def chars(n, alphabet=ascii_letters + digits):
        return "".join(rng.choices(alphabet, k=n))
    if style == 0:
        return chars(rng.choice((18, 23, 29, 36)))
    if style == 1:
        return chars(rng.choice((32, 40, 48)), "0123456789abcdef")
    if style == 2:
        a, b, c = rng.sample(_WORDS, 3)
        return a + "." + b.lower() + chars(3, digits) + "_" + c
    if style == 3:
        return chars(9) + "_" + chars(8) + "-" + chars(12)
    if style == 4:
        return base64.urlsafe_b64encode(rng.randbytes(24)).decode()
    if style == 5:
        return base64.b64encode(rng.randbytes(20)).decode()
    if style == 6:
        return "-".join(rng.sample(_WORDS, 2)) + "-" + chars(9)
    return chars(rng.choice((46, 52, 64)))


# These values are public descriptions of fields, separate from the field contents.
_METADATA = (
    ("rotation_job_id", "%(job_id)s"),
    ("env_var", "%(env)s"),
    ("file_path", "/run/inputs/%(app)s/%(dash)s"),
    ("field_label", "%(title)sFor%(project)s"),
    ("last_changed_at", "2026-07-%(day)sT08:35:21Z"),
    ("sha256", "%(digest)s"),
    ("docs_url", "https://docs.invalid/%(app)s/settings/%(dash)s"),
    ("input_id", "%(app)s-settings-%(dash)s-input"),
    ("validation_message", "%(app)s.forms.%(key)s.missing"),
    ("audit_event_id", "%(event)s"),
    ("config_path", "services.%(app)s.credentials.%(camel)s"),
    ("help_text_key", "settings.%(camel)s.helpText"),
)

_LABELS = (
    ("dotenv", '# %(app)s %(lane)s\n%(upper)s="%(v)s"\nTRACE=off\n'),
    ("settings_json", '{"component":"%(app)s","%(camel)s":"%(v)s","debug":false}'),
    ("python_options", "options['%(app)s'] = {\n    '%(key)s': '%(v)s',\n    'retries': 2,\n}"),
    ("yaml_config", '%(app)s:\n  enabled: true\n  %(dash)s: "%(v)s"\n'),
    ("typescript", "const %(app)sDefaults = { %(camel)s: '%(v)s', timeoutMs: 8000 } as const;"),
    ("toml_profile", '[profiles.%(app)s]\n%(key)s = "%(v)s"\ncompress = true'),
    ("config_xml", '<section name="%(app)s">\n  <add key="%(title)s" value="%(v)s" />\n</section>'),
    ("properties", '! %(lane)s\n%(app)s.auth.%(dot)s=%(v)s\n%(app)s.lazy=true\n'),
    ("java_map", 'Map<String, String> %(app)s = Map.of(\n    "%(camel)s", "%(v)s",\n    "region", "west");'),
    ("ini_section", '[%(app)s]\r\nmode = quiet\r\n%(key)s = %(v)s\r\n'),
    ("php_array", "$%(app)s = [\n  '%(key)s' => '%(v)s',\n  'retries' => 3,\n];"),
    ("ruby_hash", "config[:%(app)s] = { %(key)s: '%(v)s', delay: 3 }"),
    ("dotnet", 'var %(app)sOptions = new Settings { %(title)s = "%(v)s", Audit = true };'),
    ("config_patch", "diff --git a/%(app)s.env b/%(app)s.env\n@@ -1 +1,2 @@\n MODE=diag\n+%(upper)s='%(v)s'\n"),
    ("run_summary", '[%(lane)s] build #%(job)s %(app)s | %(camel)s="%(v)s" | status=ready'),
    ("form_data", '<input type="text" name="%(key)s" value="%(v)s" form="%(app)s"/>'),
    ("scala_settings", 'val %(app)s = Settings(\n  %(camel)s = "%(v)s",\n  retries = 5\n)'),
    ("hcl", 'service "%(app)s" {\n  %(key)s = "%(v)s"\n  enabled = true\n}'),
    ("property_list", '<dict><key>%(title)s</key><string>%(v)s</string><key>Name</key><string>%(app)s</string></dict>'),
    ("config_note", 'For %(app)s (%(lane)s), I have `%(dash)s = "%(v)s"` in the local config.'),
)

# Each slot accepts either a string literal or an expression in its host language.
_INPUTS = (
    ("py_environ", '# %(app)s / %(lane)s\n%(upper)s = %(expr)s\n',
     '"%(v)s"', ('os.getenv("%(env)s")', 'os.environ["%(env)s"]', 'Path("/run/secrets/%(app)s/%(key)s").read_text().strip()')),
    ("node_config", 'export const %(app)s = {\n  %(camel)s: %(expr)s,\n  trace: false\n};',
     "'%(v)s'", ('process.env.%(env)s', "process.env['%(env)s']", "readFileSync('/run/secrets/%(app)s/%(dash)s', 'utf8').trim()")),
    ("ruby_boot", 'settings.%(app)s.%(key)s = %(expr)s\n',
     '"%(v)s"', ('ENV.fetch("%(env)s")', 'ENV["%(env)s"]', 'File.read("/etc/%(app)s/%(dash)s").strip')),
    ("java_config", 'String %(camel)s = %(expr)s; // %(app)s %(lane)s',
     '"%(v)s"', ('System.getenv("%(env)s")', 'Files.readString(Path.of("/var/run/%(app)s/%(key)s")).trim()', 'System.getProperty("%(app)s.%(dot)s")')),
    ("go_service", '%(app)s := Config{\n\t%(title)s: %(expr)s,\n\tDebug: false,\n}',
     '"%(v)s"', ('os.Getenv("%(env)s")', 'cfg.%(project)s.%(title)s', 'loadFile("/run/secrets/%(app)s/%(dash)s")')),
    ("rust_env", 'let %(key)s = %(expr)s; // %(app)s, %(lane)s\n',
     '"%(v)s".to_owned()', ('std::env::var("%(env)s").unwrap()', 'std::fs::read_to_string("/run/%(app)s/%(key)s").unwrap()')),
    ("shell_export", '# launch %(app)s\nexport %(upper)s=%(expr)s\nexec ./worker --quiet',
     "'%(v)s'", ('"${%(env)s}"', '"$%(env)s"', '"$(cat /run/secrets/%(app)s/%(dash)s)"', '"${%(env)s:?required}"')),
    ("powershell", '# %(app)s %(lane)s\r\n$%(title)s = %(expr)s\r\n',
     "'%(v)s'", ('$env:%(env)s', '(Get-Content -Raw "/run/%(app)s/%(dash)s").Trim()', '[Environment]::GetEnvironmentVariable("%(env)s")')),
    ("compose", 'services:\n  %(app)s:\n    environment:\n      %(upper)s: "%(expr)s"\n',
     '%(v)s', ('${%(env)s}', '${%(env)s:?set in runner}', '$%(env)s')),
    ("pipeline", 'step: build-%(app)s\nenv:\n  %(upper)s: %(expr)s\n',
     '"%(v)s"', ('${{ secrets.%(env)s }}', '${{ env.%(env)s }}', '${{ inputs.%(camel)s }}')),
    ("template_values", 'name: %(app)s\nconfig:\n  %(key)s: %(expr)s\n',
     '"%(v)s"', ('{{ .Values.%(app)s.%(camel)s | quote }}', '{{ .Values.secrets.%(camel)s | quote }}', '{{ .Files.Get "secrets/%(app)s/%(dash)s" | quote }}')),
    ("terraform", 'module "%(app)s" {\n  source = "./app"\n  %(key)s = %(expr)s\n}',
     '"%(v)s"', ('var.%(app)s_%(key)s', 'file("/etc/%(app)s/%(dash)s")', 'local.%(app)s.%(key)s')),
    ("gradle", 'val %(camel)s = %(expr)s // %(app)s build %(job)s',
     '"%(v)s"', ('providers.environmentVariable("%(env)s").get()', 'file("inputs/%(app)s/%(dash)s").readText().trim()', 'project.findProperty("%(app)s.%(camel)s") as String')),
    ("make", '# %(app)s release %(job)s\n%(upper)s := %(expr)s\n',
     '%(v)s', ('$(%(env)s)', '$(shell cat /etc/%(app)s/%(dash)s)', '${%(env)s}')),
    ("dotnet_input", '%(app)s.%(title)s = %(expr)s;\n',
     '"%(v)s"', ('Environment.GetEnvironmentVariable("%(env)s")', 'File.ReadAllText("/etc/%(app)s/%(dash)s").Trim()', 'configuration["%(project)s:%(title)s"]')),
    ("php_input", "$%(app)s['%(key)s'] = %(expr)s;\n",
     "'%(v)s'", ("getenv('%(env)s')", "$_ENV['%(env)s']", "trim(file_get_contents('/run/%(app)s/%(dash)s'))")),
    ("properties_input", '# %(app)s - %(lane)s\nservice.%(dash)s=%(expr)s\n',
     '%(v)s', ('${%(env)s}', '${%(app)s.credentials.%(dash)s}', '${%(env)s:}')),
    ("ansible", '- name: configure %(app)s\n  vars:\n    %(key)s: "%(expr)s"\n',
     '%(v)s', ("{{ lookup('env', '%(env)s') }}", "{{ lookup('file', '/etc/%(app)s/%(key)s') }}", '{{ %(app)s.credentials.%(key)s }}')),
    ("container", 'WORKDIR /srv/%(app)s\nENV %(upper)s=%(expr)s\nUSER worker',
     '"%(v)s"', ('"${%(env)s}"', '"$%(env)s"')),
    ("dotenv_expand", '# %(lane)s worker %(job)s\n%(upper)s=%(expr)s\n',
     '%(v)s', ('${%(env)s}', '${%(env)s:-}', '"${%(env)s}"')),
)

# Only add punctuation inside the literal where its enclosing syntax permits it.
_EDGES = (
    ("inline_env", '# %(lane)s / %(app)s\n%(upper)s="%(v)s"  # set by build\n', '#!:,='),
    ("flow_yaml", 'client: {name: %(app)s, %(dash)s: "%(v)s", timeout: 3}\n', ':,#='),
    ("dsn", 'datasource=postgresql:' + '//worker:%(v)s@%(app)s.invalid:5432/ci?sslmode=require\n', ''),
    ("http_header", 'GET /%(app)s/status HTTP/1.1\r\nHost: api.invalid\r\nAuthorization: Bearer %(v)s\r\nAccept: */*\r\n', ''),
    ("compact_json", '{"tag":"%(app)s/%(lane)s","args":[{"%(key)s":"%(v)s","keep":true}]}\n', ',:;='),
    ("command", '+ ./bin/%(app)s --%(dash)s="%(v)s" --jobs=4 2>&1\n', ':,#='),
    ("jvm_flag", '[run %(job)s] java -D%(app)s.%(dot)s=%(v)s -jar worker.jar', ''),
    ("logfmt", 'level=warn build=%(job)s stage=%(lane)s %(key)s=%(v)s retry=1 component=%(app)s\n', ''),
    ("header_trace", '[%(job)s] > X-API-Key: %(v)s\r\n[%(job)s] > X-Client: %(app)s\r\n', ''),
    ("serialized_line", r'{"source":"%(app)s","message":"{\"%(camel)s\":\"%(v)s\",\"ok\":true}"}', '=:,'),
    ("ci_annotation", '::warning title=%(app)s runner::%(upper)s=%(v)s; exit=2\n', ''),
    ("markdown_table", '| service | setup |\n| --- | --- |\n| %(app)s | `%(key)s=%(v)s` |\n', ''),
    ("handoff", '%(project)s (%(lane)s) — the %(words)s is `%(v)s`. Restart after changing it.', '!#:,='),
    ("issue_reply", 'Re: %(project)s #%(job)s\n> My local %(words)s: %(v)s.\n> Is that still current?', ''),
    ("chat", 'For %(app)s, use **%(words)s** = **%(v)s** (until the %(lane)s cutover).', ''),
    ("review_snippet", 'On %(app)s, I see `%(camel)s: "%(v)s",` just before the retry block.', '!#:,='),
    ("shell_transcript", '[%(lane)s] $ %(app)s login --%(dash)s %(v)s && echo ready\n', ''),
    ("call_site", 'build/%(app)s.py:%(line)s: client.connect(%(key)s="%(v)s", timeout=10)\n', '!#:,='),
    ("email_note", 'Subject: %(project)s setup\n\nHere’s what worked for %(lane)s (password: %(v)s).\n', ''),
    ("release_chat", '✅ %(project)s passed. I used `%(upper)s=\'%(v)s\'` for step %(line)s.', '#:,='),
)
_MASKS = (
    '[REDACTED]', '********', '${%(env)s}', '{{%(key)s}}', '[MASKED]',
    '${%(app)s.%(camel)s}', '***', '${%(env)s}', '{{%(app)s.%(key)s}}',
    '[removed]', '${%(env)s}', '••••••••',
)


def _names(key):
    title = key.title().replace("_", "")
    return dict(key=key, upper=key.upper(), title=title,
                camel=title[0].lower() + title[1:], dot=key.replace("_", "."),
                dash=key.replace("_", "-"), words=key.replace("_", " "))


def generate(record):
    rng = Random(69018463)
    for group, layouts in (("label", _LABELS), ("source", _INPUTS), ("edge", _EDGES)):
        for index, (name, layout, *spec) in enumerate(layouts):
            fields = rng.sample(_FIELDS, 12)
            apps = rng.sample(_APPS, 12)
            for i, (field, app) in enumerate(zip(fields, apps)):
                context = dict(_names(field), app=app, project=app.title(),
                               lane=rng.choice(_LANES), job=rng.randrange(1000, 9999),
                               env=(app + "_" + field).upper(), line=rng.randrange(2, 98))
                scenario = group + "_" + name
                if i < 8:
                    style = (i + index) % 8
                    if name == "dsn" and style == 5:
                        style = 4
                    raw = _literal(rng, style)
                    if group == "edge" and spec[0] and i in (1, 3, 7):
                        raw = raw[:7] + rng.choice(spec[0]) + raw[7:]
                    positive = dict(context, v=raw)
                    if group == "source":
                        positive["expr"] = spec[0] % positive
                    text = layout % positive
                    before, match, after = text.encode().partition(raw.encode())
                    assert match and match not in after
                    yield record(scenario, "positive", text, ((len(before), len(before) + len(match)),))
                if group == "label":
                    suffix, fmt = _METADATA[(index + i) % len(_METADATA)]
                    value = fmt % dict(context, job_id=rng.randbytes(12).hex(),
                                       day="%02d" % rng.randrange(1, 29),
                                       digest=rng.randbytes(32).hex(),
                                       event=base64.urlsafe_b64encode(rng.randbytes(18)).decode())
                    context.update(_names(field + "_" + suffix), v=value)
                elif group == "source":
                    refs = spec[1]
                    context["expr"] = refs[(index + i) % len(refs)] % context
                else:
                    context["v"] = _MASKS[(index + i) % len(_MASKS)] % context
                yield record(scenario, "control", layout % context, ())
