"""Deterministic, invented examples with half-open character spans."""

import random
import string


_FIELDS = (
    ("password passphrase access_token api_key client_secret private_token "
     "login_password auth_token refresh_token shared_secret signing_key "
     "service_password bearer_token auth_key session_token").split(),
    ("username tenant_id build_id release_tag trace_id request_id checksum "
     "public_id key_id token_name password_field secret_alias secret_name "
     "token_id credential_label password_rule_id sample_id key_fingerprint "
     "artifact_hash secret_version_id credential_reference").split(),
)

_FORMS = (
    (
        "The {a} {n} is {v}.",
        "For the {a} {r}, here is the {kind}: {v}.",
        "Our {r} {kind} is {v} (see record {d}).",
        "For {a}, set the {n} to `{v}` and keep the account owner as `{d}`.",
        "Hand-off — {a}\n• {n}: {v}\n• credential name: {d}",
        "{a} notes: the value we use for the {n} is “{v}”.",
        "Re: password change (case {d})\nOur {n} for {a} is now {v}",
        "In the {a} setup dialog, paste {v} into the “{n}” box.",
        "Use '{v}' as the {n} for {a}. The password prompt comes next.",
        "Rotated {a} credentials today. New {n} = {v} (record {d}).",
        "For the {a} team\n\n| environment | {n} |\n|---|---|\n| test | {v} |\n| dev | {w} |",
        "The two {a} instances have different values for {n}: {v} and {w}.",
        "Sample record {d} / {a}\nI copied {v} from the field labelled '{n}'.",
        "{a} → {n}\n    {v}\nLeave the remaining fields empty.",
    ),
    (
        "const {c} = '{v}';",
        "{r} = {{'{kind}': '{v}'}}",
        "configure({r}=Secret.{kind}('{v}'))",
        "opts.{c} = process.env.{F} || \"{v}\";",
        "def open_{a}({f}='{v}'):\n    return connect({f}={f})",
        "settings = dict(user='{d}', {f}='{v}', password_file=path)",
        "let cfg = {{ secretPath: '{d}', {c}: '{v}' }};",
        "var {c} = \"{v}\" // {a} test environment",
        "cfg[\"{f}\"] = os.getenv(\"{F}\", \"{v}\")",
        "server.configure(\n    {f}=\"{v}\",\n    user_id=\"{d}\",\n)",
        "if (useLocal) {{\n  client.{c} = \"{v}\";\n}}",
        "String {c} = isDev ? \"{v}\" : \"{w}\";",
        "${a} = ['{f}' => '{v}', 'token_id_hint' => '{d}'];",
        "config.{c} = '{v}'\nconfig.secretRef = 'env:{R}'",
        "let {f} = \"{v}\";\nlet {a} = Client::new({f});",
        "const {{ {c} = '{v}' }} = options;",
    ),
    (
        "{a} configure --{r}-{kind} '{v}'",
        "{a} configure --{h} '{v}'",
        "$ {a} start --user={d} --{h}={v}",
        "{F}=\"{v}\" {a} run --quiet",
        "export {F}='{v}'\nexport CREDENTIAL_NAME='{d}'",
        "{a} login \\\n    --{h} \"{v}\" \\\n    --quiet",
        "$env:{F} = '{v}'\n& {a} status",
        "set \"{F}={v}\"\r\n{a} sync",
        "{a} config set {a}.{f} '{v}'",
        "env {F}={v} SECRET_REF={d} {a} check",
        "{a} import --config - <<'END'\n{f}: \"{v}\"\nEND",
        "printf '%s\\n' '{v}' | {a} settings put {h} --stdin",
        "{a} set --dev-{h}={v} --test-{h}={w}",
    ),
    (
        "[{a}] credentials: field={r} {kind}={v}",
        "DEBUG [{a}] {f}={v} correlation={d}",
        "auth: {a}: loaded {n} '{v}' from local settings",
        "[{a}] WARN password update failed ({f}: {v})",
        "trace={d} module={a} action=login {c}=\"{v}\"",
        "INFO  {a} | {n} | {v} | loaded",
        '{{"event":"auth","{c}":"{v}","secretRef":"{d}"}}',
        "GET /{a}/settings?{f}={v}&view=summary HTTP/1.1",
        "[debug] {a} parameters:\n  {f}: {v}\n  {r}: <redacted>",
        "[{a}] changed {n} from '{w}' to '{v}'",
        "AUDIT,{a},credential_updated,{f},{v},actor={d}",
        "auth.{a} — found {n}={v}; {r} from environment",
        "DEBUG {a} client config: {{'{f}': '{v}', 'password_path': '/run/secret'}}",
    ),
    (
        "{a}:\n  {r}:\n    {kind}: '{v}'",
        '<secret name="{r}" {kind}="{v}" />',
        "[{a}]\n{f} = \"{v}\"",
        "{a}:\n  {c}: '{v}'\n  {r}_file: /run/secrets/{d}",
        '{{"{a}": {{"{c}": "{v}", "secretRef": "{d}"}}}}',
        "{F}={v}\n{R}_NAME={d}",
        "# example config for {a}\n{R}=@env({R})\n{F}={v}",
        "{a}.{h}={v}",
        "  - name: {F}\n    value: \"{v}\"",
        "<{a} {c}=\"{v}\" user=\"{d}\" />",
        "{a}:\n  {f}: |-\n    {v}",
        "[dev.{a}]\n{f}='{v}'\n[test.{a}]\n{f}='{w}'",
        "# {a} login settings\n{R}=${{VAULT_{R}}}\n{F}=\"{v}\"",
        "{a}_config {{\n  {f} = \"{v}\"\n  secret_id = \"{d}\"\n}}",
        "name,value,section\n{f},{v},{a}\n{r}_ref,{d},{a}",
        "<setting name=\"{f}\"><value>{v}</value></setting>",
    ),
)


def generate():
    rng = random.Random(43171)
    pick = rng.choice
    words = "tide fern lilac gate maple rain brass mint oak wren wheat reed hill stone sky".split()
    services = "hub indexer archive inbox scheduler cache queue ledger worker portal gateway notebook".split()
    alpha = string.ascii_letters + string.digits
    values = []
    for i in range(1600):
        if i % 6 == 0:
            values.append(pick("-_.").join(rng.choices(words, k=3)) + str(rng.randrange(100, 9999)))
        else:
            chars = pick((alpha, alpha + "_-", alpha + "._~-", "0123456789abcdef", string.digits))
            values.append("".join(rng.choices(chars, k=pick((8, 10, 12, 16, 20, 24, 32, 40, 48)))))

    for i, value in enumerate(values):
        for forms in _FORMS:
            form = pick(forms)
            app, other, decoy = pick(services), values[i - 1], values[i - 2]
            auth, metadata = map(pick, _FIELDS)
            if rng.random() < 0.5:
                suffix = pick(("id", "name", "hint", "ref", "path", "hash", "version", "checksum",
                               "alias", "format", "digest", "length", "label", "type", "fingerprint"))
                metadata = auth + "_" + suffix
            ref = pick([key for key in _FIELDS[0] if key != auth and key + "_name" != metadata])
            for field in (auth, metadata):
                first, *rest = field.split("_")
                mark = "\x1f" if field == auth else ""
                rendered = form.format(
                    kind="value" if field == auth else "reference",
                    a=app, n=field.replace("_", " "), f=field, F=field.upper(),
                    h=field.replace("_", "-"), c=first + "".join(x.title() for x in rest),
                    r=ref, R=ref.upper(), d=decoy, v=mark + value + mark, w=mark + other + mark,
                )
                parts = rendered.split("\x1f")
                spans, offset = [], 0
                for j, part in enumerate(parts):
                    if j % 2:
                        spans.append((offset, offset + len(part)))
                    offset += len(part)
                yield "".join(parts), spans
        # Environment names and file paths can be bound to the same fields.
        field = pick(_FIELDS[0])
        source = pick((
            'os.getenv("{key}")', 'ENV["{key}"]', 'process.env.{key}', '"/run/keys/{ref}"',
            '"vault://shared/{ref}"', '"${{{key}}}"', "'<replace-{ref}>'", 'read_secret("{ref}")',
        ))
        yield field + " = " + source.format(key=app.upper() + "_" + field.upper(), ref=app + "-" + field), []
        yield pick((
            "request {v}: could not retrieve {field}", "changed {field} on account {v}",
            "user {v} has no {field}", "example {field} = {v}", "demo {field}: {v}",
            "failed to refresh {field}; correlation={v}", "Build {v} depends on {field} configuration",
            "GET /settings/{field}/{v}/edit", "mock {field} field for unit tests: {v}",
        )).format(field=field, v=value), []
        # Preserve a credential cue while changing which field owns the literal.
        term = field.replace("_", " ")
        noun = pick(("reference", "identifier", "timestamp", "hash", "path", "name",
                     "digest", "fingerprint", "checksum", "alias", "length", "status"))
        for label in (term + " " + noun, noun + " of the " + term):
            yield pick((
                "{label}={v}", "get the {label} from {v}", "The {label} is {v}.",
                "Use {v} as the {label}", "{label}: '{v}'", "Here is the {label} for you: {v}",
            )).format(label=label, v=value), []
        yield pick((
            '{{"attribute":"{f}","state":"missing","id":"{v}"}}',
            'Unable to read {f} from {v}', 'Can we reset {f}? Refer to issue {v}.',
            'logger.error("Invalid {f} at %s", "{v}")', 'Audit {v}: credentials updated',
            '--{f}-from-file /run/secrets/{v}', '<input type="password" name="{v}" />',
        )).format(f=field, v=value), []
