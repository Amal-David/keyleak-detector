"""Synthetic development data. All opaque literals derive from local row IDs."""

from base64 import b32encode, b64encode, urlsafe_b64encode
from hashlib import shake_256


_LABELS = (
    ("password", "password hash"),
    ("access token", "access token fingerprint"),
    ("api key", "api key id"),
    ("refresh token", "refresh token digest"),
    ("client secret", "client request id"),
    ("signing secret", "signing certificate fingerprint"),
    ("db password", "db migration checksum"),
    ("auth token", "auth trace id"),
    ("service credential", "service build revision"),
    ("webhook secret", "webhook event id"),
    ("session token", "session token hash"),
    ("private key", "public key"),
    ("shared secret", "shared schema digest"),
    ("registry password", "registry image digest"),
    ("encryption key", "encrypted file checksum"),
    ("deploy token", "deploy artifact id"),
    ("connection password", "connection trace id"),
    ("admin password", "admin avatar checksum"),
    ("bearer token", "bearer token thumbprint"),
    ("secret key", "secret key identifier"),
    ("proxy password", "proxy certificate digest"),
    ("upload token", "upload content hash"),
    ("service api key", "service api key checksum"),
)

# Each template is used for both a secret and a non-secret of the same shape.
_FORMS = {
    "code": (
        ("snake", 'def prepare_client():\n    <k> = "<v>"\n    return Gateway(<k>)'),
        ("camel", "const <k>='<v>';\nawait runJob({<k>});"),
        ("camel", 'val <k>: String = "<v>"\nqueue.enqueue(<k>)'),
        ("upper", "export <k>='<v>'\nexec ./worker --quiet"),
        ("snake", "options['<k>'] = '<v>'\nsync(**options)"),
        ("camel", 'client.<k> = "<v>";\nclient.open();'),
        ("pascal", 'static readonly string <k> = "<v>";'),
        ("snake", 'let <k>: &str = "<v>";\nlet ticket = begin(<k>);'),
        ("camel", 'func run() {\n  <k> := `<v>`\n  process(<k>)\n}'),
        ("snake", "job = Job.new(<k>: '<v>', retries: 3)"),
        ("upper", 'settings.put("<k>", "<v>");'),
        ("snake", "UPDATE jobs SET <k> = '<v>' WHERE task_id = <n>;"),
        ("kebab", "options.set('<k>',\n  '<v>'\n);"),
        ("camel", 'const opts = {port: 8142, <k> : "<v>", keepAlive: true};'),
        ("snake", "start(\n    region='west',\n    <k>='<v>',\n    retry=True,\n)"),
        ("upper", '#define <k> "<v>"\nint main(void) { return start(<k>); }'),
    ),
    "config": (
        ("upper", 'WORKERS=6\n<k>=<v>\nMAX_RETRIES=3'),
        ("snake", "[worker]\n<k> = '<v>'\ntimeout = 45"),
        ("camel", '{"worker":{"id":<n>,"<k>":"<v>","verbose":false}}'),
        ("snake", 'runner:\n  <k>: "<v>"\n  grace_period: 30'),
        ("kebab", "cache.<k> = <v>\ncache.pool-size = 5"),
        ("upper", "environment:\n  - TASK_ID=<n>\n  - <k>=<v>"),
        ("pascal", '<settings><add key="<k>" value="<v>" /></settings>'),
        ("snake", "source:\n    <k>: |-\n        <v>\n    retry: true"),
        ("camel", '{\n  "job": <n>,\n  "<k>":\n    "<v>"\n}'),
        ("kebab", 'command: ./agent --<k>="<v>" --port=8520'),
        ("snake", "# load before startup\r\n<k> = <v>\r\nlog_level = INFO\r\n"),
        ("upper", 'ENV <k>="<v>"\nENTRYPOINT ["./process"]'),
        ("camel", '<runner mode="batch" <k>="<v>" />'),
        ("snake", 'locals {\n  <k> = "<v>"\n  attempt = 1\n}'),
        ("upper", 'env:\n  - name: <k>\n    value: "<v>"'),
        ("kebab", 'active=true\n<k>\t=\t"<v>"\nrotate=weekly'),
    ),
    "message": (
        ("words", "I put the <k> in the handoff. It’s `<v>`."),
        ("words", "For the overnight job use this <k>: <v>. Please confirm the run."),
        ("words", "Quick note for rotation <n> — the new <k> is “<v>”."),
        ("title", "**<k>**\n\n    <v>\n\nRetry only once."),
        ("words", "can you try <v> as the <k>? that worked here"),
        ("snake", "Copy this line into the worker profile:\n\n```\n<k>=<v>\n```"),
        ("title", "| Field | Current value |\n|---|---|\n| <k> | `<v>` |"),
        ("words", "Heads up! Set the <k> to '<v>' before the morning run."),
        ("words", "handoff / build <n>\n<k> → <v>\nstatus → pending"),
        ("title", "<k> (for the archive worker only):\n<v>"),
        ("words", "I copied the <k> from the scratchpad (<v>) and restarted it."),
        ("upper", "Use `<k> = \"<v>\"` for the second shard."),
        ("words", "🔧 updated the <k> to <v>, keeping the retry count the same."),
        ("words", "Does the job still use \"<v>\" for its <k>?"),
        ("title", "Runbook amendment #<n>\n- <k>: <v>\n- Worker count: 8"),
        ("words", "Here’s the requested <k>:\r\n\r\n<v>\r\n\r\nLet me know when it finishes."),
    ),
    "build_log": (
        ("upper", "+ export <k>=<v>\n+ ./build --target staging"),
        ("kebab", "12:48:02.117 [runner-<n>] exec: ./bundle --<k> <v> --fast"),
        ("snake", 'DEBUG stage=publish <k>="<v>" elapsed_ms=81'),
        ("camel", '{"level":"debug","context":{"<k>":"<v>"},"job":<n>}'),
        ("upper", "##[group]Resolved variables\n  <k>: <v>\n##[endgroup]"),
        ("kebab", "Step 3/8 : RUN ./sync --<k>=<v>\n ---> Running in build-<n>"),
        ("words", "WARN [upload] rejected <k> '<v>' on retry 2"),
        ("camel", "build.<k> => \"<v>\" (source: local override)"),
        ("upper", "\x1b[36m[debug]\x1b[0m <k>=<v>\r\n[done] result=ok"),
        ("snake", "runner[<n>]: options = {'<k>': '<v>', 'retry': False}"),
        ("title", "09:34:21 | <k> | <v> | inherited"),
        ("snake", "at boot(tasks.py:71)\n    load(<k>='<v>')\nRuntimeError: process exited"),
        ("upper", "env[<k>] = <v>\nlaunching child pid=<n>"),
        ("camel", 'TRACE job-<n> input=["<k>","<v>"]'),
        ("kebab", "+ ./runner --options '<k>=<v>;retry=1'"),
        ("words", "[job #<n>] 🔁 retrying with <k>: <v> (attempt 2 of 3)"),
    ),
}

_CONTROLS = {
    "code": (
        'const <c> = process.env.<u> || ""; // build <n>',
        'settings["<s>"] = os.environ["<u>"]  # batch <n>',
        "validate('<s>', {required: true, maxLength: <n>});",
        'assert scrub("<s>", input) == "[REDACTED]"  # case <n>',
        "if (!<c>) throw Error('Missing <s> for job <n>');",
        'test("rotate <s> #<n>", () => expect(event.id).toBe("<v>"));',
        "const audit = { field: '<s>', oldValue: null, eventId: '<v>' };",
        'verifyDigest("<v>");\nreturn readField("<s>");',
        "const <c> = 'REPLACE_ME'; // ticket <n>",
    ),
    "config": (
        '<u>=${<u>}\nTASK=<n>',
        'pipeline:\n  <s>: "{{ secrets.<u> }}"\n  run: <n>',
        '{"field":"<s>","required":true,"requestId":"<v>"}',
        'name: <u>\nvalueFrom:\n  secretKeyRef:\n    name: data-<n>\n    key: <s>',
        '[audit]\nredact_fields = ["<s>"]\nmanifest_sha = "<v>"',
        'batch=<n>\n<s>=/run/secrets/<s>\ncache=true',
        'env:\n  <u>: "${{ secrets.<u> }}"\n  BUILD: <n>',
        'defaults:\n  <s>: null\n  deployment_id: "<v>"',
        '<u>="<insert-value-here>"\nATTEMPT=<n>',
    ),
    "message": (
        'Please rotate the <w> before release <n>. The artifact checksum is `<v>`.',
        'Where do we store the <w>? Request id: <v>.',
        'For job <n>, set <u> to the value from the vault. Leave the sample blank.',
        'Template for build <n>\n\n`<s> = ********`\n\nDo not paste credentials.',
        'The <w> has expired. The failed run had trace id <v>.',
        'Is `<s>` required on the first run? I found change <v> in the index.',
        'Screenshot <n> shows “<w>: [redacted]”. That is expected.',
        'The fingerprint of the retired <w> is <v>. Only the digest was retained.',
        'Can we rename <s> to worker_<s> in the deployment guide for v<n>?',
    ),
    "build_log": (
        '12:00:17 [job <n>] + export <u>=***\n+ ./publish',
        "WARN missing '<s>' in environment; request_id=<v>",
        '>> redirecting <u> to /run/secrets/job-<n>/<s>',
        'DEBUG <s>=<masked> artifact_digest=<v>',
        'Step 7/9: rotate <w>\n  ✓ updated revision <n>',
        'TRACE variable=<u> resolved=false job_id=<v>',
        'INFO matching rule \\"<s>\\" took <n>ms; no values found',
        '{"level":"warn","field":"<s>","reason":"unset","span":"<v>"}',
        'runner[<n>] $ ./worker --<k>="$<u>" --once',
    ),
}

_MULTI = {
    "code": (
        'const auth = {apiKey: "<a>", clientSecret: "<b>"};',
        'login(password="<a>", refresh_token="<b>")',
        "export DB_PASSWORD='<a>'\nexport SIGNING_SECRET='<b>'",
        'session.set("access_token", "<a>");\nsession.set("refresh_token", "<b>");',
    ),
    "config": (
        'DB_PASSWORD=<a>\r\nDB_PORT=4401\r\nADMIN_PASSWORD=<b>',
        '{"auth":{"client_secret":"<a>","api_key":"<b>"}}',
        'agent:\n  auth_token: <a>\n  proxy_password: <b>',
        '[primary]\npassword = "<a>"\n[backup]\npassword = "<b>"',
    ),
    "message": (
        'The old password was `<a>`. The new password is `<b>`.',
        'First set API_KEY=<a>, then set CLIENT_SECRET=<b>.',
        '🔑 Shared secret: <a>\n\nWebhook secret: <b>',
        'Use "<a>" as the password and "<b>" as the refresh token.',
    ),
    "build_log": (
        "TRACE inputs: password='<a>' auth_token='<b>' status=queued",
        '+ ./push --api-key=<a> --signing-secret=<b>',
        'DEBUG DB_PASSWORD=<a>\n[retry] reconnecting\nDEBUG DB_PASSWORD=<b>',
        '{"login":{"password":"<a>"},"cache":{"password":"<b>"}}',
    ),
}


def _label(words, style):
    title = words.title().replace(" ", "")
    return {
        "snake": words.replace(" ", "_"),
        "upper": words.replace(" ", "_").upper(),
        "camel": title[0].lower() + title[1:],
        "pascal": title,
        "kebab": words.replace(" ", "-"),
        "words": words,
        "title": words.title(),
    }[style]


def _literal(row, shape):
    raw = shake_256(f"paper-crane/v4/{row}".encode()).digest(64)
    alpha = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    mixed = "".join(alpha[b % len(alpha)] for b in raw)
    words = ("Orbit", "Fern", "Harbor", "Copper", "Cedar", "Indigo", "Hatch", "Plume",
             "Garden", "Lupin", "Ridge", "Quartz", "Pollen", "Glade", "Fleet", "Basalt")
    return (
        mixed[:12],
        mixed[:18],
        mixed[:30],
        mixed[:51],
        raw[:16].hex(),
        raw[:32].hex(),
        b32encode(raw[:20]).decode(),
        b64encode(raw[:32]).decode(),
        urlsafe_b64encode(raw[:56]).decode().rstrip("="),
        f"{mixed[:8]}-{mixed[8:16]}_{mixed[16:24]}",
        f"{words[raw[0] % 16]}{raw[1]:03d}@{words[raw[2] % 16]}-{raw[3]:02d}",
        f"{mixed[:6]}.{mixed[6:18]}.{mixed[18:27]}",
    )[shape % 12]


def _context(group, index, template):
    """Add benign surrounding material, keeping the paired rows aligned."""
    if group == "config" and template.startswith(("{", "<", "[")):
        return "", ""
    if index % 13 == 0:
        count = (42, 110, 204)[(index // 13) % 3]
    elif index % 4 == 1:
        count = 1
    else:
        return "", ""
    comment = "#" if template.startswith(("def ", "export ", "options[", "job =", "start(", "settings[")) else "//"
    if template.startswith("UPDATE "):
        comment = "--"
    rows = []
    for line in range(count):
        part = 900 + index + line
        tag = shake_256(f"parts/{group}/{part}".encode()).hexdigest(8)
        phrase = ("résumé", "café", "更新", "✓")[line % 4]
        rows.append({
            "code": f"{comment} {phrase} — input {part} cached, revision {tag}\n",
            "config": f"# {phrase} — partition {part} / revision {tag}\n",
            "message": f"- Batch {part} ({phrase}): processed {part % 79} items, reference {tag}.\n",
            "build_log": f"[worker-{line % 8}] {phrase} bundle {part} elapsed_ms={part % 211} revision={tag}\n",
        }[group])
    split = (count, count // 2, 0, 3 * count // 4)[index % 4]
    if count == 1:
        split = 1
    return "".join(rows[:split]), ("\n" + "".join(rows[split:]) if split < count else "")


def generate(record):
    seen = set()
    seen_literals = set()

    def emit(group, text, *values):
        assert text not in seen, (group, len(seen))
        seen.add(text)
        data = text.encode("utf-8")
        targets = []
        for value in values:
            assert value not in seen_literals
            seen_literals.add(value)
            token = value.encode("utf-8")
            assert data.count(token) == 1
            start = data.index(token)
            end = start + len(token)
            assert not targets or start >= targets[-1][1]
            assert data[start:end].decode("utf-8") == value
            assert len(text[:text.index(value)].encode("utf-8")) == start
            targets.append((start, end))
        return record(group, "positive" if targets else "control", text, tuple(targets))

    for g, (group, forms) in enumerate(_FORMS.items()):
        for i, (style, template) in enumerate(forms):
            for j in range(12):
                index = 12 * i + j
                row = 1000 * (g + 1) + index
                labels = _LABELS[(11 * i + 7 * j + 3 * g) % len(_LABELS)]
                before, after = _context(group, index, template)
                for side, label in enumerate(labels):
                    value = _literal(f"{row}/{side}", i + j + g)
                    body = template.replace("<n>", str(row)).replace("<k>", _label(label, style))
                    text = before + body.replace("<v>", value) + after
                    if side == 0:
                        yield emit(group, text, value)
                    else:
                        yield emit(group, text)

        for i, template in enumerate(_CONTROLS[group]):
            for j in range(12):
                index = 192 + 12 * i + j
                row = 1000 * (g + 1) + index
                label = _LABELS[(7 * i + j + 5 * g) % len(_LABELS)][0]
                body = template.replace("<n>", str(row)).replace("<v>", _literal(row, 4 + j % 3))
                for style in ("words", "upper", "snake", "camel", "kebab"):
                    body = body.replace(f"<{style[0]}>", _label(label, style))
                before, after = _context(group, index, template)
                yield emit(group, before + body + after)

        for i in range(8):
            row = 1000 * (g + 1) + 300 + i
            first = _literal(f"{row}/first", i + g)
            second = _literal(f"{row}/second", i + g + 5)
            template = _MULTI[group][i % 4]
            yield emit(group, template.replace("<a>", first).replace("<b>", second), first, second)
