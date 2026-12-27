"""Fictional developer notes. Only the credential fields mark literal secrets."""

from random import Random
from string import Formatter, ascii_letters, digits


# Each scene has two disclosures followed by three ordinary documents.
SCENES = {
    "handoff": (
        "[{time}] {a} > Did the shared login change on {box}?\n{b} > Yeah, use “{pw}” for the password until tomorrow.",
        "{a}: the vault entry for {box} is a version behind\n{b}: what did you set the passphrase to?\n{a}: {pw}\n{b}: in, thanks",
        "{a}: the password for {box} changed again?\n{b}: yeah. Follow the link on case {case}. I've updated the vault.",
        "[{time}] {b} > can you paste the password reset request id?\n{a} > {id}\n{b} > thanks, I see it now",
        "{box} / standup / {a}\n- No password in handoff notes. Get it from whoever's on call.\n- Bring up issue {case}.",
    ),
    "helpdesk": (
        "Case {case} — {box}\nCustomer reply:\n> I can log in with the temporary password you sent ({pw}) but the change form loops.\nOwner: {a}",
        "Re: {box} sign-in\nI was told to enter «{pw}» in the Password box. Is that still current?\n— {b} / {case}",
        "Case {case} — {box}\nCustomer reply:\n> The temporary password got me to the change form. Error code after submit: {id}",
        "Re: {box} sign-in\nIt says “Enter your temporary password”. The case number is {case}. Please don't email the password.\n— {a}",
        "Support note from {b} • {time}\nCopied the value of request_id from the failed password change: {id}. No form values recorded.",
    ),
    "bridge": (
        "{time}  {a} · How do I get onto the {box} maintenance call?\n{time}  {b} · The dial-in PIN is {pin}. Hit pound afterwards.",
        "Notes from {box} cutover #{case}\nBridge is open. When prompted for the access code key in {pin} then wait for the beep.",
        "{time} | {box} | {a} asked for the call PIN. {b} sent it privately. Attendee count: 12. Recording ref: {serial}.",
        "Bridge #{case} via {box}\nPIN entry timed out for {b}. Last seen build number {serial}.",
        "{box} retrospective ({case}): the meeting code changed midway through. Action for {a}: pin the new link to the channel.",
    ),
    "debug_stream": (
        "{time} DEBUG {box}.login [req={id}] submitting form (username: {a}, password: '{pw}', remember: false)\n{time} INFO 302 /home",
        "worker/{box}({case}) | DEBUG | sign-in attempt\n  captured inputs → [('user', '{b}'), ('passwd', '{pw}')]\n  status → 200",
        "{time} DEBUG {box}.login [req={id}] submitting form (username: {a}, password: '[filtered]', remember: false)\n{time} INFO 302 /home",
        "{time} {box}/login password verification OK • trace={id} • account={a} • elapsed=13ms",
        "worker/{box}({case}) | WARN | sign-in attempt\n  validation → [('passwd', 'too_short'), ('confirm', 'mismatch')]\n  correlation → {id}",
    ),
    "shell_session": (
        "{a}@{box} $ dbconsole --user maintenance\nPassword for maintenance: {pw}\nConnected to shard {case}.",
        "{b}@{box}:~$ ops unlock --interactive\nEnter decryption passphrase (echo enabled): {pw}\nOpened backup #{case}.",
        "{a}@{box} $ dbconsole --user maintenance\nPassword for maintenance:\nConnected to shard {case}. Session id {id}",
        "{b}@{box}:~$ ops unlock --passphrase-file /run/keys/{box}.txt\nFailed to unlock backup #{case}.",
        "{box}$ history | tail\n  {case} read -rs -p 'Password: ' input\n  {next} unset input\n# pasted by {b}",
    ),
    "shift_log": (
        "Night shift / {box} / {case}\n• {a} moved the gateway to rack 4.\n• Local admin still accepts the old password, “{pw}”. Rotate at dawn.",
        "{time}  {b} reset both {box} logins.\nOperator password → {pw}\nSupervisor password → {other}\nBoth worked.",
        "{case} / {box}: {b} reset the operator password, left the supervisor one alone. Change approval {id}.",
        "Night shift, {time} — the admin password lives under ops/{box}/local-admin. {b} owns the rotation.",
        "{box} daily handover ({case})\nSupervisor password → rotated\nOperator password → pending\nDispatch code → {id}",
    ),
    "service_chat": (
        "{a} [bot team]: the service token on {box} got wiped, can you resend?\n{b}: here it is, no quotes\n{token}\n{a}: 👍",
        "{b}: for {box}, put «{token}» after Bearer in the Authorization header. That's our live access token for this run.",
        "{a}: need the {box} service token\n{b}: are you looking at the right secret? entry id {id}, version {case}",
        "{time} {box} | Authorization header absent. Client sent trace token {id} instead of credentials. Request discarded.",
        "{box} thread #{case} — {a}: can the bearer token be omitted?\n{b}: no, send Authorization: Bearer <access-token> in every call.",
    ),
    "copy_review": (
        "{box} release notes, edit from {a}:\nPlease remove the line “Use the demo account with password {pw}” before publishing build {case}.",
        "Draft quickstart — {box} ({case})\nSign in as {a}. The initial password we provisioned is «{pw}». Choose a new one on the next screen.",
        "{box} draft #{case}: replace 'Please type your password' with 'Enter password'. Signed off by {a}.",
        "{a} on {box} copy #{case}: The password field should display “At least 12 characters” until the user starts typing.",
        "Guide build {case} / {box}\nDO NOT include the demo password in the readme. Link to the onboarding ticket {id}.",
    ),
    "wifi": (
        "{time} {a} → {b}\nThe lab Wi-Fi is back up. Join {box}-guest with the network key “{pw}”.",
        "Visitor desk / {box} / {case}\nSSID on the wall is right but the password changed to {pw} this morning.",
        "{time} {a}: Wi-Fi password still in the badge envelope. SSID: {box}-{id}.",
        "{box} network issue #{case}\n“Incorrect password” even after a reset. Access point serial {id}. Escalated to {b}.",
        "{case} {box} lab: passwordless guest Wi-Fi starts Monday. Printed sign job {serial} is waiting at reception.",
    ),
    "incident": (
        "Postmortem {case} • {box}\nThe emergency login succeeded at {time}. {a} read the break-glass password aloud as “{pw}”. We rotated it afterwards.",
        "Incident {case} / transcript extract\n{a}: Try the old recovery key for {box}.\n{b}: This one? {token}\n{a}: Yes, that unlocked it.",
        "Postmortem {case} • {box}\nAt {time} the emergency password was read out. The audio was removed from recording {id}.",
        "Incident {case}: {b} rotated the {box} recovery key. Fingerprint of the retired key: {hex}. Change verified.",
        "{time} {box} / {case} : password reset emails delayed. Queue message {id} retried after 45 seconds.",
    ),
    "mail_quote": (
        "From {a} / Re: {box} access [{case}]\nThis still works. Can we finally disable it?\n\n> Login as {b}.\n> Use {pw} as the password.",
        "Subject: Re: transfer #{case}\n\n{a}, the archive on {box} is encrypted. The phrase to open it is “{pw}”.\n\nSent from my tablet",
        "From {a} / Re: {box} access [{case}]\n> Password sent in a separate message.\nNothing here. Can you check delivery id {id}?",
        "Subject: {box} archive #{case}\n\n{b}, I have the passphrase but the file is corrupt. My checksum is {hex}.",
        "Re: transfer #{case}\n{a} wrote:\n> The subject line says 'Password required'. Is that normal?\nYes. See the note for {box}.",
    ),
    "review_thread": (
        "{a} on deployment #{case}:\nI ran the migration on {box} manually. When the installer asks for the root password just paste “{pw}”.",
        "Review from {b}, change {case}\nThe bootstrap credential for {box} really is “{pw}”. The login works if I copy it without the newline.",
        "{b} on change {case}:\nUse get_password('{box}') here. Hardcoding a password breaks rotation.",
        "{a} / {box} review #{case}\nThe password argument should be a string. None currently becomes the literal word “None” in error messages.",
        "{box} review #{case}: Remove the debug log of the admin password before merging. Fixed in commit {hex}.",
    ),
    "request_trace": (
        "{time} {box} → replay {case}\nPOST /v2/session\nX-Correlation: {id}\nX-Access-Token: {token}\n\nHTTP 200",
        "Copied from {box} inspector, {a} / {case}\nOutgoing request headers:\n  authorization  Bearer {token}\n  accept         application/json",
        "{time} {box} → replay {case}\nPOST /v2/session\nX-Correlation: {id}\nX-Access-Token: [REDACTED]\n\nHTTP 401",
        "{time} {box} / {id}\nHTTP 401\nWWW-Authenticate: Bearer realm=\"{box}\", error=\"invalid_token\"\nCache-Control: no-store",
        "Request #{case} on {box}\nAllowed headers: Authorization, X-Access-Token, X-Correlation\nObserved headers: X-Correlation: {id}",
    ),
    "device_notes": (
        "{box} bench unit {case} | {a}\nFor the unlock PIN, enter {pin} on the keypad. For the admin password, type «{pw}» on the console.",
        "Device return • {case}\n{b} confirmed the {box} tablet opens with the passcode {pin}. Wipe after collecting logs.",
        "Device return • {case}\nAsset tag {serial} / {box} tablet / passcode unknown / {b} to schedule wipe.",
        "{box} bench #{case}: PIN lock triggered after three attempts. Device inventory id {id}.",
        "{time} [{box}] reset requested by {a}. PIN: ******. Result: locked. Serial: {serial}.",
    ),
    "model_ops": (
        "{box} inference job {case}\n{a}: the token budget looks fine. To authenticate with the worker, use this API key → {token}\n{b}: accepted",
        "Run {case} on {box}: bumped max tokens to 8192. Pasted the inference service's secret token ({token}) into the client and got a 200.",
        "{time} {box} token report: prompt={serial}, completion={case}, cache=0. Request hash {hex}.",
        "{a} on {box}, run {case}: tokenizer has no token for 'passwordless'. Added it to vocab, token id {serial}.",
        "Run {case} on {box}: no API key required in local mode. Token count 1724. Output batch {id}.",
    ),
    "database_ops": (
        "{box} cutover {case}, checklist by {a}\n☑ Changed the database password from “{pw}” to “{other}”.\n☐ Restart consumers.",
        "{time} / {box} / {id}\nDatabase login failed until {b} tried “{pw}” as the password for the reporting role.",
        "{box} cutover {case}: the database password was changed from the settings page. No downtime. Transaction {id}.",
        "{time} / {box} / {id}\nFATAL: password authentication failed for user \"{a}\". Session closed.",
        "DB notes #{case} — {b}: for {box} the password column stores a salted digest. Example row hash: {hex}.",
    ),
    "mesa_de_ayuda": (
        "Caso {case} · {box}\n{a}: ¿Cuál es la contraseña del panel?\n{b}: Es «{pw}», con las mayúsculas tal cual.",
        "{time} — {box} / {case}\nLa clave de acceso que usé para entrar fue {pw} y me pidió cambiarla.",
        "Caso {case} · {box}\n{a}: olvidé mi contraseña. El identificador de la solicitud es {id}.",
        "{time} {box}: contraseña incorrecta para el usuario {b}. Referencia del error: {id}.",
        "Nota de {a} para {box} ({case}): la contraseña se envía por otro canal. No la pegues aquí.",
    ),
    "assistance": (
        "Ticket {case} chez {box} — {a}\nLe mot de passe provisoire « {pw} » fonctionne encore. Il fallait le désactiver hier.",
        "{time} {b} : Pour ouvrir le dossier {box}, saisis «{pw}» comme mot de passe. J'ai vérifié sur le poste {case}.",
        "{box} / ticket {case} : le bouton « Mot de passe oublié » ne répond plus. Trace {id}.",
        "{time} {a} : J’ai changé le mot de passe de {box} dans le coffre. Numéro de version {serial}.",
        "Suivi {case} — {box}\nMot de passe : masqué\nCompte : {b}\nCode d’erreur : {id}",
    ),
    "betrieb": (
        "{time} · {box} · {a}\nDas neue Passwort für den Wartungszugang lautet „{pw}“. Bitte nach dem Test ändern.",
        "Übergabe #{case} für {box}\n{b}: Mit dem Kennwort »{pw}« komme ich wieder rein.",
        "{time} · {box}: Passwort abgelaufen. Benutzer {a}, Vorgangsnummer {id}.",
        "Übergabe #{case} für {box}: Das neue Kennwort steht im Tresor. Zuständig ist {b}.",
        "{box} / {case} / {id}\nPasswort zurücksetzen → E-Mail senden → Bestätigung anzeigen",
    ),
    "jp_notes": (
        "{time} {a}：{box}の管理画面に入れない。\n{b}：仮パスワードは「{pw}」です。初回ログイン後に変更してください。",
        "作業記録 #{case}（{box}）\n端末の暗証番号を「{pin}」に変更しました。担当：{a}",
        "{box} 作業記録 #{case}：パスワードを変更済み。受付番号は{id}です。",
        "{time} {box}：パスワードが違います。エラー番号：{serial}、利用者：{b}",
        "引き継ぎ #{case} / {box}\n暗証番号は別途連絡します。端末番号は{serial}です。",
    ),
}

WORDS = "otter ivy acorn willow raven pear amber stein plum coral ember dune fern tulip coast maple moss sundial jet olive robin flint lens birch".split()
HANDLES = "yarn ink owl chilli cove relay silt gecko west tern fern ripple".split()
HOSTS = "beacon inlet beacon-db kite rime silo spray oar ridge lamp spruce tile".split()


def generate(record):
    rng = Random(718942)
    parser = Formatter()

    def opaque(n):
        return ''.join(rng.choice(ascii_letters + digits + '-_') for _ in range(n))

    def password(style):
        x, y, z = rng.sample(WORDS, 3)
        n = rng.randrange(10, 1000)
        return (
            f"{x.title()}{y}{n}!", f"{x}-{n}-{y}-{z}", f"{n}{x}@{y}",
            f"{x} {y} {z} {n}", f"{x.title()}#{n}", f"{x}é{y}{n}*",
            f"{x}:{y}={n}", opaque(17), f"{x}/{z}+{n}", f"{x}.{y}.{n}",
            f"{x.title()}!{n}%{y}", f"{x}_{y.upper()}{n}?",
        )[style % 12]

    for group, scenes in SCENES.items():
        for i, template in enumerate(scenes):
            for j, host in enumerate(HOSTS):
                a, b = rng.sample(HANDLES, 2)
                case = rng.randrange(1000, 10000)
                values = dict(
                    box=f"{host}-{rng.randrange(1, 100):02}", a=a, b=b,
                    time=f"{rng.randrange(24):02}:{rng.randrange(60):02}",
                    id=opaque(24), hex=f"{rng.getrandbits(128):032x}",
                    case=str(case), next=str(case + 1), serial=str(rng.randrange(100000, 1000000)),
                    pin=f"{rng.randrange(1000000):06}", token=opaque(32),
                    pw=password(j + i), other=password(j + i + 5),
                )
                data = bytearray()
                targets = []
                for literal, field, _, _ in parser.parse(template):
                    data.extend(literal.encode())
                    if field is not None:
                        value = values[field].encode()
                        if field in {"pw", "other", "token", "pin"}:
                            targets.append((len(data), len(data) + len(value)))
                        data.extend(value)
                assert bool(targets) == (i < 2)
                yield record(group, "positive" if i < 2 else "control", data.decode(), tuple(targets))
