"""Synthetic password spans with half-open UTF-8 byte offsets."""

_ROOMS = """quarry orchard saddle lantern mesa compass kiln canary shoal fig
delta treetop runway meadow pagoda copper cabin tower otter willow inlet
ocean chapel glacier bazaar lark barn cedar""".split()
_COLORS = """Blue Amber Moss Jade Ruby Lime Plum Olive Violet Cerise Sable Gold
Lilac Coral Apricot Azure Pearl Mint Rose Slate Teal Honey Smoke Ivory Crimson""".split()
_ITEMS = """kites teapot ropeway cove waffle compass biscuit sunbeam domino violets
toast backpack notebook goose stamp kettle coffee ribbon thistle button jigsaw
socks tulip postcard canoe comet jacket bookshelf marsh acorn bell""".split()

_LITERAL = (
    ("handover", "For @, use the guest account. The password is § for the rest of today."),
    ("handover", "Forgot to add this to the ticket — @'s new password is `§`."),
    ("handover", "Heads up: I reset the @ password to “§” after lunch."),
    ("handover", "Can someone update the runbook? The password for @ is now §."),
    ("handover", "re @\n> what did you set as the password?\n\nI set it to § yesterday."),
    ("handover", "🔐 @ kiosk\nlogin → visitor\npassword → §\nExpires Friday morning."),
    ("handover", "You should be able to log in to @ with password '§' now."),
    ("handover", "FYI the @ password hasn't changed. It's still **§**."),
    ("handover", "I used § as the password on the @ spare laptop."),
    ("notes", "| workspace | login | password |\n| --- | --- | --- |\n| @ | porter | § |"),
    ("notes", "[@ demo]\n  Username ..... operator\n  Password ..... §\n"),
    ("notes", "project,user,password,expires\n@,assistant,§,tomorrow"),
    ("notes", "Accès @\nMot de passe : §\nMerci !"),
    ("source", 'const settings = { name: "@", password: "§", retries: 2 };'),
    ("source", "create_guest(name='@', password = '§', temporary=True)"),
    ("source", 'val @Password: String = "§"'),
    ("source", 'let @ = Client::new().password("§").connect();'),
    ("source", 'props.setProperty("@.db.password", "§");'),
    ("config", 'profiles:\n  @:\n    user: clerk\n    password: "§"\n'),
    ("config", "[@.archive]\npassword = '§'\nretry = 1"),
    ("config", '<profile id="@"><password>§</password></profile>'),
    ("config", '{"user":"@-worker","credentials":{"password":"§"}}'),
    ("terminal", "export @_PASSWORD='§'  # temporary local login"),
    ("terminal", "fixture-run --profile @ --password '§' --quiet"),
)

_CONTROLS = (
    ("handover", "For @, the password is in the shared vault under kiosk logins."),
    ("handover", "Heads up: I reset the @ password to the one from the sealed envelope."),
    ("handover", "I used @ as the username. The password goes in the next box."),
    ("handover", "🔐 @ kiosk\nlogin → visitor\npassword → ask the shift lead"),
    ("handover", "Forgot to add this to the ticket — @'s password is due for rotation."),
    ("handover", "The password for @ is now at least twelve characters long."),
    ("handover", "re @\n> what did you set as the password?\n\nI'll tell you in person."),
    ("handover", "Can someone update @? The password reset link is still broken."),
    ("handover", "After signing in to @ I got “Password is incorrect” again."),
    ("notes", "| workspace | login | password |\n| --- | --- | --- |\n| @ | porter | •••••••• |"),
    ("notes", "[@ demo]\n  Username ..... operator\n  Password ..... [redacted]\n"),
    ("notes", "project,user,password,expires\n@,assistant,,tomorrow"),
    ("notes", "Accès @\nMot de passe : voir le coffre partagé.\nMerci !"),
    ("source", 'const settings = { name: "@", password: input.password, retries: 2 };'),
    ("source", "create_guest(name='@', password = getpass(), temporary=True)"),
    ("source", 'val @Password: String = System.getenv("@_PASSWORD")'),
    ("source", 'let @ = Client::new().password(password.trim()).connect();'),
    ("source", 'props.setProperty("@.db.password", readSecret("@-db-pass"));'),
    ("source", 'screen.getByLabelText("Password").shouldHaveId("@-password");'),
    ("source", 'assert @.errors["password"] == "Already used"'),
    ("config", 'profiles:\n  @:\n    user: clerk\n    password: "${@_PASSWORD}"\n'),
    ("config", "[@.archive]\npassword = ''\nretry = 1"),
    ("config", '<profile id="@"><password ref="vault://local/@/pass"/></profile>'),
    ("config", '{"user":"@-worker","credentials":{"password":null}}'),
    ("config", 'name: @\npassword_file: /run/secrets/@_db_pass\n'),
    ("config", '@:\n  password: "{{ vault_@_password }}"'),
    ("terminal", 'export @_PASSWORD="$(read-local-secret @)"'),
    ("terminal", 'fixture-run --profile @ --password "$@_PASSWORD" --quiet'),
    ("terminal", 'fixture-run --profile @ --password-stdin < ./@.txt'),
    ("terminal", 'read -rs -p "Password for @: " entered_password'),
)


def generate(record):
    for i, room in enumerate(_ROOMS):
        for j, (scenario, template) in enumerate(_LITERAL):
            k = i * len(_LITERAL) + j
            color = _COLORS[(k * 7) % len(_COLORS)]
            item = _ITEMS[(k * 13) % len(_ITEMS)]
            digits = str(10 + (k * 23) % 89)
            value = (color + item + digits, item + "!" + digits + color,
                     color.lower() + item, digits + color + "_" + item,
                     color + "-" + item + "#", item + digits + "é" + color)[(i + j) % 6]
            before, after = template.replace("@", room).split("§")
            start = len(before.encode())
            yield record(scenario, "positive", before + value + after,
                         ((start, start + len(value.encode())),))
        for scenario, template in _CONTROLS:
            yield record(scenario, "control", template.replace("@", room), ())
