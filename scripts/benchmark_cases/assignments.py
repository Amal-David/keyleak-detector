"""Synthetic assignment boundaries for the context benchmark. No scanner dependency."""
from base64 import b64encode
from random import Random
from string import ascii_letters, digits


SEED = 498603177
# @ locates the field name and | the unescaped value. Each pair changes only the field.
FORMS = (
    ('properties', 'mail.@=|\r\n', 'smtp.password', 'smtp.banner'),
    ('ini', '[build]\n@ = |\n', 'registry_token', 'registry_label'),
    ('dotenv', "export @='|'  # nightly", 'CACHE_PASSWORD', 'CACHE_NAMESPACE'),
    ('json', '{"rev":2,"@":"|","live":true}', 'oauthClientSecret', 'oauthClientId'),
    ('yaml', "worker:\n  @: '|' # pool default", 'auth-token', 'auth-display-name'),
    ('python', 'cfg["@"] = "|"  # cached', 'private_api_key', 'public_key_label'),
    ('typescript', 'const @: string = "|";', 'signingSecret', 'signingKeyId'),
    ('go', 'client.@ = `|`', 'AccessToken', 'AccessLogTag'),
    ('toml', "vault.@ = '|'\n", 'encryption_passphrase', 'encryption_profile_name'),
    ('sql', "UPDATE config SET @='|' WHERE active=1;", 'proxy_password', 'proxy_alias'),
    ('logfmt', '🌍 stage=init @="|" retries=0', 'admin_passwd', 'admin_screen_title'),
    ('php', "$options['@']='|';", 'service_secret', 'service_description'),
)


def assignment_cases(record, seed=SEED):
    """Pass benchmark_context.Record. Every target is one half-open UTF-8 range."""
    rng = Random(seed)

    def draw(n, alphabet=ascii_letters + digits):
        return ''.join(rng.choices(alphabet, k=n))

    for syntax, form, sensitive, benign in FORMS:
        before, after = form.split('|')
        for _ in range(5):
            values = {
                'mixed': draw(rng.randint(12, 36)),
                'hex': rng.randbytes(20).hex(),
                'padded': b64encode(rng.randbytes(25)).decode('ascii'),
                'dotted': draw(9) + '.' + draw(8) + '/' + draw(10),
                'leading': rng.choice('!^+%~') + draw(15),
                'trailing': draw(15) + rng.choice('!?:;,.'),
                'delimiters': draw(7) + ',;:=' + draw(8),
                'brackets': '(' + draw(6) + ')[' + draw(6) + ']',
                'spaces': draw(6) + ' ' + draw(9) + ' ' + draw(5),
                'unicode': draw(8) + 'ñ雪e\u0301' + draw(7),
            }
            for style, literal in values.items():
                label = syntax + '/' + style
                left = before.replace('@', sensitive)
                start = len(left.encode())
                yield record(label, 'positive', left + literal + after, ((start, start + len(literal.encode())),))
                yield record(label, 'control', before.replace('@', benign) + literal + after, ())
