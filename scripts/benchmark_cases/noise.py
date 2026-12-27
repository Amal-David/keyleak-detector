"""Deterministic, control-only source and operational text for offline comparisons."""
from hashlib import sha256
from itertools import product
import json


def generate(record):
    areas = 'profile release catalog search billing workspace checkout dashboard'.split()
    parts = 'table toolbar drawer editor sidebar dialog'.split()
    for area, part in product(areas, parts):
        name = f'{area}_{part}'
        kebab = name.replace('_', '-')
        upper = name.upper()
        component = area.title() + part.title()
        digest = sha256(('static-chunk/' + name).encode()).hexdigest()
        uuid = f'{digest[:8]}-{digest[8:12]}-4{digest[13:16]}-a{digest[17:20]}-{digest[20:32]}'
        rows = {
            'fixtures': (
                f'@pytest.mark.usefixtures("{name}_auth_stub", "mock_clock")',
                f"const snapshot = require('./fixtures/{kebab}/token-expired.response.json');",
                f"expect(screen.getByTestId('{kebab}-password-toggle')).toBeVisible();",
                f'golden_path = FIXTURES / "{name}" / "public_key_dialog.expected.txt"',
            ),
            'bindings': (
                f"const {{ tokenCount, maxTokens }} = use{component}Tokenizer();",
                f'by_key = {{item.key: item for item in {name}_options}}',
                f'if let keyboard = {area}.{part}.keyboardShortcut {{ register(keyboard) }}',
                f'func (m *{component}) KeyPress(event KeyEvent) bool {{ return m.Handle(event) }}',
            ),
            'constants': (
                f'const val {upper}_RESET_PASSWORD_ROUTE = "/settings/{kebab}/reset-password"',
                f'export const {upper}_TOKEN_LIMIT = 4096 as const;',
                f'public static final String SECRET_FIELD_LABEL = "{kebab}.fields.secret.label";',
                f'CACHE_KEY_PREFIX = "ui:{area}:{part}:v2:"',
            ),
            'syntax': (
                f'lexer.register("{name}", TokenKind.KEYWORD, keywordPattern);',
                f"it('parses {kebab} keys', () => expect(parseKey(input)).toEqual(expected));",
                f'case TokenType::{component}Identifier: return make_key(node);',
                f'PASS_PATTERN = re.compile(r"^{name}_(?:pass|fail)_[0-9]+$")',
            ),
            'assets': (
                f'export default "/assets/{kebab}.keyframes.{digest[:16]}.css";',
                f'{{"chunkId":"{digest[:24]}","module":"./components/{component}/PasswordHint.tsx"}}',
                f'AccessPanel_{digest[:12]} = lazy(() => import("./{component}"));',
                f'asset digest sha256={digest} output=dist/{kebab}/auth-icons.svg',
            ),
            'identifiers': (
                f'event_id={uuid} action=toggle_password_visibility outcome=success',
                f'{{"requestId":"{uuid}","event":"session_expiry_banner_shown","screen":"{name}"}}',
                f'COPY_ID = "{digest[:10]}-{kebab}-keyboard-navigation"',
                f'index key={name}.locale revision={digest[:40]} cached=true',
            ),
            'markup': (
                f'<input type="password" name="{name}_confirmation" autocomplete="new-password" />',
                f'<button aria-controls="{kebab}-credentials" data-action="hide-secret">Hide</button>',
                f'<label for="{kebab}-password">Repeat password</label>',
                f'<Translate i18nKey="{area}.{part}.auth.resetPassword" />',
            ),
            'styles': (
                f'.{kebab} .password-input:focus-visible {{ outline: 2px solid var(--accent); }}',
                f'--{kebab}-token-color: #{digest[:6]};',
                f'@keyframes {kebab}-unlock {{ from {{ opacity: 0 }} to {{ opacity: 1 }} }}',
                f'[data-scope="{kebab}"] [role="switch"][aria-label="Show password"] {{ cursor: pointer }}',
            ),
            'schema': (
                f'{{"title":"{component}Form","properties":{{"password":{{"type":"string","writeOnly":true}}}}}}',
                f'type {component}Props = Pick<FormState, "passwordVisible" | "isAuthorized">;',
                f'ALTER TABLE {name}_events ADD COLUMN token_count INTEGER DEFAULT 0;',
                f'message {component}Stats {{ uint32 failed_login_attempts = 1; bool password_expired = 2; }}',
            ),
            'configuration': (
                f'[{name}.password_policy]\nmin_length = 12\nrequire_symbols = true',
                json.dumps({'feature': name, 'auth': {'tokenTtlSeconds': 3600, 'refreshEnabled': False}}),
                f'{name}:\n  cache:\n    key_prefix: views:{area}:{part}\n    max_entries: 200',
                f'<setting name="{component}AccessMode" value="read_only" />',
            ),
            'indirection': (
                f'const credentialRef = process.env.{upper}_CREDENTIAL_REF;',
                f'client.configure(api_key=os.environ["{upper}_API_KEY"])',
                f'password_file: /run/secrets/{name}_storage_password',
                'access_token: ${{ secrets.' + upper + '_ACCESS_TOKEN }}',
            ),
            'queries': (
                f'SELECT item_key, COUNT(*) FROM {name}_cache GROUP BY item_key;',
                f'CREATE INDEX idx_{name}_session_expiry ON {name}_sessions (expires_at);',
                f'query {component}Status {{ authSettings {{ passwordPolicy {{ minimumLength }} }} }}',
                f"db.collection('{name}').where('passwordExpired', '==', true).limit(10)",
            ),
            'logs': (
                f'INFO token refresh skipped component={name} reason=no_session elapsed_ms=0',
                f'DEBUG authorization check action=view resource={kebab} decision=allow',
                f'WARN [{component}] Secret lookup unavailable, falling back to anonymous mode',
                f'🚦 {kebab} checks passed=128 failed=0 skipped=2 suite=credential_validation',
            ),
            'reports': (
                f'| {component} | Reset password | UI snapshot | passed |',
                f'PASS tests/{area}/{part}/auth.test.ts > rejects invalid bearer tokens',
                f'{{"target":"{name}","secret_matches":0,"findings":[],"status":"complete"}}',
                f'coverage {name}/access_policy.py  statements=118  missed=3  branches=32',
            ),
            'localization': (
                f'"{area}.{part}.password.weak": "Password must contain at least eight characters"',
                f"t('{name}.accessDenied', {{ fallback: 'Accès refusé' }})",
                f'"{kebab}-token-expired" = "セッションの有効期限が切れました";',
                f'<string name="{name}_forgot_password">¿Olvidaste tu contraseña?</string>',
            ),
        }
        for family, lines in rows.items():
            for line in lines:
                yield record(family, 'control', line, ())
