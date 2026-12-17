# pi-secret-redactor

A [Pi](https://pi.dev) extension that keeps secrets out of your AI coding sessions.

Coding agents read files and run commands. One `cat .env` or `grep -r API_KEY .` and a real key ends up in
the chat, in the model provider's logs, and in your saved session files. This extension stops that in two ways:

1. **It blocks** tool calls that would print a secret file (`.env*`, shell rc files, `~/.aws`, `~/.ssh`, …)
   or dump the whole environment (`env`, `printenv`, `export -p`, `set`).
2. **It redacts** secrets from everything that goes to the model or into the session file: tool output,
   your own messages, and `!command` output.

```text
before:  docker-compose.yml:10:  - MY_API_KEY=0123456789abcdeffedcba9876543210
after:   docker-compose.yml:10:  - MY_API_KEY=[REDACTED:assignment]
```

The footer shows `🔒 N`, the number of secret values it found on your machine and will redact by exact match.

## Install

```sh
pi install git:github.com/nakraniprakash/pi-secret-redactor
```

No setup needed. Other options:

```sh
pi -e git:github.com/nakraniprakash/pi-secret-redactor             # try it for one run without installing
pi install git:github.com/nakraniprakash/pi-secret-redactor@v0.1.0 # pin a release
pi install --local git:github.com/nakraniprakash/pi-secret-redactor # this project only (.pi/settings.json)
```

## How it works

| Pi hook       | What it does |
|---------------|--------------|
| `tool_call`   | Blocks `read` of a secret file, and shell commands that would print one (`cat`, `head`, `sed -n`, `jq`, `diff`, …) or dump the environment. Also blocks `write`/`edit` calls that would save a `[REDACTED:…]` marker over the real value. Fails closed: if the check throws, the call is blocked. |
| `tool_result` | Redacts the output of every tool before the model sees it or the session saves it. Fails closed: if redaction throws, the output is withheld. |
| `message_end` | Redacts user messages, `!command` output and custom messages before they are saved. |
| `context`     | Redacts every message again right before each model request. If that fails, the request is aborted. |

Writing to a secret file is allowed (`sed -i`, `echo X=1 >> .env`, heredocs), and so is counting without
printing (`grep -c '^NAME=' .env`). The block message tells the agent how to do that.

### What gets redacted

- **Known values.** At session start and before each prompt, it reads the secret-named values from your
  environment variables, `.env*` files under the current folder (4 levels deep), and these files in your
  home folder: `.zprofile`, `.zshrc`, `.zshenv`, `.zlogin`, `.bashrc`, `.bash_profile`, `.profile`, `.npmrc`,
  `.yarnrc.yml`, `.pypirc`, `.netrc`, `.git-credentials`, `.aws/credentials`, `.config/gh/hosts.yml`,
  `.docker/config.json` and `.pi/agent/auth.json`. Any of those values is replaced wherever it appears,
  even with no name next to it. The values stay in memory only.
- **Token shapes:** private key blocks, AWS access keys, GitHub, GitLab, Slack, Stripe, OpenAI/Anthropic,
  Google and npm tokens, JWTs, `Bearer`/`Basic` auth headers, and passwords inside URLs.
- **Assignments** like `API_KEY=…`, `"clientSecret": "…"` or `--token=…` when the name looks secret and the
  value looks random. Code, placeholders, paths, URLs, flags and word-like values (`cache:users:v1`) are left alone.

## Known gaps

This is a safety net, not a guarantee.

- **The command gate uses a fixed list** of printing commands. `grep TOKEN ~/.zshrc` or
  `python -c "print(open('.env').read())"` are not blocked; only output redaction protects you there.
- **Redaction only catches what it recognises:** values it loaded from the sources above, known token
  shapes, and secret-looking assignments. A secret from a file it doesn't read, printed with no name
  next to it, gets through.
- **Assistant messages are not changed**, because providers sign them. If a secret reaches the model some
  other way and the model repeats it, the reply keeps it.
- **Already-leaked secrets stay leaked.** If a key reached a model before you installed this, rotate it.

## Development

```sh
npm test
```

The tests need Node.js 22.18 or newer, which runs `.ts` files directly.

`no-real-secrets.test.ts` fails if any file in this package contains a real secret from your machine,
whole, split into `"a" + "b"` parts, or as a 12-character fragment. To also check secrets from `.env` files
in other projects, list those folders in `SECRET_GUARD_SCAN_ROOTS` (separated by `:`):

```sh
SECRET_GUARD_SCAN_ROOTS=~/code npm test
```

Test fixtures must be invented values. Never paste a real secret into a test, not even split into parts.

## License

[MIT](LICENSE)
