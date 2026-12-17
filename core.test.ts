// Run: npm test
// Fake secrets are built by concatenation so this file never holds a real-looking token literal.
// Every value here must be invented. Never paste a real secret, not even split into parts:
// no-real-secrets.test.ts fails if any fixture matches a secret on this machine.

import assert from "node:assert/strict"
import { describe, it } from "node:test"
import * as Core from "./core.ts"

const HEX32 = "0123456789abcdef" + "fedcba9876543210" // fake: hex digits in order, then reversed
const ctx: Core.PathContext = { home: "/Users/me", cwd: "/Users/me/codes/app" }
const redact = (text: string, known: Core.KnownSecrets = []): string => Core.redactText(text, known).value

describe("redactText — an env line in a compose file", () => {
  it("redacts the MY_API_KEY line", () => {
    const out = redact(`docker-compose.yml:10:      - MY_API_KEY=${HEX32}`)
    assert.equal(out, "docker-compose.yml:10:      - MY_API_KEY=[REDACTED:assignment]")
  })
})

describe("redactText — assignments", () => {
  const cases: readonly (readonly [string, string])[] = [
    [`export GITHUB_TOKEN="${HEX32}"`, 'export GITHUB_TOKEN="[REDACTED:assignment]"'],
    [`aws_secret_access_key = ${HEX32}`, "aws_secret_access_key = [REDACTED:assignment]"],
    [`{"apiKey": "${HEX32}"}`, '{"apiKey": "[REDACTED:assignment]"}'],
    [`X-API-KEY: ${HEX32}`, "X-API-KEY: [REDACTED:assignment]"],
    [`--token=${HEX32}`, "--token=[REDACTED:assignment]"],
    ["POSTGRES_PASSWORD=s3cretPw!x7", "POSTGRES_PASSWORD=[REDACTED:assignment]"],
    [`DB_PASS='${"Zq" + "8vLm2pWx"}'`, "DB_PASS='[REDACTED:assignment]'"],
    [`clientSecret: '${"pi_3" + "Nb8ZqLm2pWx_secret_9Qd"}'`, "clientSecret: '[REDACTED:assignment]'"],
    [`SESSION_TOKEN=${"Xk2-PqLmZnRtYv" + "_8sd"}`, "SESSION_TOKEN=[REDACTED:assignment]"],
    [`API_KEY='${"12a34bcd" + "-abc1-4def-9a12-3b4c5d6e7f80"}'`, "API_KEY='[REDACTED:assignment]'"],
  ]
  for (const [input, expected] of cases) it(input.slice(0, 40), () => assert.equal(redact(input), expected))
})

describe("redactText — leaves code and config alone", () => {
  const untouched = [
    "MY_API_KEY: Secret.schema({ label: 'MY_API_KEY', minLength: 1 }),",
    "const apiKey = process.env.MY_API_KEY",
    "token: string",
    "secretKey: z.string().min(32)",
    "key: 'user-area'",
    "maxTokens: 4096, totalTokens: 123456789012",
    "APP_URL=http://localhost:3000",
    "MY_API_KEY=<your API key>",
    "MY_API_KEY=${MY_API_KEY}",
    "APP_SECRET=***REDACTED***",
    "POSTGRES_PASSWORD=testpass",
    "SSH_AUTH_SOCK=/private/tmp/com.apple.launchd/Listeners",
    "commit 02159e2119abcdef0123456789abcdef01234567",
    "authorization: Bearer",
    "if (token === previousToken) return",
    // names that only contain a secret word, and code values
    "passengers: passengerSeed",
    "BYPASSING: someFlagValue1234567",
    "BannerCopyKey: Extract<MessageKey, 'banner'>",
    "previousPassword: 'Password1'",
    "newPassword: 'abcd1234'",
    "field_new_password: t.passwordFieldLabel",
    "signature: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA'",
    "publishableKey: 'pk_test_51Hxyz0123456789abcdef'",
    "key: '12a34bcd-abc1-4def-9a12-3b4c5d6e7f80'",
    "apiToken: e2e_api_token_value",
    "secret: 'not-a-real-test-secret-32-chars'",
    "playSessionId: session?.id",
    "key: `item_${index}`",
    "CACHE_KEY = 'cache:users:v1'",
    "token: '--color-brand-grey-900'",
    "SECRET = 'top-secret-value-12ab'",
    "apiToken: E2E_API_TOKEN_VALUE",
    "isPasswordMissing: !passwordValue2",
    "errorKey: errors.fields.items[0]",
  ]
  for (const line of untouched) it(line.slice(0, 40), () => assert.equal(redact(line), line))
})

describe("redactText — token shapes without a name", () => {
  const cases: readonly (readonly [string, string])[] = [
    [`id ${"AKIA" + "ABCDEFGHIJKLMNOP"} used`, "aws-access-key"],
    [`gh auth: ${"ghp_" + "a".repeat(36)}`, "github-token"],
    [`${"github_pat_" + "A1".repeat(30)}`, "github-token"],
    [`${"xoxb-" + "1234567890-abcdef"}`, "slack-token"],
    [`${"sk_live_" + "a1B2".repeat(6)}`, "stripe-key"],
    [`${"sk-ant-" + "api03-" + "x".repeat(30)}`, "llm-api-key"],
    [`${"AIza" + "b".repeat(35)}`, "google-api-key"],
    [`${"npm_" + "c".repeat(36)}`, "npm-token"],
    [`${"eyJ" + "hbGciOiJIUzI1"}.${"eyJ" + "zdWIiOiIxMjM0"}.${"SflKxwRJSMeKK"}`, "jwt"],
  ]
  for (const [input, kind] of cases) {
    it(kind, () => {
      const out = redact(input)
      assert.ok(out.includes(Core.marker(kind)), out)
    })
  }

  it("keeps the auth scheme", () => {
    assert.equal(redact(`curl -H "Authorization: Bearer ${HEX32}"`), 'curl -H "Authorization: Bearer [REDACTED:auth-header]"')
  })

  it("redacts only the password of a URL", () => {
    assert.equal(redact("postgres://app:hunter2pw@db:5432/x"), "postgres://app:[REDACTED:url-password]@db:5432/x")
  })

  it("redacts a whole private key block", () => {
    const pem = ["-----BEGIN OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXk", "-----END OPENSSH PRIVATE KEY-----"].join("\n")
    assert.equal(redact(`before\n${pem}\nafter`), "before\n[REDACTED:private-key]\nafter")
  })
})

describe("redactText — known values", () => {
  it("redacts an unlabelled known value everywhere", () => {
    const secret = "q9Zt" + "Lm2x"
    const r = Core.redactText(`a ${secret} b ${secret}`, [secret])
    assert.deepEqual(r, { value: "a [REDACTED:known-value] b [REDACTED:known-value]", count: 2 })
  })
})

describe("redactDeep / redactMessage", () => {
  it("redacts text blocks and nested details, keeps images and identity when clean", () => {
    const image = { type: "image", data: "AKIA" + "ABCDEFGHIJKLMNOP", mimeType: "image/png" }
    const content = [{ type: "text", text: `TOKEN=${HEX32}` }, image]
    const r = Core.redactDeep(content, [])
    assert.equal(r.count, 1)
    assert.deepEqual(r.value[0], { type: "text", text: "TOKEN=[REDACTED:assignment]" })
    assert.equal(r.value[1], image)
    const clean = [{ type: "text", text: "hello" }]
    assert.equal(Core.redactDeep(clean, []).value, clean)
  })

  it("redacts user and bashExecution messages, never assistant ones", () => {
    const user = { role: "user", content: `my key is ${"ghp_" + "z".repeat(36)}`, timestamp: 1 }
    assert.equal(Core.redactMessage(user, []).count, 1)
    const bash = { role: "bashExecution", command: "env", output: `API_SECRET=${HEX32}`, timestamp: 1 }
    assert.equal(Core.redactMessage(bash, []).value.output, "API_SECRET=[REDACTED:assignment]")
    const assistant = { role: "assistant", content: [{ type: "text", text: `TOKEN=${HEX32}` }] }
    assert.equal(Core.redactMessage(assistant, []).value, assistant)
  })
})

describe("known secret parsing", () => {
  it("collects secret-named values from rc, json, netrc and url sources", () => {
    const rc = `export MY_SERVICE_TOKEN="${HEX32}"\nexport PATH=/usr/bin\nAPP_URL=http://x\nAPP_REGION=eu-west-1`
    const json = JSON.stringify({ anthropic: { type: "oauth", access: "acc" + "1234567890", refresh: "ref" + "1234567890" } })
    const known = Core.toKnownSecrets([
      ...Core.parseKeyValueLines(rc),
      ...Core.parseJsonStrings(json),
      ...Core.parseNetrc("machine x login me password pW-12345678"),
      ...Core.parseUrlPasswords("https://me:tok%2Fen12345@github.com"),
    ])
    assert.deepEqual(
      [...known].sort(),
      [HEX32, "acc1234567890", "pW-12345678", "ref1234567890", "tok%2Fen12345", "tok/en12345"].sort(),
    )
  })
})

describe("isSecretPath", () => {
  const secret = [
    "apps/client/.env.local",
    ".env",
    "apps/client/.env*",
    ".envrc",
    "~/.zprofile",
    "$HOME/.npmrc",
    "/Users/me/.aws/credentials",
    "~/.ssh/id_ed25519",
    "~/.ssh/config",
    "~/.config/gh/hosts.yml",
    "~/.pi/agent/auth.json",
    "certs/server.pem",
    "tls.key",
  ]
  const safe = ["apps/client/.env.example", ".env.schema", "~/.ssh/id_ed25519.pub", "src/env.ts", "process.env", "README.md"]
  for (const p of secret) it(`secret: ${p}`, () => assert.equal(Core.isSecretPath(p, ctx), true))
  for (const p of safe) it(`safe: ${p}`, () => assert.equal(Core.isSecretPath(p, ctx), false))
})

describe("checkCommand", () => {
  const blocked = [
    "cat apps/client/.env.local",
    "head -5 ~/.zprofile",
    "rtk read ~/.zprofile --max-lines 5",
    "sed -n 1,20p .env",
    "cd x && tail -f .env.local",
    "cat < .env",
    "echo $(cat ~/.npmrc)",
    "sudo cat /Users/me/.aws/credentials",
    "env",
    "printenv",
    "env | sort",
    "export -p",
    "set",
    "diff .env.local .env.example",
    "jq . ~/.pi/agent/auth.json",
  ]
  const allowed = [
    "grep -c '^MY_API_KEY=' apps/client/.env.local",
    "rtk grep FEATURE_ENABLED apps/client/.env.local",
    "sed -i '' 's/^FOO=.*/FOO=bar/' .env.local",
    "cat >> ~/.zprofile <<'EOF'\nexport X=1\nEOF",
    "echo 'X=1' >> .env.local",
    "cat apps/client/.env.example",
    "ls -a apps/client",
    "source ~/.zprofile && pnpm dev",
    "printenv FEATURE_ENABLED",
    "env FOO=1 pnpm test",
    "set -euo pipefail",
    "cat README.md | grep env",
    "rg -n 'MY_API_KEY' packages",
  ]
  for (const c of blocked) it(`blocks: ${c.split("\n")[0]}`, () => assert.equal(Core.checkCommand(c, ctx).kind, "block"))
  for (const c of allowed) it(`allows: ${c.split("\n")[0]}`, () => assert.equal(Core.checkCommand(c, ctx).kind, "allow"))
})

describe("checkRead", () => {
  it("blocks reading a secret file and allows source files", () => {
    assert.equal(Core.checkRead("/Users/me/.zshrc", ctx).kind, "block")
    assert.equal(Core.checkRead("src/index.ts", ctx).kind, "allow")
  })
})

describe("checkWrite — redaction markers", () => {
  it("blocks writing a marker over real content", () => {
    assert.equal(Core.checkWrite("KEY=[REDACTED:assignment]", "KEY=abc").kind, "block")
  })
  it("allows text without new markers", () => {
    assert.equal(Core.checkWrite("KEY=abc", "").kind, "allow")
    assert.equal(Core.checkWrite("a [REDACTED:jwt] b", "[REDACTED:jwt]").kind, "allow")
  })
})
