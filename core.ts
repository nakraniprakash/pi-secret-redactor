// secret-guard core — pure logic. No Pi import, no fs, no process, no timers.
//
// Two jobs:
//   1. redact*  — replace secrets in text / tool results / messages with [REDACTED:<kind>]
//   2. check*   — decide whether a tool call would print a secret file (gate)

import { basename, isAbsolute, normalize, resolve } from "node:path"

// ───────────────────────────── redaction ─────────────────────────────

export const marker = (kind: string): string => `[REDACTED:${kind}]`

export const WITHHELD_TEXT =
  "[secret-guard: output withheld because redaction failed. Nothing from this tool result reached the model.]"

/** Secret values known on this machine, longest first. Matched exactly. */
export type KnownSecrets = readonly string[]

export interface Redacted<T> {
  readonly value: T
  readonly count: number
}

/** Words of a name that mark its value as secret. Matched per word, so `passengers` is not `pass`. */
const SECRET_WORDS = new Set([
  "key", "token", "secret", "password", "passwd", "pwd", "pass", "passphrase", "auth", "authorization",
  "credential", "credentials", "private", "cookie", "signature", "salt", "apikey", "accesskey",
  "secretkey", "privatekey", "authtoken", "accesstoken", "refreshtoken", "clientsecret",
])
const PASSWORD_WORDS = new Set(["password", "passwd", "pwd", "pass", "passphrase"])
const PLACEHOLDER_RE =
  /REDACTED|\*{3,}|^<.*>$|^\$|^%|^\{\{|^x{3,}$|change[_-]?me|your[_-]|placeholder|dummy|example|sample|fake|mock|fixture|test|^\.{3}$|^(null|none|nil)$/i
const BOOLEANISH_RE = /^(true|false|yes|no|on|off|undefined)$/i
const IDENTIFIER_PATH_RE = /^[A-Za-z_$][\w$-]*(?:\.[A-Za-z_$][\w$-]*)*$/
/** A word-like part: `cache`, `USERS`, `Stage`, `v1`, `12`, `s3`. Random mixed case (`PqLmZn`) is not. */
const WORD_SEGMENT_RE = /^(?:(?:[a-z]+|[A-Z]+|[A-Z][a-z]+)\d{0,3}|\d{1,3}|[A-Za-z]{0,3}\d{1,3}[A-Za-z]{0,3})$/
const URL_RE = /^([a-z][a-z0-9+.-]*:\/\/|data:)/i
/** Characters that only show up in code: generics, optional chaining, templates, unions, calls. */
const CODE_RE = /[<>()|[\]]|\?\.|\$\{/
const PUBLIC_KEY_RE = /^pk_(live|test)_/ // Stripe publishable keys are public by design

function nameWords(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length > 0)
}

export function isSecretName(name: string): boolean {
  const words = nameWords(name)
  if (words.length === 1 && (words[0] === "key" || words[0] === "keys")) return false // React keys, map keys
  return words.some((w) => SECRET_WORDS.has(w))
}

function isPasswordName(name: string): boolean {
  return nameWords(name).some((w) => PASSWORD_WORDS.has(w))
}

/** Words joined by separators: cache keys, CSS vars, i18n keys, E2E_API_TOKEN references. */
function isWordy(value: string): boolean {
  const segments = value.replace(/^-+/, "").split(/[-_:./]+/).filter((s) => s.length > 0)
  return segments.length >= 2 && segments.every((s) => WORD_SEGMENT_RE.test(s))
}

function charClasses(value: string): number {
  return [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(value)).length
}

/** Shannon entropy in bits per character. */
function entropy(value: string): number {
  const counts = new Map<string, number>()
  for (const c of value) counts.set(c, (counts.get(c) ?? 0) + 1)
  let bits = 0
  for (const n of counts.values()) bits -= (n / value.length) * Math.log2(n / value.length)
  return bits
}

function unquote(value: string): string {
  const first = value[0]
  if (value.length >= 2 && (first === '"' || first === "'" || first === "`") && value.endsWith(first)) {
    return value.slice(1, -1)
  }
  return value
}

/**
 * Whether `rawValue`, assigned to a secret-looking `name`, looks like a real secret rather than
 * code, a placeholder, a path, a URL or a flag. `minLength` overrides the default floor.
 */
export function isLikelySecret(rawValue: string, name: string, minLength?: number): boolean {
  const value = unquote(rawValue.trim())
  if (value.length === 0 || /\s/.test(value)) return false
  if (PLACEHOLDER_RE.test(value) || BOOLEANISH_RE.test(value) || PUBLIC_KEY_RE.test(value)) return false
  if (URL_RE.test(value)) return false // URL passwords have their own rule
  if (/^[!~./\\{[]/.test(value) || CODE_RE.test(value)) return false // paths, code
  if (/^\d+$/.test(value)) return false // ports, counts, ids
  if (IDENTIFIER_PATH_RE.test(value) && !/\d/.test(value)) return false // env.X, z.string, SomeType
  if (isWordy(value)) return false
  if (isPasswordName(name)) {
    // a real password mixes character kinds; 'Password1' and 'abcd1234' are test fixtures
    const classes = charClasses(value)
    return (value.length >= 10 && classes >= 3) || (value.length >= 16 && classes >= 2)
  }
  // tokens and keys are long, contain digits and look random
  return value.length >= (minLength ?? 16) && /\d/.test(value) && entropy(value) >= 3
}

interface TokenPattern {
  readonly kind: string
  readonly re: RegExp
  /** Text kept before the marker (e.g. the auth scheme). */
  readonly keep?: (match: RegExpExecArray) => string
}

const TOKEN_PATTERNS: readonly TokenPattern[] = [
  {
    kind: "private-key",
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  },
  { kind: "aws-access-key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { kind: "github-token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/g },
  { kind: "gitlab-token", re: /\bglpat-[A-Za-z0-9_-]{20,}/g },
  { kind: "slack-token", re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g },
  { kind: "stripe-key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { kind: "llm-api-key", re: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/g },
  { kind: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{35}/g },
  { kind: "npm-token", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { kind: "jwt", re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  {
    kind: "auth-header",
    re: /\b(Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{16,}/g,
    keep: (m) => `${m[1]} `,
  },
  {
    kind: "url-password",
    re: /\b([a-z][a-z0-9+.-]*:\/\/[^\s:/@'"]+:)([^\s@/'"]+)@/gi,
    keep: (m) => m[1] ?? "",
  },
]

// name (optionally quoted, optionally --flag) then = / : / := then the value
const ASSIGNMENT_RE =
  /(?<![\w$])((?:--)?["'`]?([A-Za-z_][\w.-]*)["'`]?[ \t]*(?::=|=|:)[ \t]*)("[^"\n]*"|'[^'\n]*'|`[^`\n]*`|[^\s"'`,;)}\]]+)/g

function replaceAll(text: string, re: RegExp, replacer: (m: RegExpExecArray) => string | null): Redacted<string> {
  let count = 0
  let out = ""
  let last = 0
  re.lastIndex = 0
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    if (m[0].length === 0) {
      re.lastIndex++
      continue
    }
    const replacement = replacer(m)
    if (replacement === null) continue
    out += text.slice(last, m.index) + replacement
    last = m.index + m[0].length
    count++
  }
  return count === 0 ? { value: text, count: 0 } : { value: out + text.slice(last), count }
}

/** Redact every secret in `text`: known values, token shapes, URL passwords, secret assignments. */
export function redactText(text: string, known: KnownSecrets): Redacted<string> {
  let value = text
  let count = 0

  for (const secret of known) {
    if (!value.includes(secret)) continue
    const parts = value.split(secret)
    count += parts.length - 1
    value = parts.join(marker("known-value"))
  }

  for (const pattern of TOKEN_PATTERNS) {
    const r = replaceAll(value, pattern.re, (m) => {
      if (pattern.kind === "url-password" && /^(\$|\[REDACTED)/.test(m[2] ?? "")) return null
      const suffix = pattern.kind === "url-password" ? "@" : ""
      return `${pattern.keep?.(m) ?? ""}${marker(pattern.kind)}${suffix}`
    })
    value = r.value
    count += r.count
  }

  const assignments = replaceAll(value, ASSIGNMENT_RE, (m) => {
    const prefix = m[1] ?? ""
    const name = m[2] ?? ""
    const raw = m[3] ?? ""
    if (!isSecretName(name) || !isLikelySecret(raw, name)) return null
    const quote = raw[0] === '"' || raw[0] === "'" || raw[0] === "`" ? raw[0] : ""
    return `${prefix}${quote}${marker("assignment")}${quote}`
  })

  return { value: assignments.value, count: count + assignments.count }
}

function isImageBlock(value: object): boolean {
  return "type" in value && value.type === "image"
}

/**
 * Redact every string inside `value`, keeping its shape. Image blocks are left alone: their base64
 * data is not text and a token pattern could corrupt it.
 */
export function redactDeep<T>(value: T, known: KnownSecrets): Redacted<T> {
  const r = redactUnknown(value, known)
  // SAFETY: redactUnknown rebuilds the same shape, replacing strings with strings only, and returns the input itself when nothing changed.
  return { value: r.value as T, count: r.count }
}

function redactUnknown(value: unknown, known: KnownSecrets): Redacted<unknown> {
  if (typeof value === "string") return redactText(value, known)
  if (Array.isArray(value)) {
    let count = 0
    const items = value.map((item) => {
      const r = redactUnknown(item, known)
      count += r.count
      return r.value
    })
    return count === 0 ? { value, count } : { value: items, count }
  }
  if (typeof value === "object" && value !== null && !isImageBlock(value)) {
    let count = 0
    const entries = Object.entries(value).map(([key, item]) => {
      const r = redactUnknown(item, known)
      count += r.count
      return [key, r.value] as const
    })
    return count === 0 ? { value, count } : { value: Object.fromEntries(entries), count }
  }
  return { value, count: 0 }
}

interface RoleMessage {
  readonly role: string
}

/** Roles whose content is ours to redact; assistant/system carry provider signatures we must not alter. */
const REDACTED_ROLES = new Set(["user", "toolResult", "bashExecution", "custom", "branchSummary", "compactionSummary"])

export function redactMessage<M extends RoleMessage>(message: M, known: KnownSecrets): Redacted<M> {
  if (!REDACTED_ROLES.has(message.role)) return { value: message, count: 0 }
  return redactDeep(message, known)
}

// ─────────────────────── known secrets: parsing ───────────────────────

export interface NamedValue {
  readonly name: string
  readonly value: string
}

/** `NAME=value`, `export NAME="value"`, `name: value`, `name = value` lines (dotenv, shell rc, ini, yaml). */
export function parseKeyValueLines(text: string): NamedValue[] {
  const out: NamedValue[] = []
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+|-\s+)?([^\s=:#]+)\s*(?:=|:)\s*(.*?)\s*$/.exec(line)
    if (m === null) continue
    const name = m[1] ?? ""
    let value = m[2] ?? ""
    if (value.startsWith('"') || value.startsWith("'")) {
      const end = value.indexOf(value[0] ?? "", 1)
      value = end > 0 ? value.slice(1, end) : value.slice(1)
    } else {
      value = value.replace(/\s+#.*$/, "")
    }
    out.push({ name, value })
  }
  return out
}

/** Every string leaf of a JSON document, named by its key. */
export function parseJsonStrings(text: string): NamedValue[] {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch {
    return []
  }
  const out: NamedValue[] = []
  const walk = (node: unknown, name: string): void => {
    if (typeof node === "string") out.push({ name, value: node })
    else if (Array.isArray(node)) for (const item of node) walk(item, name)
    else if (typeof node === "object" && node !== null) for (const [k, v] of Object.entries(node)) walk(v, k)
  }
  walk(doc, "")
  return out
}

/** `password <value>` pairs from a .netrc. */
export function parseNetrc(text: string): NamedValue[] {
  const words = text.split(/\s+/)
  const out: NamedValue[] = []
  words.forEach((word, i) => {
    const next = words[i + 1]
    if ((word === "password" || word === "passwd") && next !== undefined) out.push({ name: "password", value: next })
  })
  return out
}

/** Passwords inside `scheme://user:password@host` URLs (.git-credentials, connection strings). */
export function parseUrlPasswords(text: string): NamedValue[] {
  const out: NamedValue[] = []
  for (const m of text.matchAll(/[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:([^\s@/]+)@/gi)) {
    const value = m[1]
    if (value !== undefined) out.push({ name: "password", value: decodeURIComponentSafe(value) }, { name: "password", value })
  }
  return out
}

function decodeURIComponentSafe(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

const KNOWN_MIN_LENGTH = 8
/** JSON auth files name tokens `access` / `refresh`; treat those keys as secret too. */
const JSON_TOKEN_KEY_RE = /^(access|refresh|auth|id_token)$/i

/** Keep the secret-named entries whose values look real; longest first so overlaps redact whole. */
export function toKnownSecrets(entries: readonly NamedValue[]): KnownSecrets {
  const values = new Set<string>()
  for (const { name, value } of entries) {
    const v = value.trim()
    if (!(isSecretName(name) || JSON_TOKEN_KEY_RE.test(name))) continue
    if (!isLikelySecret(v, name, KNOWN_MIN_LENGTH)) continue
    values.add(v)
  }
  return [...values].sort((a, b) => b.length - a.length)
}

// ───────────────────────────── gate ─────────────────────────────

export type GateDecision = { readonly kind: "allow" } | { readonly kind: "block"; readonly reason: string }

export interface PathContext {
  readonly home: string
  readonly cwd: string
}

const ALLOW: GateDecision = { kind: "allow" }

const SECRET_BASENAMES = new Set([
  ".zprofile",
  ".zshrc",
  ".zshenv",
  ".zlogin",
  ".bashrc",
  ".bash_profile",
  ".profile",
  ".npmrc",
  ".yarnrc",
  ".yarnrc.yml",
  ".netrc",
  ".pgpass",
  ".pypirc",
  ".git-credentials",
  ".gitconfig",
])
const ENV_FILE_ALLOWED_SUFFIX_RE = /\.(example|sample|template|schema|dist|defaults)$/i

function expandPath(token: string, ctx: PathContext): string {
  const expanded = token
    .replace(/^~(?=$|\/)/, ctx.home)
    .replace(/^\$\{?HOME\}?(?=$|\/)/, ctx.home)
  return normalize(isAbsolute(expanded) ? expanded : resolve(ctx.cwd, expanded))
}

/** Whether `path` (absolute or relative to cwd; `~` and `$HOME` expanded) is a file that holds secrets. */
export function isSecretPath(path: string, ctx: PathContext): boolean {
  if (path.trim() === "") return false
  const abs = expandPath(path, ctx)
  const base = basename(abs)
  if (/^\.env/.test(base) && !ENV_FILE_ALLOWED_SUFFIX_RE.test(base)) return true
  if (SECRET_BASENAMES.has(base)) return true
  if (/^credentials/i.test(base)) return true
  if (/\.(pem|key|p12|pfx|jks|keystore)$/i.test(base)) return true
  if (/^id_(rsa|dsa|ecdsa|ed25519)/.test(base) && !base.endsWith(".pub")) return true
  const home = normalize(ctx.home)
  if (!abs.startsWith(`${home}/`)) return false
  const rel = abs.slice(home.length + 1)
  if (/^\.(aws|gnupg)(\/|$)/.test(rel)) return true
  if (/^\.ssh(\/|$)/.test(rel) && !rel.endsWith(".pub")) return true
  if (/^\.config\/gh(\/|$)/.test(rel)) return true
  return rel === ".docker/config.json" || rel === ".kube/config" || rel === ".pi/agent/auth.json"
}

function blockReason(what: string): string {
  return (
    `secret-guard: blocked — ${what} holds secrets and this would print it into the session. ` +
    "To check whether a key is set, count it without printing it (e.g. grep -c '^NAME=' <file>); " +
    "to change it, edit in place (sed -i / edit tool). Tool output is redacted either way."
  )
}

export function checkRead(path: string, ctx: PathContext): GateDecision {
  return isSecretPath(path, ctx) ? { kind: "block", reason: blockReason(path) } : ALLOW
}

/**
 * Blocks writing a redaction marker over real content: the agent saw `[REDACTED:…]` in its context and
 * would save that literal over the real secret. Allowed when the replaced text already has as many markers.
 */
export function checkWrite(newText: string, oldText: string): GateDecision {
  const count = (t: string): number => t.split("[REDACTED:").length - 1
  if (count(newText) <= count(oldText)) return ALLOW
  return {
    kind: "block",
    reason:
      "secret-guard: blocked — this write contains a [REDACTED:…] marker, which would overwrite the real secret " +
      "with the placeholder. Keep the original value: edit only the lines around it (edit tool with a small " +
      "oldText that excludes the secret), or ask the user to set the value.",
  }
}

/** Commands that print a file argument to stdout. `read` covers rtk's `rtk read`. */
const PRINTERS = new Set([
  "cat", "bat", "batcat", "less", "more", "most", "head", "tail", "tac", "nl", "strings", "xxd", "od",
  "hexdump", "hd", "base64", "awk", "gawk", "mawk", "cut", "sort", "uniq", "column", "fold", "paste",
  "pr", "jq", "yq", "diff", "cmp", "comm", "read",
])
/** Words that run the next word as the command. */
const WRAPPERS = new Set(["sudo", "command", "builtin", "exec", "nice", "nohup", "time", "xargs", "rtk", "env"])

type ShellToken = { readonly kind: "word"; readonly text: string } | { readonly kind: "op" }

function tokenize(command: string): ShellToken[] {
  const tokens: ShellToken[] = []
  let word = ""
  let inWord = false
  const flush = (): void => {
    if (inWord) tokens.push({ kind: "word", text: word })
    word = ""
    inWord = false
  }
  for (let i = 0; i < command.length; i++) {
    const c = command[i] ?? ""
    if (c === "'") {
      const end = command.indexOf("'", i + 1)
      word += command.slice(i + 1, end === -1 ? undefined : end)
      inWord = true
      i = end === -1 ? command.length : end
    } else if (c === '"') {
      let j = i + 1
      while (j < command.length && command[j] !== '"') {
        if (command[j] === "\\") j++
        word += command[j] ?? ""
        j++
      }
      inWord = true
      i = j
    } else if (c === "\\") {
      word += command[i + 1] ?? ""
      inWord = true
      i++
    } else if (/\s/.test(c) && c !== "\n") {
      flush()
    } else if ("|&;()`\n".includes(c) || (c === "$" && command[i + 1] === "(")) {
      flush()
      tokens.push({ kind: "op" })
      if (c === "$") i++
    } else if (c === "<" || c === ">") {
      flush() // `cat < .env` — the next word is a normal argument for our purposes
    } else {
      word += c
      inWord = true
    }
  }
  flush()
  return tokens
}

function segments(tokens: readonly ShellToken[]): string[][] {
  const out: string[][] = [[]]
  for (const t of tokens) {
    if (t.kind === "op") out.push([])
    else out[out.length - 1]?.push(t.text)
  }
  return out.filter((s) => s.length > 0)
}

/** Drop heredoc bodies and output-redirect targets: writing into a secret file prints nothing. */
function stripWrites(command: string): string {
  return command
    .replace(/<<-?[ \t]*(['"]?)(\w+)\1[^\n]*\n[\s\S]*?\n[ \t]*\2[ \t]*(?=\n|$)/g, "")
    .replace(/(?:\d|&)?>>?[ \t]*(?:"[^"]*"|'[^']*'|[^\s;|&)]+)/g, "")
}

function commandWord(words: readonly string[]): { readonly cmd: string; readonly args: readonly string[] } | null {
  let i = 0
  while (i < words.length) {
    const w = words[i] ?? ""
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) i++
    else if (WRAPPERS.has(w) && i + 1 < words.length) {
      i++
      while (i < words.length && (words[i] ?? "").startsWith("-")) i++ // wrapper options
    } else break
  }
  const cmd = words[i]
  return cmd === undefined ? null : { cmd: basename(cmd), args: words.slice(i + 1) }
}

const ENV_DUMP_RE = /^(env|printenv)$/
/** With no names, these print every (exported) variable. */
const VAR_DUMPERS = new Set(["export", "declare", "typeset"])

/** Whether running `command` would print a secret file or the whole environment. */
export function checkCommand(command: string, ctx: PathContext): GateDecision {
  for (const words of segments(tokenize(stripWrites(command)))) {
    const first = words[0] ?? ""
    const rest = words.slice(1)
    if (ENV_DUMP_RE.test(first) && rest.every((w) => w.startsWith("-"))) {
      return { kind: "block", reason: blockReason("the full environment") }
    }
    const dumpsAll =
      (VAR_DUMPERS.has(first) && rest.every((w) => w.startsWith("-"))) || (first === "set" && rest.length === 0)
    if (dumpsAll) return { kind: "block", reason: blockReason("the full environment") }

    const parsed = commandWord(words)
    if (parsed === null) continue
    const inPlace = parsed.args.some((w) => /^(-i|--in-place)/.test(w))
    const prints = PRINTERS.has(parsed.cmd) || (parsed.cmd === "sed" && !inPlace)
    if (!prints) continue
    const secretArg = parsed.args
      .flatMap((w) => [w, ...w.split("=").slice(1)])
      .find((w) => !w.startsWith("-") && isSecretPath(w, ctx))
    if (secretArg !== undefined) return { kind: "block", reason: blockReason(secretArg) }
  }
  return ALLOW
}
