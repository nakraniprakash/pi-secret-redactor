// Run: npm test
// Fails if any file in this package holds a real secret from this machine, whole or split into
// concatenated parts ("abc" + "def"). On a machine without those secrets it passes trivially.
// Failure messages name the file and the secret's length only, never the value.
//
// Secrets come from the same sources the extension uses: env vars, dotfiles, and `.env*` files
// under this folder and the current folder. To also check `.env*` files elsewhere (e.g. the
// projects you develop in), list those folders in SECRET_GUARD_SCAN_ROOTS, separated by `:`.

import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { delimiter, dirname, join } from "node:path"
import { describe, it } from "node:test"
import { fileURLToPath } from "node:url"
import { loadKnownSecrets } from "./sources.ts"

const here = dirname(fileURLToPath(import.meta.url))
/** A fragment this long is enough of a secret to count as leaking it. */
const MIN_FRAGMENT = 12

function knownSecrets(): readonly string[] {
  const home = homedir()
  const extra = (process.env.SECRET_GUARD_SCAN_ROOTS ?? "").split(delimiter).filter((root) => root.length > 0)
  const roots = [here, process.cwd(), ...extra]
  const all = new Set<string>()
  for (const cwd of roots) for (const s of loadKnownSecrets({ home, cwd, env: process.env })) all.add(s)
  return [...all]
}

/** Remove the joins of string concatenation, so `"abc" + "def"` reads as `abcdef`. */
function joinConcatenations(text: string): string {
  return text.replace(/["'`]\s*\+\s*["'`]/g, "")
}

/**
 * The part of a secret worth matching in pieces. A JWT's header and payload are standard
 * base64 JSON (`eyJhbGciOiJIUzI1NiIs…` is in every HS256 token), so only its signature counts.
 */
function privatePart(secret: string): string {
  return /^eyJ[\w-]*\.[\w-]+\.[\w-]+$/.test(secret) ? (secret.split(".")[2] ?? "") : secret
}

/** A fragment that looks random: letters and digits, not a path or word. */
function isRandomFragment(fragment: string): boolean {
  return /\d/.test(fragment) && /[A-Za-z]/.test(fragment) && !fragment.includes("/")
}

function leaks(text: string, secret: string): boolean {
  const joined = joinConcatenations(text)
  if (text.includes(secret) || joined.includes(secret)) return true
  const part = privatePart(secret)
  for (let i = 0; i + MIN_FRAGMENT <= part.length; i++) {
    const fragment = part.slice(i, i + MIN_FRAGMENT)
    if (isRandomFragment(fragment) && joined.includes(fragment)) return true
  }
  return false
}

describe("no real secrets in this extension", () => {
  const secrets = knownSecrets()
  // every top-level file: code, README, LICENSE, package.json, .gitignore
  const files = readdirSync(here, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name)
  for (const file of files) {
    it(file, () => {
      const text = readFileSync(join(here, file), "utf8")
      const hits = secrets.filter((s) => leaks(text, s))
      assert.ok(
        hits.length === 0,
        `${file} contains ${hits.length} real secret(s) (lengths: ${hits.map((s) => s.length).join(", ")}). Replace them with invented values.`,
      )
    })
  }
})
