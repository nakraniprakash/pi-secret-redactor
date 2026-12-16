// secret-guard sources — reads the secret values present on this machine so they can be redacted
// by exact match. Values stay in memory only; nothing here logs or returns them anywhere else.

import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import * as Core from "./core.ts"

type Parser = (text: string) => Core.NamedValue[]

interface SourceFile {
  readonly path: string
  readonly parse: Parser
}

const HOME_FILES: readonly (readonly [string, Parser])[] = [
  [".zprofile", Core.parseKeyValueLines],
  [".zshrc", Core.parseKeyValueLines],
  [".zshenv", Core.parseKeyValueLines],
  [".zlogin", Core.parseKeyValueLines],
  [".bashrc", Core.parseKeyValueLines],
  [".bash_profile", Core.parseKeyValueLines],
  [".profile", Core.parseKeyValueLines],
  [".npmrc", Core.parseKeyValueLines],
  [".yarnrc.yml", Core.parseKeyValueLines],
  [".pypirc", Core.parseKeyValueLines],
  [".netrc", Core.parseNetrc],
  [".git-credentials", Core.parseUrlPasswords],
  [".aws/credentials", Core.parseKeyValueLines],
  [".config/gh/hosts.yml", Core.parseKeyValueLines],
  [".docker/config.json", Core.parseJsonStrings],
  [".pi/agent/auth.json", Core.parseJsonStrings],
]

const SKIP_DIRS = new Set(["node_modules", ".git", ".next", ".turbo", "dist", "build", "coverage", ".pnpm-store"])
const MAX_DEPTH = 4

/** `.env*` files under `root`, a few levels deep (monorepo apps/* and packages/*). */
function findEnvFiles(root: string, depth = 0): string[] {
  let entries
  try {
    entries = readdirSync(root, { withFileTypes: true })
  } catch {
    return []
  }
  return entries.flatMap((entry) => {
    const path = join(root, entry.name)
    if (entry.isFile() && entry.name.startsWith(".env")) return [path]
    if (entry.isDirectory() && depth < MAX_DEPTH && !SKIP_DIRS.has(entry.name)) return findEnvFiles(path, depth + 1)
    return []
  })
}

function readEntries({ path, parse }: SourceFile): Core.NamedValue[] {
  try {
    return parse(readFileSync(path, "utf8"))
  } catch {
    return [] // missing or unreadable: nothing to learn
  }
}

export interface LoadInput {
  readonly home: string
  readonly cwd: string
  readonly env: Readonly<Record<string, string | undefined>>
}

export function loadKnownSecrets({ home, cwd, env }: LoadInput): Core.KnownSecrets {
  const files: SourceFile[] = [
    ...HOME_FILES.map(([rel, parse]) => ({ path: join(home, rel), parse })),
    ...findEnvFiles(cwd).map((path) => ({ path, parse: Core.parseKeyValueLines })),
  ]
  const fromEnv = Object.entries(env).flatMap(([name, value]) => (value === undefined ? [] : [{ name, value }]))
  return Core.toKnownSecrets([...fromEnv, ...files.flatMap(readEntries)])
}
