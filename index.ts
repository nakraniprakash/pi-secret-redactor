// secret-guard — hard block against secrets entering the session.
//
//   tool_call   refuses tool calls that would print a secret file or dump the environment (fails closed)
//   tool_result redacts every tool's output before the model sees it or the session saves it (fails closed)
//   message_end redacts user / `!cmd` / custom messages before the session saves them
//   context     redacts every message again right before each model request (last line of defence)
//
// Logic: ./core.ts (pure, tested in ./core.test.ts). Known secret values: ./sources.ts.
// Type-only Pi imports keep load fast.

import { readFileSync } from "node:fs"
import { homedir } from "node:os"
import { resolve } from "node:path"
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent"
import * as Core from "./core.ts"
import { loadKnownSecrets } from "./sources.ts"

const STATUS_KEY = "secret-guard"

function stringField(input: unknown, key: string): string | undefined {
  if (typeof input !== "object" || input === null) return undefined
  const value: unknown = Reflect.get(input, key)
  return typeof value === "string" ? value : undefined
}

function existing(path: string | undefined, cwd: string): string {
  if (path === undefined) return ""
  try {
    return readFileSync(resolve(cwd, path), "utf8")
  } catch {
    return "" // new file
  }
}

function gate(toolName: string, input: unknown, ctx: Core.PathContext): Core.GateDecision {
  if (toolName === "write") {
    const content = stringField(input, "content") ?? ""
    return Core.checkWrite(content, existing(stringField(input, "path"), ctx.cwd))
  }
  if (toolName === "edit") {
    const edits: unknown = typeof input === "object" && input !== null ? Reflect.get(input, "edits") : undefined
    const list = Array.isArray(edits) ? edits : [input] // legacy single oldText/newText
    for (const e of list) {
      const d = Core.checkWrite(stringField(e, "newText") ?? "", stringField(e, "oldText") ?? "")
      if (d.kind === "block") return d
    }
    return { kind: "allow" }
  }
  const path = toolName === "read" ? stringField(input, "path") : undefined
  if (path !== undefined) return Core.checkRead(path, ctx)
  const command = stringField(input, "command") // bash, and any tool that runs a shell command
  if (command !== undefined) return Core.checkCommand(command, ctx)
  return { kind: "allow" }
}

export default function (pi: ExtensionAPI) {
  let known: Core.KnownSecrets = []
  const home = homedir()

  const reload = (ctx: ExtensionContext): void => {
    try {
      known = loadKnownSecrets({ home, cwd: ctx.cwd, env: process.env })
      if (ctx.hasUI) ctx.ui.setStatus(STATUS_KEY, `🔒 ${known.length}`)
    } catch (error) {
      // Keep the previous set; pattern-based redaction still runs.
      if (ctx.hasUI) ctx.ui.notify(`secret-guard: could not load known secrets (${String(error)})`, "warning")
    }
  }

  pi.on("session_start", (_event, ctx) => reload(ctx))
  pi.on("agent_start", (_event, ctx) => reload(ctx))

  pi.on("tool_call", (event, ctx) => {
    try {
      const decision = gate(event.toolName, event.input, { home, cwd: ctx.cwd })
      if (decision.kind === "block") return { block: true, reason: decision.reason }
    } catch (error) {
      return { block: true, reason: `secret-guard: gate failed (${String(error)}), blocking to be safe` }
    }
  })

  pi.on("tool_result", (event, ctx) => {
    try {
      const content = Core.redactDeep(event.content, known)
      const details = Core.redactDeep(event.details, known)
      const structuredContent = Core.redactDeep(event.structuredContent, known)
      const count = content.count + details.count + structuredContent.count
      if (count === 0) return
      if (ctx.hasUI) ctx.ui.notify(`secret-guard: redacted ${count} secret(s) from ${event.toolName} output`, "warning")
      return { content: content.value, details: details.value, structuredContent: structuredContent.value }
    } catch {
      return {
        content: [{ type: "text", text: Core.WITHHELD_TEXT }],
        details: {},
        structuredContent: undefined,
        isError: true,
      }
    }
  })

  pi.on("message_end", (event, ctx) => {
    try {
      const r = Core.redactMessage(event.message, known)
      if (r.count > 0) return { message: r.value }
    } catch (error) {
      // The context hook below still guards the model; only the saved session is at risk.
      if (ctx.hasUI) ctx.ui.notify(`secret-guard: could not redact a saved message (${String(error)})`, "error")
    }
  })

  pi.on("context", (event, ctx) => {
    try {
      let count = 0
      const messages = event.messages.map((message) => {
        const r = Core.redactMessage(message, known)
        count += r.count
        return r.value
      })
      if (count > 0) return { messages }
    } catch (error) {
      // Pi sends the request unchanged when a handler throws, so stop the run instead.
      if (ctx.hasUI) ctx.ui.notify(`secret-guard: redaction failed, request aborted (${String(error)})`, "error")
      ctx.abort()
      return { messages: [] }
    }
  })
}
