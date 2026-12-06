// test-opencode-plugin.mjs — model-free replay of the OpenCode rust-tools-guard plugin (GB-276 item 3).
// Loads the plugin, hands it a stub ctx whose tool.hook('execute.before') captures the handler, then calls
// the handler with the OpenCode event shape {tool, sessionID, agent, messageID, id, input} and asserts:
// blocked cases throw with the guard message (naming the file); allowed cases return. Needs Node >= 23.6
// (type stripping for the .ts plugin); Bun is shimmed because the plugin calls Bun.spawn.
// Usage: PLUGIN=<path> node test-opencode-plugin.mjs   (exit 0 = all PASS). Prints "N/M opencode cases".
import { spawn } from "node:child_process"
import { mkdtempSync, writeFileSync, rmSync } from "node:fs"
import { tmpdir, homedir } from "node:os"
import { join } from "node:path"
import { pathToFileURL } from "node:url"

globalThis.Bun = {
  spawn(argv, opts) {
    const p = spawn(argv[0], argv.slice(1), { stdio: ["pipe", "ignore", "pipe"] })
    opts.stdin.text().then((t) => p.stdin.end(t))
    return {
      exited: new Promise((r) => p.on("close", (c) => r(c ?? 1))),
      stderr: new ReadableStream({
        start(c) { p.stderr.on("data", (d) => c.enqueue(d)); p.stderr.on("end", () => c.close()) },
      }),
      kill: () => p.kill(),
    }
  },
}

const plugin = process.env.PLUGIN || join(homedir(), ".config/opencode/plugins/rust-tools-guard.ts")
const work = mkdtempSync(join(tmpdir(), "gb276-oc."))
const f = join(work, "f.txt")
writeFileSync(f, "alpha\nbeta\ngamma\n")

let handler
const ctx = { location: { directory: work }, tool: { hook: (n, h) => { if (n === "execute.before") handler = h } } }
const mod = await import(pathToFileURL(plugin).href)
await mod.default.setup(ctx)
if (!handler) { console.log("FAIL no execute.before handler captured"); process.exit(1) }

// name, tool, input, expect (block|allow)
const sh = (command) => ({ command })
const CASES = [
  ["oc-no-match", "shell", sh(`sd 'zzz' Y ${f}`), "block"],
  ["oc-match", "shell", sh(`sd 'beta' B ${f}`), "allow"],
  ["oc-fixed-no-match", "shell", sh(`sd -F 'zzz' Y ${f}`), "block"],
  ["oc-preview", "shell", sh(`sd -p 'zzz' Y ${f}`), "allow"],
  ["oc-chain-second-nomatch", "shell", sh(`sd alpha A ${f} && sd nope B ${f}`), "block"],
  ["oc-unrelated", "shell", sh("echo hello"), "allow"],
  ["oc-ls-blocked", "shell", sh("ls"), "block"],
  ["oc-unknown-tool", "read", { path: f }, "allow"],
]
let pass = 0
for (const [name, tool, input, want] of CASES) {
  let threw = null
  try { await handler({ tool, sessionID: "s", agent: "a", messageID: "m", id: "i", input }) } catch (e) { threw = String(e?.message ?? e) }
  let ok = want === "block" ? threw !== null : threw === null
  if (ok && want === "block" && !name.startsWith("oc-ls") && !threw.includes(f)) ok = false
  if (ok) pass++
  console.log(`${ok ? "PASS" : "FAIL"} ${name} (${threw === null ? "returned" : "threw"}, want ${want})`)
}
rmSync(work, { recursive: true, force: true })
console.log(`${pass}/${CASES.length} opencode cases`)
process.exit(pass === CASES.length ? 0 : 1)
