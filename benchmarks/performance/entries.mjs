import { strict as assert } from "node:assert"
import { randomBytes } from "node:crypto"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"
const [bin, size = "2000", traces] = process.argv.slice(2), before = resolve(bin), count = +size
let out
const B = 25
const dir = mkdtempSync("/tmp/entries-"), secret = randomBytes(32).toString("hex"), Q = "?orgId=org_demo&environmentId=dev"
const F = ["party", "amount", "lines", "note", "source", "secret"], slots = Array.from({ length: B }, (_, i) => "r" + i)
const act = (id, names, pin) => `export const ${id} = Norn.action(ledger, { id: "${id}", ${pin ? "pins" : "produces"}: { ${names.map((n) => n + ": Entry").join(", ")} },
  input: { ${F.map((f) => `${f}: Entry.properties.${f}`).join(", ")} },
  decide: (ctx) => ({ write: { ${names.map((n) => `${n}: { ${pin ? "" : "number: ctx.input.party, "}${F.map((f) => `${f}: ctx.input.${f}`).join(", ")} }`).join(", ")} } }) })`
writeFileSync(dir + "/token", secret, { mode: 0o600 })
writeFileSync(dir + "/ledger.ts", `import { Norn, T, marking } from "@norn/authoring/v2"
export const ledger = Norn.domain({ namespace: "ledger", version: "1.0.0", scope: ["org", "environment"], access: "ledger.desk" })
export const Entry = Norn.object(ledger, { name: "Entry", implements: ["commerce.Order"], properties: {
  number: T.text({ maxBytes: 128 }), party: T.text({ maxBytes: 128 }), amount: T.decimal({ scale: 2, lo: "0", hi: "1000000.00" }),
  lines: T.int({ lo: 0, hi: 1000 }), note: T.text({ maxBytes: 64 }), source: marking("ledger.review", T.text({ maxBytes: 64 })), secret: marking("ledger.private", T.text({ maxBytes: 64 })) } })
${act("add_many", slots)}
${act("change_many", slots, true)}
${act("change", ["entry"], true)}
export const desk = Norn.access(ledger, { id: "desk", grants: { clerk: [add_many, change_many, change] }, roles: ["clerk"], reveal: { insider: ["ledger.review", "ledger.private"] } })
`)
const compiled = Bun.spawnSync([before, "compile", dir + "/ledger.ts", "--out", dir + "/set.json", "--org", "org_demo", "--env", "dev", "--no-cache"], { env: { ...process.env, HOME: dir }, stdout: "pipe", stderr: "pipe" })
if (compiled.exitCode) throw Error("compile " + (compiled.stdout + "" + compiled.stderr).slice(0, 1500))
const boot = async (exe, data) => {
  mkdirSync(dir + "/home", { recursive: true })
  const errors = `${dir}/err-${randomBytes(3).toString("hex")}`
  const child = Bun.spawn([exe, "serve", "--org", "org_demo", "--env", "dev", "--base", "foundation", "--artifacts", dir + "/set.json", "--data-dir", data, "--token-file", dir + "/token", "--bind", "127.0.0.1:0"], { env: { ...process.env, HOME: dir + "/home" }, stdout: Bun.file(errors + ".out"), stderr: Bun.file(errors) })
  const said = () => { try { return readFileSync(errors, "utf8") } catch { return "" } }
  let url
  for (let i = 0; i < 600 && !url; i++) { await Bun.sleep(100); url = said().match(/listening on (http:\S+)/)?.[1]; if (!url && child.exitCode !== null) throw Error("no start " + readFileSync(errors + ".out", "utf8").slice(0, 1500) + said().slice(-1500)) }
  if (!url) { child.kill(); throw Error("no start in a minute") }
  const ask = async (path, { actor = "clerk-1", roles = "member,clerk,reviewer,insider", body, any } = {}) => {
    const t = performance.now(), r = await fetch(url + path, { method: body ? "POST" : "GET", body: body && JSON.stringify(body), headers: { "x-norn-dev-token": secret, "x-norn-actor": actor, "x-norn-roles": roles, "content-type": "application/json" } }), text = await r.text()
    if (!any) assert.equal(r.status, 200, path + " " + text.slice(0, 500)); return { status: r.status, text, ms: performance.now() - t, value: JSON.parse(text) }
  }
  return { child, ask, stop: async () => { child.kill("SIGTERM"); await child.exited } }
}
const input = (n) => ({ party: "party " + (n % 97), amount: (n % 9973) + ".50", lines: n % 40, note: "note " + n, source: "source " + (n % 8), secret: "secret " + (n % 5) })
const id = (n) => "e" + String(n).padStart(7, "0")
const done = async (ask, action, names, at, n, actor) => assert.equal((await ask(`/v2/actions/ledger.${action}${Q}`, { actor, body: { ids: Object.fromEntries(names.map((s, i) => [s, id(at + i)])), input: input(n), idempotencyKey: action + "-" + n } })).value.ok, true)
const mid = (l) => +[...l].sort((a, b) => a - b)[l.length >> 1].toFixed(2), high = (l) => +[...l].sort((a, b) => a - b)[Math.ceil(l.length * 0.95) - 1].toFixed(2)
let running
try {
  running = await boot(before, dir + "/data")
  const t = performance.now()
  for (let at = 0; at < count; at += B) await done(running.ask, "add_many", slots, at, at)
  for (let at = 0; at < count / 2; at += B) await done(running.ask, "change_many", slots, at, count + at)
  for (let i = 0; i < 40; i++) await done(running.ask, "change", ["entry"], 7, 9_000_000 + i)
  await running.stop()
  running = await boot(before, dir + "/data")
  out = { count, cases: {} }
  const reads = { newest50: ["&limit=50"], newest100: ["&limit=100"], oneRecord: ["&objectType=ledger.Entry&id=" + id(7) + "&limit=50"] }
  if (process.env.ONLY) for (const name of Object.keys(reads)) if (!process.env.ONLY.split(",").includes(name)) delete reads[name]
  const after = process.env.AFTER && resolve(process.env.AFTER)
  if (after) {
    await running.stop()
    const seen = {}, rounds = {}
    for (let round = 0; round < 6; round++)
      for (const side of round % 2 ? ["after", "before"] : ["before", "after"]) {
        running = await boot(side === "after" ? after : before, dir + "/data")
        for (const [name, [path, as]] of Object.entries(reads)) {
          const full = "/v1/activity" + Q + path, times = []
          for (let i = 0; i < 5; i++) await running.ask(full, as)
          for (let i = 0; i < 40; i++) times.push((await running.ask(full, as)).ms)
          assert.deepEqual((await running.ask(full, as)).value.entries, (seen[name] ??= (await running.ask(full, as)).value.entries))
          ;((rounds[name] ??= { before: [], after: [] })[side]).push(mid(times))
        }
        await running.stop()
      }
    out.rounds = rounds
    for (const name of Object.keys(rounds)) out.cases[name] = { before: mid(rounds[name].before), after: mid(rounds[name].after) }
    running = undefined
    console.log(JSON.stringify(out, null, 1))
  } else for (const [name, [path, as]] of Object.entries(reads)) {
    const full = "/v1/activity" + Q + path
    for (let i = 0; i < 3; i++) await running.ask(full, as)
    const cpu = () => { const f = readFileSync(`/proc/${running.child.pid}/stat`, "utf8").split(") ")[1].split(" "); return (+f[11] + +f[12]) * 10 }
    const trace = Bun.spawn(["perf", "record", "-q", "-F", "1999", "-g", "--call-graph", "fp", "-p", String(running.child.pid), "-o", `${traces}/${count}-${name}.data`], { stdout: "ignore", stderr: "inherit" })
    await Bun.sleep(500)
    const times = [], began = Date.now(), used = cpu(); let entries
    while (Date.now() - began < 8000) { const got = await running.ask(full, as); times.push(got.ms); entries = got.value.entries.length }
    out.cases[name] = { entries, asked: times.length, middle: mid(times), p95: high(times), cpuMs: +((cpu() - used) / times.length).toFixed(2) }
    trace.kill("SIGINT"); await trace.exited
  }
  if (!after) console.log(JSON.stringify(out, null, 1))
} finally { await running?.stop(); rmSync(dir, { recursive: true, force: true }) }
