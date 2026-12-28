import { randomBytes } from "node:crypto"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"

const here = import.meta.dirname
const [oldExe, newExe, work, readsText = "6000", roundsText = "2", mode = "record"] = process.argv.slice(2)
const reads = Number(readsText)
const rounds = Number(roundsText)
const HZ = 1999
const cases = [
  { name: "A", exe: oldExe, source: "desk-a.ts" },
  { name: "B", exe: newExe, source: "desk-a.ts" },
  { name: "C", exe: newExe, source: "desk-b.ts" },
]
const callers = [
  { name: "caller 1", id: "user:ada" },
  { name: "caller 2", id: "user:seed" },
  { name: "caller 3", id: "user:many" },
]
const scope = "?orgId=org_demo&environmentId=dev"

type Profile = { samples: number; lost: string; inclusive: Map<string, number>; own: Map<string, number> }
type Result = { round: number; name: string; caller: string; wall: number; cpu: number; profile?: Profile }

const median = (list: number[]) => {
  const sorted = [...list].sort((a, b) => a - b)
  const half = Math.floor(sorted.length / 2)
  return sorted.length % 2 ? sorted[half] : (sorted[half - 1] + sorted[half]) / 2
}

function short(name: string) {
  let out = ""
  for (let at = 0; at < name.length; at++) {
    if (!name.startsWith("::<", at)) {
      out += name[at]
      continue
    }
    let depth = 0
    for (at += 2; at < name.length; at++) {
      if (name[at] === "<") depth++
      if (name[at] === ">" && name[at - 1] !== "-") depth--
      if (depth === 0) break
    }
  }
  return out.replace(/::h[0-9a-f]{16}$/, "").replace(/\{closure#\d+\}/g, "{closure}")
}

export function fold(text: string, names: Map<string, string>) {
  const inclusive = new Map<string, number>()
  const own = new Map<string, number>()
  let samples = 0
  for (const block of text.split(/\n\s*\n/)) {
    const frames = block
      .split("\n")
      .map((line) => line.match(/^\s*[0-9a-f]+\s+(.+)$/)?.[1].trim())
      .filter((name) => name !== undefined)
      .map((name) => names.get(name) ?? name)
    if (!frames.length) continue
    samples++
    own.set(frames[0], (own.get(frames[0]) ?? 0) + 1)
    for (const name of new Set(frames)) inclusive.set(name, (inclusive.get(name) ?? 0) + 1)
  }
  return { samples, inclusive, own }
}

async function folded(file: string): Promise<Omit<Profile, "lost">> {
  const script = Bun.spawnSync(["perf", "script", "--no-inline", "-F", "ip,sym", "-i", file], { maxBuffer: 2 ** 31 - 1 })
  if (script.exitCode !== 0) throw new Error(`perf script: ${script.stderr.toString().slice(-800)}`)
  const text = script.stdout.toString()
  const raw = [...new Set([...text.matchAll(/^\s*[0-9a-f]+\s+(.+)$/gm)].map((found) => found[1].trim()))]
  const plain = Bun.spawnSync(["c++filt"], { stdin: Buffer.from(raw.join("\n") + "\n") }).stdout.toString().split("\n")
  return fold(text, new Map(raw.map((name, at) => [name, short(plain[at] ?? name)])))
}

async function measure(round: number, { name, exe, source }: (typeof cases)[number]): Promise<Result[]> {
  mkdirSync(work, { recursive: true })
  const root = mkdtempSync(join(work, "s-"))
  const token = randomBytes(32).toString("hex")
  writeFileSync(join(root, "token"), token, { mode: 0o600 })
  mkdirSync(join(root, "cell"))
  const engine = Bun.spawn(
    [exe, "serve", "--org", "org_demo", "--env", "dev", "--source", join(here, source), "--data-dir", join(root, "cell"), "--token-file", join(root, "token"), "--bind", "127.0.0.1:0", "--no-cache"],
    { stdout: "ignore", stderr: "pipe" },
  )
  try {
    const reader = engine.stderr.getReader()
    let said = ""
    let base: string | undefined
    while (!base) {
      const { done, value } = await reader.read()
      if (done) throw new Error(`did not start: ${said.slice(-900)}`)
      said += new TextDecoder().decode(value)
      base = said.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/)?.[1]
    }
    void (async () => {
      while (!(await reader.read()).done);
    })()
    const as = (id: string) => ({ "x-norn-dev-token": token, "x-norn-actor": id, "x-norn-roles": "member,clerk", "content-type": "application/json" })
    let key = 0
    const act = async (action: string, ids: object, input: object) => {
      const body = JSON.stringify({ ids, input, idempotencyKey: `${action}${key++}` })
      const answer = await fetch(`${base}/v2/actions/desk.${action}${scope}`, { method: "POST", headers: as("user:seed"), body })
      const text = await answer.text()
      if (answer.status !== 200) throw new Error(`${action} ${answer.status} ${text.slice(0, 300)}`)
    }
    const member = (id: string, person: string, role: string, ends: string | null = null) =>
      act("join", { member: id }, { person, role, status: "active", starts: "2020-01-01", ends })
    await member("m-ada", "user:ada", "owner")
    for (let n = 0; n < 500; n++) await member(`m${n}`, `user:p${n}`, "clerk")
    for (let n = 0; n < 10; n++) await member(`a-old${n}`, "user:many", "clerk", "2021-01-01")
    await member("z-new", "user:many", "clerk")
    await act("receive", { bin: "b0" }, { qty: 1 })
    const row = `${base}/v1/objects/desk.Bin/b0${scope}`
    const get = async (id: string) => {
      const began = performance.now()
      const answer = await fetch(row, { headers: as(id) })
      await answer.text()
      if (answer.status !== 200) throw new Error(`read ${answer.status}`)
      return performance.now() - began
    }
    const cpu = async () => {
      const fields = (await Bun.file(`/proc/${engine.pid}/stat`).text()).split(") ")[1].split(" ")
      return (Number(fields[11]) + Number(fields[12])) * 10
    }
    for (let n = 0; n < 500; n++) for (const caller of callers) await get(caller.id)
    const wall = new Map<string, number[]>(callers.map((caller) => [caller.name, []]))
    for (let n = 0; n < reads; n++)
      for (let k = 0; k < callers.length; k++) {
        const caller = callers[(n + k) % callers.length]
        wall.get(caller.name)?.push(await get(caller.id))
      }
    const results: Result[] = []
    for (const caller of callers) {
      const before = await cpu()
      for (let n = 0; n < reads; n++) await get(caller.id)
      const spent = (await cpu()) - before
      const result: Result = { round, name, caller: caller.name, wall: median(wall.get(caller.name) ?? []) * 1000, cpu: (spent * 1000) / reads }
      if (mode === "record") {
        const file = join(root, "perf.data")
        const perf = Bun.spawn(["perf", "record", "-q", "-e", "cpu-clock", "-F", String(HZ), "--call-graph", "dwarf,16384", "-m", "8M", "-p", String(engine.pid), "-o", file], { stdout: "ignore", stderr: "pipe" })
        await Bun.sleep(1500)
        if (perf.exitCode !== null) throw new Error(`perf record: ${(await new Response(perf.stderr).text()).slice(-800)}`)
        for (let n = 0; n < reads; n++) await get(caller.id)
        perf.kill("SIGINT")
        await perf.exited
        const lost = (await new Response(perf.stderr).text()).match(/lost [^\n]*/i)?.[0] ?? "none lost"
        result.profile = { ...(await folded(file)), lost }
        if (!result.profile.samples) throw new Error("perf recorded no samples")
        rmSync(file, { force: true })
      }
      results.push(result)
    }
    return results
  } finally {
    engine.kill()
    await engine.exited
    rmSync(root, { recursive: true, force: true })
  }
}

if (import.meta.main) {
  const results: Result[] = []
  for (let round = 0; round < rounds; round++)
    for (let step = 0; step < cases.length; step++) {
      const found = await measure(round, cases[(round + step) % cases.length])
      for (const { name, caller, wall, cpu, profile } of found)
        console.log(`round ${round + 1} ${name} ${caller}: wall ${wall.toFixed(0)} us, cpu ${cpu.toFixed(0)} us, ${profile?.samples ?? 0} samples, ${profile?.lost ?? "not recorded"}`)
      results.push(...found)
    }
  const per = (count: number) => (count * 1e6) / HZ / reads
  for (const caller of callers) {
    const of = (name: string) => results.filter((one) => one.name === name && one.caller === caller.name).sort((a, b) => a.round - b.round)
    const [a, b, c] = cases.map(({ name }) => of(name))
    for (const kind of ["wall", "cpu"] as const)
      console.log(`${caller.name} ${kind} us per read: ${[a, b, c].map((list, at) => `${cases[at].name} ${list.map((one) => one[kind].toFixed(0)).join("/")}`).join(", ")}`)
    for (const [kind, count] of [["inclusive", 70], ["own", 40]] as const) {
      const value = (one: Result, name: string) => per(one.profile?.[kind].get(name) ?? 0)
      const names = new Set([...a, ...b, ...c].flatMap((one) => [...(one.profile?.[kind].keys() ?? [])]))
      const mean = (list: Result[], name: string) => list.reduce((sum, one) => sum + value(one, name), 0) / Math.max(list.length, 1)
      const table = [...names]
        .map((name) => ({ name, a: mean(a, name), b: mean(b, name), c: mean(c, name), each: c.map((one, at) => value(one, name) - (b[at] ? value(b[at], name) : 0)) }))
        .sort((x, y) => Math.abs(y.c - y.b) - Math.abs(x.c - x.b))
        .slice(0, count)
      if (!table.length) continue
      console.log(`\n${caller.name}, ${kind} us per read, largest differences between C and B\n${"A".padStart(8)}${"B".padStart(8)}${"C".padStart(8)}${"C-B".padStart(8)}  each round`)
      for (const line of table)
        console.log(`${[line.a, line.b, line.c, line.c - line.b].map((n) => n.toFixed(1).padStart(8)).join("")}  ${line.each.map((n) => n.toFixed(1)).join("/")}  ${line.name.slice(0, 170)}`)
      console.log("")
    }
  }
}
