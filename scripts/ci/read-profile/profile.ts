import { randomBytes } from "node:crypto"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"

const here = import.meta.dirname
const [oldExe, newExe, work, readsText = "2000", roundsText = "5", mode = "trace"] = process.argv.slice(2)
const reads = Number(readsText)
const rounds = Number(roundsText)
const pause = Number(process.env.PAUSE_MS ?? 0)
const HZ = 1999
let broken = false
const cases = [
  { name: "A", exe: oldExe, source: "desk-a.ts" },
  { name: "B", exe: newExe, source: "desk-a.ts" },
  { name: "C", exe: newExe, source: "desk-b.ts" },
]
const callers = [
  { name: "caller 1", id: "user:ada" },
  { name: "caller 2", id: "user:seed" },
  { name: "caller 3", id: "user:many" },
  { name: "caller 4", id: "user:once" },
  { name: "caller 5", id: "user:long" },
]
const scope = "?orgId=org_demo&environmentId=dev"

type Sums = Map<string, { calls: number; time: number }>
type Result = { round: number; name: string; caller: string; mixed: number; alone: number; cpu: number; counts?: Sums; times?: Sums; own?: Map<string, number> }

const groups: [string, RegExp][] = [
  ["Door::admit", /^<norn_api::host::door::Door>::admit::<[^{]*>$/],
  ["has_access", /^norn_api::host::door::has_access::<[^{]*>$/],
  ["DevHost::cell", /^<norn_api::host::DevHost<.*>>::cell$/],
  ["version_of", /^norn_api::object_routes::snapshot::version_of::<[^{]*>$/],
  ["revision_of", /^norn_api::object_routes::snapshot::revision_of::<[^{]*>$/],
  ["external_data_version", /^<norn_cell::engine::native::NativeEngine as norn_cell::engine::SqlEngine>::external_data_version$/],
  ["NativeEngine::query", /^<norn_cell::engine::native::NativeEngine as norn_cell::engine::SqlEngine>::query$/],
  ["get_object", /^<norn_api::runtime::CellRuntime<.*>>::get_object$/],
  ["sqlite3LockAndPrepare", /^sqlite3LockAndPrepare$/],
  ["sqlite3_step", /^sqlite3_step$/],
  ["walTryBeginRead", /^walTryBeginRead$/],
  ["unixLock", /^unixLock$/],
  ["unixShmLock", /^unixShmLock$/],
]
const timed = new Set(["Door::admit", "has_access", "DevHost::cell", "external_data_version", "get_object", "sqlite3LockAndPrepare", "sqlite3_step"])

const median = (list: number[]) => {
  const sorted = [...list].sort((a, b) => a - b)
  const half = Math.floor(sorted.length / 2)
  return sorted.length % 2 ? sorted[half] : (sorted[half - 1] + sorted[half]) / 2
}

function run(command: string[], stdin = "") {
  const done = Bun.spawnSync(command, { stdin: Buffer.from(stdin), maxBuffer: 2 ** 30 })
  if (done.exitCode !== 0) throw new Error(`${command[0]} ${command[1]}: ${done.stderr.toString().slice(-800)}`)
  return done.stdout.toString()
}

const readable = (names: string[]) =>
  run(["c++filt"], `${names.join("\n")}\n`)
    .split("\n")
    .map((name) => name.replace(/\[[0-9a-f]{6,16}\]/g, ""))

function symbols(exe: string) {
  const names = [...new Set([...run(["nm", exe]).matchAll(/^[0-9a-f]+ [tT] (\S+)$/gm)].map((found) => found[1]))]
  const plain = readable(names)
  return groups.map(([, wanted]) => names.filter((_, at) => wanted.test(plain[at])))
}

export function program(exe: string, pid: number, found: string[][], withTime: boolean) {
  const lines = ['BEGIN { printf("ready\\n"); }']
  for (const [at, names] of found.entries()) {
    if (!names.length || (withTime && !timed.has(groups[at][0]))) continue
    const probe = (kind: string) => names.map((name) => `${kind}:${exe}:"${name}"`).join(",\n")
    if (!withTime) {
      lines.push(`${probe("uprobe")} /pid == ${pid}/ { @calls[${at}] = count(); }`)
      continue
    }
    lines.push(`${probe("uprobe")} /pid == ${pid}/ { @depth[tid, ${at}]++; if (@depth[tid, ${at}] == 1) { @from[tid, ${at}] = nsecs; } }`)
    lines.push(`${probe("uretprobe")} /pid == ${pid} && @depth[tid, ${at}] > 0/ { @depth[tid, ${at}]--; if (@depth[tid, ${at}] == 0) { @calls[${at}] = count(); @time[${at}] = sum(nsecs - @from[tid, ${at}]); } }`)
  }
  if (withTime) lines.push("END { clear(@depth); clear(@from); }")
  return lines.join("\n")
}

export function sums(text: string): Sums {
  const of = (map: string) => new Map([...text.matchAll(new RegExp(`^@${map}\\[(\\d+)\\]: (\\d+)$`, "gm"))].map((found) => [Number(found[1]), Number(found[2])]))
  const [calls, time] = [of("calls"), of("time")]
  return new Map([...calls].map(([at, count]) => [groups[at][0], { calls: count, time: time.get(at) ?? 0 }]))
}

async function traced(source: string, work: () => Promise<void>) {
  const tracer = Bun.spawn(["sudo", "env", "BPFTRACE_MAX_MAP_KEYS=65536", "bpftrace", "-e", source], { stdout: "pipe", stderr: "pipe" })
  const reader = tracer.stdout.getReader()
  let text = ""
  while (!text.includes("ready")) {
    const { done, value } = await reader.read()
    if (done) throw new Error(`bpftrace: ${(await new Response(tracer.stderr).text()).slice(-1500)}`)
    text += new TextDecoder().decode(value)
  }
  await Bun.sleep(300)
  await work()
  const child = run(["pgrep", "-P", String(tracer.pid)]).trim()
  if (!/^\d+$/.test(child)) throw new Error("the tracer is gone")
  run(["sudo", "kill", "-INT", child])
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    text += new TextDecoder().decode(value)
  }
  await tracer.exited
  const found = sums(text)
  if (!found.size) throw new Error("no probe was hit")
  return found
}

async function sampled(pid: number, file: string, work: () => Promise<void>, cpu: () => Promise<number>) {
  const perf = Bun.spawn(["perf", "record", "-e", "cpu-clock", "-F", String(HZ), "-p", String(pid), "-o", file], { stdout: "ignore", stderr: "pipe" })
  await Bun.sleep(1500)
  if (perf.exitCode !== null) throw new Error(`perf record: ${(await new Response(perf.stderr).text()).slice(-800)}`)
  const before = await cpu()
  await work()
  const expected = (((await cpu()) - before) * HZ) / 1000
  perf.kill("SIGINT")
  await perf.exited
  const stats = run(["perf", "report", "--stats", "-i", file])
  const lost = stats.match(/LOST\S* events:\s+\d+[^\n]*/g)?.join(", ") ?? "none lost"
  const names = [...run(["perf", "script", "-F", "ip,sym", "-i", file]).matchAll(/^\s*[0-9a-f]+\s+(\S.*?)\s*$/gm)].map((found) => found[1])
  rmSync(file, { force: true })
  const known = names.filter((name) => name !== "[unknown]").length
  console.log(`samples: ${names.length} of about ${expected.toFixed(0)} expected, ${known} with a name, ${lost}`)
  if (names.length < expected * 0.8) throw new Error("fewer than 80 % of the expected samples arrived")
  const own = new Map<string, number>()
  const distinct = [...new Set(names)]
  const plain = readable(distinct)
  const shorter = new Map(distinct.map((name, at) => [name, short(plain[at] ?? name)]))
  for (const name of names) own.set(shorter.get(name) ?? name, (own.get(shorter.get(name) ?? name) ?? 0) + 1)
  return own
}

function lockCost(folder: string) {
  const script = `import fcntl,os,sys,tempfile,time
f=tempfile.TemporaryFile(dir=sys.argv[1])
def pair():
    fcntl.lockf(f,fcntl.LOCK_SH|fcntl.LOCK_NB,1,0)
    fcntl.lockf(f,fcntl.LOCK_UN,1,0)
for name,go in (("lock and unlock",pair),("empty call",os.getppid)):
    r=[]
    for _ in range(5):
        b=time.perf_counter_ns()
        for _ in range(20000): go()
        r.append((time.perf_counter_ns()-b)/20000)
    print(name,round(sorted(r)[2]),"ns")
`
  return run(["python3", "-I", "-", folder], script).trim().replace("\n", ", ")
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
    await member("a-one", "user:once", "clerk", "2021-01-01")
    await member("z-once", "user:once", "clerk")
    for (let n = 0; n < 100; n++) await member(`a-long${n}`, "user:long", "clerk", "2021-01-01")
    await member("z-long", "user:long", "clerk")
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
    for (let n = 0; n < 300; n++) for (const caller of callers) await get(caller.id)
    const mixed = new Map<string, number[]>(callers.map((caller) => [caller.name, []]))
    for (let n = 0; n < reads; n++)
      for (let k = 0; k < callers.length; k++) {
        const caller = callers[(n + k) % callers.length]
        mixed.get(caller.name)?.push(await get(caller.id))
      }
    const results: Result[] = []
    const tracing = mode === "trace" && round >= rounds - 2 && !broken
    const found = tracing ? symbols(exe) : []
    for (const caller of callers) {
      const again = async () => {
        for (let n = 0; n < reads; n++) await get(caller.id)
      }
      const alone: number[] = []
      const before = await cpu()
      for (let n = 0; n < reads; n++) alone.push(await get(caller.id))
      const spent = (await cpu()) - before
      const result: Result = { round, name, caller: caller.name, mixed: median(mixed.get(caller.name) ?? []) * 1000, alone: median(alone) * 1000, cpu: (spent * 1000) / reads }
      if (tracing && !broken) {
        try {
          result.counts = await traced(program(exe, engine.pid, found, false), again)
          result.times = await traced(program(exe, engine.pid, found, true), again)
          result.own = await sampled(engine.pid, join(root, "perf.data"), again, cpu)
        } catch (error) {
          broken = true
          console.log(`tracing stopped: ${error}`)
        }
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
  mkdirSync(work, { recursive: true })
  console.log(`file locks: ${lockCost(work)}`)
  const results: Result[] = []
  for (let round = 0; round < rounds; round++)
    for (let step = 0; step < cases.length; step++) {
      if (pause && results.length) await Bun.sleep(pause)
      const found = await measure(round, cases[(round + step) % cases.length])
      for (const { name, caller, mixed, alone, cpu } of found) console.log(`round ${round + 1} ${name} ${caller}: in turn ${mixed.toFixed(0)} us, alone ${alone.toFixed(0)} us, cpu ${cpu.toFixed(0)} us`)
      results.push(...found)
    }
  for (const caller of callers) {
    const [a, b, c] = cases.map(({ name }) => results.filter((one) => one.name === name && one.caller === caller.name).sort((x, y) => x.round - y.round))
    for (const kind of ["mixed", "alone", "cpu"] as const) {
      const between = (from: Result[], to: Result[]) => {
        const each = to.map((one, at) => one[kind] - from[at][kind])
        return `${median(each).toFixed(0)} (${each.map((n) => n.toFixed(0)).join("/")})`
      }
      console.log(`${caller.name} ${kind === "mixed" ? "in turn" : kind}, median us of the rounds: A ${median(a.map((one) => one[kind])).toFixed(0)}, B-A ${between(a, b)}, C-A ${between(a, c)}, C-B ${between(b, c)}`)
    }
    const seen = [a, b, c].map((list) => list.filter((one) => one.counts && one.times && one.own))
    if (seen.some((list) => !list.length)) continue
    const mean = (list: number[]) => list.reduce((sum, n) => sum + n, 0) / list.length
    console.log(`\n${caller.name}, per read${" ".repeat(14)}calls A       B       C    us A       B       C`)
    for (const [label] of groups) {
      const calls = seen.map((list) => mean(list.map((one) => (one.counts?.get(label)?.calls ?? 0) / reads)))
      const times = seen.map((list) => mean(list.map((one) => (one.times?.get(label)?.time ?? 0) / reads / 1000)))
      console.log(`${label.padEnd(28)}${calls.map((n) => n.toFixed(2).padStart(8)).join("")}${timed.has(label) ? times.map((n) => n.toFixed(1).padStart(8)).join("") : ""}`)
    }
    const own = seen.map((list) => (name: string) => mean(list.map((one) => ((one.own?.get(name) ?? 0) * 1e6) / HZ / reads)))
    const names = [...new Set(seen.flat().flatMap((one) => [...(one.own?.keys() ?? [])]))]
    console.log(`\n${caller.name}, own us per read, largest differences between C and B`)
    for (const line of names.map((name) => ({ name, us: own.map((of) => of(name)) })).sort((x, y) => Math.abs(y.us[2] - y.us[1]) - Math.abs(x.us[2] - x.us[1])).slice(0, 25))
      console.log(`${[...line.us, line.us[2] - line.us[1]].map((n) => n.toFixed(1).padStart(8)).join("")}  ${line.name.slice(0, 150)}`)
    console.log("")
  }
  if (broken) process.exitCode = 1
}
