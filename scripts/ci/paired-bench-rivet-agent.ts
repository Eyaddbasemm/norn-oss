import { spawn, spawnSync } from "node:child_process"
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto"
import {
  chmodSync,
  copyFileSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs"
import net from "node:net"
import { dirname, join, resolve } from "node:path"
import tls from "node:tls"
import { OVER_5S_WAIT_MS, median, percentile } from "./paired-bench.ts"

const ORG = "org_bench"
const ENV = "env_bench"
const SPACE = "space1"
const ROOM = "room1"
const AGENT_ID = "agent1"
const FILL_THREAD = "thread_fill"
const DEFAULT_BENCH_THREADS = 40

function makeBenchThreads(count: number): readonly string[] {
  return Array.from({ length: Math.max(DEFAULT_BENCH_THREADS, count) }, (_, i) => `thread_b_${i}`)
}

export const ALL_MEASUREMENT_GROUPS = [
  "agent",
  "cell",
  "scheduled",
  "concurrent",
  "cold_open",
  "upgrade",
  "memory",
  "disk",
] as const

export type MeasurementGroup = (typeof ALL_MEASUREMENT_GROUPS)[number]

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))
const nowNs = () => process.hrtime.bigint()
const msSince = (t0: bigint) => Number(process.hrtime.bigint() - t0) / 1e6

function parseFlag(argv: readonly string[], flag: string): string | undefined {
  const idx = argv.indexOf(flag)
  if (idx === -1 || idx + 1 >= argv.length) return undefined
  return argv[idx + 1]
}

export function parseMeasurementGroups(raw: string | undefined): readonly MeasurementGroup[] {
  const trimmed = (raw ?? "all").trim()
  if (trimmed === "" || trimmed === "all") return [...ALL_MEASUREMENT_GROUPS]
  const allowed = new Set<string>(ALL_MEASUREMENT_GROUPS)
  const selected = new Set<MeasurementGroup>()
  for (const part of trimmed.split(",")) {
    const token = part.trim()
    if (!token) continue
    if (!allowed.has(token)) {
      throw new Error(`step parse-measurements failed (unknown group ${token})`)
    }
    selected.add(token as MeasurementGroup)
  }
  if (selected.size === 0) {
    throw new Error("step parse-measurements failed (empty group list)")
  }
  return ALL_MEASUREMENT_GROUPS.filter(g => selected.has(g))
}

export function metricsForGroups(groups: readonly MeasurementGroup[]): readonly string[] {
  const set = new Set<MeasurementGroup>(groups)
  const out: string[] = []
  if (set.has("cold_open")) out.push("cold_open_ms")
  if (set.has("cell")) {
    out.push(
      "record_write_median_ms",
      "record_write_p95_ms",
      "record_read_median_ms",
      "record_read_p95_ms",
      "record_list_median_ms",
      "record_list_p95_ms",
    )
  }
  if (set.has("agent")) {
    out.push(
      "wake_median_ms",
      "wake_p95_ms",
      "claim_median_ms",
      "claim_p95_ms",
      "status_median_ms",
      "status_p95_ms",
    )
  }
  if (set.has("scheduled")) {
    out.push(
      "scheduled_action_median_ms",
      "scheduled_action_p95_ms",
      "scheduled_action_start_median_ms",
      "scheduled_action_start_p95_ms",
    )
  }
  if (set.has("concurrent")) {
    out.push(
      "concurrent_read_median_ms",
      "concurrent_read_p95_ms",
      "concurrent_read_max_ms",
      "concurrent_write_median_ms",
      "concurrent_write_p95_ms",
      "concurrent_write_max_ms",
    )
  }
  if (set.has("upgrade")) {
    out.push("upgrade_first_start_ms", "upgrade_second_start_ms", "upgrade_extra_ms")
  }
  if (set.has("memory")) {
    out.push("engine_rss_rest_mib", "cell_rss_rest_mib", "engine_rss_load_mib", "cell_rss_load_mib")
  }
  if (set.has("disk")) {
    out.push("store_disk_after_mib", "store_disk_allocated_after_mib")
  }
  return out
}

export function parseEngineVersionOutput(output: string): string {
  const match = /\b(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\b/.exec(output)
  if (!match) {
    throw new Error("step engine-version-check failed (unparseable version)")
  }
  return match[1]!
}

function readObservedEngineVersion(engineBin: string): string {
  const res = spawnSync(engineBin, ["--version"], { encoding: "utf8", timeout: 15_000 })
  if (res.status !== 0) {
    throw new Error(`step engine-version-check failed (exit ${String(res.status)})`)
  }
  return parseEngineVersionOutput(`${res.stdout}\n${res.stderr}`)
}

export function parseProcStatusVmRssMiB(statusText: string): number {
  const match = /^VmRSS:\s+(\d+)\s+kB$/m.exec(statusText)
  if (!match) {
    throw new Error("step memory-sample failed (missing VmRSS)")
  }
  const kb = Number.parseInt(match[1]!, 10)
  if (!Number.isFinite(kb) || kb <= 0) {
    throw new Error("step memory-sample failed (invalid VmRSS)")
  }
  return kb / 1024
}

function readProcessRssMiB(pid: number | undefined): number {
  if (!pid || !Number.isInteger(pid) || pid <= 0) {
    throw new Error("step memory-sample failed (missing pid)")
  }
  return parseProcStatusVmRssMiB(readFileSync(`/proc/${pid}/status`, "utf8"))
}

function getFreeDiskGiB(path: string): number {
  const res = spawnSync("df", ["-B1", path], { encoding: "utf8" })
  const lines = res.stdout.trim().split("\n")
  const cols = (lines[lines.length - 1] ?? "").trim().split(/\s+/)
  return Number(cols[3] ?? "0") / 1024 ** 3
}

function assertDiskBudget(path: string, minFreeGiB: number, label: string): number {
  const free = getFreeDiskGiB(path)
  if (!Number.isFinite(free) || free < minFreeGiB) {
    throw new Error(`step disk-budget-${label} failed`)
  }
  return free
}

function dirSizes(root: string): { readonly logicalBytes: number; readonly allocatedBytes: number } {
  let logicalBytes = 0
  let allocatedBytes = 0
  const stack = [root]
  while (stack.length > 0) {
    const cur = stack.pop()!
    let entries
    try {
      entries = readdirSync(cur, { withFileTypes: true })
    } catch {
      continue
    }
    for (const e of entries) {
      const p = join(cur, e.name)
      if (e.isDirectory()) stack.push(p)
      else if (e.isFile()) {
        try {
          const st = statSync(p)
          logicalBytes += st.size
          allocatedBytes += st.blocks * 512
        } catch {}
      }
    }
  }
  return { logicalBytes, allocatedBytes }
}

function storeSizes(workDir: string): { readonly logicalBytes: number; readonly allocatedBytes: number } {
  const log = dirSizes(join(workDir, "log"))
  const obj = dirSizes(join(workDir, "objects"))
  return {
    logicalBytes: log.logicalBytes + obj.logicalBytes,
    allocatedBytes: log.allocatedBytes + obj.allocatedBytes,
  }
}

function storeBytes(workDir: string): number {
  return storeSizes(workDir).logicalBytes
}

export interface ArmEngineConfig {
  readonly oldEngineBin: string
  readonly newEngineBin: string
}

export interface SampleArmState {
  readonly oldEngineBin: string
  readonly newEngineBin: string
  readonly rawDir: string
  readonly rawLakeDir: string
  readonly warmOldDir: string
  readonly warmNewDir: string
  readonly warmOldLakeDir: string
  readonly warmNewLakeDir: string
}

export function resolveArmEngineBins(opts: {
  readonly oldEngineBin?: string
  readonly newEngineBin?: string
  readonly engineBin?: string
  readonly envEngineBin?: string
}): ArmEngineConfig {
  const oldEngineBin = opts.oldEngineBin ?? opts.engineBin ?? opts.envEngineBin
  if (!oldEngineBin) {
    throw new Error("step resolve-engine-bins failed (missing --old-engine-bin)")
  }
  const newEngineBin = opts.newEngineBin ?? oldEngineBin
  return {
    oldEngineBin: resolve(oldEngineBin),
    newEngineBin: resolve(newEngineBin),
  }
}

export function selectArmContext(
  arm: string,
  state: SampleArmState,
): { readonly engineBin: string; readonly snapshotDir: string; readonly lakeSnapshotDir: string; readonly isNew: boolean } {
  if (arm === "new" || arm === "new_a" || arm === "new_b") {
    return {
      engineBin: state.newEngineBin,
      snapshotDir: state.warmNewDir,
      lakeSnapshotDir: state.warmNewLakeDir,
      isNew: true,
    }
  }
  if (arm === "old" || arm === "old_a" || arm === "old_b") {
    return {
      engineBin: state.oldEngineBin,
      snapshotDir: state.warmOldDir,
      lakeSnapshotDir: state.warmOldLakeDir,
      isNew: false,
    }
  }
  throw new Error(`step select-arm failed (unknown arm ${arm})`)
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex")
}

export function copySnapshotFull(src: string, dst: string): void {
  mkdirSync(dst, { recursive: true })
  const stack = [""]
  while (stack.length > 0) {
    const rel = stack.pop()!
    const sDir = rel ? join(src, rel) : src
    const dDir = rel ? join(dst, rel) : dst
    mkdirSync(dDir, { recursive: true })
    for (const e of readdirSync(sDir, { withFileTypes: true })) {
      const rChild = rel ? join(rel, e.name) : e.name
      const sPath = join(sDir, e.name)
      const dPath = join(dDir, e.name)
      if (e.isDirectory()) {
        stack.push(rChild)
      } else if (e.isFile()) {
        copyFileSync(sPath, dPath)
        chmodSync(dPath, 0o644)
      }
    }
  }
}

export function cloneSnapshot(src: string, dst: string): void {
  mkdirSync(dst, { recursive: true })
  const stack = [""]
  while (stack.length > 0) {
    const rel = stack.pop()!
    const sDir = rel ? join(src, rel) : src
    const dDir = rel ? join(dst, rel) : dst
    mkdirSync(dDir, { recursive: true })
    for (const e of readdirSync(sDir, { withFileTypes: true })) {
      const rChild = rel ? join(rel, e.name) : e.name
      const sPath = join(sDir, e.name)
      const dPath = join(dDir, e.name)
      if (e.isDirectory()) {
        stack.push(rChild)
      } else if (e.isFile()) {
        if (rChild.startsWith("objects/rivet/depot/tablets/") && !e.name.endsWith(".lock")) {
          try {
            chmodSync(sPath, 0o444)
          } catch {}
          linkSync(sPath, dPath)
        } else {
          copyFileSync(sPath, dPath)
        }
      }
    }
  }
}

function runOpenSsl(args: readonly string[]): void {
  const r = spawnSync("openssl", [...args], { encoding: "utf8" })
  if (r.status !== 0) throw new Error(`step cert-generation failed (exit ${String(r.status)})`)
}

function ensureCert(certDir: string): { readonly caPath: string; readonly keyPath: string; readonly certPath: string } {
  mkdirSync(certDir, { recursive: true })
  const caKeyPath = join(certDir, "ca.key")
  const caPath = join(certDir, "ca.crt")
  const keyPath = join(certDir, "server.key")
  const csrPath = join(certDir, "server.csr")
  const certPath = join(certDir, "server.crt")
  const extPath = join(certDir, "server.ext")
  if (!existsSync(certPath) || !existsSync(caPath)) {
    runOpenSsl([
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      caKeyPath,
      "-out",
      caPath,
      "-days",
      "2",
      "-subj",
      "/CN=bench-ca",
      "-addext",
      "basicConstraints=critical,CA:TRUE",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
    ])
    runOpenSsl([
      "req",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      csrPath,
      "-subj",
      "/CN=127.0.0.1",
    ])
    writeFileSync(
      extPath,
      "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    runOpenSsl([
      "x509",
      "-req",
      "-in",
      csrPath,
      "-CA",
      caPath,
      "-CAkey",
      caKeyPath,
      "-CAcreateserial",
      "-out",
      certPath,
      "-days",
      "2",
      "-extfile",
      extPath,
    ])
  }
  return { caPath, keyPath, certPath }
}

function startTlsProxy(
  targetPort: number,
  keyPath: string,
  certPath: string,
): Promise<{ readonly server: tls.Server; readonly port: number }> {
  return new Promise((resolvePromise, rejectPromise) => {
    const server = tls.createServer({ key: readFileSync(keyPath), cert: readFileSync(certPath) }, clientSock => {
      const up = net.connect(targetPort, "127.0.0.1")
      clientSock.pipe(up)
      up.pipe(clientSock)
      const closeBoth = () => {
        clientSock.destroy()
        up.destroy()
      }
      clientSock.on("error", closeBoth)
      up.on("error", closeBoth)
    })
    server.on("error", () => rejectPromise(new Error("step tls-proxy-start failed")))
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address()
      if (!addr || typeof addr === "string") {
        rejectPromise(new Error("step tls-proxy-bind failed"))
        return
      }
      resolvePromise({ server, port: addr.port })
    })
  })
}

function freePort(): Promise<number> {
  return new Promise((resolvePromise, rejectPromise) => {
    const s = net.createServer()
    s.listen(0, "127.0.0.1", () => {
      const addr = s.address()
      if (!addr || typeof addr === "string") {
        s.close(() => rejectPromise(new Error("step port-alloc failed")))
        return
      }
      const { port } = addr
      s.close(() => resolvePromise(port))
    })
    s.on("error", () => rejectPromise(new Error("step port-alloc failed")))
  })
}

function makeAuth() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519")
  const b64 = (v: string | Buffer) => Buffer.from(v).toString("base64url")
  const jwk = { ...publicKey.export({ format: "jwk" }), alg: "EdDSA", kid: "k1" }
  const jwksServer = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: () => Response.json({ keys: [jwk] }),
  })
  const token = () => {
    const now = Math.floor(Date.now() / 1000)
    const body = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(
      JSON.stringify({
        iat: now,
        exp: now + 180,
        iss: "bench",
        aud: "norn-cell",
        sub: "bench",
        norn: {
          kind: "user",
          org: ORG,
          env: ENV,
          role: "admin",
          amr: "password",
          domainRoles: [
            "room_creator",
            "room_steward",
            "room_spaces",
            "room_memberships",
            "room_writers",
            "bench_runner",
          ],
          attributes: {
            room_spaces: [SPACE],
            room_memberships: [ROOM],
            room_writers: [ROOM],
          },
        },
      }),
    )}`
    return `Bearer ${body}.${b64(sign(null, Buffer.from(body), privateKey))}`
  }
  return { jwksPort: jwksServer.port, token, stop: () => jwksServer.stop(true) }
}

async function waitUntil<T>(
  step: string,
  fn: () => Promise<T | false | null | undefined>,
  timeoutMs = 60_000,
  pollMs = 50,
): Promise<T> {
  const end = Date.now() + timeoutMs
  for (;;) {
    try {
      const v = await fn()
      if (v) return v
    } catch {}
    if (Date.now() > end) throw new Error(`step ${step} timed out`)
    await sleep(pollMs)
  }
}

async function stopProc(
  proc: ReturnType<typeof spawn>,
  sig: NodeJS.Signals = "SIGTERM",
  timeoutMs = 15_000,
): Promise<void> {
  const exited = () => proc.exitCode !== null || proc.signalCode !== null
  if (exited()) return
  proc.kill(sig)
  await Promise.race([new Promise<void>(res => proc.once("exit", () => res())), sleep(timeoutMs)])
  if (!exited()) {
    proc.kill("SIGKILL")
    await Promise.race([new Promise<void>(res => proc.once("exit", () => res())), sleep(5_000)])
  }
}

async function startStack(opts: {
  readonly engineBin: string
  readonly binPath: string
  readonly workDir: string
  readonly lakeDir: string
  readonly auth: ReturnType<typeof makeAuth>
  readonly certPath: string
  readonly keyPath: string
}) {
  const enginePort = await freePort()
  const peerPort = await freePort()
  const metricsPort = await freePort()
  const listenPort = await freePort()
  const admin = randomBytes(16).toString("hex")

  mkdirSync(join(opts.workDir, "log"), { recursive: true })
  mkdirSync(join(opts.workDir, "objects"), { recursive: true })
  mkdirSync(opts.lakeDir, { recursive: true })

  const endpointHttp = `http://127.0.0.1:${enginePort}`
  writeFileSync(
    join(opts.workDir, "engine.json"),
    JSON.stringify({
      topology: {
        datacenter_label: 1,
        datacenters: {
          default: {
            datacenter_label: 1,
            is_leader: true,
            public_url: endpointHttp,
            peer_url: `http://127.0.0.1:${peerPort}`,
          },
        },
      },
    }),
  )

  const engineLog = openSync(join(opts.workDir, "engine.log"), "a")
  const engineProc = spawn(opts.engineBin, ["--config", join(opts.workDir, "engine.json")], {
    stdio: ["ignore", engineLog, engineLog],
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      HOME: opts.workDir,
      RUST_LOG: "warn",
      RIVET__AUTH__ADMIN_TOKEN: admin,
      RIVET__GUARD__HOST: "127.0.0.1",
      RIVET__GUARD__PORT: String(enginePort),
      RIVET__API_PEER__HOST: "127.0.0.1",
      RIVET__API_PEER__PORT: String(peerPort),
      RIVET__METRICS__HOST: "127.0.0.1",
      RIVET__METRICS__PORT: String(metricsPort),
      RIVET__STORAGE__LOG_DIRECTORY: join(opts.workDir, "log"),
      RIVET__OBJECT_STORAGE__PRIMARY__FILE_SYSTEM__PATH: join(opts.workDir, "objects"),
      RIVET__STORAGE__BALANCING__ENABLED: "false",
      RIVET__STORAGE__AUTO_PROVISION_PARTITIONS: "1",
      RIVET__STORAGE__COLD_STORE__DISK_CACHE_BYTES: "0",
      RIVET__PEGBOARD__NODE_LOST_THRESHOLD: "7000",
    },
  })

  await waitUntil("rivet-engine-health", async () => (await fetch(`${endpointHttp}/health`)).ok, 60_000, 5)

  const proxy = await startTlsProxy(enginePort, opts.keyPath, opts.certPath)
  const caPath = join(dirname(opts.certPath), "ca.crt")
  const runnerLog = openSync(join(opts.workDir, "runner.log"), "a")
  const runnerProc = spawn(opts.binPath, [], {
    stdio: ["ignore", runnerLog, runnerLog],
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      HOME: opts.workDir,
      SSL_CERT_FILE: caPath,
      RIVET_ENDPOINT: `https://default:${admin}@127.0.0.1:${proxy.port}`,
      NORN_LISTEN: `127.0.0.1:${listenPort}`,
      NORN_JWT_ISSUER: "bench",
      NORN_JWKS_URL: `http://127.0.0.1:${opts.auth.jwksPort}/jwks`,
      NORN_LAKE_DIR: opts.lakeDir,
      NORN_AGENTS_ENABLED: "true",
      NORN_SEARCH_ENABLED: "false",
      NORN_GIT_HOSTING_ENABLED: "false",
      NORN_ANALYTICS_ENABLED: "false",
      RUST_LOG: "warn",
    },
  })

  const baseUrl = `http://127.0.0.1:${listenPort}`
  await waitUntil("cell-healthz", async () => (await fetch(`${baseUrl}/healthz`)).ok, 60_000, 5)
  await waitUntil("cell-readyz", async () => (await fetch(`${baseUrl}/readyz`)).ok, 60_000, 5)

  const reqJson = async (
    step: string,
    method: string,
    path: string,
    body?: unknown,
    allowStatuses: readonly number[] = [200, 202],
  ) => {
    const sep = path.includes("?") ? "&" : "?"
    const url = `${baseUrl}${path}${sep}orgId=${ORG}&environmentId=${ENV}`
    let retries = 0
    for (let attempt = 0; attempt < 20; attempt++) {
      const headers: Record<string, string> = { authorization: opts.auth.token() }
      let payload: string | undefined
      if (body !== undefined) {
        headers["content-type"] = "application/json"
        payload = JSON.stringify(body)
      }
      const r = await fetch(url, {
        method,
        headers,
        body: payload,
        signal: AbortSignal.timeout(300_000),
      })
      const text = await r.text()
      let json: Record<string, unknown> | null = null
      try {
        json = JSON.parse(text) as Record<string, unknown>
      } catch {}
      if (r.status >= 502 || (json && typeof json.code === "string" && json.code.startsWith("host.unavailable"))) {
        retries += 1
        await sleep(250)
        continue
      }
      if (!allowStatuses.includes(r.status)) {
        throw new Error(`step ${step} failed (http ${r.status})`)
      }
      return { status: r.status, json: json ?? {}, retries }
    }
    throw new Error(`step ${step} failed (retries exhausted)`)
  }

  let stopped = false
  const stop = async (hardKill = false) => {
    if (stopped) return
    stopped = true
    await stopProc(runnerProc, hardKill ? "SIGKILL" : "SIGTERM")
    await stopProc(engineProc, hardKill ? "SIGKILL" : "SIGTERM")
    await Promise.race([new Promise<void>(res => proxy.server.close(() => res())), sleep(1000)])
  }

  const readRss = () => ({
    engineMiB: readProcessRssMiB(engineProc.pid),
    cellMiB: readProcessRssMiB(runnerProc.pid),
  })

  return { reqJson, stop, readRss }
}

function loadModelArtifacts(modelPath: string): unknown[] {
  const raw = JSON.parse(readFileSync(modelPath, "utf8")) as { readonly artifacts?: unknown[] } | unknown[]
  const arr = Array.isArray(raw) ? raw : (raw.artifacts ?? [])
  return arr.filter(a => {
    if (typeof a !== "object" || a === null) return true
    const rec = a as Record<string, unknown>
    if (rec.id === "source.Synced" || rec.artifactId === "source.Synced") return false
    const payload = rec.payload
    if (typeof payload === "object" && payload !== null) {
      const ext = (payload as Record<string, unknown>).extensions
      if (typeof ext === "object" && ext !== null) {
        const v2 = (ext as Record<string, unknown>)["norn.v2/1.0.0"]
        if (typeof v2 === "object" && v2 !== null && (v2 as Record<string, unknown>).synthesizedStub === true) {
          return false
        }
      }
    }
    return true
  })
}

function parseInstantMs(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value
  if (typeof value === "string" && value.length > 0) {
    const parsed = Date.parse(value)
    return Number.isFinite(parsed) ? parsed : null
  }
  return null
}

async function initCellAndModels(
  stack: Awaited<ReturnType<typeof startStack>>,
  modelPath: string,
  timerModelPath: string | undefined,
  seedRecords: number,
  benchThreads: readonly string[],
  rawDir: string,
  resolvedState: string,
  minFreeGiB: number,
): Promise<void> {
  const artifacts = [
    ...loadModelArtifacts(modelPath),
    ...(timerModelPath ? loadModelArtifacts(timerModelPath) : []),
  ]
  const plan = await stack.reqJson("definitions-plan", "POST", "/v1/cell/definitions:plan", { artifacts })
  const expectedVersion = (plan.json.activeVersion ?? plan.json.version ?? 1) as number
  await stack.reqJson("definitions-apply", "POST", "/v1/cell/definitions:apply", { artifacts, expectedVersion })
  await stack.reqJson("seed-space", "POST", "/v2/actions/rooms.create_space", {
    ids: { space: SPACE },
    input: { id: SPACE, title: "Bench Space" },
    idempotencyKey: "bench-create-space1",
  })
  await stack.reqJson("seed-room", "POST", "/v2/actions/rooms.create_room", {
    ids: { space: SPACE, room: ROOM },
    input: { id: ROOM, title: "Bench Room", mode: "room" },
    idempotencyKey: "bench-create-room1",
  })
  for (const tid of [FILL_THREAD, ...benchThreads]) {
    await stack.reqJson("seed-thread", "POST", "/v2/actions/rooms.post", {
      ids: { room: ROOM, thread: tid },
      input: { id: tid, title: tid },
      idempotencyKey: `bench-create-thread-${tid}`,
    })
  }
  const logEvery = seedRecords >= 2000 ? 1000 : 250
  for (let i = 0; i < seedRecords; i++) {
    const rid = `seed_rec_${i}`
    await stack.reqJson("seed-record", "POST", "/v2/actions/rooms.post", {
      ids: { room: ROOM, thread: rid },
      input: { id: rid, title: `record-${i}` },
      idempotencyKey: `bench-seed-rec-${i}`,
    })
    if ((i + 1) % logEvery === 0 || i + 1 === seedRecords) {
      const free = assertDiskBudget(resolvedState, minFreeGiB, `seed-rec-${i + 1}`)
      console.error(
        `[prepare] records=${i + 1}/${seedRecords} storeMiB=${(storeBytes(rawDir) / 1048576).toFixed(1)} freeGiB=${free.toFixed(1)}`,
      )
    }
  }
  await stack.reqJson("seed-agent-register", "POST", "/v2/agents/register", {
    agent_id: AGENT_ID,
    room_id: ROOM,
    mode: { kind: "workspace" },
  })
}

async function prepareWarmSnapshot(
  srcDir: string,
  dstDir: string,
  srcLakeDir: string,
  dstLakeDir: string,
  opts: {
    readonly engineBin: string
    readonly binPath: string
    readonly fullCopy: boolean
    readonly auth: ReturnType<typeof makeAuth>
    readonly certPath: string
    readonly keyPath: string
  },
): Promise<{ readonly logicalBytes: number; readonly allocatedBytes: number }> {
  rmSync(dstDir, { recursive: true, force: true })
  rmSync(dstLakeDir, { recursive: true, force: true })
  if (opts.fullCopy) {
    copySnapshotFull(srcDir, dstDir)
  } else {
    cloneSnapshot(srcDir, dstDir)
  }
  copySnapshotFull(srcLakeDir, dstLakeDir)
  const stack = await startStack({
    engineBin: opts.engineBin,
    binPath: opts.binPath,
    workDir: dstDir,
    lakeDir: dstLakeDir,
    auth: opts.auth,
    certPath: opts.certPath,
    keyPath: opts.keyPath,
  })
  try {
    await stack.reqJson("warm-cell-read", "GET", `/v1/objects/rooms.WorkThread/thread_b_0`)
    await stack.reqJson("warm-agent-status", "GET", "/v2/agents/status")
  } finally {
    await stack.stop(false)
  }
  return storeSizes(dstDir)
}

interface WaitTracker {
  record(step: string, ms: number): void
  summary(): { readonly maxWaitMs: number; readonly over5sWaits: readonly { readonly step: string; readonly maxMs: number; readonly count: number }[] }
}

function createWaitTracker(): WaitTracker {
  let maxWaitMs = 0
  const overMap = new Map<string, { maxMs: number; count: number }>()
  return {
    record(step: string, ms: number) {
      if (ms > maxWaitMs) maxWaitMs = ms
      if (ms > OVER_5S_WAIT_MS) {
        const cur = overMap.get(step)
        if (cur) {
          cur.count += 1
          if (ms > cur.maxMs) cur.maxMs = ms
        } else {
          overMap.set(step, { maxMs: ms, count: 1 })
        }
      }
    },
    summary() {
      const over5sWaits = [...overMap.entries()].map(([step, info]) => ({
        step,
        maxMs: info.maxMs,
        count: info.count,
      }))
      return { maxWaitMs, over5sWaits }
    },
  }
}

export function computeScheduledLagMs(
  scheduledAt: unknown,
  firedAt: unknown,
  observedAtMs: number,
  delayMs = 1000,
): { readonly startLagMs: number; readonly saveLagMs: number } {
  const scheduledMs = parseInstantMs(scheduledAt)
  const firedMs = parseInstantMs(firedAt)
  if (scheduledMs === null || firedMs === null || !Number.isFinite(observedAtMs)) {
    throw new Error("step scheduled-timestamp failed")
  }
  const dueMs = scheduledMs + delayMs
  const startLagMs = firedMs - dueMs
  const rawSaveLagMs = observedAtMs - dueMs
  if (startLagMs < 0 || rawSaveLagMs < 0) {
    throw new Error("step scheduled-early-fire failed")
  }
  const saveLagMs = rawSaveLagMs === 0 ? 0.5 : rawSaveLagMs
  return { startLagMs, saveLagMs }
}

async function runScheduledActionOps(
  stack: Awaited<ReturnType<typeof startStack>>,
  tag: string,
  count: number,
  waits: WaitTracker,
): Promise<{
  readonly medianMs: number
  readonly p95Ms: number
  readonly startMedianMs: number
  readonly startP95Ms: number
  readonly retries: number
}> {
  const saveLags: number[] = []
  const startLags: number[] = []
  let retries = 0
  const batchSize = 5
  for (let start = 0; start < count; start += batchSize) {
    const openIds = new Set<string>()
    const end = Math.min(count, start + batchSize)
    for (let i = start; i < end; i++) {
      const tid = `tm_${tag}_${i}`
      const t0 = nowNs()
      const res = await stack.reqJson("scheduled-arm", "POST", "/v2/actions/bench.arm", {
        ids: { item: tid },
        input: { timer_id: tid },
        idempotencyKey: `bench-arm-${tid}`,
      })
      waits.record("scheduled-arm", msSince(t0))
      retries += res.retries
      openIds.add(tid)
    }
    const deadline = Date.now() + 30_000
    while (openIds.size > 0) {
      if (Date.now() > deadline) {
        throw new Error("step scheduled-fire timed out")
      }
      const checking = [...openIds]
      const results = await Promise.all(
        checking.map(async tid => {
          const r = await stack.reqJson("scheduled-poll", "GET", `/v1/objects/bench.BenchTimer/${tid}`)
          const observedAtMs = Date.now()
          return { tid, retries: r.retries, values: r.json.values as Record<string, unknown> | undefined, observedAtMs }
        }),
      )
      for (const item of results) {
        retries += item.retries
        if (item.values && item.values.status === "fired") {
          const { startLagMs, saveLagMs } = computeScheduledLagMs(
            item.values.scheduled_at,
            item.values.fired_at,
            item.observedAtMs,
          )
          startLags.push(startLagMs)
          saveLags.push(saveLagMs)
          waits.record("scheduled-lag", saveLagMs)
          openIds.delete(item.tid)
        }
      }
      if (openIds.size > 0) {
        await sleep(5)
      }
    }
  }
  return {
    medianMs: median(saveLags),
    p95Ms: percentile(saveLags, 0.95),
    startMedianMs: median(startLags),
    startP95Ms: percentile(startLags, 0.95),
    retries,
  }
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2)
  const cmd = argv[0]
  const args = argv.slice(1)

  if (cmd === "prepare") {
    const oldBin = parseFlag(args, "--old-bin")
    const newBin = parseFlag(args, "--new-bin")
    const stateDir = parseFlag(args, "--state-dir")
    const requestedOldEngineVersion = parseFlag(args, "--old-engine-version") ?? ""
    const requestedNewEngineVersion = parseFlag(args, "--new-engine-version") ?? requestedOldEngineVersion
    const modelPath = parseFlag(args, "--model") ?? process.env.BENCH_MODEL_PATH
    const timerModelPath = parseFlag(args, "--timer-model")
    const completed = Number.parseInt(parseFlag(args, "--completed") ?? "1200", 10)
    const later = Number.parseInt(parseFlag(args, "--later") ?? "150", 10)
    const ready = Number.parseInt(parseFlag(args, "--ready") ?? "150", 10)
    const seedRecords = Number.parseInt(parseFlag(args, "--seed-records") ?? "200", 10)
    const opsPerSample = Number.parseInt(parseFlag(args, "--ops-per-sample") ?? "40", 10)
    const scheduledOpsPerSample = Number.parseInt(parseFlag(args, "--scheduled-ops") ?? "20", 10)
    const concurrentReaders = Number.parseInt(parseFlag(args, "--concurrent-readers") ?? "8", 10)
    const concurrentOpsPerClient = Number.parseInt(parseFlag(args, "--concurrent-ops") ?? "40", 10)
    const restSettleMs = Number.parseInt(parseFlag(args, "--rest-settle-ms") ?? "3000", 10)
    const minFreeGiB = Number(parseFlag(args, "--min-free-gib") ?? "5")
    const groups = parseMeasurementGroups(parseFlag(args, "--measurements"))
    const groupSet = new Set<MeasurementGroup>(groups)

    const { oldEngineBin, newEngineBin } = resolveArmEngineBins({
      oldEngineBin: parseFlag(args, "--old-engine-bin"),
      newEngineBin: parseFlag(args, "--new-engine-bin"),
      engineBin: parseFlag(args, "--engine-bin"),
      envEngineBin: process.env.RIVET_ENGINE_BIN,
    })

    if (!oldBin || !newBin || !stateDir || !modelPath) {
      throw new Error("step prepare-args failed")
    }
    if (groupSet.has("scheduled") && !timerModelPath) {
      throw new Error("step prepare-args failed (scheduled measurement requires --timer-model)")
    }

    const observedOldEngineVersion = readObservedEngineVersion(oldEngineBin)
    const observedNewEngineVersion = readObservedEngineVersion(newEngineBin)
    if (requestedOldEngineVersion && observedOldEngineVersion !== requestedOldEngineVersion) {
      throw new Error("step old-engine-version-check failed (mismatch)")
    }
    if (requestedNewEngineVersion && observedNewEngineVersion !== requestedNewEngineVersion) {
      throw new Error("step new-engine-version-check failed (mismatch)")
    }

    const resolvedState = resolve(stateDir)
    mkdirSync(resolvedState, { recursive: true })
    assertDiskBudget(resolvedState, minFreeGiB, "prepare-start")
    const certs = ensureCert(join(resolvedState, "certs"))
    const auth = makeAuth()
    const rawDir = join(resolvedState, "raw")
    const rawLakeDir = join(resolvedState, "raw-lake")
    const warmOldDir = join(resolvedState, "warm-old")
    const warmNewDir = join(resolvedState, "warm-new")
    const warmOldLakeDir = join(resolvedState, "warm-old-lake")
    const warmNewLakeDir = join(resolvedState, "warm-new-lake")
    mkdirSync(rawDir, { recursive: true })
    mkdirSync(rawLakeDir, { recursive: true })

    const oldEngineSha256 = sha256File(oldEngineBin)
    const newEngineSha256 = sha256File(newEngineBin)

    const t0 = nowNs()
    try {
      const stack = await startStack({
        engineBin: oldEngineBin,
        binPath: resolve(oldBin),
        workDir: rawDir,
        lakeDir: rawLakeDir,
        auth,
        certPath: certs.certPath,
        keyPath: certs.keyPath,
      })
      const fillTask = { room_id: ROOM, thread_id: FILL_THREAD, agent_id: AGENT_ID, revision: 1 }
      const benchThreads = makeBenchThreads(opsPerSample)
      try {
        await initCellAndModels(
          stack,
          resolve(modelPath),
          timerModelPath ? resolve(timerModelPath) : undefined,
          seedRecords,
          benchThreads,
          rawDir,
          resolvedState,
          minFreeGiB,
        )
        for (let i = 0; i < completed; i++) {
          const wk = await stack.reqJson("seed-agent-wake", "POST", "/v2/agents/wakes", {
            task: fillTask,
            delivery_key: `seed-c-${i}`,
            fork_id: null,
            due_ms: 1,
          })
          const cl = await stack.reqJson("seed-agent-claim", "POST", "/v2/agents/leases/claim", {
            task: fillTask,
            delivery_id: wk.json.delivery_id,
            ttl_ms: 3_600_000,
          })
          await stack.reqJson("seed-agent-propose", "POST", "/v2/agents/proposals", {
            dispatch: cl.json.dispatch,
            content: `done-${i}`,
          })
          if ((i + 1) % 250 === 0 || i + 1 === completed) {
            const free = assertDiskBudget(resolvedState, minFreeGiB, `seed-${i + 1}`)
            console.error(
              `[prepare] completed=${i + 1}/${completed} storeMiB=${(storeBytes(rawDir) / 1048576).toFixed(1)} freeGiB=${free.toFixed(1)}`,
            )
          }
        }
        const futureMs = Date.now() + 86_400_000
        for (let i = 0; i < later; i++) {
          await stack.reqJson("seed-agent-later", "POST", "/v2/agents/wakes", {
            task: fillTask,
            delivery_key: `seed-l-${i}`,
            fork_id: null,
            due_ms: futureMs,
          })
        }
        for (let i = 0; i < ready; i++) {
          await stack.reqJson("seed-agent-ready", "POST", "/v2/agents/wakes", {
            task: fillTask,
            delivery_key: `seed-r-${i}`,
            fork_id: null,
            due_ms: 1,
          })
        }
        await stack.reqJson("seed-agent-status", "GET", "/v2/agents/status")
      } finally {
        await stack.stop(false)
      }

      const rawStore = storeSizes(rawDir)
      const warmOldStore = await prepareWarmSnapshot(rawDir, warmOldDir, rawLakeDir, warmOldLakeDir, {
        engineBin: oldEngineBin,
        binPath: resolve(oldBin),
        fullCopy: false,
        auth,
        certPath: certs.certPath,
        keyPath: certs.keyPath,
      })
      const warmNewStore = await prepareWarmSnapshot(rawDir, warmNewDir, rawLakeDir, warmNewLakeDir, {
        engineBin: newEngineBin,
        binPath: resolve(newBin),
        fullCopy: true,
        auth,
        certPath: certs.certPath,
        keyPath: certs.keyPath,
      })

      const metrics = metricsForGroups(groups)
      const meta = {
        groups,
        completedJobs: completed,
        laterJobs: later,
        readyJobs: ready,
        seedRecords,
        opsPerSample,
        scheduledOpsPerSample,
        concurrentReaders,
        concurrentOpsPerClient,
        restSettleMs,
        requestedOldEngineVersion,
        observedOldEngineVersion,
        requestedNewEngineVersion,
        observedNewEngineVersion,
        oldEngineSha256,
        newEngineSha256,
        rawStoreMiB: Number((rawStore.logicalBytes / 1048576).toFixed(2)),
        warmOldStoreMiB: Number((warmOldStore.logicalBytes / 1048576).toFixed(2)),
        warmNewStoreMiB: Number((warmNewStore.logicalBytes / 1048576).toFixed(2)),
        rawStoreAllocatedMiB: Number((rawStore.allocatedBytes / 1048576).toFixed(2)),
        warmOldStoreAllocatedMiB: Number((warmOldStore.allocatedBytes / 1048576).toFixed(2)),
        warmNewStoreAllocatedMiB: Number((warmNewStore.allocatedBytes / 1048576).toFixed(2)),
        freeGiBAfterPrepare: Number(getFreeDiskGiB(resolvedState).toFixed(2)),
        seedElapsedSec: Number((msSince(t0) / 1000).toFixed(1)),
      }
      writeFileSync(
        join(resolvedState, "state.json"),
        JSON.stringify({
          oldEngineBin,
          newEngineBin,
          rawDir,
          rawLakeDir,
          warmOldDir,
          warmNewDir,
          warmOldLakeDir,
          warmNewLakeDir,
          certs,
          groups,
          opsPerSample,
          scheduledOpsPerSample,
          concurrentReaders,
          concurrentOpsPerClient,
          restSettleMs,
          minFreeGiB,
          meta,
        }),
      )
      process.stdout.write(`${JSON.stringify({ metrics, meta })}\n`)
    } finally {
      auth.stop()
    }
    return
  }

  if (cmd === "sample") {
    const block = parseFlag(args, "--block") ?? "ab"
    const arm = parseFlag(args, "--arm")
    const binPath = parseFlag(args, "--bin")
    const round = parseFlag(args, "--round") ?? "0"
    const stateDir = parseFlag(args, "--state-dir")
    if (!arm || !binPath || !stateDir) {
      throw new Error("step sample-args failed")
    }
    const resolvedState = resolve(stateDir)
    const state = JSON.parse(readFileSync(join(resolvedState, "state.json"), "utf8")) as SampleArmState & {
      readonly certs: { readonly caPath: string; readonly keyPath: string; readonly certPath: string }
      readonly groups: readonly MeasurementGroup[]
      readonly opsPerSample: number
      readonly scheduledOpsPerSample: number
      readonly concurrentReaders: number
      readonly concurrentOpsPerClient: number
      readonly restSettleMs: number
      readonly minFreeGiB: number
    }
    assertDiskBudget(resolvedState, state.minFreeGiB, `sample-${block}-${arm}-r${round}`)
    const selected = selectArmContext(arm, state)
    const groupSet = new Set<MeasurementGroup>(state.groups)
    const metrics: Record<string, number> = {}
    const retries: Record<string, number> = {}
    const waits = createWaitTracker()
    const tag = `${block}-${arm}-r${round}`
    const auth = makeAuth()

    const benchThreads = makeBenchThreads(state.opsPerSample)

    try {
      if (groupSet.has("upgrade") || groupSet.has("disk")) {
        const upgradeDir = mkdtempSync(join(resolvedState, `upg-${tag}-`))
        const upgradeLakeDir = mkdtempSync(join(resolvedState, `upg-lake-${tag}-`))
        try {
          copySnapshotFull(state.rawDir, upgradeDir)
          copySnapshotFull(state.rawLakeDir, upgradeLakeDir)

          const tFirst = nowNs()
          const firstStack = await startStack({
            engineBin: selected.engineBin,
            binPath: resolve(binPath),
            workDir: upgradeDir,
            lakeDir: upgradeLakeDir,
            auth,
            certPath: state.certs.certPath,
            keyPath: state.certs.keyPath,
          })
          let firstMs = 0
          let firstRetries = 0
          try {
            const r1 = await firstStack.reqJson("upgrade-first-cell-read", "GET", `/v1/objects/rooms.WorkThread/${benchThreads[0]}`)
            const r2 = await firstStack.reqJson("upgrade-first-agent-status", "GET", "/v2/agents/status")
            firstRetries = r1.retries + r2.retries
          } finally {
            firstMs = msSince(tFirst)
            if (groupSet.has("upgrade")) {
              metrics.upgrade_first_start_ms = firstMs
              retries.upgrade_first_start_ms = firstRetries
            }
            waits.record("upgrade-first-start", firstMs)
            await firstStack.stop(false)
          }

          if (groupSet.has("disk")) {
            const afterSizes = storeSizes(upgradeDir)
            metrics.store_disk_after_mib = Math.max(0.01, afterSizes.logicalBytes / 1048576)
            metrics.store_disk_allocated_after_mib = Math.max(0.01, afterSizes.allocatedBytes / 1048576)
            retries.store_disk_after_mib = 0
            retries.store_disk_allocated_after_mib = 0
          }

          if (groupSet.has("upgrade")) {
            const tSecond = nowNs()
            const secondStack = await startStack({
              engineBin: selected.engineBin,
              binPath: resolve(binPath),
              workDir: upgradeDir,
              lakeDir: upgradeLakeDir,
              auth,
              certPath: state.certs.certPath,
              keyPath: state.certs.keyPath,
            })
            let secondRetries = 0
            try {
              const r1 = await secondStack.reqJson("upgrade-second-cell-read", "GET", `/v1/objects/rooms.WorkThread/${benchThreads[0]}`)
              const r2 = await secondStack.reqJson("upgrade-second-agent-status", "GET", "/v2/agents/status")
              secondRetries = r1.retries + r2.retries
            } finally {
              const secondMs = msSince(tSecond)
              metrics.upgrade_second_start_ms = secondMs
              retries.upgrade_second_start_ms = secondRetries
              metrics.upgrade_extra_ms = firstMs - secondMs
              retries.upgrade_extra_ms = firstRetries + secondRetries
              waits.record("upgrade-second-start", secondMs)
              await secondStack.stop(false)
            }
          }
        } finally {
          rmSync(upgradeDir, { recursive: true, force: true })
          rmSync(upgradeLakeDir, { recursive: true, force: true })
        }
      }

      const needsWarmStack =
        groupSet.has("cold_open") ||
        groupSet.has("cell") ||
        groupSet.has("agent") ||
        groupSet.has("scheduled") ||
        groupSet.has("concurrent") ||
        groupSet.has("memory")

      if (needsWarmStack) {
        const runDir = mkdtempSync(join(resolvedState, `run-${tag}-`))
        const runLakeDir = mkdtempSync(join(resolvedState, `run-lake-${tag}-`))
        try {
          cloneSnapshot(selected.snapshotDir, runDir)
          copySnapshotFull(selected.lakeSnapshotDir, runLakeDir)
          const stack = await startStack({
            engineBin: selected.engineBin,
            binPath: resolve(binPath),
            workDir: runDir,
            lakeDir: runLakeDir,
            auth,
            certPath: state.certs.certPath,
            keyPath: state.certs.keyPath,
          })
          try {
            const tCold = nowNs()
            const coldRes = await stack.reqJson(
              "cold-open",
              "GET",
              `/v1/objects/rooms.WorkThread/${benchThreads[0]}`,
            )
            const coldMs = msSince(tCold)
            waits.record("cold-open", coldMs)
            if (groupSet.has("cold_open")) {
              metrics.cold_open_ms = coldMs
              retries.cold_open_ms = coldRes.retries
            }

            let enginePeakLoadMiB = 0
            let cellPeakLoadMiB = 0
            if (groupSet.has("memory")) {
              if (state.restSettleMs > 0) {
                await sleep(state.restSettleMs)
              }
              const rest = stack.readRss()
              metrics.engine_rss_rest_mib = rest.engineMiB
              metrics.cell_rss_rest_mib = rest.cellMiB
              retries.engine_rss_rest_mib = 0
              retries.cell_rss_rest_mib = 0
              enginePeakLoadMiB = rest.engineMiB
              cellPeakLoadMiB = rest.cellMiB
            }
            const sampleRssPeak = () => {
              if (!groupSet.has("memory")) return
              try {
                const cur = stack.readRss()
                if (cur.engineMiB > enginePeakLoadMiB) enginePeakLoadMiB = cur.engineMiB
                if (cur.cellMiB > cellPeakLoadMiB) cellPeakLoadMiB = cur.cellMiB
              } catch {}
            }

            if (groupSet.has("cell")) {
              const n = state.opsPerSample
              const writeMs: number[] = []
              const writtenIds: string[] = []
              let writeRetries = 0
              for (let i = 0; i < n; i++) {
                const recId = `rec_${tag}_${i}`
                const t0 = nowNs()
                const r = await stack.reqJson("cell-record-write", "POST", "/v2/actions/rooms.post", {
                  ids: { room: ROOM, thread: recId },
                  input: { id: recId, title: `bench-${i}` },
                  idempotencyKey: `bench-write-${recId}`,
                })
                const dt = msSince(t0)
                writeMs.push(dt)
                waits.record("cell-record-write", dt)
                writeRetries += r.retries
                writtenIds.push(recId)
              }
              const readMs: number[] = []
              let readRetries = 0
              for (let i = 0; i < n; i++) {
                const t0 = nowNs()
                const r = await stack.reqJson(
                  "cell-record-read",
                  "GET",
                  `/v1/objects/rooms.WorkThread/${writtenIds[i]}`,
                )
                const dt = msSince(t0)
                readMs.push(dt)
                waits.record("cell-record-read", dt)
                readRetries += r.retries
                if (r.json.id !== writtenIds[i]) {
                  throw new Error("step cell-record-read failed (unexpected id)")
                }
              }
              const listMs: number[] = []
              let listRetries = 0
              for (let i = 0; i < n; i++) {
                const t0 = nowNs()
                const r = await stack.reqJson("cell-record-list", "GET", "/v1/objects/rooms.WorkThread?limit=50")
                const dt = msSince(t0)
                listMs.push(dt)
                waits.record("cell-record-list", dt)
                listRetries += r.retries
                if (!Array.isArray(r.json.records) || r.json.records.length === 0) {
                  throw new Error("step cell-record-list failed (empty page)")
                }
              }
              metrics.record_write_median_ms = median(writeMs)
              metrics.record_write_p95_ms = percentile(writeMs, 0.95)
              retries.record_write_median_ms = writeRetries
              retries.record_write_p95_ms = writeRetries
              metrics.record_read_median_ms = median(readMs)
              metrics.record_read_p95_ms = percentile(readMs, 0.95)
              retries.record_read_median_ms = readRetries
              retries.record_read_p95_ms = readRetries
              metrics.record_list_median_ms = median(listMs)
              metrics.record_list_p95_ms = percentile(listMs, 0.95)
              retries.record_list_median_ms = listRetries
              retries.record_list_p95_ms = listRetries
              sampleRssPeak()
            }

            if (groupSet.has("agent")) {
              const n = state.opsPerSample
              const wakeMs: number[] = []
              const deliveryIds: string[] = []
              let wakeRetries = 0
              for (let i = 0; i < n; i++) {
                const t0 = nowNs()
                const res = await stack.reqJson("agent-wake", "POST", "/v2/agents/wakes", {
                  task: { room_id: ROOM, thread_id: benchThreads[i], agent_id: AGENT_ID, revision: 1 },
                  delivery_key: `bench-${tag}-${i}`,
                  fork_id: null,
                  due_ms: 1,
                })
                const dt = msSince(t0)
                wakeMs.push(dt)
                waits.record("agent-wake", dt)
                wakeRetries += res.retries
                const deliveryId = res.json.delivery_id
                if (typeof deliveryId !== "string" || deliveryId.length === 0) {
                  throw new Error("step agent-wake failed (missing delivery_id)")
                }
                deliveryIds.push(deliveryId)
              }
              const claimMs: number[] = []
              let claimRetries = 0
              for (let i = 0; i < n; i++) {
                const t0 = nowNs()
                const res = await stack.reqJson("agent-claim", "POST", "/v2/agents/leases/claim", {
                  task: { room_id: ROOM, thread_id: benchThreads[i], agent_id: AGENT_ID, revision: 1 },
                  delivery_id: deliveryIds[i],
                  ttl_ms: 60_000,
                })
                const dt = msSince(t0)
                claimMs.push(dt)
                waits.record("agent-claim", dt)
                claimRetries += res.retries
                if (!res.json.dispatch) {
                  throw new Error("step agent-claim failed (missing dispatch)")
                }
              }
              const statusMs: number[] = []
              let statusRetries = 0
              for (let i = 0; i < n; i++) {
                const t0 = nowNs()
                const res = await stack.reqJson("agent-status", "GET", "/v2/agents/status")
                const dt = msSince(t0)
                statusMs.push(dt)
                waits.record("agent-status", dt)
                statusRetries += res.retries
              }
              metrics.wake_median_ms = median(wakeMs)
              metrics.wake_p95_ms = percentile(wakeMs, 0.95)
              retries.wake_median_ms = wakeRetries
              retries.wake_p95_ms = wakeRetries
              metrics.claim_median_ms = median(claimMs)
              metrics.claim_p95_ms = percentile(claimMs, 0.95)
              retries.claim_median_ms = claimRetries
              retries.claim_p95_ms = claimRetries
              metrics.status_median_ms = median(statusMs)
              metrics.status_p95_ms = percentile(statusMs, 0.95)
              retries.status_median_ms = statusRetries
              retries.status_p95_ms = statusRetries
              sampleRssPeak()
            }

            if (groupSet.has("scheduled")) {
              const sched = await runScheduledActionOps(stack, tag, state.scheduledOpsPerSample, waits)
              metrics.scheduled_action_median_ms = sched.medianMs
              metrics.scheduled_action_p95_ms = sched.p95Ms
              metrics.scheduled_action_start_median_ms = sched.startMedianMs
              metrics.scheduled_action_start_p95_ms = sched.startP95Ms
              retries.scheduled_action_median_ms = sched.retries
              retries.scheduled_action_p95_ms = sched.retries
              retries.scheduled_action_start_median_ms = sched.retries
              retries.scheduled_action_start_p95_ms = sched.retries
              sampleRssPeak()
            }

            if (groupSet.has("concurrent")) {
              const readerCount = state.concurrentReaders
              const opsEach = state.concurrentOpsPerClient
              const readDurations: number[] = []
              const writeDurations: number[] = []
              let readRetries = 0
              let writeRetries = 0
              let polling = true
              const rssPoller = (async () => {
                while (polling) {
                  sampleRssPeak()
                  await sleep(100)
                }
              })()
              try {
                const readerTasks = Array.from({ length: readerCount }, (_, rIdx) =>
                  (async () => {
                    for (let i = 0; i < opsEach; i++) {
                      const target = benchThreads[(rIdx + i) % benchThreads.length]
                      const t0 = nowNs()
                      const res = await stack.reqJson(
                        "concurrent-read",
                        "GET",
                        `/v1/objects/rooms.WorkThread/${target}`,
                      )
                      const dt = msSince(t0)
                      readDurations.push(dt)
                      waits.record("concurrent-read", dt)
                      readRetries += res.retries
                    }
                  })(),
                )
                const writerTask = (async () => {
                  for (let i = 0; i < opsEach; i++) {
                    const recId = `conc_${tag}_${i}`
                    const t0 = nowNs()
                    const res = await stack.reqJson("concurrent-write", "POST", "/v2/actions/rooms.post", {
                      ids: { room: ROOM, thread: recId },
                      input: { id: recId, title: `conc-${i}` },
                      idempotencyKey: `bench-conc-${recId}`,
                    })
                    const dt = msSince(t0)
                    writeDurations.push(dt)
                    waits.record("concurrent-write", dt)
                    writeRetries += res.retries
                  }
                })()
                await Promise.all([...readerTasks, writerTask])
              } finally {
                polling = false
                await rssPoller
              }
              sampleRssPeak()
              metrics.concurrent_read_median_ms = median(readDurations)
              metrics.concurrent_read_p95_ms = percentile(readDurations, 0.95)
              metrics.concurrent_read_max_ms = Math.max(...readDurations)
              retries.concurrent_read_median_ms = readRetries
              retries.concurrent_read_p95_ms = readRetries
              retries.concurrent_read_max_ms = readRetries
              metrics.concurrent_write_median_ms = median(writeDurations)
              metrics.concurrent_write_p95_ms = percentile(writeDurations, 0.95)
              metrics.concurrent_write_max_ms = Math.max(...writeDurations)
              retries.concurrent_write_median_ms = writeRetries
              retries.concurrent_write_p95_ms = writeRetries
              retries.concurrent_write_max_ms = writeRetries
            }

            if (groupSet.has("memory")) {
              sampleRssPeak()
              metrics.engine_rss_load_mib = enginePeakLoadMiB
              metrics.cell_rss_load_mib = cellPeakLoadMiB
              retries.engine_rss_load_mib = 0
              retries.cell_rss_load_mib = 0
            }
          } finally {
            await stack.stop(false)
          }
        } finally {
          rmSync(runDir, { recursive: true, force: true })
          rmSync(runLakeDir, { recursive: true, force: true })
        }
      }

      const waitSummary = waits.summary()
      process.stdout.write(
        `${JSON.stringify({ metrics, retries, maxWaitMs: waitSummary.maxWaitMs, over5sWaits: waitSummary.over5sWaits })}\n`,
      )
    } finally {
      auth.stop()
    }
    return
  }

  if (cmd === "cleanup") {
    const stateDir = parseFlag(args, "--state-dir")
    if (stateDir) {
      rmSync(resolve(stateDir), { recursive: true, force: true })
    }
    return
  }

  throw new Error("step dispatch failed (unknown subcommand)")
}

if (import.meta.main) {
  main().catch(err => {
    const msg = err instanceof Error ? err.message : "step benchmark failed"
    console.error(msg.startsWith("step ") ? msg : "step benchmark failed")
    process.exit(1)
  })
}
