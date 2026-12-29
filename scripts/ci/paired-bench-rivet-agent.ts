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
import { median } from "./paired-bench.ts"

const ORG = "org_bench"
const ENV = "env_bench"
const SPACE = "space1"
const ROOM = "room1"
const AGENT_ID = "agent1"
const FILL_THREAD = "thread_fill"
const BENCH_THREADS = Array.from({ length: 20 }, (_, i) => `thread_b_${i}`)

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))
const nowNs = () => process.hrtime.bigint()
const msSince = (t0: bigint) => Number(process.hrtime.bigint() - t0) / 1e6

function parseFlag(argv: readonly string[], flag: string): string | undefined {
  const idx = argv.indexOf(flag)
  if (idx === -1 || idx + 1 >= argv.length) return undefined
  return argv[idx + 1]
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
    throw new Error(`disk budget exceeded at ${label}: free=${free.toFixed(2)} GiB < min=${minFreeGiB.toFixed(2)} GiB`)
  }
  return free
}

function dirBytes(root: string): number {
  let total = 0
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
          total += statSync(p).size
        } catch {}
      }
    }
  }
  return total
}

export interface ArmEngineConfig {
  readonly oldEngineBin: string
  readonly newEngineBin: string
}

export interface SampleArmState {
  readonly oldEngineBin: string
  readonly newEngineBin: string
  readonly warmOldDir: string
  readonly warmNewDir: string
  readonly warmOldLakeDir: string
  readonly warmNewLakeDir: string
}

export function resolveArmEngineBins(
  opts: {
    readonly oldEngineBin?: string
    readonly newEngineBin?: string
    readonly engineBin?: string
    readonly envEngineBin?: string
  },
): ArmEngineConfig {
  const oldEngineBin = opts.oldEngineBin ?? opts.engineBin ?? opts.envEngineBin
  if (!oldEngineBin) {
    throw new Error("missing --old-engine-bin or --engine-bin")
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
): { readonly engineBin: string; readonly snapshotDir: string; readonly lakeSnapshotDir: string } {
  if (arm === "new") {
    return {
      engineBin: state.newEngineBin,
      snapshotDir: state.warmNewDir,
      lakeSnapshotDir: state.warmNewLakeDir,
    }
  }
  if (arm === "old" || arm === "old_a" || arm === "old_b") {
    return {
      engineBin: state.oldEngineBin,
      snapshotDir: state.warmOldDir,
      lakeSnapshotDir: state.warmOldLakeDir,
    }
  }
  throw new Error(`unknown benchmark arm: ${arm}`)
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
  if (r.status !== 0) throw new Error(`openssl failed: ${r.stderr}`)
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

function startTlsProxy(targetPort: number, keyPath: string, certPath: string): Promise<{ readonly server: tls.Server; readonly port: number }> {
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
    server.on("error", rejectPromise)
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address()
      if (!addr || typeof addr === "string") {
        rejectPromise(new Error("failed to bind TLS proxy"))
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
        s.close(() => rejectPromise(new Error("failed to allocate free port")))
        return
      }
      const { port } = addr
      s.close(() => resolvePromise(port))
    })
    s.on("error", rejectPromise)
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
          domainRoles: ["room_creator", "room_steward", "room_spaces", "room_memberships", "room_writers"],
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

async function waitUntil<T>(label: string, fn: () => Promise<T | false | null | undefined>, timeoutMs = 60_000): Promise<T> {
  const end = Date.now() + timeoutMs
  for (;;) {
    try {
      const v = await fn()
      if (v) return v
    } catch {}
    if (Date.now() > end) throw new Error(`timeout waiting for ${label}`)
    await sleep(150)
  }
}

async function stopProc(proc: ReturnType<typeof spawn>, sig: NodeJS.Signals = "SIGTERM", timeoutMs = 15_000): Promise<void> {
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

  await waitUntil("rivet-engine /health", async () => (await fetch(`${endpointHttp}/health`)).ok)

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
  await waitUntil("norn-cell-rivet /healthz", async () => (await fetch(`${baseUrl}/healthz`)).ok)
  await waitUntil("norn-cell-rivet /readyz", async () => (await fetch(`${baseUrl}/readyz`)).ok, 60_000)

  const reqJson = async (method: string, path: string, body?: unknown, allowStatuses: readonly number[] = [200, 202]) => {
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
        throw new Error(`${method} ${path} -> ${r.status}: ${text.slice(0, 600)}`)
      }
      return { status: r.status, json: json ?? {}, retries }
    }
    throw new Error(`retries exhausted for ${method} ${path}`)
  }

  let stopped = false
  const stop = async (hardKill = false) => {
    if (stopped) return
    stopped = true
    await stopProc(runnerProc, hardKill ? "SIGKILL" : "SIGTERM")
    await stopProc(engineProc, hardKill ? "SIGKILL" : "SIGTERM")
    await Promise.race([new Promise<void>(res => proxy.server.close(() => res())), sleep(1000)])
  }

  return { reqJson, stop }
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

async function initCellAndRooms(stack: Awaited<ReturnType<typeof startStack>>, modelPath: string): Promise<void> {
  const artifacts = loadModelArtifacts(modelPath)
  const plan = await stack.reqJson("POST", "/v1/cell/definitions:plan", { artifacts })
  const expectedVersion = (plan.json.activeVersion ?? plan.json.version ?? 1) as number
  await stack.reqJson("POST", "/v1/cell/definitions:apply", { artifacts, expectedVersion })
  await stack.reqJson("POST", "/v2/actions/rooms.create_space", {
    ids: { space: SPACE },
    input: { id: SPACE, title: "Bench Space" },
    idempotencyKey: "bench-create-space1",
  })
  await stack.reqJson("POST", "/v2/actions/rooms.create_room", {
    ids: { space: SPACE, room: ROOM },
    input: { id: ROOM, title: "Bench Room", mode: "room" },
    idempotencyKey: "bench-create-room1",
  })
  for (const tid of [FILL_THREAD, ...BENCH_THREADS]) {
    await stack.reqJson("POST", "/v2/actions/rooms.post", {
      ids: { room: ROOM, thread: tid },
      input: { id: tid, title: tid },
      idempotencyKey: `bench-create-thread-${tid}`,
    })
  }
  await stack.reqJson("POST", "/v2/agents/register", {
    agent_id: AGENT_ID,
    room_id: ROOM,
    mode: { kind: "workspace" },
  })
}

async function runOpsOnStack(stack: Awaited<ReturnType<typeof startStack>>, tag: string) {
  const wakeMs: number[] = []
  const deliveryIds: string[] = []
  let wakeRetries = 0
  for (let i = 0; i < BENCH_THREADS.length; i++) {
    const t0 = nowNs()
    const res = await stack.reqJson("POST", "/v2/agents/wakes", {
      task: { room_id: ROOM, thread_id: BENCH_THREADS[i], agent_id: AGENT_ID, revision: 1 },
      delivery_key: `bench-${tag}-${i}`,
      fork_id: null,
      due_ms: 1,
    })
    wakeMs.push(msSince(t0))
    wakeRetries += res.retries
    const deliveryId = res.json.delivery_id
    if (typeof deliveryId !== "string" || deliveryId.length === 0) {
      throw new Error(`missing delivery_id on wake ${i}`)
    }
    deliveryIds.push(deliveryId)
  }
  const claimMs: number[] = []
  let claimRetries = 0
  for (let i = 0; i < BENCH_THREADS.length; i++) {
    const t0 = nowNs()
    const res = await stack.reqJson("POST", "/v2/agents/leases/claim", {
      task: { room_id: ROOM, thread_id: BENCH_THREADS[i], agent_id: AGENT_ID, revision: 1 },
      delivery_id: deliveryIds[i],
      ttl_ms: 60_000,
    })
    claimMs.push(msSince(t0))
    claimRetries += res.retries
    if (!res.json.dispatch) {
      throw new Error(`missing dispatch on claim ${i}`)
    }
  }
  const statusMs: number[] = []
  let statusRetries = 0
  for (let i = 0; i < BENCH_THREADS.length; i++) {
    const t0 = nowNs()
    const res = await stack.reqJson("GET", "/v2/agents/status")
    statusMs.push(msSince(t0))
    statusRetries += res.retries
  }
  return {
    metrics: {
      wake_ms: median(wakeMs),
      claim_ms: median(claimMs),
      status_ms: median(statusMs),
    },
    retries: {
      wake_ms: wakeRetries,
      claim_ms: claimRetries,
      status_ms: statusRetries,
    },
  }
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
): Promise<Record<string, unknown>> {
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
    const st = await stack.reqJson("GET", "/v2/agents/status")
    return st.json
  } finally {
    await stack.stop(false)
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
    const oldEngineVersion = parseFlag(args, "--old-engine-version") ?? ""
    const newEngineVersion = parseFlag(args, "--new-engine-version") ?? oldEngineVersion
    const modelPath = parseFlag(args, "--model") ?? process.env.BENCH_MODEL_PATH
    const completed = Number.parseInt(parseFlag(args, "--completed") ?? "1600", 10)
    const later = Number.parseInt(parseFlag(args, "--later") ?? "200", 10)
    const ready = Number.parseInt(parseFlag(args, "--ready") ?? "200", 10)
    const minFreeGiB = Number(parseFlag(args, "--min-free-gib") ?? "5")

    const { oldEngineBin, newEngineBin } = resolveArmEngineBins({
      oldEngineBin: parseFlag(args, "--old-engine-bin"),
      newEngineBin: parseFlag(args, "--new-engine-bin"),
      engineBin: parseFlag(args, "--engine-bin"),
      envEngineBin: process.env.RIVET_ENGINE_BIN,
    })

    if (!oldBin || !newBin || !stateDir || !modelPath) {
      throw new Error(
        "usage: paired-bench-rivet-agent.ts prepare --old-bin <p> --new-bin <p> --state-dir <d> --old-engine-bin <p> [--new-engine-bin <p>] --model <p>",
      )
    }

    const resolvedState = resolve(stateDir)
    mkdirSync(resolvedState, { recursive: true })
    assertDiskBudget(resolvedState, minFreeGiB, "prepare:start")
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
      try {
        await initCellAndRooms(stack, resolve(modelPath))
        for (let i = 0; i < completed; i++) {
          const wk = await stack.reqJson("POST", "/v2/agents/wakes", {
            task: fillTask,
            delivery_key: `seed-c-${i}`,
            fork_id: null,
            due_ms: 1,
          })
          const cl = await stack.reqJson("POST", "/v2/agents/leases/claim", {
            task: fillTask,
            delivery_id: wk.json.delivery_id,
            ttl_ms: 3_600_000,
          })
          await stack.reqJson("POST", "/v2/agents/proposals", {
            dispatch: cl.json.dispatch,
            content: `done-${i}`,
          })
          if ((i + 1) % 250 === 0 || i + 1 === completed) {
            const free = assertDiskBudget(resolvedState, minFreeGiB, `seed:${i + 1}`)
            console.error(
              `[prepare] completed=${i + 1}/${completed} rawMiB=${(dirBytes(rawDir) / 1048576).toFixed(1)} freeGiB=${free.toFixed(1)}`,
            )
          }
        }
        const futureMs = Date.now() + 86_400_000
        for (let i = 0; i < later; i++) {
          await stack.reqJson("POST", "/v2/agents/wakes", {
            task: fillTask,
            delivery_key: `seed-l-${i}`,
            fork_id: null,
            due_ms: futureMs,
          })
        }
        for (let i = 0; i < ready; i++) {
          await stack.reqJson("POST", "/v2/agents/wakes", {
            task: fillTask,
            delivery_key: `seed-r-${i}`,
            fork_id: null,
            due_ms: 1,
          })
        }
        await stack.reqJson("GET", "/v2/agents/status")
      } finally {
        await stack.stop(false)
      }

      const warmOldStatus = await prepareWarmSnapshot(rawDir, warmOldDir, rawLakeDir, warmOldLakeDir, {
        engineBin: oldEngineBin,
        binPath: resolve(oldBin),
        fullCopy: false,
        auth,
        certPath: certs.certPath,
        keyPath: certs.keyPath,
      })
      const warmNewStatus = await prepareWarmSnapshot(rawDir, warmNewDir, rawLakeDir, warmNewLakeDir, {
        engineBin: newEngineBin,
        binPath: resolve(newBin),
        fullCopy: true,
        auth,
        certPath: certs.certPath,
        keyPath: certs.keyPath,
      })
      const meta = {
        totalJobs: completed + later + ready,
        completed,
        later,
        ready,
        oldEngineVersion,
        newEngineVersion,
        oldEngineSha256,
        newEngineSha256,
        rawDirMiB: Number((dirBytes(rawDir) / 1048576).toFixed(1)),
        freeGiBAfterPrepare: Number(getFreeDiskGiB(resolvedState).toFixed(2)),
        seedElapsedSec: Number((msSince(t0) / 1000).toFixed(1)),
        warmOldStatus,
        warmNewStatus,
      }
      writeFileSync(
        join(resolvedState, "state.json"),
        JSON.stringify({
          oldEngineBin,
          newEngineBin,
          certs,
          warmOldDir,
          warmNewDir,
          warmOldLakeDir,
          warmNewLakeDir,
          minFreeGiB,
          meta,
        }),
      )
      process.stdout.write(`${JSON.stringify({ metrics: ["wake_ms", "claim_ms", "status_ms"], meta })}\n`)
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
      throw new Error("usage: paired-bench-rivet-agent.ts sample --arm <arm> --bin <p> --state-dir <d> --round <r>")
    }
    const resolvedState = resolve(stateDir)
    const state = JSON.parse(readFileSync(join(resolvedState, "state.json"), "utf8")) as SampleArmState & {
      readonly certs: { readonly caPath: string; readonly keyPath: string; readonly certPath: string }
      readonly minFreeGiB: number
    }
    assertDiskBudget(resolvedState, state.minFreeGiB, `sample:${block}:${arm}:r${round}`)
    const selected = selectArmContext(arm, state)
    const runDir = mkdtempSync(join(resolvedState, `run-${block}-${arm}-r${round}-`))
    const runLakeDir = join(runDir, "lake")
    const auth = makeAuth()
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
        const result = await runOpsOnStack(stack, `${block}-${arm}-r${round}`)
        process.stdout.write(`${JSON.stringify(result)}\n`)
      } finally {
        await stack.stop(false)
      }
    } finally {
      auth.stop()
      rmSync(runDir, { recursive: true, force: true })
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

  throw new Error(`unknown subcommand: ${String(cmd)}`)
}

if (import.meta.main) {
  main().catch(err => {
    console.error(err instanceof Error ? err.message : String(err))
    process.exit(1)
  })
}
