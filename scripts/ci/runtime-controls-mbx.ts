import { appendFileSync } from "node:fs"
import { join } from "node:path"
import {
  type CompilerSessionStats,
  mbxBypassWarnings,
  mbxRemoteCacheWarning,
} from "./affected.ts"
import { installMbx } from "./install-mbx.ts"
import {
  type AppError,
  Effect,
  type EnvMap,
  ScriptError,
  currentEnv,
  currentProcess,
  defaultTempRoot,
  ensureDir,
  exactEnv,
  existsSync,
  isExecutableFile,
  isRegularFile,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileText,
  readdirSync,
  repoRoot,
  rmSync,
  runCapture,
  runMain,
  spawn,
  writeFileText,
  writeLine,
} from "./lib/runtime.ts"

export const RUNTIME_CONTROLS_MODES = [
  "--runtime",
  "--evolution-engine-runtime",
  "--evolution-cli-runtime",
] as const

export type RuntimeControlsMode = (typeof RUNTIME_CONTROLS_MODES)[number]

export const RUNTIME_CONTROLS_NAMESPACE = "norn-oss-native-2"

const MBX_REPORT_FILE_RE = /^([a-z0-9-]+)\.\d+\.json$/

const COMPILER_KEYS = [
  "session_duration_ns",
  "hits",
  "misses",
  "unconsulted",
  "prefetched_actions",
  "downloaded_bytes",
  "uploaded_bytes",
  "predictions_loaded",
  "remote_manifest_lookups",
  "remote_failures",
  "remote_skipped",
] as const

const ROUTINE_BYPASS_PROBES = new Set([
  "compiler-query",
  "standard-input",
  "cc-compiler-query",
  "cc-standard-input",
])

const COLD_STRIP_PREFIXES = ["MBX_", "NORN_MBX_", "AWS_"] as const
const COLD_STRIP_KEYS = new Set([
  "CARGO",
  "CARGO_PROFILE_TEST_LTO",
  "NORN_CI_MBX_REPORTS",
  "RUSTC_WRAPPER",
])

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isU64Int(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value < 2 ** 64
}

export function buildColdControlsEnv(baseEnv: EnvMap, excludedPathDirs: readonly string[] = []): EnvMap {
  const out: EnvMap = {}
  const excluded = new Set(excludedPathDirs.filter(Boolean))
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined) continue
    if (COLD_STRIP_KEYS.has(key)) continue
    if (COLD_STRIP_PREFIXES.some(prefix => key.startsWith(prefix))) continue
    out[key] = value
  }
  if (excluded.size > 0 && out.PATH) {
    out.PATH = out.PATH.split(":").filter(entry => !excluded.has(entry)).join(":")
  }
  out.CARGO_INCREMENTAL = "1"
  return out
}

export function readRuntimeControlsMbxSessions(directory: string): CompilerSessionStats[] {
  let names: string[]
  try {
    if (!existsSync(directory) || !lstatSync(directory, { throwIfNoEntry: false })?.isDirectory()) return []
    names = readdirSync(directory).sort()
  } catch {
    return []
  }
  const sessions: CompilerSessionStats[] = []
  for (const name of names) {
    const match = MBX_REPORT_FILE_RE.exec(name)
    if (!match) continue
    const filePath = join(directory, name)
    if (!isRegularFile(filePath)) continue
    const parsed = Effect.runSync(
      Effect.result(
        Effect.flatMap(readFileText(filePath), text =>
          Effect.try({
            try: () => JSON.parse(text) as unknown,
            catch: () => "invalid-json",
          }),
        ),
      ),
    )
    if (parsed._tag !== "Success" || !isRecord(parsed.success)) continue
    const stats = parsed.success
    if (stats.version !== 6) continue
    const nums: number[] = []
    let valid = true
    for (const key of COMPILER_KEYS) {
      const val = stats[key]
      if (!isU64Int(val)) {
        valid = false
        break
      }
      nums.push(val)
    }
    if (!valid) continue
    const [
      durationNs,
      hits,
      misses,
      unconsulted,
      prefetchedActions,
      downloadedBytes,
      uploadedBytes,
      predictionsLoaded,
      remoteManifestLookups,
      remoteFailures,
      remoteSkipped,
    ] = nums as [number, number, number, number, number, number, number, number, number, number, number]

    let bypasses: number | null = 0
    let topBypassReason: string | null = null
    if (stats.bypasses !== undefined) {
      if (!isRecord(stats.bypasses)) {
        bypasses = null
      } else {
        let bypassesBig = 0n
        let topCount = 0
        let bypassValid = true
        for (const [kind, count] of Object.entries(stats.bypasses)) {
          if (!isU64Int(count)) {
            bypassValid = false
            break
          }
          if (ROUTINE_BYPASS_PROBES.has(kind)) continue
          bypassesBig += BigInt(count)
          if (
            count > topCount ||
            (count === topCount && count > 0 && (topBypassReason === null || kind < topBypassReason))
          ) {
            topCount = count
            topBypassReason = kind
          }
        }
        if (!bypassValid) {
          bypasses = null
          topBypassReason = null
        } else {
          bypasses = Number(bypassesBig)
        }
      }
    }

    sessions.push({
      session: match[1]!,
      durationNs,
      hits,
      misses,
      unconsulted,
      bypasses,
      topBypassReason,
      prefetchedActions,
      downloadedBytes,
      uploadedBytes,
      predictionsLoaded,
      remoteManifestLookups,
      remoteFailures,
      remoteSkipped,
      sharedState: null,
    })
  }
  return sessions
}

export function formatMbxSessionReport(
  mode: RuntimeControlsMode,
  sessions: readonly CompilerSessionStats[],
): { readonly logLines: readonly string[]; readonly summaryMarkdown: string } {
  if (sessions.length === 0) {
    return {
      logLines: [`mbx[${mode}]: no compiler session reports recorded`],
      summaryMarkdown: "",
    }
  }
  let totalHits = 0
  let totalMisses = 0
  let totalUnconsulted = 0
  let totalBypasses = 0
  let totalPrefetched = 0
  let totalDownloaded = 0
  let totalUploaded = 0
  let totalFailures = 0
  let totalSkipped = 0

  const logLines: string[] = []
  const rows: string[] = []
  for (const s of sessions) {
    totalHits += s.hits
    totalMisses += s.misses
    totalUnconsulted += s.unconsulted
    totalBypasses += s.bypasses ?? 0
    totalPrefetched += s.prefetchedActions
    totalDownloaded += s.downloadedBytes
    totalUploaded += s.uploadedBytes
    totalFailures += s.remoteFailures
    totalSkipped += s.remoteSkipped
    const dlMiB = (s.downloadedBytes / 2 ** 20).toFixed(1)
    const secs = (s.durationNs / 1e9).toFixed(1)
    logLines.push(
      `mbx[${mode}] ${s.session}: hits=${s.hits} misses=${s.misses} bypassed=${s.bypasses ?? "n/a"} prefetched=${s.prefetchedActions} downloaded=${dlMiB} MiB (${secs}s)`,
    )
    rows.push(
      `| ${s.session} | ${secs} | ${s.hits} | ${s.misses} | ${s.unconsulted} | ${s.bypasses ?? "n/a"} | ${s.prefetchedActions} | ${dlMiB} | ${(s.uploadedBytes / 2 ** 20).toFixed(1)} | ${s.remoteFailures} | ${s.remoteSkipped} |`,
    )
  }

  const headline =
    `mbx[${mode}] total: sessions=${sessions.length} hits=${totalHits} misses=${totalMisses} ` +
    `unconsulted=${totalUnconsulted} bypassed=${totalBypasses} prefetched=${totalPrefetched} ` +
    `downloaded=${(totalDownloaded / 2 ** 20).toFixed(1)} MiB uploaded=${(totalUploaded / 2 ** 20).toFixed(1)} MiB ` +
    `remote_failures=${totalFailures} remote_skipped=${totalSkipped}`
  logLines.unshift(headline)

  const summaryMarkdown = [
    `### mbx cache (${mode}, namespace \`${RUNTIME_CONTROLS_NAMESPACE}\`, mode \`read-only\`)`,
    "",
    "| Session | Seconds | Hits | Misses | No lookup | Bypassed | Prefetched | Download MiB | Upload MiB | Remote errors | Remote skipped |",
    `|---|${"---:|".repeat(10)}`,
    ...rows,
    "",
  ].join("\n")

  return { logLines, summaryMarkdown }
}

export interface PreparedControlsExecution {
  readonly env: EnvMap
  readonly mbxActive: boolean
  readonly reportsDir: string | undefined
  readonly notice: string | undefined
  readonly warning: string | undefined
}

export interface PrepareMbxDeps {
  readonly install?: (dest: string) => Effect.Effect<number, AppError>
  readonly runSetup?: (mbxBin: string, cwd: string, env: EnvMap) => Effect.Effect<{ readonly exitCode: number; readonly stderr: string }, AppError>
}

export function prepareRuntimeControlsEnv(
  baseEnv: EnvMap,
  cwd: string,
  scratchRoot: string,
  deps?: PrepareMbxDeps,
): Effect.Effect<PreparedControlsExecution, AppError> {
  return Effect.gen(function* () {
    const mbxBinDir = join(scratchRoot, "mbx-bin")
    const mbxDataRoot = join(scratchRoot, "xdg-data")
    const mbxShimDir = join(mbxDataRoot, "mbx", "bin")
    const reportsDir = join(scratchRoot, "reports")

    const fallback = (reason: string): PreparedControlsExecution => {
      rmSync(mbxBinDir, { recursive: true, force: true })
      rmSync(mbxDataRoot, { recursive: true, force: true })
      rmSync(reportsDir, { recursive: true, force: true })
      return {
        env: buildColdControlsEnv(baseEnv, [mbxBinDir, mbxShimDir]),
        mbxActive: false,
        reportsDir: undefined,
        notice: undefined,
        warning: `mbx unavailable (${reason}); falling back to cold runtime controls`,
      }
    }

    if (baseEnv.NORN_MBX_ENABLE !== "true") {
      return {
        env: buildColdControlsEnv(baseEnv, [mbxBinDir, mbxShimDir]),
        mbxActive: false,
        reportsDir: undefined,
        notice: undefined,
        warning: undefined,
      }
    }

    const bucket = baseEnv.NORN_MBX_BUCKET ?? ""
    const endpoint = baseEnv.NORN_MBX_ENDPOINT ?? ""
    const keyId = baseEnv.AWS_ACCESS_KEY_ID ?? ""
    const secretKey = baseEnv.AWS_SECRET_ACCESS_KEY ?? ""
    if (!bucket || !endpoint || !keyId || !secretKey) {
      return fallback("missing read-only cache credentials")
    }

    const installFn = deps?.install ?? installMbx
    const installed = yield* Effect.result(installFn(mbxBinDir))
    const mbxBin = join(mbxBinDir, "mbx")
    if (installed._tag !== "Success" || installed.success !== 0 || !isExecutableFile(mbxBin)) {
      return fallback("checksum-pinned mbx install failed")
    }

    const mbxEnv: EnvMap = {
      ...baseEnv,
      PATH: `${mbxBinDir}:${baseEnv.PATH ?? ""}`,
      XDG_DATA_HOME: mbxDataRoot,
      MBX_REMOTE_URL: `s3://${bucket}/mbx-oss`,
      MBX_REMOTE_NAMESPACE: RUNTIME_CONTROLS_NAMESPACE,
      MBX_REMOTE_MODE: "read-only",
      MBX_REMOTE_TRUST_WRITES: "false",
      MBX_REMOTE_S3_ENDPOINT: endpoint,
      MBX_REMOTE_S3_REGION: "auto",
      MBX_REMOTE_S3_FORCE_PATH_STYLE: "true",
      AWS_EC2_METADATA_DISABLED: "true",
      MBX_TARGET_VIEWS: "false",
      MBX_SHARED_INCREMENTAL: "false",
      MBX_GC_MIN_FREE_SIZE: "4GiB",
      MBX_GC_MAX_SIZE: "20GiB",
      MBX_DISPLAY: "plain",
      MBX_SUMMARY: "short",
    }

    const setupFn =
      deps?.runSetup ??
      ((bin: string, dir: string, env: EnvMap) =>
        Effect.map(runCapture([bin, "setup", "--yes"], { cwd: dir, env }), res => ({
          exitCode: res.exitCode,
          stderr: res.stderr,
        })))

    const setupRes = yield* Effect.result(setupFn(mbxBin, cwd, mbxEnv))
    const cargoShim = join(mbxShimDir, "cargo")
    if (setupRes._tag !== "Success" || setupRes.success.exitCode !== 0 || !isExecutableFile(cargoShim)) {
      return fallback("mbx setup failed or cargo shim missing")
    }

    yield* ensureDir(reportsDir)
    const activeEnv: EnvMap = {
      ...mbxEnv,
      PATH: `${mbxShimDir}:${mbxEnv.PATH ?? ""}`,
      CARGO: cargoShim,
      CARGO_INCREMENTAL: "0",
      CARGO_PROFILE_TEST_LTO: "off",
      NORN_CI_MBX_REPORTS: reportsDir,
    }
    return {
      env: activeEnv,
      mbxActive: true,
      reportsDir,
      notice: `::notice title=mbx remote cache::enabled (mode=read-only, namespace=${RUNTIME_CONTROLS_NAMESPACE})`,
      warning: undefined,
    }
  })
}

export function parseRuntimeControlsArgs(
  argv: readonly string[],
): Effect.Effect<{ readonly mode: RuntimeControlsMode; readonly output: string }, ScriptError> {
  let mode: string | undefined
  let output: string | undefined
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === "--mode" && i + 1 < argv.length) {
      mode = argv[++i]
    } else if (arg === "--output" && i + 1 < argv.length) {
      output = argv[++i]
    } else {
      return Effect.fail(
        new ScriptError({
          message: "usage: runtime-controls-mbx.ts --mode <--runtime|--evolution-engine-runtime|--evolution-cli-runtime> --output <path>",
          exitCode: 2,
        }),
      )
    }
  }
  if (
    !output ||
    !mode ||
    !(RUNTIME_CONTROLS_MODES as readonly string[]).includes(mode)
  ) {
    return Effect.fail(
      new ScriptError({
        message: "usage: runtime-controls-mbx.ts --mode <--runtime|--evolution-engine-runtime|--evolution-cli-runtime> --output <path>",
        exitCode: 2,
      }),
    )
  }
  return Effect.succeed({ mode: mode as RuntimeControlsMode, output })
}

function runControlsSubprocess(
  command: readonly [string, ...string[]],
  cwd: string,
  env: EnvMap,
): Effect.Effect<{ readonly exitCode: number; readonly stdout: string }, ScriptError> {
  return Effect.callback<{ readonly exitCode: number; readonly stdout: string }, ScriptError>(resume => {
    const child = spawn(command[0], command.slice(1), {
      cwd,
      env: exactEnv(env),
      stdio: ["inherit", "pipe", "inherit"],
    })
    const chunks: Buffer[] = []
    child.stdout?.on("data", chunk => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
    })
    child.on("error", err => {
      resume(Effect.fail(new ScriptError({ message: `${command[0]}: ${err.message}`, exitCode: 127 })))
    })
    child.on("close", (code, signal) => {
      resume(
        Effect.succeed({
          exitCode: code ?? (signal ? 128 : 1),
          stdout: Buffer.concat(chunks).toString("utf8"),
        }),
      )
    })
    return Effect.sync(() => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill("SIGTERM")
      }
    })
  })
}

export function runRuntimeControlsWithMbx(
  argv: readonly string[],
  opts?: {
    readonly cwd?: string
    readonly env?: EnvMap
    readonly deps?: PrepareMbxDeps
    readonly controlsCommand?: (mode: RuntimeControlsMode) => readonly [string, ...string[]]
  },
): Effect.Effect<number, AppError> {
  return Effect.gen(function* () {
    const { mode, output } = yield* parseRuntimeControlsArgs(argv)
    const cwd = opts?.cwd ?? (yield* repoRoot())
    const baseEnv = opts?.env ?? currentEnv()
    const tempBase = defaultTempRoot(baseEnv)
    mkdirSync(tempBase, { recursive: true })
    const scratchRoot = mkdtempSync(join(tempBase, "norn-rc-mbx."))

    return yield* Effect.ensuring(
      Effect.gen(function* () {
        const prepared = yield* prepareRuntimeControlsEnv(baseEnv, cwd, scratchRoot, opts?.deps)
        if (prepared.notice) yield* writeLine(prepared.notice)
        if (prepared.warning) yield* writeLine(`::warning title=mbx remote cache::${prepared.warning}`)

        const command = opts?.controlsCommand
          ? opts.controlsCommand(mode)
          : (["python3", "-B", "verification/engine/controls.py", mode] as const)
        const result = yield* runControlsSubprocess(command, cwd, prepared.env)
        yield* writeFileText(output, result.stdout)

        if (prepared.mbxActive && prepared.reportsDir) {
          const sessions = readRuntimeControlsMbxSessions(prepared.reportsDir)
          const formatted = formatMbxSessionReport(mode, sessions)
          for (const line of formatted.logLines) {
            yield* writeLine(line)
          }
          const remoteWarn = mbxRemoteCacheWarning(sessions, {
            remoteEnabled: true,
            remoteMode: "read-only",
            namespace: RUNTIME_CONTROLS_NAMESPACE,
          })
          if (remoteWarn) {
            yield* writeLine(`::warning title=mbx remote cache degraded::${remoteWarn}`)
          }
          for (const bypassWarn of mbxBypassWarnings(sessions, { namespace: RUNTIME_CONTROLS_NAMESPACE })) {
            yield* writeLine(`::warning title=mbx cache mostly bypassed::${bypassWarn}`)
          }
          const summaryPath = baseEnv.GITHUB_STEP_SUMMARY
          if (summaryPath && formatted.summaryMarkdown) {
            yield* Effect.sync(() => appendFileSync(summaryPath, `${formatted.summaryMarkdown}\n`, "utf8"))
          }
        }
        return result.exitCode
      }),
      Effect.ignoreCause(
        Effect.sync(() => {
          rmSync(scratchRoot, { recursive: true, force: true })
        }),
      ),
    )
  })
}

if (import.meta.main) {
  await Effect.runPromise(runMain(runRuntimeControlsWithMbx(currentProcess().argv.slice(2))))
}
