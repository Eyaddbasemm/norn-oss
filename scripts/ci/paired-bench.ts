import { appendFileSync, readdirSync } from "node:fs"
import { dirname, join, resolve } from "node:path"
import {
  type AppError,
  Effect,
  ScriptError,
  currentEnv,
  currentProcess,
  ensureDir,
  isRegularFile,
  readFileText,
  runCapture,
  runMain,
  withTempDir,
  writeFileText,
  writeLine,
} from "./lib/runtime.ts"

export const MIN_PAIRED_ROUNDS = 5
export const DEFAULT_NOISE_FLOOR_PCT = 2.0
export const MAX_AA_BIAS_PCT = 5.0
export const MAX_NO_SLOWER_UPPER95_PCT = 10.0
export const BOOTSTRAP_RESAMPLES = 10_000
export const BOOTSTRAP_SEED = 0x5eed1234

export type PairOrder = "interleaved" | "alternating"
export type BlockKind = "aa" | "ab"
export type ArmKind = "old_a" | "old_b" | "old" | "new"
export type MetricVerdict = "SLOWER" | "FASTER" | "NOISE" | "INCONCLUSIVE"

export interface PairedRoundSample {
  readonly round: number
  readonly order: readonly [ArmKind, ArmKind]
  readonly firstMetrics: Readonly<Record<string, number>>
  readonly secondMetrics: Readonly<Record<string, number>>
  readonly baselineMetrics: Readonly<Record<string, number>>
  readonly candidateMetrics: Readonly<Record<string, number>>
  readonly ratios: Readonly<Record<string, number>>
  readonly deltaPct: Readonly<Record<string, number>>
  readonly retries?: Readonly<Record<string, number>>
  readonly invalidReason?: string | null
}

export interface RunnerMetricSummary {
  readonly rounds: number
  readonly baselineMedian: number
  readonly candidateMedian: number
  readonly ratioMedian: number
  readonly ratioGeoMean: number
  readonly deltaPctMedian: number
  readonly deltaPctGeoMean: number
  readonly deltaPctMin: number
  readonly deltaPctMax: number
  readonly roundDeltaPcts: readonly number[]
}

export interface RunnerBenchReport {
  readonly schemaVersion: 1
  readonly runnerId: string
  readonly hostLabel: string
  readonly workload: string
  readonly order: PairOrder
  readonly rounds: number
  readonly oldSha256: string
  readonly newSha256: string
  readonly metrics: readonly string[]
  readonly workloadMeta: Readonly<Record<string, unknown>>
  readonly aa: {
    readonly rounds: readonly PairedRoundSample[]
    readonly summary: Readonly<Record<string, RunnerMetricSummary>>
  }
  readonly ab: {
    readonly rounds: readonly PairedRoundSample[]
    readonly summary: Readonly<Record<string, RunnerMetricSummary>>
  }
}

export interface AggregatedMetricReport {
  readonly metric: string
  readonly runners: number
  readonly totalAaRounds: number
  readonly totalAbRounds: number
  readonly aaMedianDeltaPct: number
  readonly aaGeoMeanDeltaPct: number
  readonly aaMaxAbsRunnerDeltaPct: number
  readonly aaP95AbsRoundDeltaPct: number
  readonly aaPerRunnerDeltaPcts: readonly number[]
  readonly aaBiasWarning: boolean
  readonly noiseThresholdPct: number
  readonly abMedianDeltaPct: number
  readonly abGeoMeanDeltaPct: number
  readonly abPerRunnerDeltaPcts: readonly number[]
  readonly abPerRunnerUpper95DeltaPcts: readonly number[]
  readonly abPerRunnerSpeedups: readonly number[]
  readonly abDirectionConsistent: boolean
  readonly noSlower: boolean
  readonly verdict: MetricVerdict
}

export interface AggregatedBenchReport {
  readonly schemaVersion: 1
  readonly ok: boolean
  readonly runnerCount: number
  readonly roundsPerRunner: number
  readonly oldSha256: string
  readonly newSha256: string
  readonly oldEngineSha256?: string
  readonly newEngineSha256?: string
  readonly oldEngineVersion?: string
  readonly newEngineVersion?: string
  readonly workload: string
  readonly order: PairOrder
  readonly metrics: readonly AggregatedMetricReport[]
  readonly errors: readonly string[]
  readonly warnings: readonly string[]
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

export function median(values: readonly number[]): number {
  if (values.length === 0) throw new Error("median of empty array")
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 1 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2
}

export function percentile(values: readonly number[], p: number): number {
  if (values.length === 0) throw new Error("percentile of empty array")
  const sorted = [...values].sort((a, b) => a - b)
  const clamped = Math.max(0, Math.min(1, p))
  const idx = Math.min(sorted.length - 1, Math.ceil(clamped * sorted.length) - 1)
  return sorted[Math.max(0, idx)]!
}

export function geometricMean(values: readonly number[]): number {
  if (values.length === 0) throw new Error("geometricMean of empty array")
  let sumLog = 0
  for (const v of values) {
    if (!Number.isFinite(v) || v <= 0) {
      throw new Error(`geometricMean requires positive finite numbers, got ${String(v)}`)
    }
    sumLog += Math.log(v)
  }
  return Math.exp(sumLog / values.length)
}

export function ratioToDeltaPct(ratio: number): number {
  return (ratio - 1) * 100
}

export function bootstrapMedianUpper95DeltaPct(
  roundDeltas: readonly number[],
  resamples = BOOTSTRAP_RESAMPLES,
  seed = BOOTSTRAP_SEED,
): number {
  if (roundDeltas.length === 0) throw new Error("bootstrapMedianUpper95DeltaPct of empty array")
  let state = seed >>> 0
  const nextU32 = () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return (t ^ (t >>> 14)) >>> 0
  }
  const n = roundDeltas.length
  const meds = new Float64Array(resamples)
  const buf = new Float64Array(n)
  const mid = Math.floor(n / 2)
  for (let b = 0; b < resamples; b++) {
    for (let i = 0; i < n; i++) {
      buf[i] = roundDeltas[nextU32() % n]!
    }
    buf.sort()
    meds[b] = n % 2 === 1 ? buf[mid]! : (buf[mid - 1]! + buf[mid]!) / 2
  }
  meds.sort()
  const idx = Math.min(resamples - 1, Math.max(0, Math.ceil(0.95 * resamples) - 1))
  return meds[idx]!
}

export function summarizeBlockRounds(
  metrics: readonly string[],
  rounds: readonly PairedRoundSample[],
): Record<string, RunnerMetricSummary> {
  const validRounds = rounds.filter(r => !r.invalidReason)
  const out: Record<string, RunnerMetricSummary> = {}
  for (const metric of metrics) {
    const baseVals: number[] = []
    const candVals: number[] = []
    const ratios: number[] = []
    const deltas: number[] = []
    for (const r of validRounds) {
      const b = r.baselineMetrics[metric]
      const c = r.candidateMetrics[metric]
      const ratio = r.ratios[metric]
      const delta = r.deltaPct[metric]
      if (
        typeof b !== "number" ||
        !Number.isFinite(b) ||
        b <= 0 ||
        typeof c !== "number" ||
        !Number.isFinite(c) ||
        c <= 0 ||
        typeof ratio !== "number" ||
        !Number.isFinite(ratio) ||
        ratio <= 0 ||
        typeof delta !== "number" ||
        !Number.isFinite(delta)
      ) {
        throw new Error(`missing or non-positive metric ${metric} in round ${r.round}`)
      }
      baseVals.push(b)
      candVals.push(c)
      ratios.push(ratio)
      deltas.push(delta)
    }
    if (ratios.length === 0) continue
    const ratioMedian = median(ratios)
    const ratioGeoMean = geometricMean(ratios)
    out[metric] = {
      rounds: ratios.length,
      baselineMedian: median(baseVals),
      candidateMedian: median(candVals),
      ratioMedian,
      ratioGeoMean,
      deltaPctMedian: ratioToDeltaPct(ratioMedian),
      deltaPctGeoMean: ratioToDeltaPct(ratioGeoMean),
      deltaPctMin: Math.min(...deltas),
      deltaPctMax: Math.max(...deltas),
      roundDeltaPcts: deltas,
    }
  }
  return out
}

export function buildPairedRoundSample(
  round: number,
  order: readonly [ArmKind, ArmKind],
  firstMetrics: Readonly<Record<string, number>>,
  secondMetrics: Readonly<Record<string, number>>,
  baselineArm: ArmKind,
  metrics: readonly string[],
  retries?: Readonly<Record<string, number>>,
): PairedRoundSample {
  const baselineMetrics = order[0] === baselineArm ? firstMetrics : secondMetrics
  const candidateMetrics = order[0] === baselineArm ? secondMetrics : firstMetrics
  const ratios: Record<string, number> = {}
  const deltaPct: Record<string, number> = {}
  let totalRetries = 0
  for (const metric of metrics) {
    const base = baselineMetrics[metric]
    const cand = candidateMetrics[metric]
    if (typeof base !== "number" || !Number.isFinite(base) || base <= 0) {
      throw new Error(`invalid baseline metric ${metric}=${String(base)} at round ${round}`)
    }
    if (typeof cand !== "number" || !Number.isFinite(cand) || cand <= 0) {
      throw new Error(`invalid candidate metric ${metric}=${String(cand)} at round ${round}`)
    }
    const ratio = cand / base
    ratios[metric] = ratio
    deltaPct[metric] = ratioToDeltaPct(ratio)
    totalRetries += retries?.[metric] ?? 0
  }
  return {
    round,
    order,
    firstMetrics,
    secondMetrics,
    baselineMetrics,
    candidateMetrics,
    ratios,
    deltaPct,
    ...(retries ? { retries } : {}),
    invalidReason: totalRetries > 0 ? `measured request retries occurred (${totalRetries})` : null,
  }
}

export function pairOrderForRound(block: BlockKind, order: PairOrder, round: number): readonly [ArmKind, ArmKind] {
  const base: readonly [ArmKind, ArmKind] = block === "aa" ? ["old_a", "old_b"] : ["old", "new"]
  if (order === "alternating" && round % 2 === 1) {
    return [base[1], base[0]]
  }
  return base
}

export function aggregateRunnerReports(reports: readonly RunnerBenchReport[]): AggregatedBenchReport {
  const errors: string[] = []
  const warnings: string[] = []
  if (reports.length === 0) {
    return {
      schemaVersion: 1,
      ok: false,
      runnerCount: 0,
      roundsPerRunner: 0,
      oldSha256: "",
      newSha256: "",
      workload: "",
      order: "interleaved",
      metrics: [],
      errors: ["no runner benchmark reports found"],
      warnings: [],
    }
  }
  const sorted = [...reports].sort((a, b) => a.runnerId.localeCompare(b.runnerId))
  const ref = sorted[0]!
  const metaString = (r: RunnerBenchReport, key: string): string | undefined => {
    const val = r.workloadMeta[key]
    return typeof val === "string" && val.length > 0 ? val : undefined
  }
  const refOldEngineSha256 = metaString(ref, "oldEngineSha256")
  const refNewEngineSha256 = metaString(ref, "newEngineSha256")
  const refOldEngineVersion = metaString(ref, "oldEngineVersion")
  const refNewEngineVersion = metaString(ref, "newEngineVersion")
  const seenRunners = new Set<string>()
  for (const r of sorted) {
    if (seenRunners.has(r.runnerId)) {
      errors.push(`duplicate runnerId ${r.runnerId}`)
    }
    seenRunners.add(r.runnerId)
    if (r.rounds < MIN_PAIRED_ROUNDS) {
      errors.push(`runner ${r.runnerId}: rounds ${r.rounds} < minimum ${MIN_PAIRED_ROUNDS}`)
    }
    const validAaCount = r.aa.rounds.filter(round => !round.invalidReason).length
    const validAbCount = r.ab.rounds.filter(round => !round.invalidReason).length
    if (validAaCount < MIN_PAIRED_ROUNDS) {
      errors.push(`runner ${r.runnerId}: valid A/A rounds ${validAaCount} < minimum ${MIN_PAIRED_ROUNDS}`)
    }
    if (validAbCount < MIN_PAIRED_ROUNDS) {
      errors.push(`runner ${r.runnerId}: valid A/B rounds ${validAbCount} < minimum ${MIN_PAIRED_ROUNDS}`)
    }
    if (r.oldSha256 !== ref.oldSha256) {
      errors.push(`runner ${r.runnerId}: oldSha256 mismatch`)
    }
    if (r.newSha256 !== ref.newSha256) {
      errors.push(`runner ${r.runnerId}: newSha256 mismatch`)
    }
    if (metaString(r, "oldEngineSha256") !== refOldEngineSha256) {
      errors.push(`runner ${r.runnerId}: oldEngineSha256 mismatch`)
    }
    if (metaString(r, "newEngineSha256") !== refNewEngineSha256) {
      errors.push(`runner ${r.runnerId}: newEngineSha256 mismatch`)
    }
    if (r.workload !== ref.workload) {
      errors.push(`runner ${r.runnerId}: workload mismatch`)
    }
    if (JSON.stringify(r.metrics) !== JSON.stringify(ref.metrics)) {
      errors.push(`runner ${r.runnerId}: metric list mismatch`)
    }
  }

  const metricReports: AggregatedMetricReport[] = []
  if (errors.length === 0) {
    for (const metric of ref.metrics) {
      const aaRunnerRatios: number[] = []
      const aaRunnerDeltas: number[] = []
      const aaAllAbsRoundDeltas: number[] = []
      const abRunnerRatios: number[] = []
      const abRunnerDeltas: number[] = []
      const abRunnerUpper95Deltas: number[] = []
      const abRunnerSpeedups: number[] = []
      let totalAaRounds = 0
      let totalAbRounds = 0

      for (const [runnerIdx, r] of sorted.entries()) {
        const aaSum = r.aa.summary[metric]
        const abSum = r.ab.summary[metric]
        if (!aaSum || !abSum) {
          errors.push(`runner ${r.runnerId}: missing summary for metric ${metric}`)
          continue
        }
        totalAaRounds += aaSum.rounds
        totalAbRounds += abSum.rounds
        aaRunnerRatios.push(aaSum.ratioMedian)
        aaRunnerDeltas.push(aaSum.deltaPctMedian)
        for (const d of aaSum.roundDeltaPcts) {
          aaAllAbsRoundDeltas.push(Math.abs(d))
        }
        abRunnerRatios.push(abSum.ratioMedian)
        abRunnerDeltas.push(abSum.deltaPctMedian)
        abRunnerUpper95Deltas.push(
          bootstrapMedianUpper95DeltaPct(abSum.roundDeltaPcts, BOOTSTRAP_RESAMPLES, BOOTSTRAP_SEED + runnerIdx),
        )
        abRunnerSpeedups.push(1 / abSum.ratioMedian)
      }

      if (aaRunnerRatios.length === 0 || abRunnerRatios.length === 0) continue

      const aaMedianDeltaPct = ratioToDeltaPct(median(aaRunnerRatios))
      const aaGeoMeanDeltaPct = ratioToDeltaPct(geometricMean(aaRunnerRatios))
      const aaMaxAbsRunnerDeltaPct = Math.max(...aaRunnerDeltas.map(d => Math.abs(d)))
      const aaP95AbsRoundDeltaPct = percentile(aaAllAbsRoundDeltas, 0.95)
      const aaBiasWarning = Math.abs(aaMedianDeltaPct) > MAX_AA_BIAS_PCT
      if (aaBiasWarning) {
        warnings.push(
          `metric ${metric}: A/A calibration median delta is ${aaMedianDeltaPct.toFixed(2)}% (exceeds ${MAX_AA_BIAS_PCT}% sanity band)`,
        )
      }

      const noiseThresholdPct = Math.max(
        aaMaxAbsRunnerDeltaPct * 1.5,
        aaP95AbsRoundDeltaPct,
        DEFAULT_NOISE_FLOOR_PCT,
      )

      const abMedianDeltaPct = ratioToDeltaPct(median(abRunnerRatios))
      const abGeoMeanDeltaPct = ratioToDeltaPct(geometricMean(abRunnerRatios))
      const allClearlySlower = abRunnerDeltas.every(d => d > noiseThresholdPct)
      const allClearlyFaster = abRunnerDeltas.every(d => d < -noiseThresholdPct)
      const abDirectionConsistent =
        abRunnerDeltas.every(d => d > 0) || abRunnerDeltas.every(d => d < 0)
      const aaWithinBandOnEveryRunner = aaRunnerDeltas.every(d => Math.abs(d) <= MAX_AA_BIAS_PCT)
      const abUpper95WithinLimit = abRunnerUpper95Deltas.every(u => u <= MAX_NO_SLOWER_UPPER95_PCT)

      let verdict: MetricVerdict
      if (allClearlySlower) {
        verdict = "SLOWER"
        errors.push(
          `metric ${metric}: clearly slower across all runners (median ${fmtSignedPct(abMedianDeltaPct)}, noise band ±${noiseThresholdPct.toFixed(1)}%)`,
        )
      } else if (allClearlyFaster) {
        verdict = "FASTER"
      } else if (aaWithinBandOnEveryRunner && abUpper95WithinLimit) {
        verdict = "NOISE"
      } else {
        verdict = "INCONCLUSIVE"
        errors.push(
          `metric ${metric}: inconclusive (A/A medians [${aaRunnerDeltas.map(fmtSignedPct).join(", ")}], A/B median 95% upper bounds [${abRunnerUpper95Deltas.map(fmtSignedPct).join(", ")}])`,
        )
      }
      const noSlower = verdict === "FASTER" || verdict === "NOISE"

      metricReports.push({
        metric,
        runners: sorted.length,
        totalAaRounds,
        totalAbRounds,
        aaMedianDeltaPct,
        aaGeoMeanDeltaPct,
        aaMaxAbsRunnerDeltaPct,
        aaP95AbsRoundDeltaPct,
        aaPerRunnerDeltaPcts: aaRunnerDeltas,
        aaBiasWarning,
        noiseThresholdPct,
        abMedianDeltaPct,
        abGeoMeanDeltaPct,
        abPerRunnerDeltaPcts: abRunnerDeltas,
        abPerRunnerUpper95DeltaPcts: abRunnerUpper95Deltas,
        abPerRunnerSpeedups: abRunnerSpeedups,
        abDirectionConsistent,
        noSlower,
        verdict,
      })
    }
  }

  return {
    schemaVersion: 1,
    ok: errors.length === 0,
    runnerCount: sorted.length,
    roundsPerRunner: ref.rounds,
    oldSha256: ref.oldSha256,
    newSha256: ref.newSha256,
    ...(refOldEngineSha256 ? { oldEngineSha256: refOldEngineSha256 } : {}),
    ...(refNewEngineSha256 ? { newEngineSha256: refNewEngineSha256 } : {}),
    ...(refOldEngineVersion ? { oldEngineVersion: refOldEngineVersion } : {}),
    ...(refNewEngineVersion ? { newEngineVersion: refNewEngineVersion } : {}),
    workload: ref.workload,
    order: ref.order,
    metrics: metricReports,
    errors,
    warnings,
  }
}

function fmtSignedPct(value: number): string {
  const sign = value >= 0 ? "+" : ""
  return `${sign}${value.toFixed(1)}%`
}

export function renderAggregatedMarkdown(report: AggregatedBenchReport): string {
  const lines: string[] = [
    "## Paired Interleaved A/B + A/A Benchmark Report",
    "",
    `- **Status:** ${report.ok ? "OK" : "ERROR"}`,
    `- **Runners:** ${report.runnerCount} parallel runner(s), ${report.roundsPerRunner} paired rounds/runner (${report.order}, within-runner ratios only)`,
    `- **Workload:** \`${report.workload}\``,
    `- **Old binary SHA-256:** \`${report.oldSha256.slice(0, 16)}\``,
    `- **New binary SHA-256:** \`${report.newSha256.slice(0, 16)}\``,
    ...(report.oldEngineSha256 || report.oldEngineVersion
      ? [
          `- **Old rivet-engine:** ${report.oldEngineVersion ? `\`${report.oldEngineVersion}\` ` : ""}${report.oldEngineSha256 ? `(\`${report.oldEngineSha256.slice(0, 16)}\`)` : ""}`.trimEnd(),
        ]
      : []),
    ...(report.newEngineSha256 || report.newEngineVersion
      ? [
          `- **New rivet-engine:** ${report.newEngineVersion ? `\`${report.newEngineVersion}\` ` : ""}${report.newEngineSha256 ? `(\`${report.newEngineSha256.slice(0, 16)}\`)` : ""}`.trimEnd(),
        ]
      : []),
    "",
    "| Metric | A/A Per-Runner | A/A Noise (p95) | A/B Median | Per-Runner A/B Deltas | A/B Upper-95% Bounds | Valid Rounds (AA/AB) | No Slower | Verdict |",
    "|---|---|---:|---:|---|---|---|---|---|",
  ]
  for (const m of report.metrics) {
    const aaPerRunner = m.aaPerRunnerDeltaPcts.map(fmtSignedPct).join(", ")
    const perRunner = m.abPerRunnerDeltaPcts.map(fmtSignedPct).join(", ")
    const upper95 = m.abPerRunnerUpper95DeltaPcts.map(fmtSignedPct).join(", ")
    lines.push(
      `| \`${m.metric}\` | ${aaPerRunner} | ±${m.noiseThresholdPct.toFixed(1)}% | ${fmtSignedPct(m.abMedianDeltaPct)} | ${perRunner} | ${upper95} | ${m.totalAaRounds}/${m.totalAbRounds} | ${m.noSlower ? "pass" : "fail"} | **${m.verdict}** |`,
    )
  }
  if (report.warnings.length > 0) {
    lines.push("", "### Warnings", "")
    for (const w of report.warnings) lines.push(`- ${w}`)
  }
  if (report.errors.length > 0) {
    lines.push("", "### Errors", "")
    for (const e of report.errors) lines.push(`- ${e}`)
  }
  return `${lines.join("\n")}\n`
}

function parseFlag(argv: readonly string[], flag: string): string | undefined {
  const idx = argv.indexOf(flag)
  if (idx === -1 || idx + 1 >= argv.length) return undefined
  return argv[idx + 1]
}

function collectRepeatedFlags(argv: readonly string[], flag: string): string[] {
  const out: string[] = []
  for (let i = 0; i < argv.length - 1; i++) {
    if (argv[i] === flag) {
      out.push(argv[i + 1]!)
      i += 1
    }
  }
  return out
}

function parseLastJsonLine(stdout: string, label: string): Record<string, unknown> {
  const lines = stdout
    .split("\n")
    .map(l => l.trim())
    .filter(l => l.length > 0)
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const parsed = JSON.parse(lines[i]!) as unknown
      if (isPlainObject(parsed)) return parsed
    } catch {}
  }
  throw new Error(`workload ${label} did not emit a JSON object on stdout`)
}

function parseMetricMap(raw: unknown, expectedMetrics: readonly string[], label: string): Record<string, number> {
  if (!isPlainObject(raw)) {
    throw new Error(`workload ${label} missing metrics object`)
  }
  const out: Record<string, number> = {}
  for (const metric of expectedMetrics) {
    const val = raw[metric]
    if (typeof val !== "number" || !Number.isFinite(val) || val <= 0) {
      throw new Error(`workload ${label} invalid value for metric ${metric}: ${String(val)}`)
    }
    out[metric] = val
  }
  return out
}

function parseRetryMap(raw: unknown, expectedMetrics: readonly string[]): Record<string, number> {
  const out: Record<string, number> = {}
  for (const metric of expectedMetrics) {
    out[metric] = 0
  }
  if (!isPlainObject(raw)) return out
  for (const metric of expectedMetrics) {
    const val = raw[metric]
    if (typeof val === "number" && Number.isInteger(val) && val >= 0) {
      out[metric] = val
    }
  }
  return out
}
function hashFileSha256(path: string): Effect.Effect<string, AppError> {
  return Effect.gen(function* () {
    const res = yield* runCapture(["sha256sum", path])
    if (res.exitCode !== 0) {
      return yield* Effect.fail(new ScriptError({ message: `sha256sum failed for ${path}`, exitCode: 1 }))
    }
    const hex = res.stdout.trim().split(/\s+/)[0] ?? ""
    if (!/^[0-9a-f]{64}$/.test(hex)) {
      return yield* Effect.fail(new ScriptError({ message: `unexpected sha256sum output for ${path}`, exitCode: 1 }))
    }
    return hex
  })
}

export function runPairedBenchCli(argv: readonly string[]): Effect.Effect<number, AppError> {
  return Effect.gen(function* () {
    const cmd = argv[0]
    const cwd = currentProcess().cwd()

    if (cmd === "run") {
      const args = argv.slice(1)
      const workloadPath = parseFlag(args, "--workload")
      const oldBin = parseFlag(args, "--old-bin")
      const newBin = parseFlag(args, "--new-bin")
      const outPath = parseFlag(args, "--out")
      const runnerId = parseFlag(args, "--runner-id") ?? "runner-0"
      const hostLabel = parseFlag(args, "--host-label") ?? (currentEnv().RUNNER_NAME ?? "local")
      const roundsRaw = parseFlag(args, "--rounds") ?? String(MIN_PAIRED_ROUNDS)
      const orderRaw = parseFlag(args, "--order") ?? "alternating"
      const workloadArgs = collectRepeatedFlags(args, "--workload-arg")

      if (!workloadPath || !oldBin || !newBin || !outPath) {
        return yield* Effect.fail(
          new ScriptError({
            message:
              "usage: paired-bench.ts run --workload <script> --old-bin <path> --new-bin <path> --out <json> [--rounds N] [--order interleaved|alternating] [--runner-id id] [--workload-arg arg]",
            exitCode: 2,
          }),
        )
      }
      const rounds = Number.parseInt(roundsRaw, 10)
      if (!Number.isInteger(rounds) || rounds < MIN_PAIRED_ROUNDS) {
        return yield* Effect.fail(
          new ScriptError({ message: `--rounds must be an integer >= ${MIN_PAIRED_ROUNDS}`, exitCode: 2 }),
        )
      }
      if (orderRaw !== "interleaved" && orderRaw !== "alternating") {
        return yield* Effect.fail(
          new ScriptError({ message: "--order must be interleaved or alternating", exitCode: 2 }),
        )
      }
      const order: PairOrder = orderRaw
      const resolvedWorkload = resolve(cwd, workloadPath)
      const resolvedOld = resolve(cwd, oldBin)
      const resolvedNew = resolve(cwd, newBin)
      if (!isRegularFile(resolvedWorkload) || !isRegularFile(resolvedOld) || !isRegularFile(resolvedNew)) {
        return yield* Effect.fail(
          new ScriptError({ message: "workload script, --old-bin, and --new-bin must exist as files", exitCode: 2 }),
        )
      }
      const oldSha256 = yield* hashFileSha256(resolvedOld)
      const newSha256 = yield* hashFileSha256(resolvedNew)

      return yield* withTempDir("norn-paired-bench.", stateDir =>
        Effect.gen(function* () {
          const prepCmd: [string, ...string[]] = [
            "bun",
            resolvedWorkload,
            "prepare",
            "--old-bin",
            resolvedOld,
            "--new-bin",
            resolvedNew,
            "--state-dir",
            stateDir,
            ...workloadArgs,
          ]
          const prepRes = yield* runCapture(prepCmd, { cwd })
          if (prepRes.exitCode !== 0) {
            return yield* Effect.fail(
              new ScriptError({
                message: `workload prepare failed (exit ${prepRes.exitCode}): ${prepRes.stderr.slice(-1000)}`,
                exitCode: 1,
              }),
            )
          }
          const prepJson = parseLastJsonLine(prepRes.stdout, "prepare")
          const rawMetrics = prepJson.metrics
          if (!Array.isArray(rawMetrics) || rawMetrics.length === 0 || !rawMetrics.every(m => typeof m === "string" && m.length > 0)) {
            return yield* Effect.fail(
              new ScriptError({ message: "workload prepare must return a non-empty string[] metrics field", exitCode: 1 }),
            )
          }
          const metrics = rawMetrics as string[]
          const workloadMeta = isPlainObject(prepJson.meta) ? prepJson.meta : {}

          const runSample = (block: BlockKind, arm: ArmKind, round: number) =>
            Effect.gen(function* () {
              const bin = arm === "new" ? resolvedNew : resolvedOld
              const sampleCmd: [string, ...string[]] = [
                "bun",
                resolvedWorkload,
                "sample",
                "--block",
                block,
                "--arm",
                arm,
                "--bin",
                bin,
                "--round",
                String(round),
                "--state-dir",
                stateDir,
                ...workloadArgs,
              ]
              const res = yield* runCapture(sampleCmd, { cwd })
              if (res.exitCode !== 0) {
                return yield* Effect.fail(
                  new ScriptError({
                    message: `workload sample (${block} r${round} ${arm}) failed (exit ${res.exitCode}): ${res.stderr.slice(-1000)}`,
                    exitCode: 1,
                  }),
                )
              }
              const parsed = parseLastJsonLine(res.stdout, `${block} r${round} ${arm}`)
              return {
                metrics: parseMetricMap(parsed.metrics, metrics, `${block} r${round} ${arm}`),
                retries: parseRetryMap(parsed.retries, metrics),
              }
            })

          const runBlock = (block: BlockKind) =>
            Effect.gen(function* () {
              const baselineArm: ArmKind = block === "aa" ? "old_a" : "old"
              const out: PairedRoundSample[] = []
              for (let r = 0; r < rounds; r++) {
                const pair = pairOrderForRound(block, order, r)
                const first = yield* runSample(block, pair[0], r)
                const second = yield* runSample(block, pair[1], r)
                const combinedRetries: Record<string, number> = {}
                for (const m of metrics) {
                  combinedRetries[m] = (first.retries[m] ?? 0) + (second.retries[m] ?? 0)
                }
                const sample = buildPairedRoundSample(
                  r,
                  pair,
                  first.metrics,
                  second.metrics,
                  baselineArm,
                  metrics,
                  combinedRetries,
                )
                out.push(sample)
                const summaryLine = metrics
                  .map(m => `${m}=${fmtSignedPct(sample.deltaPct[m]!)}`)
                  .join(" ")
                const invalidTag = sample.invalidReason ? ` INVALID(${sample.invalidReason})` : ""
                yield* writeLine(`[${runnerId} ${block.toUpperCase()} r${r + 1}/${rounds}] ${summaryLine}${invalidTag}`)
              }
              return out
            })

          let aaRounds: PairedRoundSample[] = []
          let abRounds: PairedRoundSample[] = []
          try {
            aaRounds = yield* runBlock("aa")
            abRounds = yield* runBlock("ab")
          } finally {
            yield* runCapture(["bun", resolvedWorkload, "cleanup", "--state-dir", stateDir], { cwd })
          }

          const report: RunnerBenchReport = {
            schemaVersion: 1,
            runnerId,
            hostLabel,
            workload: workloadPath,
            order,
            rounds,
            oldSha256,
            newSha256,
            metrics,
            workloadMeta,
            aa: {
              rounds: aaRounds,
              summary: summarizeBlockRounds(metrics, aaRounds),
            },
            ab: {
              rounds: abRounds,
              summary: summarizeBlockRounds(metrics, abRounds),
            },
          }
          const resolvedOut = resolve(cwd, outPath)
          yield* ensureDir(dirname(resolvedOut))
          yield* writeFileText(resolvedOut, `${JSON.stringify(report, null, 2)}\n`)
          return 0
        }),
      )
    }

    if (cmd === "aggregate") {
      const args = argv.slice(1)
      const inDir = parseFlag(args, "--in-dir")
      const outPath = parseFlag(args, "--out")
      const summaryPath = parseFlag(args, "--summary") ?? currentEnv().GITHUB_STEP_SUMMARY
      if (!inDir || !outPath) {
        return yield* Effect.fail(
          new ScriptError({
            message: "usage: paired-bench.ts aggregate --in-dir <dir> --out <report.json> [--summary <md>]",
            exitCode: 2,
          }),
        )
      }
      const root = resolve(cwd, inDir)
      const reports: RunnerBenchReport[] = []
      const stack = [root]
      while (stack.length > 0) {
        const cur = stack.pop()!
        for (const entry of readdirSync(cur, { withFileTypes: true })) {
          const full = join(cur, entry.name)
          if (entry.isDirectory()) {
            stack.push(full)
          } else if (entry.isFile() && /^runner-.+\.json$/.test(entry.name)) {
            reports.push(JSON.parse(yield* readFileText(full)) as RunnerBenchReport)
          }
        }
      }
      const aggregated = aggregateRunnerReports(reports)
      const resolvedOut = resolve(cwd, outPath)
      yield* ensureDir(dirname(resolvedOut))
      yield* writeFileText(resolvedOut, `${JSON.stringify(aggregated, null, 2)}\n`)
      const md = renderAggregatedMarkdown(aggregated)
      yield* writeLine(md)
      if (summaryPath) {
        appendFileSync(summaryPath, `${md}\n`, "utf8")
      }
      return aggregated.ok ? 0 : 1
    }

    return yield* Effect.fail(
      new ScriptError({ message: "usage: paired-bench.ts <run|aggregate> ...", exitCode: 2 }),
    )
  })
}

if (import.meta.main) {
  await Effect.runPromise(runMain(runPairedBenchCli(currentProcess().argv.slice(2))))
}
