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
export const OVER_1S_UPGRADE_MS = 1000
export const OVER_5S_WAIT_MS = 5000
export const BOOTSTRAP_RESAMPLES = 10_000
export const BOOTSTRAP_SEED = 0x5eed1234

export type PairOrder = "interleaved" | "alternating"
export type BlockKind = "aa_old" | "aa_new" | "ab"
export type ArmKind = "old_a" | "old_b" | "new_a" | "new_b" | "old" | "new"
export type LimitVerdict = "met" | "missed" | "not decided" | "reported"
export type ReportStatus = "PASS" | "TALK FIRST" | "FAIL"

export type MetricRule =
  | { readonly kind: "max_slower_pct"; readonly limitPct: number }
  | { readonly kind: "report_only" }
  | { readonly kind: "report_diff_ms"; readonly markOverMs?: number }

export const START_WAIT_METRICS: ReadonlySet<string> = new Set([
  "cold_open_ms",
  "upgrade_first_start_ms",
  "upgrade_second_start_ms",
  "upgrade_extra_ms",
])

export const METRIC_RULES: Readonly<Record<string, MetricRule>> = {
  wake_median_ms: { kind: "max_slower_pct", limitPct: 10 },
  claim_median_ms: { kind: "max_slower_pct", limitPct: 10 },
  status_median_ms: { kind: "max_slower_pct", limitPct: 10 },
  wake_p95_ms: { kind: "max_slower_pct", limitPct: 20 },
  claim_p95_ms: { kind: "max_slower_pct", limitPct: 20 },
  status_p95_ms: { kind: "max_slower_pct", limitPct: 20 },
  record_write_median_ms: { kind: "max_slower_pct", limitPct: 10 },
  record_read_median_ms: { kind: "max_slower_pct", limitPct: 10 },
  record_list_median_ms: { kind: "max_slower_pct", limitPct: 10 },
  record_write_p95_ms: { kind: "max_slower_pct", limitPct: 20 },
  record_read_p95_ms: { kind: "max_slower_pct", limitPct: 20 },
  record_list_p95_ms: { kind: "max_slower_pct", limitPct: 20 },
  scheduled_action_median_ms: { kind: "max_slower_pct", limitPct: 10 },
  scheduled_action_p95_ms: { kind: "max_slower_pct", limitPct: 20 },
  scheduled_action_start_median_ms: { kind: "report_diff_ms" },
  scheduled_action_start_p95_ms: { kind: "report_diff_ms" },
  concurrent_read_median_ms: { kind: "max_slower_pct", limitPct: 10 },
  concurrent_read_p95_ms: { kind: "max_slower_pct", limitPct: 20 },
  concurrent_read_max_ms: { kind: "report_only" },
  concurrent_write_median_ms: { kind: "max_slower_pct", limitPct: 10 },
  concurrent_write_p95_ms: { kind: "max_slower_pct", limitPct: 20 },
  concurrent_write_max_ms: { kind: "report_only" },
  cold_open_ms: { kind: "max_slower_pct", limitPct: 20 },
  upgrade_first_start_ms: { kind: "report_only" },
  upgrade_second_start_ms: { kind: "max_slower_pct", limitPct: 20 },
  upgrade_extra_ms: { kind: "report_diff_ms", markOverMs: OVER_1S_UPGRADE_MS },
  engine_rss_rest_mib: { kind: "max_slower_pct", limitPct: 10 },
  cell_rss_rest_mib: { kind: "max_slower_pct", limitPct: 10 },
  engine_rss_load_mib: { kind: "max_slower_pct", limitPct: 10 },
  cell_rss_load_mib: { kind: "max_slower_pct", limitPct: 10 },
  store_disk_after_mib: { kind: "max_slower_pct", limitPct: 10 },
  store_disk_allocated_after_mib: { kind: "max_slower_pct", limitPct: 10 },
}

export function ruleForMetric(metric: string): MetricRule {
  return METRIC_RULES[metric] ?? { kind: "max_slower_pct", limitPct: 10 }
}

export function allowsNonPositiveMetric(metric: string): boolean {
  return ruleForMetric(metric).kind === "report_diff_ms"
}

export interface WaitOverThresholdRecord {
  readonly block: BlockKind
  readonly round: number
  readonly arm: ArmKind
  readonly step: string
  readonly maxMs: number
  readonly count: number
}

export interface PairedRoundSample {
  readonly round: number
  readonly order: readonly [ArmKind, ArmKind]
  readonly firstMetrics: Readonly<Record<string, number>>
  readonly secondMetrics: Readonly<Record<string, number>>
  readonly baselineMetrics: Readonly<Record<string, number>>
  readonly candidateMetrics: Readonly<Record<string, number>>
  readonly ratios: Readonly<Record<string, number>>
  readonly deltaPct: Readonly<Record<string, number>>
  readonly deltaMs?: Readonly<Record<string, number>>
  readonly retries?: Readonly<Record<string, number>>
  readonly baselineRetries?: Readonly<Record<string, number>>
  readonly candidateRetries?: Readonly<Record<string, number>>
  readonly invalidMetrics?: Readonly<Record<string, string>>
  readonly maxWaitMs?: number
  readonly over5sWaits?: readonly WaitOverThresholdRecord[]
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
  readonly deltaMsMedian?: number
  readonly roundDeltaPcts: readonly number[]
  readonly baselineRetriesTotal: number
  readonly candidateRetriesTotal: number
}

export interface RunnerBlockResult {
  readonly rounds: readonly PairedRoundSample[]
  readonly summary: Readonly<Record<string, RunnerMetricSummary>>
}

export interface RunnerBenchReport {
  readonly schemaVersion: 2
  readonly runnerId: string
  readonly hostLabel: string
  readonly workload: string
  readonly order: PairOrder
  readonly rounds: number
  readonly oldSha256: string
  readonly newSha256: string
  readonly metrics: readonly string[]
  readonly workloadMeta: Readonly<Record<string, unknown>>
  readonly aaOld: RunnerBlockResult
  readonly aaNew: RunnerBlockResult
  readonly ab: RunnerBlockResult
}

export interface AggregatedMetricReport {
  readonly metric: string
  readonly rule: MetricRule
  readonly runners: number
  readonly totalAaOldRounds: number
  readonly totalAaNewRounds: number
  readonly totalAbRounds: number
  readonly baselineMedianValue: number
  readonly candidateMedianValue: number
  readonly aaOldPerRunnerDeltaPcts: readonly number[]
  readonly aaNewPerRunnerDeltaPcts: readonly number[]
  readonly aaOldMaxAbsRunnerDeltaPct: number
  readonly aaNewMaxAbsRunnerDeltaPct: number
  readonly aaRoundSpreadMinPct: number
  readonly aaRoundSpreadMaxPct: number
  readonly aaNoisePct: number
  readonly abMedianDeltaPct: number
  readonly abGeoMeanDeltaPct: number
  readonly abUpper95DeltaPct: number
  readonly abPerRunnerDeltaPcts: readonly number[]
  readonly abPerRunnerUpper95DeltaPcts: readonly number[]
  readonly abMedianDeltaMs?: number
  readonly oldRetriesTotal: number
  readonly newRetriesTotal: number
  readonly over1sMarker: boolean
  readonly verdict: LimitVerdict
}

export interface AggregateOptions {
  readonly expectedOldEngineVersion?: string
  readonly expectedNewEngineVersion?: string
  readonly expectedRunners?: number
}

export interface AggregatedBenchReport {
  readonly schemaVersion: 2
  readonly status: ReportStatus
  readonly ok: boolean
  readonly runnerCount: number
  readonly roundsPerRunner: number
  readonly oldSha256: string
  readonly newSha256: string
  readonly requestedOldEngineVersion?: string
  readonly observedOldEngineVersion?: string
  readonly requestedNewEngineVersion?: string
  readonly observedNewEngineVersion?: string
  readonly oldEngineSha256?: string
  readonly newEngineSha256?: string
  readonly workload: string
  readonly order: PairOrder
  readonly sampleCounts: Readonly<Record<string, number>>
  readonly storeDiskSummary?: {
    readonly rawMiB: number
    readonly warmOldMiB: number
    readonly warmNewMiB: number
    readonly rawAllocatedMiB?: number
    readonly warmOldAllocatedMiB?: number
    readonly warmNewAllocatedMiB?: number
  }
  readonly retriesByBuild: {
    readonly oldTotal: number
    readonly newTotal: number
    readonly oldAb: number
    readonly newAb: number
    readonly oldAa: number
    readonly newAa: number
  }
  readonly metrics: readonly AggregatedMetricReport[]
  readonly over5sWaits: readonly (WaitOverThresholdRecord & { readonly runnerId: string })[]
  readonly markers: readonly string[]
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
  return Math.round((ratio - 1) * 1e8) / 1e6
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
  const out: Record<string, RunnerMetricSummary> = {}
  for (const metric of metrics) {
    const rule = ruleForMetric(metric)
    const isDiffMs = rule.kind === "report_diff_ms"
    const baseVals: number[] = []
    const candVals: number[] = []
    const ratios: number[] = []
    const deltas: number[] = []
    const diffMsVals: number[] = []
    let baselineRetriesTotal = 0
    let candidateRetriesTotal = 0
    for (const r of rounds) {
      baselineRetriesTotal += r.baselineRetries?.[metric] ?? 0
      candidateRetriesTotal += r.candidateRetries?.[metric] ?? 0
      if (r.invalidReason || r.invalidMetrics?.[metric]) continue
      const b = r.baselineMetrics[metric]
      const c = r.candidateMetrics[metric]
      if (typeof b !== "number" || !Number.isFinite(b) || typeof c !== "number" || !Number.isFinite(c)) {
        throw new Error(`missing metric ${metric} in round ${r.round}`)
      }
      if (isDiffMs) {
        baseVals.push(b)
        candVals.push(c)
        diffMsVals.push(r.deltaMs?.[metric] ?? c - b)
      } else {
        const ratio = r.ratios[metric]
        const delta = r.deltaPct[metric]
        if (
          b <= 0 ||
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
    }
    if (baseVals.length === 0) continue
    if (isDiffMs) {
      out[metric] = {
        rounds: baseVals.length,
        baselineMedian: median(baseVals),
        candidateMedian: median(candVals),
        ratioMedian: 1,
        ratioGeoMean: 1,
        deltaPctMedian: 0,
        deltaPctGeoMean: 0,
        deltaPctMin: 0,
        deltaPctMax: 0,
        deltaMsMedian: median(diffMsVals),
        roundDeltaPcts: [],
        baselineRetriesTotal,
        candidateRetriesTotal,
      }
    } else {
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
        baselineRetriesTotal,
        candidateRetriesTotal,
      }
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
  extras?: {
    readonly maxWaitMs?: number
    readonly over5sWaits?: readonly WaitOverThresholdRecord[]
    readonly firstRetries?: Readonly<Record<string, number>>
    readonly secondRetries?: Readonly<Record<string, number>>
  },
): PairedRoundSample {
  const baselineIsFirst = order[0] === baselineArm
  const baselineMetrics = baselineIsFirst ? firstMetrics : secondMetrics
  const candidateMetrics = baselineIsFirst ? secondMetrics : firstMetrics
  const baselineRetries = extras?.firstRetries
    ? baselineIsFirst
      ? extras.firstRetries
      : (extras.secondRetries ?? {})
    : undefined
  const candidateRetries = extras?.firstRetries
    ? baselineIsFirst
      ? (extras.secondRetries ?? {})
      : extras.firstRetries
    : undefined
  const ratios: Record<string, number> = {}
  const deltaPct: Record<string, number> = {}
  const deltaMs: Record<string, number> = {}
  const combinedRetries: Record<string, number> = {}
  const invalidMetrics: Record<string, string> = {}

  for (const metric of metrics) {
    const base = baselineMetrics[metric]
    const cand = candidateMetrics[metric]
    const allowSigned = allowsNonPositiveMetric(metric)
    if (typeof base !== "number" || !Number.isFinite(base) || (!allowSigned && base <= 0)) {
      throw new Error(`invalid baseline metric ${metric}=${String(base)} at round ${round}`)
    }
    if (typeof cand !== "number" || !Number.isFinite(cand) || (!allowSigned && cand <= 0)) {
      throw new Error(`invalid candidate metric ${metric}=${String(cand)} at round ${round}`)
    }
    if (allowSigned) {
      ratios[metric] = 1
      deltaPct[metric] = 0
      deltaMs[metric] = cand - base
    } else {
      const ratio = cand / base
      ratios[metric] = ratio
      deltaPct[metric] = ratioToDeltaPct(ratio)
    }
    const metricRetries =
      baselineRetries || candidateRetries
        ? (baselineRetries?.[metric] ?? 0) + (candidateRetries?.[metric] ?? 0)
        : (retries?.[metric] ?? 0)
    combinedRetries[metric] = metricRetries
    if (metricRetries > 0 && !START_WAIT_METRICS.has(metric)) {
      invalidMetrics[metric] = `measured request retries occurred (${metricRetries})`
    }
  }
  const hasRetries = Object.values(combinedRetries).some(v => v > 0)
  return {
    round,
    order,
    firstMetrics,
    secondMetrics,
    baselineMetrics,
    candidateMetrics,
    ratios,
    deltaPct,
    ...(Object.keys(deltaMs).length > 0 ? { deltaMs } : {}),
    ...(retries || hasRetries ? { retries: combinedRetries } : {}),
    ...(baselineRetries ? { baselineRetries } : {}),
    ...(candidateRetries ? { candidateRetries } : {}),
    ...(Object.keys(invalidMetrics).length > 0 ? { invalidMetrics } : {}),
    ...(extras?.maxWaitMs !== undefined ? { maxWaitMs: extras.maxWaitMs } : {}),
    ...(extras?.over5sWaits && extras.over5sWaits.length > 0 ? { over5sWaits: extras.over5sWaits } : {}),
    invalidReason: null,
  }
}

export function pairOrderForRound(block: BlockKind, order: PairOrder, round: number): readonly [ArmKind, ArmKind] {
  const base: readonly [ArmKind, ArmKind] =
    block === "aa_old" ? ["old_a", "old_b"] : block === "aa_new" ? ["new_a", "new_b"] : ["old", "new"]
  if (order === "alternating" && round % 2 === 1) {
    return [base[1], base[0]]
  }
  return base
}

export function baselineArmForBlock(block: BlockKind): ArmKind {
  return block === "aa_old" ? "old_a" : block === "aa_new" ? "new_a" : "old"
}

function metaString(r: RunnerBenchReport, key: string): string | undefined {
  const val = r.workloadMeta[key]
  return typeof val === "string" && val.length > 0 ? val : undefined
}

function metaNumber(r: RunnerBenchReport, key: string): number | undefined {
  const val = r.workloadMeta[key]
  return typeof val === "number" && Number.isFinite(val) ? val : undefined
}

export function aggregateRunnerReports(
  reports: readonly RunnerBenchReport[],
  opts?: AggregateOptions,
): AggregatedBenchReport {
  const errors: string[] = []
  const warnings: string[] = []
  const markers: string[] = []
  if (reports.length === 0) {
    return {
      schemaVersion: 2,
      status: "FAIL",
      ok: false,
      runnerCount: 0,
      roundsPerRunner: 0,
      oldSha256: "",
      newSha256: "",
      workload: "",
      order: "alternating",
      sampleCounts: {},
      retriesByBuild: { oldTotal: 0, newTotal: 0, oldAb: 0, newAb: 0, oldAa: 0, newAa: 0 },
      metrics: [],
      over5sWaits: [],
      markers: [],
      errors: ["no runner benchmark reports found"],
      warnings: [],
    }
  }
  const sorted = [...reports].sort((a, b) => a.runnerId.localeCompare(b.runnerId))
  if (opts?.expectedRunners !== undefined && sorted.length !== opts.expectedRunners) {
    errors.push(`expected exactly ${opts.expectedRunners} runner report(s), found ${sorted.length}`)
  }
  const ref = sorted[0]!
  const refOldEngineSha256 = metaString(ref, "oldEngineSha256")
  const refNewEngineSha256 = metaString(ref, "newEngineSha256")
  const refReqOldVer = metaString(ref, "requestedOldEngineVersion")
  const refObsOldVer = metaString(ref, "observedOldEngineVersion")
  const refReqNewVer = metaString(ref, "requestedNewEngineVersion")
  const refObsNewVer = metaString(ref, "observedNewEngineVersion")

  const seenRunners = new Set<string>()
  const over5sWaits: Array<WaitOverThresholdRecord & { readonly runnerId: string }> = []
  let oldAaRetries = 0
  let newAaRetries = 0
  let oldAbRetries = 0
  let newAbRetries = 0

  for (const r of sorted) {
    if (seenRunners.has(r.runnerId)) {
      errors.push(`duplicate runnerId ${r.runnerId}`)
    }
    seenRunners.add(r.runnerId)
    if (r.rounds < MIN_PAIRED_ROUNDS) {
      errors.push(`runner ${r.runnerId}: rounds ${r.rounds} < minimum ${MIN_PAIRED_ROUNDS}`)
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
    const reqOld = metaString(r, "requestedOldEngineVersion")
    const obsOld = metaString(r, "observedOldEngineVersion")
    const reqNew = metaString(r, "requestedNewEngineVersion")
    const obsNew = metaString(r, "observedNewEngineVersion")
    const wantOld = opts?.expectedOldEngineVersion ?? reqOld
    const wantNew = opts?.expectedNewEngineVersion ?? reqNew
    if (wantOld && obsOld !== wantOld) {
      errors.push(
        `runner ${r.runnerId}: old engine version mismatch (requested ${wantOld}, observed ${obsOld ?? "missing"})`,
      )
    }
    if (wantNew && obsNew !== wantNew) {
      errors.push(
        `runner ${r.runnerId}: new engine version mismatch (requested ${wantNew}, observed ${obsNew ?? "missing"})`,
      )
    }
    if (obsOld !== refObsOldVer) {
      errors.push(`runner ${r.runnerId}: observedOldEngineVersion mismatch across runners`)
    }
    if (obsNew !== refObsNewVer) {
      errors.push(`runner ${r.runnerId}: observedNewEngineVersion mismatch across runners`)
    }
    if (r.workload !== ref.workload) {
      errors.push(`runner ${r.runnerId}: workload mismatch`)
    }
    if (JSON.stringify(r.metrics) !== JSON.stringify(ref.metrics)) {
      errors.push(`runner ${r.runnerId}: metric list mismatch`)
    }

    const metricSet = new Set(r.metrics)
    const isDuplicateRetryMetric = (m: string): boolean => {
      if (m === "upgrade_extra_ms" && (metricSet.has("upgrade_first_start_ms") || metricSet.has("upgrade_second_start_ms"))) {
        return true
      }
      if (
        (m === "scheduled_action_start_median_ms" || m === "scheduled_action_start_p95_ms") &&
        metricSet.has("scheduled_action_median_ms")
      ) {
        return true
      }
      if (m.endsWith("_p95_ms") && metricSet.has(m.replace(/_p95_ms$/, "_median_ms"))) {
        return true
      }
      if (m.endsWith("_max_ms") && metricSet.has(m.replace(/_max_ms$/, "_median_ms"))) {
        return true
      }
      return false
    }
    for (const m of r.metrics) {
      if (isDuplicateRetryMetric(m)) continue
      const aaOldSum = r.aaOld.summary[m]
      const aaNewSum = r.aaNew.summary[m]
      const abSum = r.ab.summary[m]
      oldAaRetries += (aaOldSum?.baselineRetriesTotal ?? 0) + (aaOldSum?.candidateRetriesTotal ?? 0)
      newAaRetries += (aaNewSum?.baselineRetriesTotal ?? 0) + (aaNewSum?.candidateRetriesTotal ?? 0)
      oldAbRetries += abSum?.baselineRetriesTotal ?? 0
      newAbRetries += abSum?.candidateRetriesTotal ?? 0
    }

    for (const blk of [r.aaOld, r.aaNew, r.ab]) {
      for (const round of blk.rounds) {
        if (round.over5sWaits) {
          for (const w of round.over5sWaits) {
            over5sWaits.push({ ...w, runnerId: r.runnerId })
          }
        }
      }
    }
  }

  if (over5sWaits.length > 0) {
    const worst = over5sWaits.reduce((a, b) => (b.maxMs > a.maxMs ? b : a))
    markers.push(
      `OVER_5S_WAIT: ${over5sWaits.length} sample wait record(s) exceeded ${OVER_5S_WAIT_MS} ms (worst ${worst.maxMs.toFixed(1)} ms at ${worst.runnerId} ${worst.block} r${worst.round} ${worst.arm} ${worst.step})`,
    )
  }

  const metricReports: AggregatedMetricReport[] = []
  if (errors.length === 0) {
    for (const metric of ref.metrics) {
      const rule = ruleForMetric(metric)
      const aaOldRunnerDeltas: number[] = []
      const aaNewRunnerDeltas: number[] = []
      const aaAllRoundDeltas: number[] = []
      const abAllRoundRatios: number[] = []
      const abAllRoundDeltas: number[] = []
      const abRunnerDeltas: number[] = []
      const abRunnerDeltaMs: number[] = []
      const abRunnerUpper95Deltas: number[] = []
      const baselineMedians: number[] = []
      const candidateMedians: number[] = []
      let totalAaOldRounds = 0
      let totalAaNewRounds = 0
      let totalAbRounds = 0
      let oldRetriesTotal = 0
      let newRetriesTotal = 0
      let insufficientRounds = false

      for (const [runnerIdx, r] of sorted.entries()) {
        const aaOldSum = r.aaOld.summary[metric]
        const aaNewSum = r.aaNew.summary[metric]
        const abSum = r.ab.summary[metric]
        oldRetriesTotal +=
          (aaOldSum?.baselineRetriesTotal ?? 0) +
          (aaOldSum?.candidateRetriesTotal ?? 0) +
          (abSum?.baselineRetriesTotal ?? 0)
        newRetriesTotal +=
          (aaNewSum?.baselineRetriesTotal ?? 0) +
          (aaNewSum?.candidateRetriesTotal ?? 0) +
          (abSum?.candidateRetriesTotal ?? 0)
        if (!aaOldSum || !aaNewSum || !abSum) {
          insufficientRounds = true
          errors.push(`runner ${r.runnerId}: missing valid rounds for metric ${metric}`)
          continue
        }
        if (
          rule.kind === "max_slower_pct" &&
          (aaOldSum.rounds < MIN_PAIRED_ROUNDS ||
            aaNewSum.rounds < MIN_PAIRED_ROUNDS ||
            abSum.rounds < MIN_PAIRED_ROUNDS)
        ) {
          insufficientRounds = true
          errors.push(
            `runner ${r.runnerId}: metric ${metric} valid rounds (old A/A=${aaOldSum.rounds}, new A/A=${aaNewSum.rounds}, A/B=${abSum.rounds}) < minimum ${MIN_PAIRED_ROUNDS}`,
          )
        }
        totalAaOldRounds += aaOldSum.rounds
        totalAaNewRounds += aaNewSum.rounds
        totalAbRounds += abSum.rounds
        baselineMedians.push(abSum.baselineMedian)
        candidateMedians.push(abSum.candidateMedian)
        if (rule.kind === "report_diff_ms") {
          abRunnerDeltaMs.push(abSum.deltaMsMedian ?? abSum.candidateMedian - abSum.baselineMedian)
        } else {
          aaOldRunnerDeltas.push(aaOldSum.deltaPctMedian)
          for (const d of aaOldSum.roundDeltaPcts) aaAllRoundDeltas.push(d)
          aaNewRunnerDeltas.push(aaNewSum.deltaPctMedian)
          for (const d of aaNewSum.roundDeltaPcts) aaAllRoundDeltas.push(d)
          for (const round of r.ab.rounds) {
            if (round.invalidReason || round.invalidMetrics?.[metric]) continue
            const ratio = round.ratios[metric]
            const delta = round.deltaPct[metric]
            if (typeof ratio === "number" && Number.isFinite(ratio) && ratio > 0) {
              abAllRoundRatios.push(ratio)
            }
            if (typeof delta === "number" && Number.isFinite(delta)) {
              abAllRoundDeltas.push(delta)
            }
          }
          abRunnerDeltas.push(abSum.deltaPctMedian)
          abRunnerUpper95Deltas.push(
            bootstrapMedianUpper95DeltaPct(abSum.roundDeltaPcts, BOOTSTRAP_RESAMPLES, BOOTSTRAP_SEED + runnerIdx),
          )
        }
      }

      if (baselineMedians.length === 0 || candidateMedians.length === 0) continue

      const baselineMedianValue = median(baselineMedians)
      const candidateMedianValue = median(candidateMedians)

      if (rule.kind === "report_diff_ms") {
        const abMedianDeltaMs = median(abRunnerDeltaMs)
        const over1sMarker = rule.markOverMs !== undefined && candidateMedianValue > rule.markOverMs
        if (over1sMarker && rule.markOverMs !== undefined) {
          markers.push(
            `OVER_1S_UPGRADE_EXTRA: ${metric} candidate median is ${candidateMedianValue.toFixed(1)} ms (> ${rule.markOverMs} ms)`,
          )
        }
        metricReports.push({
          metric,
          rule,
          runners: sorted.length,
          totalAaOldRounds,
          totalAaNewRounds,
          totalAbRounds,
          baselineMedianValue,
          candidateMedianValue,
          aaOldPerRunnerDeltaPcts: [],
          aaNewPerRunnerDeltaPcts: [],
          aaOldMaxAbsRunnerDeltaPct: 0,
          aaNewMaxAbsRunnerDeltaPct: 0,
          aaRoundSpreadMinPct: 0,
          aaRoundSpreadMaxPct: 0,
          aaNoisePct: 0,
          abMedianDeltaPct: 0,
          abGeoMeanDeltaPct: 0,
          abUpper95DeltaPct: 0,
          abPerRunnerDeltaPcts: [],
          abPerRunnerUpper95DeltaPcts: [],
          abMedianDeltaMs,
          oldRetriesTotal,
          newRetriesTotal,
          over1sMarker,
          verdict: "reported",
        })
        continue
      }

      if (
        aaOldRunnerDeltas.length === 0 ||
        aaNewRunnerDeltas.length === 0 ||
        abAllRoundRatios.length === 0 ||
        abAllRoundDeltas.length === 0
      ) {
        continue
      }

      const aaOldMaxAbsRunnerDeltaPct = Math.max(...aaOldRunnerDeltas.map(d => Math.abs(d)))
      const aaNewMaxAbsRunnerDeltaPct = Math.max(...aaNewRunnerDeltas.map(d => Math.abs(d)))
      const aaRoundSpreadMinPct = aaAllRoundDeltas.length > 0 ? Math.min(...aaAllRoundDeltas) : 0
      const aaRoundSpreadMaxPct = aaAllRoundDeltas.length > 0 ? Math.max(...aaAllRoundDeltas) : 0
      const aaNoisePct =
        Math.round(
          Math.max(
            aaOldMaxAbsRunnerDeltaPct * 1.5,
            aaNewMaxAbsRunnerDeltaPct * 1.5,
            DEFAULT_NOISE_FLOOR_PCT,
          ) * 1e6,
        ) / 1e6
      const abMedianDeltaPct = ratioToDeltaPct(median(abAllRoundRatios))
      const abGeoMeanDeltaPct = ratioToDeltaPct(geometricMean(abAllRoundRatios))
      const abUpper95DeltaPct = bootstrapMedianUpper95DeltaPct(abAllRoundDeltas, BOOTSTRAP_RESAMPLES, BOOTSTRAP_SEED)

      if (rule.kind === "report_only") {
        metricReports.push({
          metric,
          rule,
          runners: sorted.length,
          totalAaOldRounds,
          totalAaNewRounds,
          totalAbRounds,
          baselineMedianValue,
          candidateMedianValue,
          aaOldPerRunnerDeltaPcts: aaOldRunnerDeltas,
          aaNewPerRunnerDeltaPcts: aaNewRunnerDeltas,
          aaOldMaxAbsRunnerDeltaPct,
          aaNewMaxAbsRunnerDeltaPct,
          aaRoundSpreadMinPct,
          aaRoundSpreadMaxPct,
          aaNoisePct,
          abMedianDeltaPct,
          abGeoMeanDeltaPct,
          abUpper95DeltaPct,
          abPerRunnerDeltaPcts: abRunnerDeltas,
          abPerRunnerUpper95DeltaPcts: abRunnerUpper95Deltas,
          oldRetriesTotal,
          newRetriesTotal,
          over1sMarker: false,
          verdict: "reported",
        })
        continue
      }

      const aaWithinBand =
        aaOldRunnerDeltas.every(d => Math.abs(d) <= MAX_AA_BIAS_PCT) &&
        aaNewRunnerDeltas.every(d => Math.abs(d) <= MAX_AA_BIAS_PCT)
      if (!aaWithinBand) {
        warnings.push(
          `metric ${metric}: A/A calibration exceeded ±${MAX_AA_BIAS_PCT}% (old [${aaOldRunnerDeltas.map(fmtSignedPct).join(", ")}], new [${aaNewRunnerDeltas.map(fmtSignedPct).join(", ")}])`,
        )
      }

      const limit = rule.limitPct
      if (abRunnerDeltas.some(d => d > limit)) {
        warnings.push(
          `metric ${metric}: at least one runner median exceeded +${limit}% (per-runner [${abRunnerDeltas.map(fmtSignedPct).join(", ")}])`,
        )
      }

      let verdict: LimitVerdict
      if (insufficientRounds) {
        verdict = "not decided"
      } else if (abMedianDeltaPct > limit && abMedianDeltaPct > aaNoisePct) {
        verdict = "missed"
        errors.push(
          `metric ${metric}: missed +${limit}% limit (pooled median ${fmtSignedPct(abMedianDeltaPct)}, noise ±${aaNoisePct.toFixed(1)}%, per-runner [${abRunnerDeltas.map(fmtSignedPct).join(", ")}])`,
        )
      } else if (abMedianDeltaPct <= limit && aaNoisePct <= limit && abUpper95DeltaPct <= limit) {
        verdict = "met"
      } else {
        verdict = "not decided"
        errors.push(
          `metric ${metric}: not decided against +${limit}% limit (pooled median ${fmtSignedPct(abMedianDeltaPct)}, noise ±${aaNoisePct.toFixed(1)}%, pooled upper-95% ${fmtSignedPct(abUpper95DeltaPct)})`,
        )
      }

      metricReports.push({
        metric,
        rule,
        runners: sorted.length,
        totalAaOldRounds,
        totalAaNewRounds,
        totalAbRounds,
        baselineMedianValue,
        candidateMedianValue,
        aaOldPerRunnerDeltaPcts: aaOldRunnerDeltas,
        aaNewPerRunnerDeltaPcts: aaNewRunnerDeltas,
        aaOldMaxAbsRunnerDeltaPct,
        aaNewMaxAbsRunnerDeltaPct,
        aaRoundSpreadMinPct,
        aaRoundSpreadMaxPct,
        aaNoisePct,
        abMedianDeltaPct,
        abGeoMeanDeltaPct,
        abUpper95DeltaPct,
        abPerRunnerDeltaPcts: abRunnerDeltas,
        abPerRunnerUpper95DeltaPcts: abRunnerUpper95Deltas,
        oldRetriesTotal,
        newRetriesTotal,
        over1sMarker: false,
        verdict,
      })
    }
  }

  const sampleCounts: Record<string, number> = {}
  for (const key of [
    "opsPerSample",
    "scheduledOpsPerSample",
    "concurrentReaders",
    "concurrentOpsPerClient",
    "seedRecords",
    "completedJobs",
    "laterJobs",
    "readyJobs",
  ]) {
    const val = metaNumber(ref, key)
    if (val !== undefined) sampleCounts[key] = val
  }

  const rawMiB = metaNumber(ref, "rawStoreMiB")
  const warmOldMiB = metaNumber(ref, "warmOldStoreMiB")
  const warmNewMiB = metaNumber(ref, "warmNewStoreMiB")
  const rawAllocatedMiB = metaNumber(ref, "rawStoreAllocatedMiB")
  const warmOldAllocatedMiB = metaNumber(ref, "warmOldStoreAllocatedMiB")
  const warmNewAllocatedMiB = metaNumber(ref, "warmNewStoreAllocatedMiB")
  const storeDiskSummary =
    rawMiB !== undefined && warmOldMiB !== undefined && warmNewMiB !== undefined
      ? {
          rawMiB,
          warmOldMiB,
          warmNewMiB,
          ...(rawAllocatedMiB !== undefined ? { rawAllocatedMiB } : {}),
          ...(warmOldAllocatedMiB !== undefined ? { warmOldAllocatedMiB } : {}),
          ...(warmNewAllocatedMiB !== undefined ? { warmNewAllocatedMiB } : {}),
        }
      : undefined

  const status: ReportStatus = errors.length > 0 ? "FAIL" : markers.length > 0 ? "TALK FIRST" : "PASS"

  return {
    schemaVersion: 2,
    status,
    ok: status === "PASS",
    runnerCount: sorted.length,
    roundsPerRunner: ref.rounds,
    oldSha256: ref.oldSha256,
    newSha256: ref.newSha256,
    ...(refReqOldVer ? { requestedOldEngineVersion: refReqOldVer } : {}),
    ...(refObsOldVer ? { observedOldEngineVersion: refObsOldVer } : {}),
    ...(refReqNewVer ? { requestedNewEngineVersion: refReqNewVer } : {}),
    ...(refObsNewVer ? { observedNewEngineVersion: refObsNewVer } : {}),
    ...(refOldEngineSha256 ? { oldEngineSha256: refOldEngineSha256 } : {}),
    ...(refNewEngineSha256 ? { newEngineSha256: refNewEngineSha256 } : {}),
    workload: ref.workload,
    order: ref.order,
    sampleCounts,
    ...(storeDiskSummary ? { storeDiskSummary } : {}),
    retriesByBuild: {
      oldTotal: oldAaRetries + oldAbRetries,
      newTotal: newAaRetries + newAbRetries,
      oldAb: oldAbRetries,
      newAb: newAbRetries,
      oldAa: oldAaRetries,
      newAa: newAaRetries,
    },
    metrics: metricReports,
    over5sWaits,
    markers,
    errors,
    warnings,
  }
}

function fmtSignedPct(value: number): string {
  const sign = value >= 0 ? "+" : ""
  return `${sign}${value.toFixed(1)}%`
}

function fmtSignedMs(value: number): string {
  const sign = value >= 0 ? "+" : ""
  return `${sign}${value.toFixed(1)} ms`
}

function fmtRule(rule: MetricRule): string {
  if (rule.kind === "max_slower_pct") return `<= +${rule.limitPct}%`
  if (rule.kind === "report_diff_ms") {
    return rule.markOverMs !== undefined ? `report ms (mark >${rule.markOverMs} ms)` : "report ms"
  }
  return "report only"
}

function fmtValue(metric: string, val: number): string {
  return metric.endsWith("_mib") ? `${val.toFixed(2)} MiB` : `${val.toFixed(1)} ms`
}

export function renderAggregatedMarkdown(report: AggregatedBenchReport): string {
  const statusDesc =
    report.status === "PASS"
      ? "PASS (all limits met, no markers)"
      : report.status === "TALK FIRST"
        ? "TALK FIRST (limits met, needs a decision)"
        : "FAIL (limit missed or not decided)"
  const lines: string[] = [
    "## Paired Interleaved A/B + Dual A/A Benchmark Report",
    "",
    `- **Status:** ${statusDesc}`,
    `- **Runners:** ${report.runnerCount} parallel runner(s), ${report.roundsPerRunner} paired rounds/runner (${report.order}, within-runner ratios only; old A/A + new A/A + A/B)`,
    `- **Workload:** \`${report.workload}\``,
    `- **Old binary SHA-256:** \`${report.oldSha256.slice(0, 16)}\``,
    `- **New binary SHA-256:** \`${report.newSha256.slice(0, 16)}\``,
  ]
  if (report.observedOldEngineVersion || report.oldEngineSha256) {
    lines.push(
      `- **Old rivet-engine:** requested \`${report.requestedOldEngineVersion ?? "unspecified"}\`, observed \`${report.observedOldEngineVersion ?? "missing"}\`${report.oldEngineSha256 ? ` (\`${report.oldEngineSha256.slice(0, 16)}\`)` : ""}`,
    )
  }
  if (report.observedNewEngineVersion || report.newEngineSha256) {
    lines.push(
      `- **New rivet-engine:** requested \`${report.requestedNewEngineVersion ?? "unspecified"}\`, observed \`${report.observedNewEngineVersion ?? "missing"}\`${report.newEngineSha256 ? ` (\`${report.newEngineSha256.slice(0, 16)}\`)` : ""}`,
    )
  }
  if (Object.keys(report.sampleCounts).length > 0) {
    const parts = Object.entries(report.sampleCounts).map(([k, v]) => `${k}=${v}`)
    lines.push(`- **Requests & store counts per sample:** ${parts.join(", ")}`)
  }
  if (report.storeDiskSummary) {
    const { rawMiB, warmOldMiB, warmNewMiB, rawAllocatedMiB, warmOldAllocatedMiB, warmNewAllocatedMiB } =
      report.storeDiskSummary
    const allocSuffix =
      rawAllocatedMiB !== undefined && warmOldAllocatedMiB !== undefined && warmNewAllocatedMiB !== undefined
        ? ` | allocated: raw \`${rawAllocatedMiB.toFixed(2)} MiB\` → old \`${warmOldAllocatedMiB.toFixed(2)} MiB\` / new \`${warmNewAllocatedMiB.toFixed(2)} MiB\``
        : ""
    lines.push(
      `- **Store size on disk (before → after):** logical raw \`${rawMiB.toFixed(2)} MiB\` → old \`${warmOldMiB.toFixed(2)} MiB\` / new \`${warmNewMiB.toFixed(2)} MiB\`${allocSuffix}`,
    )
  }
  const rb = report.retriesByBuild
  lines.push(
    `- **Retries by build:** old=\`${rb.oldTotal}\` (ab=\`${rb.oldAb}\`, aa=\`${rb.oldAa}\`), new=\`${rb.newTotal}\` (ab=\`${rb.newAb}\`, aa=\`${rb.newAa}\`)`,
  )
  lines.push(
    "",
    "| Metric | Limit | Old Median | New Median | Old A/A | New A/A | A/A Spread | Noise | A/B Pooled | A/B Per-Runner | A/B Upper-95% | Retries (old/new) | Result |",
    "|---|---|---:|---:|---|---|---|---:|---:|---|---:|---:|---|",
  )
  for (const m of report.metrics) {
    const markerSuffix = m.over1sMarker ? " [>1s]" : ""
    const retriesCol = `${m.oldRetriesTotal}/${m.newRetriesTotal}`
    if (m.rule.kind === "report_diff_ms") {
      const diffStr = fmtSignedMs(m.abMedianDeltaMs ?? m.candidateMedianValue - m.baselineMedianValue)
      lines.push(
        `| \`${m.metric}\` | ${fmtRule(m.rule)} | ${fmtValue(m.metric, m.baselineMedianValue)} | ${fmtValue(m.metric, m.candidateMedianValue)} | — | — | — | — | ${diffStr} | — | — | ${retriesCol} | **${m.verdict}**${markerSuffix} |`,
      )
    } else if (m.rule.kind === "report_only") {
      const perRunner = m.abPerRunnerDeltaPcts.map(fmtSignedPct).join(", ")
      lines.push(
        `| \`${m.metric}\` | ${fmtRule(m.rule)} | ${fmtValue(m.metric, m.baselineMedianValue)} | ${fmtValue(m.metric, m.candidateMedianValue)} | — | — | — | — | ${fmtSignedPct(m.abMedianDeltaPct)} | ${perRunner} | — | ${retriesCol} | **${m.verdict}** |`,
      )
    } else {
      const aaOldStr = m.aaOldPerRunnerDeltaPcts.map(fmtSignedPct).join(", ")
      const aaNewStr = m.aaNewPerRunnerDeltaPcts.map(fmtSignedPct).join(", ")
      const spreadStr = `${fmtSignedPct(m.aaRoundSpreadMinPct)}..${fmtSignedPct(m.aaRoundSpreadMaxPct)}`
      const perRunner = m.abPerRunnerDeltaPcts.map(fmtSignedPct).join(", ")
      lines.push(
        `| \`${m.metric}\` | ${fmtRule(m.rule)} | ${fmtValue(m.metric, m.baselineMedianValue)} | ${fmtValue(m.metric, m.candidateMedianValue)} | ${aaOldStr} | ${aaNewStr} | ${spreadStr} | ±${m.aaNoisePct.toFixed(1)}% | ${fmtSignedPct(m.abMedianDeltaPct)} | ${perRunner} | ${fmtSignedPct(m.abUpper95DeltaPct)} | ${retriesCol} | **${m.verdict}**${markerSuffix} |`,
      )
    }
  }
  if (report.markers.length > 0) {
    lines.push("", "### Markers", "")
    for (const mk of report.markers) lines.push(`- ${mk}`)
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

const SAFE_STEP_LINE_RE = /^step [a-z0-9-]+ (?:failed(?: \([a-z0-9 _.-]+\))?|timed out)$/

export function extractSafeStepNote(stderr: string): string | null {
  const lines = stderr
    .split("\n")
    .map(l => l.trim())
    .filter(l => l.length > 0)
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i]!
    if (SAFE_STEP_LINE_RE.test(line)) return line
  }
  return null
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
  throw new Error(`step ${label} failed (missing JSON output)`)
}

function parseMetricMap(raw: unknown, expectedMetrics: readonly string[], label: string): Record<string, number> {
  if (!isPlainObject(raw)) {
    throw new Error(`step ${label} failed (missing metrics)`)
  }
  const out: Record<string, number> = {}
  for (const metric of expectedMetrics) {
    const val = raw[metric]
    const allowSigned = allowsNonPositiveMetric(metric)
    if (typeof val !== "number" || !Number.isFinite(val) || (!allowSigned && val <= 0)) {
      throw new Error(`step ${label} failed (invalid metric ${metric})`)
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

function parseOver5sList(
  raw: unknown,
  block: BlockKind,
  round: number,
  arm: ArmKind,
): WaitOverThresholdRecord[] {
  if (!Array.isArray(raw)) return []
  const out: WaitOverThresholdRecord[] = []
  for (const item of raw) {
    if (!isPlainObject(item)) continue
    if (
      typeof item.step === "string" &&
      typeof item.maxMs === "number" &&
      Number.isFinite(item.maxMs) &&
      item.maxMs > OVER_5S_WAIT_MS &&
      typeof item.count === "number" &&
      Number.isInteger(item.count) &&
      item.count >= 1
    ) {
      out.push({ block, round, arm, step: item.step, maxMs: item.maxMs, count: item.count })
    }
  }
  return out
}

function hashFileSha256(path: string): Effect.Effect<string, AppError> {
  return Effect.gen(function* () {
    const res = yield* runCapture(["sha256sum", path])
    if (res.exitCode !== 0) {
      return yield* Effect.fail(new ScriptError({ message: "step binary-checksum failed", exitCode: 1 }))
    }
    const hex = res.stdout.trim().split(/\s+/)[0] ?? ""
    if (!/^[0-9a-f]{64}$/.test(hex)) {
      return yield* Effect.fail(new ScriptError({ message: "step binary-checksum failed (invalid digest)", exitCode: 1 }))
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
            const safeNote = extractSafeStepNote(prepRes.stderr)
            return yield* Effect.fail(
              new ScriptError({
                message: safeNote
                  ? `step workload-prepare failed (exit ${prepRes.exitCode}): ${safeNote}`
                  : `step workload-prepare failed (exit ${prepRes.exitCode})`,
                exitCode: 1,
              }),
            )
          }
          const prepJson = parseLastJsonLine(prepRes.stdout, "workload-prepare")
          const rawMetrics = prepJson.metrics
          if (
            !Array.isArray(rawMetrics) ||
            rawMetrics.length === 0 ||
            !rawMetrics.every(m => typeof m === "string" && m.length > 0)
          ) {
            return yield* Effect.fail(
              new ScriptError({ message: "step workload-prepare failed (missing metrics list)", exitCode: 1 }),
            )
          }
          const metrics = rawMetrics as string[]
          const workloadMeta = isPlainObject(prepJson.meta) ? prepJson.meta : {}

          const runSample = (block: BlockKind, arm: ArmKind, round: number) =>
            Effect.gen(function* () {
              const bin = arm === "new" || arm === "new_a" || arm === "new_b" ? resolvedNew : resolvedOld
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
                const safeNote = extractSafeStepNote(res.stderr)
                return yield* Effect.fail(
                  new ScriptError({
                    message: safeNote
                      ? `step workload-sample (${block} r${round} ${arm}) failed (exit ${res.exitCode}): ${safeNote}`
                      : `step workload-sample (${block} r${round} ${arm}) failed (exit ${res.exitCode})`,
                    exitCode: 1,
                  }),
                )
              }
              const parsed = parseLastJsonLine(res.stdout, `workload-sample-${block}-r${round}-${arm}`)
              const maxWaitMs =
                typeof parsed.maxWaitMs === "number" && Number.isFinite(parsed.maxWaitMs)
                  ? parsed.maxWaitMs
                  : undefined
              return {
                metrics: parseMetricMap(parsed.metrics, metrics, `workload-sample-${block}-r${round}-${arm}`),
                retries: parseRetryMap(parsed.retries, metrics),
                maxWaitMs,
                over5sWaits: parseOver5sList(parsed.over5sWaits, block, round, arm),
              }
            })

          const runBlock = (block: BlockKind) =>
            Effect.gen(function* () {
              const baselineArm = baselineArmForBlock(block)
              const out: PairedRoundSample[] = []
              for (let r = 0; r < rounds; r++) {
                const pair = pairOrderForRound(block, order, r)
                const first = yield* runSample(block, pair[0], r)
                const second = yield* runSample(block, pair[1], r)
                const combinedRetries: Record<string, number> = {}
                for (const m of metrics) {
                  combinedRetries[m] = (first.retries[m] ?? 0) + (second.retries[m] ?? 0)
                }
                const maxWaitCandidates = [first.maxWaitMs, second.maxWaitMs].filter(
                  (v): v is number => v !== undefined,
                )
                const maxWaitMs = maxWaitCandidates.length > 0 ? Math.max(...maxWaitCandidates) : undefined
                const over5sWaits = [...first.over5sWaits, ...second.over5sWaits]
                const sample = buildPairedRoundSample(
                  r,
                  pair,
                  first.metrics,
                  second.metrics,
                  baselineArm,
                  metrics,
                  combinedRetries,
                  {
                    maxWaitMs,
                    over5sWaits,
                    firstRetries: first.retries,
                    secondRetries: second.retries,
                  },
                )
                out.push(sample)
                const summaryLine = metrics
                  .slice(0, 6)
                  .map(m =>
                    allowsNonPositiveMetric(m)
                      ? `${m}=${fmtSignedMs(sample.deltaMs?.[m] ?? 0)}`
                      : `${m}=${fmtSignedPct(sample.deltaPct[m]!)}`,
                  )
                  .join(" ")
                const invCount = Object.keys(sample.invalidMetrics ?? {}).length
                const invalidTag = invCount > 0 ? ` RETRY_INVALID_METRICS(${invCount})` : ""
                yield* writeLine(`[${runnerId} ${block.toUpperCase()} r${r + 1}/${rounds}] ${summaryLine}${invalidTag}`)
              }
              return out
            })

          let aaOldRounds: PairedRoundSample[] = []
          let aaNewRounds: PairedRoundSample[] = []
          let abRounds: PairedRoundSample[] = []
          try {
            aaOldRounds = yield* runBlock("aa_old")
            aaNewRounds = yield* runBlock("aa_new")
            abRounds = yield* runBlock("ab")
          } finally {
            yield* runCapture(["bun", resolvedWorkload, "cleanup", "--state-dir", stateDir], { cwd })
          }

          const report: RunnerBenchReport = {
            schemaVersion: 2,
            runnerId,
            hostLabel,
            workload: workloadPath,
            order,
            rounds,
            oldSha256,
            newSha256,
            metrics,
            workloadMeta,
            aaOld: {
              rounds: aaOldRounds,
              summary: summarizeBlockRounds(metrics, aaOldRounds),
            },
            aaNew: {
              rounds: aaNewRounds,
              summary: summarizeBlockRounds(metrics, aaNewRounds),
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
      const expectedOldEngineVersion = parseFlag(args, "--expected-old-engine-version")
      const expectedNewEngineVersion = parseFlag(args, "--expected-new-engine-version")
      const expectedRunnersRaw = parseFlag(args, "--expected-runners")
      let expectedRunners: number | undefined
      if (expectedRunnersRaw !== undefined) {
        const parsedCount = Number.parseInt(expectedRunnersRaw, 10)
        if (!Number.isInteger(parsedCount) || parsedCount < 1) {
          return yield* Effect.fail(
            new ScriptError({ message: "--expected-runners must be a positive integer", exitCode: 2 }),
          )
        }
        expectedRunners = parsedCount
      }
      if (!inDir || !outPath) {
        return yield* Effect.fail(
          new ScriptError({
            message:
              "usage: paired-bench.ts aggregate --in-dir <dir> --out <report.json> [--summary <md>] [--expected-runners N] [--expected-old-engine-version V] [--expected-new-engine-version V]",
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
      const aggregated = aggregateRunnerReports(reports, {
        ...(expectedOldEngineVersion ? { expectedOldEngineVersion } : {}),
        ...(expectedNewEngineVersion ? { expectedNewEngineVersion } : {}),
        ...(expectedRunners !== undefined ? { expectedRunners } : {}),
      })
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
