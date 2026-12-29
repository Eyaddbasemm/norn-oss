import { describe, test } from "bun:test"
import assert from "node:assert/strict"
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Arbitrary, Effect, between, checkProperty, literals } from "../../tools/norn-ts/test/property.ts"
import {
  type AggregatedBenchReport,
  METRIC_RULES,
  type RunnerBenchReport,
  aggregateRunnerReports,
  allowsNonPositiveMetric,
  baselineArmForBlock,
  bootstrapMedianUpper95DeltaPct,
  buildPairedRoundSample,
  extractSafeStepNote,
  pairOrderForRound,
  renderAggregatedMarkdown,
  ruleForMetric,
  runPairedBenchCli,
  summarizeBlockRounds,
} from "./paired-bench.ts"
import {
  ALL_MEASUREMENT_GROUPS,
  cloneSnapshot,
  computeScheduledLagMs,
  copySnapshotFull,
  metricsForGroups,
  parseEngineVersionOutput,
  parseMeasurementGroups,
  parseProcStatusVmRssMiB,
  resolveArmEngineBins,
  selectArmContext,
} from "./paired-bench-rivet-agent.ts"
import { REPO } from "./test-tiers.ts"

const DEFAULT_METRICS = [
  "record_write_median_ms",
  "record_write_p95_ms",
  "cold_open_ms",
  "upgrade_first_start_ms",
  "upgrade_second_start_ms",
  "upgrade_extra_ms",
  "engine_rss_load_mib",
  "store_disk_after_mib",
  "store_disk_allocated_after_mib",
] as const

function makeRunnerReport(opts: {
  readonly runnerId: string
  readonly hostScale: number
  readonly metrics?: readonly string[]
  readonly baseValues?: Readonly<Record<string, number>>
  readonly candValues?: Readonly<Record<string, number>>
  readonly aaOldRatios: Readonly<Record<string, readonly number[]>>
  readonly aaNewRatios?: Readonly<Record<string, readonly number[]>>
  readonly abRatios: Readonly<Record<string, readonly number[]>>
  readonly rounds?: number
  readonly oldSha256?: string
  readonly newSha256?: string
  readonly workloadMeta?: Readonly<Record<string, unknown>>
  readonly over5sAbRound0?: boolean
  readonly abBaselineRetries?: Readonly<Record<string, readonly number[]>>
  readonly abCandidateRetries?: Readonly<Record<string, readonly number[]>>
}): RunnerBenchReport {
  const metrics = opts.metrics ?? DEFAULT_METRICS
  const rounds = opts.rounds ?? 5
  const baseVals: Record<string, number> = {}
  for (const m of metrics) {
    const rawBase =
      opts.baseValues?.[m] ??
      (m.endsWith("_mib") ? 120 : m === "upgrade_extra_ms" ? -5 : m === "upgrade_first_start_ms" ? 400 : 50)
    baseVals[m] = m.endsWith("_mib") || allowsNonPositiveMetric(m) ? rawBase : rawBase * opts.hostScale
  }
  const aaNewRatios = opts.aaNewRatios ?? opts.aaOldRatios
  const buildBlock = (
    block: "aa_old" | "aa_new" | "ab",
    ratiosMap: Readonly<Record<string, readonly number[]>>,
  ) =>
    Array.from({ length: rounds }, (_, r) => {
      const order = pairOrderForRound(block, "alternating", r)
      const baseArm = baselineArmForBlock(block)
      const baseM: Record<string, number> = {}
      const candM: Record<string, number> = {}
      const baseRetries: Record<string, number> = {}
      const candRetries: Record<string, number> = {}
      for (const m of metrics) {
        if (allowsNonPositiveMetric(m)) {
          baseM[m] = baseVals[m]!
          candM[m] = block === "ab" && opts.candValues?.[m] !== undefined ? opts.candValues[m]! : baseVals[m]!
        } else {
          baseM[m] = baseVals[m]!
          candM[m] = baseVals[m]! * (ratiosMap[m]?.[r] ?? 1.0)
        }
        baseRetries[m] = block === "ab" ? (opts.abBaselineRetries?.[m]?.[r] ?? 0) : 0
        candRetries[m] = block === "ab" ? (opts.abCandidateRetries?.[m]?.[r] ?? 0) : 0
      }
      const baseIsFirst = order[0] === baseArm
      const firstM = baseIsFirst ? baseM : candM
      const secondM = baseIsFirst ? candM : baseM
      const firstRetries = baseIsFirst ? baseRetries : candRetries
      const secondRetries = baseIsFirst ? candRetries : baseRetries
      const extras = {
        firstRetries,
        secondRetries,
        ...(block === "ab" && r === 0 && opts.over5sAbRound0
          ? {
              maxWaitMs: 6200,
              over5sWaits: [{ block, round: r, arm: "new" as const, step: "concurrent-write", maxMs: 6200, count: 1 }],
            }
          : {}),
      }
      return buildPairedRoundSample(r, order, firstM, secondM, baseArm, metrics, undefined, extras)
    })

  const aaOldRounds = buildBlock("aa_old", opts.aaOldRatios)
  const aaNewRounds = buildBlock("aa_new", aaNewRatios)
  const abRounds = buildBlock("ab", opts.abRatios)

  return {
    schemaVersion: 2,
    runnerId: opts.runnerId,
    hostLabel: `host-${opts.runnerId}`,
    workload: "scripts/ci/paired-bench-rivet-agent.ts",
    order: "alternating",
    rounds,
    oldSha256: opts.oldSha256 ?? "a".repeat(64),
    newSha256: opts.newSha256 ?? "b".repeat(64),
    metrics,
    workloadMeta: {
      requestedOldEngineVersion: "3.1.1",
      observedOldEngineVersion: "3.1.1",
      requestedNewEngineVersion: "3.1.6",
      observedNewEngineVersion: "3.1.6",
      oldEngineSha256: "1".repeat(64),
      newEngineSha256: "2".repeat(64),
      opsPerSample: 40,
      scheduledOpsPerSample: 20,
      rawStoreMiB: 12.5,
      warmOldStoreMiB: 12.6,
      warmNewStoreMiB: 13.1,
      rawStoreAllocatedMiB: 12.8,
      warmOldStoreAllocatedMiB: 12.9,
      warmNewStoreAllocatedMiB: 13.4,
      ...opts.workloadMeta,
    },
    aaOld: { rounds: aaOldRounds, summary: summarizeBlockRounds(metrics, aaOldRounds) },
    aaNew: { rounds: aaNewRounds, summary: summarizeBlockRounds(metrics, aaNewRounds) },
    ab: { rounds: abRounds, summary: summarizeBlockRounds(metrics, abRounds) },
  }
}

describe("paired-bench", () => {
  test("verdict law covers met, missed, not decided, exact limit edges, noise boundaries, single bad round, and warnings", () =>
    Effect.runPromise(
      checkProperty(
        "pooled verdict rules hold across percentage-limited metrics and all boundary cases",
        Arbitrary.all({
          metric: literals([
            "record_write_median_ms",
            "record_read_p95_ms",
            "cold_open_ms",
            "upgrade_second_start_ms",
            "engine_rss_load_mib",
            "store_disk_after_mib",
            "store_disk_allocated_after_mib",
          ] as const),
          caseKind: literals([
            "met-exact-limit",
            "met-one-bad-round",
            "met-noise-just-below-limit",
            "met-aa-bias-warning-only",
            "met-one-runner-over-limit-warning",
            "missed-above-limit-and-noise",
            "not-decided-noise-just-above-limit",
            "not-decided-ab-over-limit-within-noise",
            "not-decided-pooled-upper95-over-limit",
          ] as const),
          scale: literals([0.7, 1.0, 2.4] as const),
        }),
        ({ metric, caseKind, scale }) =>
          Effect.sync(() => {
            const rule = ruleForMetric(metric)
            assert.equal(rule.kind, "max_slower_pct")
            const L = rule.limitPct
            const quiet = [1.0, 1.0, 1.0, 1.0, 1.0]
            const makeConst = (pct: number) => Array.from({ length: 5 }, () => 1 + pct / 100)

            let aaOldR0 = quiet
            let aaNewR0 = quiet
            let abR0 = makeConst(2)
            let abR1 = makeConst(2)
            let abR2 = makeConst(2)

            if (caseKind === "met-exact-limit") {
              aaOldR0 = makeConst(Math.floor((L / 1.5) * 1e6) / 1e6)
              abR0 = makeConst(L)
              abR1 = makeConst(L)
              abR2 = makeConst(L)
            } else if (caseKind === "met-one-bad-round") {
              abR0 = [1.01, 1.02, 1.03, 1.04, 1 + (L + 20) / 100]
              abR1 = [1.01, 1.01, 1.01, 1.01, 1.01]
              abR2 = [1.01, 1.01, 1.01, 1.01, 1.01]
            } else if (caseKind === "met-noise-just-below-limit") {
              aaNewR0 = makeConst((L - 0.15) / 1.5)
              abR0 = makeConst(L - 0.5)
              abR1 = makeConst(L - 0.5)
              abR2 = makeConst(L - 0.5)
            } else if (caseKind === "met-aa-bias-warning-only") {
              aaNewR0 = makeConst(6.0)
              abR0 = makeConst(2)
              abR1 = makeConst(2)
              abR2 = makeConst(2)
            } else if (caseKind === "met-one-runner-over-limit-warning") {
              abR0 = [1.0, 1.0, 1 + (L + 5) / 100, 1 + (L + 5) / 100, 1 + (L + 5) / 100]
              abR1 = makeConst(0)
              abR2 = makeConst(0)
            } else if (caseKind === "missed-above-limit-and-noise") {
              aaNewR0 = makeConst((L - 0.3) / 1.5)
              abR0 = makeConst(L + 0.5)
              abR1 = makeConst(L + 0.5)
              abR2 = makeConst(L + 0.5)
            } else if (caseKind === "not-decided-noise-just-above-limit") {
              aaNewR0 = makeConst((L + 0.3) / 1.5)
              abR0 = makeConst(1)
              abR1 = makeConst(1)
              abR2 = makeConst(1)
            } else if (caseKind === "not-decided-ab-over-limit-within-noise") {
              aaNewR0 = makeConst((L + 6) / 1.5)
              abR0 = makeConst(L + 2)
              abR1 = makeConst(L + 2)
              abR2 = makeConst(L + 2)
            } else if (caseKind === "not-decided-pooled-upper95-over-limit") {
              abR0 = [1.0, 1.0, 1.0, 1 + (L + 4) / 100, 1 + (L + 4) / 100]
              abR1 = [1.0, 1.0, 1.0, 1 + (L + 4) / 100, 1 + (L + 4) / 100]
              abR2 = [1.0, 1.0, 1.0, 1 + (L + 4) / 100, 1 + (L + 4) / 100]
            }

            const r0 = makeRunnerReport({
              runnerId: "runner-0",
              hostScale: scale,
              metrics: [metric],
              aaOldRatios: { [metric]: aaOldR0 },
              aaNewRatios: { [metric]: aaNewR0 },
              abRatios: { [metric]: abR0 },
            })
            const r1 = makeRunnerReport({
              runnerId: "runner-1",
              hostScale: scale * 1.4,
              metrics: [metric],
              aaOldRatios: { [metric]: quiet },
              aaNewRatios: { [metric]: quiet },
              abRatios: { [metric]: abR1 },
            })
            const r2 = makeRunnerReport({
              runnerId: "runner-2",
              hostScale: scale * 0.85,
              metrics: [metric],
              aaOldRatios: { [metric]: quiet },
              aaNewRatios: { [metric]: quiet },
              abRatios: { [metric]: abR2 },
            })

            const agg = aggregateRunnerReports([r0, r1, r2], {
              expectedRunners: 3,
              expectedOldEngineVersion: "3.1.1",
              expectedNewEngineVersion: "3.1.6",
            })
            const m = agg.metrics[0]!
            if (caseKind.startsWith("met-")) {
              assert.equal(m.verdict, "met")
              assert.equal(agg.status, "PASS")
              assert.equal(agg.ok, true)
              if (caseKind === "met-aa-bias-warning-only") {
                assert(agg.warnings.some(w => w.includes("A/A calibration exceeded")))
              }
              if (caseKind === "met-one-runner-over-limit-warning") {
                assert(agg.warnings.some(w => w.includes("at least one runner median exceeded")))
              }
            } else if (caseKind.startsWith("missed-")) {
              assert.equal(m.verdict, "missed")
              assert.equal(agg.status, "FAIL")
              assert.equal(agg.ok, false)
            } else {
              assert.equal(m.verdict, "not decided")
              assert.equal(agg.status, "FAIL")
              assert.equal(agg.ok, false)
            }
          }),
        { seed: 0x51400201, runs: 140 },
      ),
    ))

  test("TALK FIRST status on markers, reported-only metrics, retries isolation, expected runner count, and engine gate fail closed", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        yield* checkProperty(
          "report-only metrics stay reported with noisy A/A, and >1s upgrade_extra_ms or >5s wait yields TALK FIRST (ok=false)",
          Arbitrary.all({
            upgradeExtraNewMs: literals([-25, 0, 450, 1250] as const),
            hasOver5s: literals([false, true]),
          }),
          ({ upgradeExtraNewMs, hasOver5s }) =>
            Effect.sync(() => {
              const quiet = [1.0, 1.0, 1.0, 1.0, 1.0]
              const wildAa = [0.5, 1.9, 1.0, 1.4, 0.7]
              const r0 = makeRunnerReport({
                runnerId: "runner-0",
                hostScale: 1,
                metrics: [
                  "cold_open_ms",
                  "upgrade_first_start_ms",
                  "upgrade_extra_ms",
                  "concurrent_read_max_ms",
                  "concurrent_write_max_ms",
                  "scheduled_action_start_median_ms",
                ],
                baseValues: {
                  cold_open_ms: 80,
                  upgrade_first_start_ms: 400,
                  upgrade_extra_ms: -10,
                  concurrent_read_max_ms: 40,
                  concurrent_write_max_ms: 60,
                  scheduled_action_start_median_ms: 0,
                },
                candValues: {
                  upgrade_extra_ms: upgradeExtraNewMs,
                  scheduled_action_start_median_ms: 12,
                },
                aaOldRatios: {
                  cold_open_ms: quiet,
                  upgrade_first_start_ms: wildAa,
                  concurrent_read_max_ms: wildAa,
                  concurrent_write_max_ms: wildAa,
                },
                aaNewRatios: {
                  cold_open_ms: quiet,
                  upgrade_first_start_ms: wildAa,
                  concurrent_read_max_ms: wildAa,
                  concurrent_write_max_ms: wildAa,
                },
                abRatios: {
                  cold_open_ms: quiet,
                  upgrade_first_start_ms: [3.2, 3.2, 3.2, 3.2, 3.2],
                  concurrent_read_max_ms: [2.5, 2.5, 2.5, 2.5, 2.5],
                  concurrent_write_max_ms: [2.5, 2.5, 2.5, 2.5, 2.5],
                },
                over5sAbRound0: hasOver5s,
              })
              const agg = aggregateRunnerReports([r0], {
                expectedRunners: 1,
                expectedOldEngineVersion: "3.1.1",
                expectedNewEngineVersion: "3.1.6",
              })
              assert.equal(agg.metrics.find(m => m.metric === "upgrade_first_start_ms")!.verdict, "reported")
              assert.equal(agg.metrics.find(m => m.metric === "upgrade_extra_ms")!.verdict, "reported")
              assert.equal(agg.metrics.find(m => m.metric === "concurrent_read_max_ms")!.verdict, "reported")
              assert.equal(agg.metrics.find(m => m.metric === "concurrent_write_max_ms")!.verdict, "reported")
              assert.equal(agg.metrics.find(m => m.metric === "scheduled_action_start_median_ms")!.verdict, "reported")
              const expectTalkFirst = upgradeExtraNewMs > 1000 || hasOver5s
              assert.equal(agg.status, expectTalkFirst ? "TALK FIRST" : "PASS")
              assert.equal(agg.ok, !expectTalkFirst)
              const md = renderAggregatedMarkdown(agg)
              assert.equal(md.includes("TALK FIRST (limits met, needs a decision)"), expectTalkFirst)
              assert.equal(md.includes("[>1s]"), upgradeExtraNewMs > 1000)
              assert.equal(md.includes("OVER_5S_WAIT"), hasOver5s)
            }),
          { seed: 0x51400202, runs: 16 },
        )

        yield* checkProperty(
          "start retries keep rounds and report per-build counts; non-start retries invalidate only their own metric",
          between(1, 3),
          retryCount =>
            Effect.sync(() => {
              const quiet7 = [1, 1, 1, 1, 1, 1, 1]
              const r0 = makeRunnerReport({
                runnerId: "runner-0",
                hostScale: 1,
                rounds: 7,
                metrics: ["cold_open_ms", "record_write_median_ms", "record_read_median_ms"],
                aaOldRatios: { cold_open_ms: quiet7, record_write_median_ms: quiet7, record_read_median_ms: quiet7 },
                abRatios: { cold_open_ms: quiet7, record_write_median_ms: quiet7, record_read_median_ms: quiet7 },
                abCandidateRetries: {
                  cold_open_ms: [retryCount, 0, 0, 0, 0, 0, 0],
                  record_write_median_ms: [retryCount, retryCount, 0, 0, 0, 0, 0],
                  record_read_median_ms: [0, 0, 0, 0, 0, 0, 0],
                },
              })
              const agg = aggregateRunnerReports([r0], {
                expectedRunners: 1,
                expectedOldEngineVersion: "3.1.1",
                expectedNewEngineVersion: "3.1.6",
              })
              assert.equal(agg.status, "PASS")
              assert.equal(agg.ok, true)
              assert.equal(agg.metrics.find(m => m.metric === "cold_open_ms")!.totalAbRounds, 7)
              assert.equal(agg.metrics.find(m => m.metric === "record_write_median_ms")!.totalAbRounds, 5)
              assert.equal(agg.metrics.find(m => m.metric === "record_read_median_ms")!.totalAbRounds, 7)
              assert.equal(agg.retriesByBuild.oldTotal, 0)
              assert.equal(agg.retriesByBuild.newTotal, retryCount * 3)
            }),
          { seed: 0x51400203, runs: 10 },
        )

        yield* checkProperty(
          "missing runner or engine version/sha mismatch fails closed",
          Arbitrary.all({
            defect: literals([
              "none",
              "missing-runner",
              "old-wrong-observed",
              "new-wrong-observed",
              "old-missing-observed",
              "new-missing-observed",
              "old-sha-mismatch",
              "new-sha-mismatch",
            ] as const),
          }),
          ({ defect }) =>
            Effect.sync(() => {
              const quiet = [1, 1, 1, 1, 1]
              const r0 = makeRunnerReport({
                runnerId: "runner-0",
                hostScale: 1,
                metrics: ["cold_open_ms"],
                aaOldRatios: { cold_open_ms: quiet },
                abRatios: { cold_open_ms: quiet },
              })
              const extraMeta: Record<string, unknown> = {}
              if (defect === "old-wrong-observed") extraMeta.observedOldEngineVersion = "3.1.6"
              if (defect === "new-wrong-observed") extraMeta.observedNewEngineVersion = "3.1.1"
              if (defect === "old-missing-observed") extraMeta.observedOldEngineVersion = ""
              if (defect === "new-missing-observed") extraMeta.observedNewEngineVersion = ""
              if (defect === "old-sha-mismatch") extraMeta.oldEngineSha256 = "9".repeat(64)
              if (defect === "new-sha-mismatch") extraMeta.newEngineSha256 = "8".repeat(64)
              const r1 = makeRunnerReport({
                runnerId: "runner-1",
                hostScale: 1.5,
                metrics: ["cold_open_ms"],
                aaOldRatios: { cold_open_ms: quiet },
                abRatios: { cold_open_ms: quiet },
                workloadMeta: extraMeta,
              })
              const runners = defect === "missing-runner" ? [r0] : [r0, r1]
              const agg = aggregateRunnerReports(runners, {
                expectedRunners: 2,
                expectedOldEngineVersion: "3.1.1",
                expectedNewEngineVersion: "3.1.6",
              })
              assert.equal(agg.ok, defect === "none")
              assert.equal(agg.status, defect === "none" ? "PASS" : "FAIL")
            }),
          { seed: 0x51400204, runs: 32 },
        )

        yield* checkProperty(
          "computeScheduledLagMs measures start and save lags and fails closed on early fire (never clamps negative)",
          Arbitrary.all({
            startLag: between(-50, 200),
            extraSaveLag: between(0, 150),
          }),
          ({ startLag, extraSaveLag }) =>
            Effect.sync(() => {
              const baseMs = 1_767_000_000_000
              const dueMs = baseMs + 1000
              const scheduledIso = new Date(baseMs).toISOString()
              const firedIso = new Date(dueMs + startLag).toISOString()
              const observedAtMs = dueMs + startLag + extraSaveLag
              if (startLag < 0 || startLag + extraSaveLag < 0) {
                assert.throws(
                  () => computeScheduledLagMs(scheduledIso, firedIso, observedAtMs, 1000),
                  /scheduled-early-fire/,
                )
              } else {
                const got = computeScheduledLagMs(scheduledIso, firedIso, observedAtMs, 1000)
                assert.equal(got.startLagMs, startLag)
                assert.equal(got.saveLagMs, startLag + extraSaveLag === 0 ? 0.5 : startLag + extraSaveLag)
              }
            }),
          { seed: 0x51400205, runs: 50 },
        )
      }),
    ))

  test("end-to-end CLI runs dual A/A + A/B, returns non-zero on TALK FIRST, and never leaks stderr/response text", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "norn-paired-bench-e2e-"))
    try {
      const oldBin = join(tmp, "old-bin")
      const newBin = join(tmp, "new-bin")
      writeFileSync(oldBin, "#!/bin/sh\necho old\n", "utf8")
      writeFileSync(newBin, "#!/bin/sh\necho new\n", "utf8")
      chmodSync(oldBin, 0o755)
      chmodSync(newBin, 0o755)

      const workload = join(tmp, "mock-workload.ts")
      writeFileSync(
        workload,
        [
          "const argv = process.argv.slice(2)",
          "const cmd = argv[0]",
          "const flag = (name: string) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined }",
          "if (cmd === 'prepare') {",
          "  process.stdout.write(JSON.stringify({ metrics: ['record_write_median_ms', 'record_write_p95_ms', 'cold_open_ms', 'upgrade_first_start_ms', 'upgrade_second_start_ms', 'upgrade_extra_ms'], meta: { requestedOldEngineVersion: '3.1.1', observedOldEngineVersion: '3.1.1', requestedNewEngineVersion: '3.1.6', observedNewEngineVersion: '3.1.6', oldEngineSha256: '1'.repeat(64), newEngineSha256: '2'.repeat(64), opsPerSample: 40, rawStoreMiB: 10.0, warmOldStoreMiB: 10.1, warmNewStoreMiB: 10.4 } }) + '\\n')",
          "} else if (cmd === 'sample') {",
          "  const arm = flag('--arm')",
          "  const scale = Number(flag('--scale') ?? '1')",
          "  const isNew = arm === 'new' || arm === 'new_a' || arm === 'new_b'",
          "  const first = isNew ? 1650.0 : 410.0",
          "  const second = isNew ? 420.0 : 400.0",
          "  const metrics = {",
          "    record_write_median_ms: (isNew ? 10.3 : 10.0) * scale,",
          "    record_write_p95_ms: (isNew ? 18.0 : 16.0) * scale,",
          "    cold_open_ms: (isNew ? 105.0 : 100.0) * scale,",
          "    upgrade_first_start_ms: first,",
          "    upgrade_second_start_ms: second,",
          "    upgrade_extra_ms: first - second,",
          "  }",
          "  process.stdout.write(JSON.stringify({ metrics }) + '\\n')",
          "}",
        ].join("\n"),
        "utf8",
      )

      const resultsDir = join(tmp, "results")
      mkdirSync(resultsDir, { recursive: true })
      for (const [idx, scale] of [
        [0, "1.0"],
        [1, "2.2"],
      ] as const) {
        const outJson = join(resultsDir, `runner-${idx}.json`)
        const code = await Effect.runPromise(
          runPairedBenchCli([
            "run",
            "--workload",
            workload,
            "--old-bin",
            oldBin,
            "--new-bin",
            newBin,
            "--rounds",
            "5",
            "--order",
            "alternating",
            "--runner-id",
            `runner-${idx}`,
            "--workload-arg",
            "--scale",
            "--workload-arg",
            scale,
            "--out",
            outJson,
          ]),
        )
        assert.equal(code, 0)
        const runnerObj = JSON.parse(readFileSync(outJson, "utf8")) as RunnerBenchReport
        assert.deepEqual(runnerObj.aaOld.rounds[0]!.order, ["old_a", "old_b"])
        assert.deepEqual(runnerObj.aaOld.rounds[1]!.order, ["old_b", "old_a"])
        assert.deepEqual(runnerObj.aaNew.rounds[0]!.order, ["new_a", "new_b"])
        assert.deepEqual(runnerObj.aaNew.rounds[1]!.order, ["new_b", "new_a"])
        assert.deepEqual(runnerObj.ab.rounds[0]!.order, ["old", "new"])
        assert.deepEqual(runnerObj.ab.rounds[1]!.order, ["new", "old"])
      }

      const reportOut = join(tmp, "report.json")
      const summaryOut = join(tmp, "summary.md")
      const aggCode = await Effect.runPromise(
        runPairedBenchCli([
          "aggregate",
          "--in-dir",
          resultsDir,
          "--expected-runners",
          "2",
          "--expected-old-engine-version",
          "3.1.1",
          "--expected-new-engine-version",
          "3.1.6",
          "--out",
          reportOut,
          "--summary",
          summaryOut,
        ]),
      )
      assert.equal(aggCode, 1)
      const parsed = JSON.parse(readFileSync(reportOut, "utf8")) as AggregatedBenchReport
      assert.equal(parsed.status, "TALK FIRST")
      assert.equal(parsed.ok, false)
      assert.equal(parsed.metrics.find(m => m.metric === "upgrade_first_start_ms")!.verdict, "reported")
      assert.equal(parsed.metrics.find(m => m.metric === "upgrade_extra_ms")!.verdict, "reported")
      assert(parsed.markers.some(mk => mk.includes("OVER_1S_UPGRADE_EXTRA")))

      const missingRunnerCode = await Effect.runPromise(
        runPairedBenchCli([
          "aggregate",
          "--in-dir",
          resultsDir,
          "--expected-runners",
          "3",
          "--expected-old-engine-version",
          "3.1.1",
          "--expected-new-engine-version",
          "3.1.6",
          "--out",
          join(tmp, "report-missing.json"),
          "--summary",
          join(tmp, "summary-missing.md"),
        ]),
      )
      assert.equal(missingRunnerCode, 1)

      const canary = "CANARY_PRIVATE_SERVER_BODY_991188"
      const failingWorkload = join(tmp, "failing-workload.ts")
      writeFileSync(
        failingWorkload,
        `console.error(${JSON.stringify(canary)}); process.stdout.write(${JSON.stringify(canary)}); process.exit(1)\n`,
        "utf8",
      )
      const failRes = await Effect.runPromise(
        Effect.result(
          runPairedBenchCli([
            "run",
            "--workload",
            failingWorkload,
            "--old-bin",
            oldBin,
            "--new-bin",
            newBin,
            "--rounds",
            "5",
            "--out",
            join(tmp, "never.json"),
          ]),
        ),
      )
      assert.equal(failRes._tag, "Failure")
      const errText = String(failRes.failure)
      assert(errText.includes("step workload-prepare failed"))
      assert(!errText.includes(canary))
      assert.equal(extractSafeStepNote(`${canary}\nstep scheduled-fire timed out\n`), "step scheduled-fire timed out")
      assert.equal(extractSafeStepNote(`step cell-write failed (http 500): ${canary}\n`), null)
      assert.equal(bootstrapMedianUpper95DeltaPct([-2, 0, 1, 2, 4, 8, 15]), bootstrapMedianUpper95DeltaPct([-2, 0, 1, 2, 4, 8, 15]))
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  test("dual-engine arm routing, parsers, one-way full-copy isolation, and branch-run.yml parity hold", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        const wf = readFileSync(join(REPO, ".github/workflows/branch-run.yml"), "utf8")
        const parsed = Bun.YAML.parse(wf) as {
          readonly on?: {
            readonly workflow_dispatch?: {
              readonly inputs?: Record<string, { readonly default?: string; readonly required?: boolean }>
            }
          }
          readonly permissions?: Record<string, unknown>
        }
        assert.deepEqual(Object.keys(parsed.on ?? {}), ["workflow_dispatch"])
        assert.deepEqual(parsed.permissions, {})
        const inputs = parsed.on?.workflow_dispatch?.inputs ?? {}
        assert.equal(inputs.old_ref?.required, true)
        assert.equal(inputs.old_ref?.default, undefined)
        assert.equal(inputs.new_ref?.required, true)
        assert.equal(inputs.new_ref?.default, undefined)
        assert.equal(inputs.rivet_engine_version?.default, "3.1.1")
        assert.equal(inputs.old_rivet_engine_version?.default, "")
        assert.equal(inputs.new_rivet_engine_version?.default, "")
        assert.equal(inputs.measurements?.default, "all")
        assert(wf.includes("scripts/ci/paired-bench-timers.norn.ts"))
        assert(wf.includes("--expected-runners 3"))
        assert(wf.includes("--expected-old-engine-version"))
        assert(wf.includes("--expected-new-engine-version"))
        assert(wf.includes("--old-engine-bin"))
        assert(wf.includes("--new-engine-bin"))
        assert(
          wf.includes(
            'expected_sha512="sha512-/It+SssM2e8D7t6Qqqt2uID96cEUY2gIAvbTGVFg3vNMLeQ7Bm2TSObcBm1HBQ74Ux18uJQfVfZ7JZFJvOsvbQ=="',
          ),
        )
        assert(
          wf.includes(
            'expected_sha512="sha512-o1ygVtBmo9umNgrtfwyh9rI/3TVe+6V4FAtcP8z6bvZdtD5kCrJXcznYoRnWiA3ZED0ixkkhaqOmgAZOl+BMdA=="',
          ),
        )
        assert(
          wf.includes(
            'expected_bin_sha256="9bf4bbf2103451abc21985bc897e47c9145901b469034ecdd1332dd7ba7ab9cf"',
          ),
        )
        assert(!wf.includes("mold"))
        assert(!wf.includes("engine.log"))
        assert(!wf.includes("runner.log"))

        const allMetrics = metricsForGroups(ALL_MEASUREMENT_GROUPS)
        for (const m of allMetrics) {
          assert(m in METRIC_RULES, `metric ${m} must have an explicit limit rule`)
        }

        yield* checkProperty(
          "resolveArmEngineBins and selectArmContext isolate old/old_a/old_b from new/new_a/new_b strictly",
          Arbitrary.all({
            mode: literals(["both-explicit", "old-only", "legacy-engine-bin", "env-fallback"] as const),
            arm: literals(["old_a", "old_b", "old", "new_a", "new_b", "new", "invalid"] as const),
            id: between(1, 999),
          }),
          ({ mode, arm, id }) =>
            Effect.sync(() => {
              const oldPath = `/tmp/rivet-old-${id}/rivet-engine`
              const newPath = `/tmp/rivet-new-${id}/rivet-engine`
              const cfg =
                mode === "both-explicit"
                  ? resolveArmEngineBins({ oldEngineBin: oldPath, newEngineBin: newPath })
                  : mode === "old-only"
                    ? resolveArmEngineBins({ oldEngineBin: oldPath })
                    : mode === "legacy-engine-bin"
                      ? resolveArmEngineBins({ engineBin: oldPath })
                      : resolveArmEngineBins({ envEngineBin: oldPath })
              assert.equal(cfg.oldEngineBin, oldPath)
              assert.equal(cfg.newEngineBin, mode === "both-explicit" ? newPath : oldPath)
              const state = {
                oldEngineBin: cfg.oldEngineBin,
                newEngineBin: cfg.newEngineBin,
                rawDir: `/tmp/raw-${id}`,
                rawLakeDir: `/tmp/raw-lake-${id}`,
                warmOldDir: `/tmp/warm-old-${id}`,
                warmNewDir: `/tmp/warm-new-${id}`,
                warmOldLakeDir: `/tmp/lake-old-${id}`,
                warmNewLakeDir: `/tmp/lake-new-${id}`,
              }
              if (arm === "invalid") {
                assert.throws(() => selectArmContext(arm, state), /unknown arm/)
              } else if (arm === "new" || arm === "new_a" || arm === "new_b") {
                const got = selectArmContext(arm, state)
                assert.equal(got.engineBin, cfg.newEngineBin)
                assert.equal(got.snapshotDir, state.warmNewDir)
                assert.equal(got.lakeSnapshotDir, state.warmNewLakeDir)
                assert.equal(got.isNew, true)
              } else {
                const got = selectArmContext(arm, state)
                assert.equal(got.engineBin, cfg.oldEngineBin)
                assert.equal(got.snapshotDir, state.warmOldDir)
                assert.equal(got.lakeSnapshotDir, state.warmOldLakeDir)
                assert.equal(got.isNew, false)
              }
            }),
          { seed: 0x51400001, runs: 80 },
        )

        yield* checkProperty(
          "parseMeasurementGroups, parseEngineVersionOutput, and parseProcStatusVmRssMiB parse valid inputs and fail closed on invalid ones",
          Arbitrary.all({
            rssKb: between(1024, 524288),
            minor: between(0, 9),
            patch: between(0, 20),
          }),
          ({ rssKb, minor, patch }) =>
            Effect.sync(() => {
              assert.deepEqual(parseMeasurementGroups("all"), [...ALL_MEASUREMENT_GROUPS])
              assert.deepEqual(parseMeasurementGroups("cold_open,upgrade,disk"), ["cold_open", "upgrade", "disk"])
              assert.throws(() => parseMeasurementGroups("nonexistent_group"), /unknown group/)
              const ver = `3.${minor}.${patch}`
              assert.equal(parseEngineVersionOutput(`rivet-engine ${ver} (abc123)`), ver)
              assert.throws(() => parseEngineVersionOutput("no-version-here"), /unparseable version/)
              const status = `Name:\trivet-engine\nVmRSS:\t   ${rssKb} kB\nThreads:\t8\n`
              assert.equal(parseProcStatusVmRssMiB(status), rssKb / 1024)
              assert.throws(() => parseProcStatusVmRssMiB("Name:\trivet-engine\n"), /missing VmRSS/)
            }),
          { seed: 0x51400004, runs: 30 },
        )

        yield* checkProperty(
          "copySnapshotFull shares zero inodes with raw while cloneSnapshot hardlinks immutable tablet files and copies locks",
          Arbitrary.all({
            tabletCount: between(1, 4),
            seedVal: between(1, 9999),
          }),
          ({ tabletCount, seedVal }) =>
            Effect.sync(() => {
              const root = mkdtempSync(join(tmpdir(), "norn-paired-iso-"))
              try {
                const rawDir = join(root, "raw")
                const warmOldDir = join(root, "warm-old")
                const warmNewDir = join(root, "warm-new")
                const sampleNewDir = join(root, "sample-new")
                const tabletsDir = join(rawDir, "objects/rivet/depot/tablets/t0")
                mkdirSync(tabletsDir, { recursive: true })
                mkdirSync(join(rawDir, "log"), { recursive: true })
                writeFileSync(join(rawDir, "engine.json"), `{"v":${seedVal}}`)
                writeFileSync(join(rawDir, "log/wal.log"), `wal-${seedVal}`)
                writeFileSync(join(tabletsDir, "CURRENT.lock"), "lock")
                for (let i = 0; i < tabletCount; i += 1) {
                  writeFileSync(join(tabletsDir, `000${i}.sst`), `sst-${seedVal}-${i}`)
                }

                cloneSnapshot(rawDir, warmOldDir)
                copySnapshotFull(rawDir, warmNewDir)

                for (let i = 0; i < tabletCount; i += 1) {
                  const rel = `objects/rivet/depot/tablets/t0/000${i}.sst`
                  const rawIno = statSync(join(rawDir, rel)).ino
                  const oldIno = statSync(join(warmOldDir, rel)).ino
                  const newIno = statSync(join(warmNewDir, rel)).ino
                  assert.equal(oldIno, rawIno)
                  assert.notEqual(newIno, rawIno)
                  writeFileSync(join(warmNewDir, rel), `upgraded-v10-${seedVal}-${i}`)
                  assert.equal(readFileSync(join(rawDir, rel), "utf8"), `sst-${seedVal}-${i}`)
                  assert.equal(readFileSync(join(warmOldDir, rel), "utf8"), `sst-${seedVal}-${i}`)
                }

                cloneSnapshot(warmNewDir, sampleNewDir)
                for (let i = 0; i < tabletCount; i += 1) {
                  const rel = `objects/rivet/depot/tablets/t0/000${i}.sst`
                  assert.equal(statSync(join(sampleNewDir, rel)).ino, statSync(join(warmNewDir, rel)).ino)
                  assert.equal(statSync(join(sampleNewDir, rel)).mode & 0o777, 0o444)
                }
                const lockRel = "objects/rivet/depot/tablets/t0/CURRENT.lock"
                assert.notEqual(statSync(join(sampleNewDir, lockRel)).ino, statSync(join(warmNewDir, lockRel)).ino)
              } finally {
                rmSync(root, { recursive: true, force: true })
              }
            }),
          { seed: 0x51400002, runs: 12 },
        )
      }),
    ))
})
