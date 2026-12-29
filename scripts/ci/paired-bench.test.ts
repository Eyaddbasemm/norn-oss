import { describe, test } from "bun:test"
import assert from "node:assert/strict"
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Arbitrary, Effect, between, checkProperty, literals } from "../../tools/norn-ts/test/property.ts"
import {
  type AggregatedBenchReport,
  type RunnerBenchReport,
  aggregateRunnerReports,
  bootstrapMedianUpper95DeltaPct,
  buildPairedRoundSample,
  pairOrderForRound,
  renderAggregatedMarkdown,
  runPairedBenchCli,
  summarizeBlockRounds,
} from "./paired-bench.ts"
import {
  cloneSnapshot,
  copySnapshotFull,
  resolveArmEngineBins,
  selectArmContext,
} from "./paired-bench-rivet-agent.ts"
import { REPO } from "./test-tiers.ts"

function makeRunnerReport(opts: {
  readonly runnerId: string
  readonly hostScale: number
  readonly aaRatios: Readonly<Record<string, readonly number[]>>
  readonly abRatios: Readonly<Record<string, readonly number[]>>
  readonly rounds?: number
  readonly oldSha256?: string
  readonly newSha256?: string
}): RunnerBenchReport {
  const metrics = ["wake_ms", "claim_ms", "status_ms"]
  const rounds = opts.rounds ?? 5
  const baseMs: Record<string, number> = {
    wake_ms: 200 * opts.hostScale,
    claim_ms: 100 * opts.hostScale,
    status_ms: 25 * opts.hostScale,
  }
  const aaRounds = Array.from({ length: rounds }, (_, r) => {
    const first: Record<string, number> = {}
    const second: Record<string, number> = {}
    for (const m of metrics) {
      first[m] = baseMs[m]!
      second[m] = baseMs[m]! * (opts.aaRatios[m]?.[r] ?? 1.0)
    }
    return buildPairedRoundSample(r, pairOrderForRound("aa", "interleaved", r), first, second, "old_a", metrics)
  })
  const abRounds = Array.from({ length: rounds }, (_, r) => {
    const first: Record<string, number> = {}
    const second: Record<string, number> = {}
    for (const m of metrics) {
      first[m] = baseMs[m]!
      second[m] = baseMs[m]! * (opts.abRatios[m]?.[r] ?? 1.0)
    }
    return buildPairedRoundSample(r, pairOrderForRound("ab", "interleaved", r), first, second, "old", metrics)
  })
  return {
    schemaVersion: 1,
    runnerId: opts.runnerId,
    hostLabel: `host-${opts.runnerId}`,
    workload: "scripts/ci/paired-bench-rivet-agent.ts",
    order: "interleaved",
    rounds,
    oldSha256: opts.oldSha256 ?? "a".repeat(64),
    newSha256: opts.newSha256 ?? "b".repeat(64),
    metrics,
    workloadMeta: {},
    aa: { rounds: aaRounds, summary: summarizeBlockRounds(metrics, aaRounds) },
    ab: { rounds: abRounds, summary: summarizeBlockRounds(metrics, abRounds) },
  }
}

describe("paired-bench", () => {
  test("within-runner ratio aggregation is invariant to runner speed differences and classifies SLOWER, FASTER, and NOISE against A/A noise", () => {
    const aaLowNoise = {
      wake_ms: [0.99, 1.01, 1.0, 0.98, 1.02],
      claim_ms: [1.01, 0.99, 1.0, 1.02, 0.98],
      status_ms: [1.0, 1.01, 0.99, 1.01, 0.99],
    }
    const abSignal = {
      wake_ms: [0.37, 0.36, 0.38, 0.37, 0.36],
      claim_ms: [0.54, 0.53, 0.55, 0.54, 0.54],
      status_ms: [2.25, 2.27, 2.26, 2.24, 2.28],
    }
    const r0 = makeRunnerReport({ runnerId: "runner-0", hostScale: 1.0, aaRatios: aaLowNoise, abRatios: abSignal })
    const r1 = makeRunnerReport({ runnerId: "runner-1", hostScale: 3.5, aaRatios: aaLowNoise, abRatios: abSignal })
    const r2 = makeRunnerReport({ runnerId: "runner-2", hostScale: 0.6, aaRatios: aaLowNoise, abRatios: abSignal })

    const agg = aggregateRunnerReports([r2, r0, r1])
    assert.equal(agg.ok, false)
    assert.equal(agg.runnerCount, 3)
    assert.equal(agg.errors.length, 1)
    assert(agg.errors[0]!.includes("status_ms") && agg.errors[0]!.includes("clearly slower"))
    assert.deepEqual(agg.warnings, [])

    const byName = new Map(agg.metrics.map(m => [m.metric, m]))
    const wake = byName.get("wake_ms")!
    const claim = byName.get("claim_ms")!
    const status = byName.get("status_ms")!

    assert.equal(wake.verdict, "FASTER")
    assert.equal(wake.noSlower, true)
    assert.equal(claim.verdict, "FASTER")
    assert.equal(claim.noSlower, true)
    assert.equal(status.verdict, "SLOWER")
    assert.equal(status.noSlower, false)
    assert(Math.abs(status.abMedianDeltaPct - 126) < 1.5)
    assert(Math.abs(claim.abMedianDeltaPct - -46) < 1.5)
    assert(Math.abs(wake.aaMedianDeltaPct) < 0.5)
    assert.equal(status.abDirectionConsistent, true)

    const noisyAa = {
      wake_ms: [0.95, 1.05, 0.96, 1.04, 1.0],
      claim_ms: [0.95, 1.05, 0.98, 1.02, 1.0],
      status_ms: [0.96, 1.04, 0.97, 1.03, 1.0],
    }
    const tinyAb = {
      wake_ms: [1.03, 1.02, 1.04, 1.01, 1.03],
      claim_ms: [0.99, 1.01, 0.98, 1.0, 0.99],
      status_ms: [1.01, 1.02, 1.0, 1.01, 1.01],
    }
    const n0 = makeRunnerReport({ runnerId: "runner-0", hostScale: 1.0, aaRatios: noisyAa, abRatios: tinyAb })
    const n1 = makeRunnerReport({ runnerId: "runner-1", hostScale: 2.0, aaRatios: noisyAa, abRatios: tinyAb })
    const noisyAgg = aggregateRunnerReports([n0, n1])
    assert.equal(noisyAgg.ok, true)
    for (const m of noisyAgg.metrics) {
      assert.equal(m.verdict, "NOISE")
      assert.equal(m.noSlower, true)
    }

    const wideNoiseAa = {
      wake_ms: [0.73, 1.27, 0.99, 1.01, 1.0],
      claim_ms: [0.85, 1.15, 0.99, 1.01, 1.0],
      status_ms: [0.87, 1.13, 0.99, 1.01, 1.0],
    }
    const wideAb = {
      wake_ms: [0.15, 0.16, 0.15, 0.14, 0.15],
      claim_ms: [0.95, 1.15, 1.12, 0.98, 1.01],
      status_ms: [2.27, 2.25, 2.28, 2.26, 2.27],
    }
    const w0 = makeRunnerReport({ runnerId: "runner-0", hostScale: 1.0, aaRatios: wideNoiseAa, abRatios: wideAb })
    const w1 = makeRunnerReport({ runnerId: "runner-1", hostScale: 1.5, aaRatios: wideNoiseAa, abRatios: wideAb })
    const wideAgg = aggregateRunnerReports([w0, w1])
    assert.equal(wideAgg.ok, false)
    const wideWake = wideAgg.metrics.find(m => m.metric === "wake_ms")!
    assert.equal(wideWake.verdict, "FASTER")
    assert.equal(wideWake.noSlower, true)
    const wideClaim = wideAgg.metrics.find(m => m.metric === "claim_ms")!
    assert.equal(wideClaim.verdict, "INCONCLUSIVE")
    assert.equal(wideClaim.noSlower, false)
    const wideStatus = wideAgg.metrics.find(m => m.metric === "status_ms")!
    assert.equal(wideStatus.verdict, "SLOWER")
    assert.equal(wideStatus.noSlower, false)

    const flatAbUnderSingleSpikeAa = {
      wake_ms: [0.99, 1.01, 1.0, 0.98, 1.02],
      claim_ms: [1.01, 0.99, 1.0, 1.02, 0.98],
      status_ms: [0.99, 1.01, 1.0, 0.99, 1.01],
    }
    const f0 = makeRunnerReport({
      runnerId: "runner-0",
      hostScale: 1.0,
      aaRatios: wideNoiseAa,
      abRatios: flatAbUnderSingleSpikeAa,
    })
    const f1 = makeRunnerReport({
      runnerId: "runner-1",
      hostScale: 2.0,
      aaRatios: wideNoiseAa,
      abRatios: flatAbUnderSingleSpikeAa,
    })
    const flatAgg = aggregateRunnerReports([f0, f1])
    assert.equal(flatAgg.ok, true)
    for (const m of flatAgg.metrics) {
      assert.equal(m.verdict, "NOISE")
      assert.equal(m.noSlower, true)
      assert(m.abPerRunnerUpper95DeltaPcts.every(u => u <= 10.0))
    }

    const aaDrifted = {
      wake_ms: [1.06, 1.06, 1.06, 1.06, 1.06],
      claim_ms: [1.0, 1.0, 1.0, 1.0, 1.0],
      status_ms: [1.0, 1.0, 1.0, 1.0, 1.0],
    }
    const d0 = makeRunnerReport({ runnerId: "runner-0", hostScale: 1.0, aaRatios: aaDrifted, abRatios: flatAbUnderSingleSpikeAa })
    const d1 = makeRunnerReport({ runnerId: "runner-1", hostScale: 1.0, aaRatios: noisyAa, abRatios: flatAbUnderSingleSpikeAa })
    const driftedAgg = aggregateRunnerReports([d0, d1])
    assert.equal(driftedAgg.ok, false)
    assert.equal(driftedAgg.metrics.find(m => m.metric === "wake_ms")!.verdict, "INCONCLUSIVE")

    const det1 = bootstrapMedianUpper95DeltaPct([-2, 0, 1, 2, 4, 8, 15])
    const det2 = bootstrapMedianUpper95DeltaPct([-2, 0, 1, 2, 4, 8, 15])
    assert.equal(det1, det2)

    const oneSlowMachineAb0 = {
      wake_ms: [1.0, 1.0, 1.0, 1.0, 1.0],
      claim_ms: [1.0, 1.0, 1.0, 1.0, 1.0],
      status_ms: [1.11, 1.11, 1.11, 1.11, 1.11],
    }
    const oneSlowMachineAb1 = {
      wake_ms: [1.0, 1.0, 1.0, 1.0, 1.0],
      claim_ms: [1.0, 1.0, 1.0, 1.0, 1.0],
      status_ms: [0.99, 0.99, 0.99, 0.99, 0.99],
    }
    const s0 = makeRunnerReport({ runnerId: "runner-0", hostScale: 1.0, aaRatios: noisyAa, abRatios: oneSlowMachineAb0 })
    const s1 = makeRunnerReport({ runnerId: "runner-1", hostScale: 1.0, aaRatios: noisyAa, abRatios: oneSlowMachineAb1 })
    const oneSlowAgg = aggregateRunnerReports([s0, s1])
    assert.equal(oneSlowAgg.ok, false)
    assert.equal(oneSlowAgg.metrics.find(m => m.metric === "status_ms")!.verdict, "INCONCLUSIVE")
    assert.equal(oneSlowAgg.metrics.find(m => m.metric === "status_ms")!.noSlower, false)

    const selfAaAgg = aggregateRunnerReports([
      { ...w0, ab: w0.aa },
      { ...w1, ab: w1.aa },
    ])
    for (const m of selfAaAgg.metrics) {
      assert.notEqual(m.verdict, "FASTER")
      assert.notEqual(m.verdict, "SLOWER")
    }
  })

  test("rounds with measured request retries are marked invalid and excluded from valid round counts", () => {
    const metrics = ["wake_ms", "claim_ms", "status_ms"]
    const sample = buildPairedRoundSample(
      0,
      ["old", "new"],
      { wake_ms: 100, claim_ms: 50, status_ms: 20 },
      { wake_ms: 80, claim_ms: 40, status_ms: 45 },
      "old",
      metrics,
      { wake_ms: 0, claim_ms: 1, status_ms: 0 },
    )
    assert(typeof sample.invalidReason === "string" && sample.invalidReason.includes("retries"))
    const clean = Array.from({ length: 4 }, (_, r) =>
      buildPairedRoundSample(
        r + 1,
        ["old", "new"],
        { wake_ms: 100, claim_ms: 50, status_ms: 20 },
        { wake_ms: 80, claim_ms: 40, status_ms: 45 },
        "old",
        metrics,
        { wake_ms: 0, claim_ms: 0, status_ms: 0 },
      ),
    )
    const validAa = Array.from({ length: 5 }, (_, r) =>
      buildPairedRoundSample(
        r,
        ["old_a", "old_b"],
        { wake_ms: 100, claim_ms: 50, status_ms: 20 },
        { wake_ms: 100, claim_ms: 50, status_ms: 20 },
        "old_a",
        metrics,
        { wake_ms: 0, claim_ms: 0, status_ms: 0 },
      ),
    )
    const report: RunnerBenchReport = {
      schemaVersion: 1,
      runnerId: "runner-0",
      hostLabel: "host-0",
      workload: "scripts/ci/paired-bench-rivet-agent.ts",
      order: "alternating",
      rounds: 5,
      oldSha256: "a".repeat(64),
      newSha256: "b".repeat(64),
      metrics,
      workloadMeta: {},
      aa: { rounds: validAa, summary: summarizeBlockRounds(metrics, validAa) },
      ab: { rounds: [sample, ...clean], summary: summarizeBlockRounds(metrics, [sample, ...clean]) },
    }
    const agg = aggregateRunnerReports([report])
    assert.equal(agg.ok, false)
    assert(agg.errors.some(e => e.includes("valid A/B rounds 4 < minimum 5")))
  })

  test("aggregate rejects missing A/A rounds, fewer than 5 rounds, and binary SHA mismatches, and flags biased A/A", () => {
    const validAa = { wake_ms: [1, 1, 1, 1, 1], claim_ms: [1, 1, 1, 1, 1], status_ms: [1, 1, 1, 1, 1] }
    const validAb = { wake_ms: [1, 1, 1, 1, 1], claim_ms: [1, 1, 1, 1, 1], status_ms: [1, 1, 1, 1, 1] }
    const tooFew = makeRunnerReport({ runnerId: "runner-0", hostScale: 1, aaRatios: validAa, abRatios: validAb, rounds: 4 })
    const resTooFew = aggregateRunnerReports([tooFew])
    assert.equal(resTooFew.ok, false)
    assert(resTooFew.errors.some(e => e.includes("minimum 5")))

    const r0 = makeRunnerReport({ runnerId: "runner-0", hostScale: 1, aaRatios: validAa, abRatios: validAb })
    const r1 = makeRunnerReport({
      runnerId: "runner-1",
      hostScale: 1,
      aaRatios: validAa,
      abRatios: validAb,
      newSha256: "c".repeat(64),
    })
    const resMismatch = aggregateRunnerReports([r0, r1])
    assert.equal(resMismatch.ok, false)
    assert(resMismatch.errors.some(e => e.includes("newSha256 mismatch")))

    const biasedAa = {
      wake_ms: [1.12, 1.11, 1.13, 1.12, 1.12],
      claim_ms: [1.0, 1.0, 1.0, 1.0, 1.0],
      status_ms: [1.0, 1.0, 1.0, 1.0, 1.0],
    }
    const biased = makeRunnerReport({ runnerId: "runner-0", hostScale: 1, aaRatios: biasedAa, abRatios: validAb })
    const resBiased = aggregateRunnerReports([biased])
    assert.equal(resBiased.ok, false)
    assert.equal(resBiased.metrics.find(m => m.metric === "wake_ms")!.verdict, "INCONCLUSIVE")
    assert(resBiased.warnings.some(w => w.includes("wake_ms") && w.includes("A/A calibration")))
  })

  test("end-to-end CLI run and aggregate reproduce ground-truth status regression, claim speedup, and ~0% A/A delta", async () => {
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
          "  process.stdout.write(JSON.stringify({ metrics: ['wake_ms', 'claim_ms', 'status_ms'], meta: { synthetic: true } }) + '\\n')",
          "} else if (cmd === 'sample') {",
          "  const arm = flag('--arm')",
          "  const scale = Number(flag('--scale') ?? '1')",
          "  const round = Number(flag('--round') ?? '0')",
          "  const jitter = 1 + ((round % 3) - 1) * 0.005",
          "  const isNew = arm === 'new'",
          "  const metrics = {",
          "    wake_ms: (isNew ? 73.15 : 199.97) * scale * jitter,",
          "    claim_ms: (isNew ? 58.0 : 107.77) * scale * jitter,",
          "    status_ms: (isNew ? 60.38 : 26.7) * scale * jitter,",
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
        [1, "2.4"],
        [2, "0.75"],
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
        assert.deepEqual(runnerObj.aa.rounds[0]!.order, ["old_a", "old_b"])
        assert.deepEqual(runnerObj.aa.rounds[1]!.order, ["old_b", "old_a"])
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
          "--out",
          reportOut,
          "--summary",
          summaryOut,
        ]),
      )
      assert.equal(aggCode, 1)
      const parsed = JSON.parse(readFileSync(reportOut, "utf8")) as AggregatedBenchReport
      assert.equal(parsed.ok, false)
      assert.equal(parsed.runnerCount, 3)
      const byMetric = new Map(parsed.metrics.map(m => [m.metric, m]))
      assert.equal(byMetric.get("status_ms")!.verdict, "SLOWER")
      assert.equal(byMetric.get("status_ms")!.noSlower, false)
      assert(Math.abs(byMetric.get("status_ms")!.abMedianDeltaPct - 126.1) < 1.0)
      assert.equal(byMetric.get("claim_ms")!.verdict, "FASTER")
      assert.equal(byMetric.get("claim_ms")!.noSlower, true)
      assert(Math.abs(byMetric.get("claim_ms")!.abMedianDeltaPct - -46.2) < 1.0)
      assert.equal(byMetric.get("wake_ms")!.verdict, "FASTER")
      assert.equal(byMetric.get("wake_ms")!.noSlower, true)
      assert(Math.abs(byMetric.get("wake_ms")!.aaMedianDeltaPct) < 0.1)

      const md = renderAggregatedMarkdown(parsed)
      assert(md.includes("**SLOWER**"))
      assert(md.includes("**FASTER**"))
      assert(md.includes("within-runner ratios only"))
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  test("branch-run.yml wires parallel paired A/B + A/A runners with pinned dual-engine support and synthetic parameters only", () => {
    const wf = readFileSync(join(REPO, ".github/workflows/branch-run.yml"), "utf8")
    const parsed = Bun.YAML.parse(wf) as {
      readonly on?: { readonly workflow_dispatch?: { readonly inputs?: Record<string, { readonly default?: string }> } }
      readonly permissions?: Record<string, unknown>
    }
    assert.deepEqual(Object.keys(parsed.on ?? {}), ["workflow_dispatch"])
    assert.deepEqual(parsed.permissions, {})
    const inputs = parsed.on?.workflow_dispatch?.inputs ?? {}
    assert.equal(inputs.rivet_engine_version?.default, "3.1.1")
    assert.equal(inputs.old_rivet_engine_version?.default, "")
    assert.equal(inputs.new_rivet_engine_version?.default, "")
    assert(wf.includes("scripts/ci/paired-bench.ts run"))
    assert(wf.includes("scripts/ci/paired-bench.ts aggregate"))
    assert(wf.includes("scripts/ci/paired-bench-rivet-agent.ts"))
    assert(wf.includes("--order alternating"))
    assert(wf.includes("--old-engine-bin"))
    assert(wf.includes("--new-engine-bin"))
    assert(wf.includes("max-parallel: 3"))
    assert(wf.includes("sha256sum"))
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
    assert(wf.includes("reuse_build_run_id"))
    assert(wf.includes("old_artifact_run_id"))
    assert(wf.includes("new_artifact_run_id"))
    assert(wf.includes("result.tar.gz"))
    assert(wf.includes("files/commit.txt"))
    assert(!wf.includes("mold"))
  })

  test("dual-engine arm routing, one-way full-copy isolation, and engine SHA-256 aggregation laws hold", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        yield* checkProperty(
          "resolveArmEngineBins defaults new to old and selectArmContext isolates old/aa from new strictly",
          Arbitrary.all({
            mode: literals(["both-explicit", "old-only", "legacy-engine-bin", "env-fallback"] as const),
            arm: literals(["old_a", "old_b", "old", "new", "invalid"] as const),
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
                warmOldDir: `/tmp/warm-old-${id}`,
                warmNewDir: `/tmp/warm-new-${id}`,
                warmOldLakeDir: `/tmp/lake-old-${id}`,
                warmNewLakeDir: `/tmp/lake-new-${id}`,
              }
              if (arm === "invalid") {
                assert.throws(() => selectArmContext(arm, state), /unknown benchmark arm/)
              } else if (arm === "new") {
                const got = selectArmContext(arm, state)
                assert.equal(got.engineBin, cfg.newEngineBin)
                assert.equal(got.snapshotDir, state.warmNewDir)
                assert.equal(got.lakeSnapshotDir, state.warmNewLakeDir)
              } else {
                const got = selectArmContext(arm, state)
                assert.equal(got.engineBin, cfg.oldEngineBin)
                assert.equal(got.snapshotDir, state.warmOldDir)
                assert.equal(got.lakeSnapshotDir, state.warmOldLakeDir)
              }
            }),
          { seed: 0x51400001, runs: 80 },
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

        yield* checkProperty(
          "aggregateRunnerReports rejects mismatched engine SHA-256 across runners and prints matching dual-engine metadata",
          Arbitrary.all({
            mismatchSide: literals(["none", "old", "new"] as const),
            sameBinary: literals([true, false]),
          }),
          ({ mismatchSide, sameBinary }) =>
            Effect.sync(() => {
              const aa = { wake_ms: [1, 1, 1, 1, 1], claim_ms: [1, 1, 1, 1, 1], status_ms: [1, 1, 1, 1, 1] }
              const ab = { wake_ms: [1, 1, 1, 1, 1], claim_ms: [1, 1, 1, 1, 1], status_ms: [1, 1, 1, 1, 1] }
              const oldEngA = "1".repeat(64)
              const newEngA = "2".repeat(64)
              const oldEngB = mismatchSide === "old" ? "3".repeat(64) : oldEngA
              const newEngB = mismatchSide === "new" ? "4".repeat(64) : newEngA
              const binOld = "a".repeat(64)
              const binNew = sameBinary ? binOld : "b".repeat(64)
              const r0: RunnerBenchReport = {
                ...makeRunnerReport({ runnerId: "runner-0", hostScale: 1, aaRatios: aa, abRatios: ab, oldSha256: binOld, newSha256: binNew }),
                workloadMeta: {
                  oldEngineVersion: "3.1.1",
                  newEngineVersion: "3.1.6",
                  oldEngineSha256: oldEngA,
                  newEngineSha256: newEngA,
                },
              }
              const r1: RunnerBenchReport = {
                ...makeRunnerReport({ runnerId: "runner-1", hostScale: 2, aaRatios: aa, abRatios: ab, oldSha256: binOld, newSha256: binNew }),
                workloadMeta: {
                  oldEngineVersion: "3.1.1",
                  newEngineVersion: "3.1.6",
                  oldEngineSha256: oldEngB,
                  newEngineSha256: newEngB,
                },
              }
              const agg = aggregateRunnerReports([r0, r1])
              if (mismatchSide === "none") {
                assert.equal(agg.ok, true)
                assert.equal(agg.oldEngineVersion, "3.1.1")
                assert.equal(agg.newEngineVersion, "3.1.6")
                assert.equal(agg.oldEngineSha256, oldEngA)
                assert.equal(agg.newEngineSha256, newEngA)
                const md = renderAggregatedMarkdown(agg)
                assert(md.includes("Old rivet-engine"))
                assert(md.includes("New rivet-engine"))
                assert(md.includes("3.1.1"))
                assert(md.includes("3.1.6"))
              } else {
                assert.equal(agg.ok, false)
                assert(agg.errors.some(e => e.includes(`${mismatchSide}EngineSha256 mismatch`)))
              }
            }),
          { seed: 0x51400003, runs: 24 },
        )
      }),
    ))
})
