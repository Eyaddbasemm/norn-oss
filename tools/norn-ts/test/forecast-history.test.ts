import { recordCapacity, trackCapacity } from "../src/client/live-forecast.ts"
import { test } from "bun:test"
import assert from "node:assert/strict"
import {
  EncryptedIndexedDbForecastHistory,
  ForecastHistory,
  appendForecastHistory,
  evaluateForecastHistory,
  type EncryptedHistoryRecord,
  type ForecastHistoryBackend,
  type ForecastHistoryEvent,
  type ForecastHistoryIdentity,
  type ForecastHistoryReport,
  type RealizedOutcome,
} from "../src/client/forecast-history.ts"
import { Arbitrary, Effect, between, checkOracle, checkProperty, shuffled } from "./property.ts"

const scope = {
  orgId: "cinema-demo", environmentId: "test", actor: "planner-1",
  purpose: "staffing", clearanceDigest: "clearance-v1",
} as const

const issued: ForecastHistoryEvent = {
  kind: "forecast", recordedAt: 100, forecast: {
    id: "forecast-1", model: "seasonal-block-v1", modelVersion: "1",
    evidenceDigest: "a".repeat(64), issuedAt: 100,
    steps: [
      { targetAt: 110, horizon: 1, p10: 8, p50: 10, p90: 12 },
      { targetAt: 120, horizon: 2, p10: 18, p50: 20, p90: 22 },
    ],
  },
}
const realized1: ForecastHistoryEvent = {
  kind: "outcome", recordedAt: 111,
  outcome: { id: "outcome-1", forecastId: "forecast-1", targetAt: 110, recordedAt: 111, value: 13 },
}
const correction: ForecastHistoryEvent = {
  kind: "outcome", recordedAt: 112,
  outcome: { id: "outcome-2", forecastId: "forecast-1", targetAt: 110, recordedAt: 112, value: 11, supersedes: "outcome-1" },
}

class MemoryBackend implements ForecastHistoryBackend {
  readonly records: EncryptedHistoryRecord[] = []
  async read(namespace: string) { return this.records.filter(record => record.namespace === namespace) }
  async append(record: Omit<EncryptedHistoryRecord, "sequence">, expectedSequence: number): Promise<number | null> {
    if (this.records.some(prior => prior.namespace === record.namespace && prior.id === record.id)) return null
    const records = this.records.filter(prior => prior.namespace === record.namespace)
    if (records.length !== expectedSequence) return null
    const sequence = records.length + 1
    this.records.push({ ...record, sequence })
    return sequence
  }
}

async function identity(overrides: Partial<ForecastHistoryIdentity> = {}): Promise<ForecastHistoryIdentity> {
  const encryptionKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"])
  return { ...scope, cellScope: "cinema-demo/test", encryptionKey, ...overrides }
}

test("append-only replay, later scoring, horizons, gaps, stale forecasts and corrections", () => {
  const events = appendForecastHistory([], issued)
  assert.equal(appendForecastHistory(events, issued), events)
  const withOutcome = appendForecastHistory(events, realized1)
  assert.deepEqual(evaluateForecastHistory(withOutcome, 111), {
    forecasts: 1, outcomes: 1, corrections: 0, duplicateEvents: 0, stale: 0,
    horizons: [
      { horizon: 1, count: 1, missing: 0, pending: 0, meanAbsoluteError: 3, intervalCoverage: 0 },
      { horizon: 2, count: 0, missing: 0, pending: 1, meanAbsoluteError: null, intervalCoverage: null },
    ],
  })
  const corrected = appendForecastHistory(withOutcome, correction)
  assert.equal(corrected.length, 3)
  const report = evaluateForecastHistory([...corrected, correction], 120)
  assert.equal(report.outcomes, 2)
  assert.equal(report.corrections, 1)
  assert.equal(report.duplicateEvents, 1)
  assert.equal(report.stale, 1)
  assert.equal(report.horizons[0]?.meanAbsoluteError, 1)
  assert.equal(report.horizons[0]?.intervalCoverage, 1)
  assert.equal(report.horizons[1]?.missing, 1)
  assert.equal(evaluateForecastHistory(corrected, 120, 111).horizons[0]?.meanAbsoluteError, 3)
  assert.equal(evaluateForecastHistory(corrected, 120, 111).stale, 1)
  const sameTimeForecast: ForecastHistoryEvent = {
    kind: "forecast", recordedAt: 111, forecast: {
      id: "forecast-same-time", model: "seasonal-block-v1", modelVersion: "1",
      evidenceDigest: "c".repeat(64), issuedAt: 111,
      steps: [{ targetAt: 120, horizon: 1, p10: 1, p50: 2, p90: 3 }],
    },
  }
  const sameTimeOutcome: ForecastHistoryEvent = {
    kind: "outcome", recordedAt: 111,
    outcome: { id: "outcome-same-time", forecastId: "forecast-same-time", targetAt: 120, recordedAt: 111, value: 2 },
  }
  assert.equal(evaluateForecastHistory([sameTimeOutcome, sameTimeForecast], 120).horizons[0]?.count, 1)
  assert.throws(() => appendForecastHistory([...corrected, {
    kind: "outcome", recordedAt: 113,
    outcome: { id: "fork", forecastId: "forecast-1", targetAt: 110, recordedAt: 113, value: 12, supersedes: "outcome-1" },
  }], {
    kind: "outcome", recordedAt: 114,
    outcome: { id: "fork-2", forecastId: "forecast-1", targetAt: 110, recordedAt: 114, value: 12, supersedes: "outcome-1" },
  }), /cannot fork/u)
  assert.throws(() => appendForecastHistory(withOutcome, {
    ...correction, outcome: { ...correction.outcome, supersedes: "not-an-outcome" },
  }), /correction must supersede/u)
  assert.throws(() => appendForecastHistory(withOutcome, {
    ...correction, recordedAt: 110, outcome: { ...correction.outcome, recordedAt: 110 },
  }), /corrections must follow/u)
})

test("encrypted durable history is isolated by authenticated scope and disclosure basis", async () => {
  const backend = new MemoryBackend()
  const firstIdentity = await identity()
  const first = new ForecastHistory(firstIdentity, backend)
  await first.append(issued)
  await first.append(realized1)
  const report = await first.score(111)
  assert.equal(report.horizons[0]?.meanAbsoluteError, 3)
  assert.equal(backend.records.length, 2)
  assert.doesNotMatch(new TextDecoder().decode(backend.records[0]?.ciphertext), /forecast-1/u)
  const reopened = new ForecastHistory(firstIdentity, backend)
  assert.equal((await reopened.read()).length, 2)
  const otherActor = new ForecastHistory(await identity({ actor: "planner-2" }), backend)
  assert.deepEqual(await otherActor.read(), [])
  const narrowedClearance = new ForecastHistory(new Proxy(await identity(), {
    get(target, key) { return key === "clearanceDigest" ? "clearance-v2" : Reflect.get(target, key) },
  }), backend)
  assert.deepEqual(await narrowedClearance.read(), [])
  const wrongKey = new ForecastHistory(await identity(), backend)
  await assert.rejects(wrongKey.read(), error => (error as Error).name === "OperationError")
  await assert.rejects(first.append({ ...issued, forecast: { ...issued.forecast, evidenceDigest: "b".repeat(64) } }), /already bound/u)
  assert.equal((await first.read()).length, 2)
})

test("IndexedDB adapter fails closed when durable storage is unavailable", () => {
  assert.throws(() => new EncryptedIndexedDbForecastHistory("test"), /IndexedDB is unavailable/u)
})

test("live certificates score each origin once and preserve what was known before a correction", async () => {
  const history = new ForecastHistory(await identity(), new MemoryBackend())
  const validation = { predictions: 2, absoluteError: 0, seasonalNaiveError: 0, insideP10P90: 2 }
  const certificate = (through: number, version: string, count: number) => ({
    format: "norn.capacity/1", scope: "cinema-demo/test", actor: scope.actor, model: "seasonal-block-v1",
    certificateId: "c".repeat(64), seriesId: "d".repeat(64), viewId: "demo.attendance", population: "demo.Admission",
    fieldMarkings: {}, revealPurposes: {}, blocker: null, snapshotVersion: version,
    forecast: { through, evidenceDigest: "e".repeat(64), paths: [[10], [10], [10], [10], [count]],
      p10: [9], p50: [10], p90: [11], validation, byStep: [validation],
      frontier: [], feasible: 0, blocker: "no_feasible_plan" },
  } as const)
  await recordCapacity(history, certificate(5, "21", 10))
  const next = certificate(6, "22", 14)
  await recordCapacity(history, next)
  assert.equal((await recordCapacity(history, next)).forecasts, 2)
  const corrected = await recordCapacity(history, certificate(6, "23", 11))
  assert.equal(corrected.corrections, 1)
  assert.equal(corrected.horizons[0]?.meanAbsoluteError, 1)
  assert.equal((await history.score(6, 22)).horizons[0]?.meanAbsoluteError, 4)
  await assert.rejects(recordCapacity(history, next))
  await assert.rejects(recordCapacity(history, { ...next, actor: "different" }))

  const queued = certificate(7, "24", 10)
  let published = 0
  let reads = 0
  const archive = Object.assign(new ForecastHistory(await identity(), new MemoryBackend()), {
    read: async () => { reads++; return [] },
  })
  const stop = trackCapacity({
    watchCapacity: (_view: unknown, _goal: unknown, receive: (result: unknown) => void) => {
      receive({ ok: true, certificate: queued })
      return () => {}
    },
  } as never, {} as never, {} as never, archive, (result, report) => {
    assert(result.ok && result.certificate === queued)
    assert.equal(report, null)
    published++
  })
  assert.equal(published, 1)
  stop()
  await new Promise<void>(resolve => { setTimeout(resolve, 0) })
  assert.equal(reads, 0)
  assert.equal(published, 1)

  const waiting = Promise.withResolvers<ReadonlyArray<ForecastHistoryEvent>>()
  const entered = Promise.withResolvers<void>()
  const controller = new AbortController()
  const delayed = Object.assign(new ForecastHistory(await identity(), new MemoryBackend()), {
    read: () => { entered.resolve(); return waiting.promise },
  })
  const saving = recordCapacity(delayed, queued, controller.signal)
  await entered.promise
  controller.abort()
  waiting.resolve([])
  await assert.rejects(saving, /tracking stopped/)

})

test("same-timestamp topological replay and key-order-independent canonicalEvent are permutation-invariant", () => Effect.runPromise(checkProperty(
  "every permutation of same-timestamp outcome chains and reordered-key duplicates yields the identical report",
  shuffled<ForecastHistoryEvent>([
    {
      kind: "forecast",
      recordedAt: 100,
      forecast: {
        id: "f-topo",
        model: "seasonal-block-v1",
        modelVersion: "1",
        evidenceDigest: "a".repeat(64),
        issuedAt: 100,
        steps: [{ targetAt: 110, horizon: 1, p10: 8, p50: 10, p90: 12 }],
      },
    },
    {
      recordedAt: 100,
      forecast: {
        steps: [{ p90: 12, p50: 10, p10: 8, horizon: 1, targetAt: 110 }],
        issuedAt: 100,
        evidenceDigest: "a".repeat(64),
        modelVersion: "1",
        model: "seasonal-block-v1",
        id: "f-topo",
      },
      kind: "forecast",
    },
    {
      kind: "outcome",
      recordedAt: 111,
      outcome: { id: "o-1", forecastId: "f-topo", targetAt: 110, recordedAt: 111, value: 14 },
    },
    {
      outcome: { value: 14, recordedAt: 111, targetAt: 110, forecastId: "f-topo", id: "o-1", supersedes: undefined },
      recordedAt: 111,
      kind: "outcome",
    } as unknown as ForecastHistoryEvent,
    {
      kind: "outcome",
      recordedAt: 111,
      outcome: { id: "o-2", forecastId: "f-topo", targetAt: 110, recordedAt: 111, value: 12, supersedes: "o-1" },
    },
    {
      outcome: { supersedes: "o-1", value: 12, recordedAt: 111, targetAt: 110, forecastId: "f-topo", id: "o-2" },
      recordedAt: 111,
      kind: "outcome",
    },
    {
      kind: "outcome",
      recordedAt: 111,
      outcome: { id: "o-3", forecastId: "f-topo", targetAt: 110, recordedAt: 111, value: 11, supersedes: "o-2" },
    },
  ]),
  permuted => Effect.sync(() => {
    const report = evaluateForecastHistory(permuted, 120)
    assert.deepEqual(report, {
      forecasts: 1,
      outcomes: 3,
      corrections: 2,
      duplicateEvents: 3,
      stale: 0,
      horizons: [{ horizon: 1, count: 1, missing: 0, pending: 0, meanAbsoluteError: 1, intervalCoverage: 1 }],
    })
    const fBase = permuted.find(e => e.kind === "forecast")!
    assert.throws(() => evaluateForecastHistory([
      fBase,
      { kind: "outcome", recordedAt: 111, outcome: { id: "c1", forecastId: "f-topo", targetAt: 110, recordedAt: 111, value: 10, supersedes: "c2" } },
      { kind: "outcome", recordedAt: 111, outcome: { id: "c2", forecastId: "f-topo", targetAt: 110, recordedAt: 111, value: 11, supersedes: "c1" } },
    ], 120), /correction must supersede/u)
    assert.throws(() => evaluateForecastHistory([
      fBase,
      { kind: "outcome", recordedAt: 111, outcome: { id: "b1", forecastId: "f-topo", targetAt: 110, recordedAt: 111, value: 10 } },
      { kind: "outcome", recordedAt: 111, outcome: { id: "b2", forecastId: "f-topo", targetAt: 110, recordedAt: 111, value: 11, supersedes: "b1" } },
      { kind: "outcome", recordedAt: 111, outcome: { id: "b3", forecastId: "f-topo", targetAt: 110, recordedAt: 111, value: 12, supersedes: "b1" } },
    ], 120), /cannot fork/u)
  }),
  { runs: 40 },
)))

function referenceEvaluate(events: ReadonlyArray<ForecastHistoryEvent>, asOfPeriod: number, knowledgeCutoff: number): ForecastHistoryReport {
  let ordered: ReadonlyArray<ForecastHistoryEvent> = []
  let duplicateEvents = 0
  const eligible = new Set(events
    .filter((e): e is Extract<ForecastHistoryEvent, { readonly kind: "forecast" }> =>
      e.kind === "forecast" && e.recordedAt <= knowledgeCutoff && e.forecast.issuedAt <= asOfPeriod)
    .map(e => e.forecast.id))
  const replay = events.map((event, index) => ({ event, index }))
    .filter(({ event }) => event.recordedAt <= knowledgeCutoff &&
      (event.kind === "forecast" ? event.forecast.issuedAt <= asOfPeriod : event.outcome.targetAt <= asOfPeriod && eligible.has(event.outcome.forecastId)))
    .sort((a, b) => a.event.recordedAt - b.event.recordedAt || Number(b.event.kind === "forecast") - Number(a.event.kind === "forecast") || a.index - b.index)
  for (const { event } of replay) {
    const next = appendForecastHistory(ordered, event)
    if (next === ordered) duplicateEvents++
    else ordered = next
  }
  const forecasts = ordered.filter((e): e is Extract<ForecastHistoryEvent, { readonly kind: "forecast" }> => e.kind === "forecast")
  const outcomes = ordered.filter((e): e is Extract<ForecastHistoryEvent, { readonly kind: "outcome" }> => e.kind === "outcome")
  const active = new Map<string, RealizedOutcome>()
  for (const e of outcomes) {
    const key = `${e.outcome.forecastId}\u0000${e.outcome.targetAt}`
    if (e.outcome.supersedes === undefined || active.get(key)?.id === e.outcome.supersedes) active.set(key, e.outcome)
  }
  const scores = new Map<number, { count: number; missing: number; pending: number; error: number; covered: number }>()
  let stale = 0
  for (const e of forecasts) {
    for (const step of e.forecast.steps) {
      const score = scores.get(step.horizon) ?? { count: 0, missing: 0, pending: 0, error: 0, covered: 0 }
      const realized = active.get(`${e.forecast.id}\u0000${step.targetAt}`)
      if (realized === undefined && step.targetAt <= asOfPeriod) { score.missing++; stale++ }
      else if (realized === undefined) score.pending++
      else {
        score.count++
        score.error += Math.abs(realized.value - step.p50)
        if (realized.value >= step.p10 && realized.value <= step.p90) score.covered++
      }
      scores.set(step.horizon, score)
    }
  }
  return {
    forecasts: forecasts.length,
    outcomes: outcomes.length,
    corrections: outcomes.filter(e => e.outcome.supersedes !== undefined).length,
    duplicateEvents,
    stale,
    horizons: [...scores.entries()].sort(([a], [b]) => a - b).map(([horizon, score]) => ({
      horizon,
      count: score.count,
      missing: score.missing,
      pending: score.pending,
      meanAbsoluteError: score.count === 0 ? null : score.error / score.count,
      intervalCoverage: score.count === 0 ? null : score.covered / score.count,
    })),
  }
}

test("indexed evaluateForecastHistory matches sequential reference oracle across random histories and cutoffs", () => Effect.runPromise(checkOracle(
  "HistoryIndex replay produces bit-identical reports to sequential appendForecastHistory",
  Arbitrary.all({
    count: between(1, 12),
    horizons: between(1, 6),
    asOfOffset: between(0, 30),
    cutoffOffset: between(0, 30),
  }),
  {
    oracle: ({ count, horizons, asOfOffset, cutoffOffset }) => Effect.sync(() => {
      const events = syntheticHistory(count, horizons)
      return referenceEvaluate(events, 10 + asOfOffset, 10 + cutoffOffset)
    }),
    subject: ({ count, horizons, asOfOffset, cutoffOffset }) => Effect.sync(() => {
      const events = syntheticHistory(count, horizons)
      return evaluateForecastHistory(events, 10 + asOfOffset, 10 + cutoffOffset)
    }),
  },
  { runs: 40 },
)))

function syntheticHistory(count: number, horizons: number): ReadonlyArray<ForecastHistoryEvent> {
  const events: ForecastHistoryEvent[] = []
  let seq = 0
  for (let i = 0; i < count; i++) {
    const issuedAt = 10 + i * 2
    const fid = `f-${i}`
    const steps = Array.from({ length: horizons }, (_, h) => ({
      targetAt: issuedAt + h + 1,
      horizon: h + 1,
      p10: 8 + h,
      p50: 10 + h,
      p90: 12 + h,
    }))
    events.push({
      kind: "forecast",
      recordedAt: issuedAt,
      forecast: { id: fid, model: "seasonal-block-v1", modelVersion: "1", evidenceDigest: "a".repeat(64), issuedAt, steps },
    })
    for (let h = 0; h < horizons; h++) {
      if ((i + h) % 3 === 2) continue
      const o1 = `o-${seq++}`
      events.push({
        kind: "outcome",
        recordedAt: issuedAt + h + 1,
        outcome: { id: o1, forecastId: fid, targetAt: issuedAt + h + 1, recordedAt: issuedAt + h + 1, value: 9 + ((i + h) % 6) },
      })
      if ((i + h) % 2 === 0) {
        events.push({
          kind: "outcome",
          recordedAt: issuedAt + h + 2,
          outcome: { id: `o-${seq++}`, forecastId: fid, targetAt: issuedAt + h + 1, recordedAt: issuedAt + h + 2, value: 10 + h, supersedes: o1 },
        })
      }
      if (h === 0 && i % 2 === 0) events.push(events[events.length - 1]!)
    }
  }
  return events
}

test("recordCapacity batches appends with a single read per call and retries optimistic concurrency conflicts", () => Effect.runPromise(checkProperty(
  "recordCapacity reads once per call in the steady path and recovers cleanly on append conflict",
  between(2, 5),
  steps => Effect.gen(function* () {
    let backendReads = 0
    let injectConflictOnce = true
    const memory = new MemoryBackend()
    const backend: ForecastHistoryBackend = {
      read: (namespace) => {
        backendReads++
        return memory.read(namespace)
      },
      append: (record, expectedSequence) => {
        if (injectConflictOnce && expectedSequence === 1) {
          injectConflictOnce = false
          return Promise.resolve(null)
        }
        return memory.append(record, expectedSequence)
      },
    }
    const id = yield* Effect.promise(() => identity())
    const history = new ForecastHistory(id, backend)
    const validation = { predictions: 2, absoluteError: 0, seasonalNaiveError: 0, insideP10P90: 2 }
    const cert = (through: number, version: number, val: number) => ({
      format: "norn.capacity/1" as const, scope: "cinema-demo/test", actor: scope.actor, model: "seasonal-block-v1" as const,
      certificateId: "c".repeat(64), seriesId: "d".repeat(64), viewId: "demo.attendance", population: "demo.Admission",
      fieldMarkings: {}, revealPurposes: {}, blocker: null, snapshotVersion: String(version),
      forecast: {
        through, evidenceDigest: "e".repeat(64),
        paths: [[10, 10], [10, 10], [10, 10], [10, 10], [val, val + 1]],
        p10: [8, 8], p50: [10, 10], p90: [12, 12], validation, byStep: [validation, validation],
        frontier: [], feasible: 0, blocker: "no_feasible_plan" as const,
      },
    })
    let latest: ForecastHistoryReport | null = null
    for (let s = 1; s <= steps; s++) {
      latest = yield* Effect.promise(() => recordCapacity(history, cert(10 + s, 20 + s, 9 + s)))
    }
    assert.equal(backendReads, steps + 1)
    const scored = yield* Effect.promise(() => history.score(10 + steps, 20 + steps))
    assert.deepEqual(latest, scored)
  }),
  { runs: 6 },
)))
