import { Effect, Result } from "effect"
import type { CapacityGoal, DecisionCertificate, DecisionResult } from "./decision.ts"
import type { NornClient, ViewRead } from "./index.ts"
import { checkAppendToIndex, commitAppendToIndex, createHistoryIndex, evaluateForecastHistory, historyInternals, serializeForecastEvent, type ForecastHistory, type ForecastHistoryEvent, type ForecastHistoryReport } from "./forecast-history.ts"

const digest = (id: string) => Effect.map(
  Effect.tryPromise(() => crypto.subtle.digest("SHA-256", textEncoder.encode(id))),
  bytes => Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, "0")).join(""),
)

const seriesEvents = (events: ReadonlyArray<ForecastHistoryEvent>, series: string) => {
  const forecasts = new Set<string>()
  for (const event of events) {
    if (event.kind === "forecast" && event.forecast.modelVersion === series) forecasts.add(event.forecast.id)
  }
  return events.filter(event => forecasts.has(event.kind === "forecast" ? event.forecast.id : event.outcome.forecastId))
}

export function recordCapacity(history: ForecastHistory, certificate: DecisionCertificate, signal?: AbortSignal): Promise<ForecastHistoryReport> {
  return Effect.runPromise(Effect.gen(function* () {
    const { forecast, actor, scope, snapshotVersion, seriesId } = certificate
    const recordedAt = Number(snapshotVersion)
    if (!forecast || actor !== history.scope.actor || scope !== history.scope.cellScope ||
        !Number.isSafeInteger(recordedAt) || recordedAt < 0 || !/^[0-9a-f]{64}$/u.test(seriesId))
      return yield* Effect.fail(new Error("Cannot record this forecast in the current history scope"))
    const read = yield* Effect.tryPromise(() => history.read())
    if (signal?.aborted) return yield* Effect.fail(new Error("Forecast tracking stopped"))
    const prior = seriesEvents(read, seriesId)
    if (prior.some(e => e.recordedAt > recordedAt || (e.kind === "forecast" && e.forecast.issuedAt > forecast.through)))
      return yield* Effect.fail(new Error("The capacity snapshot is older than its history"))
    const observations = forecast.paths.flat()
    const first = forecast.through - observations.length + 1
    const revisions = new Map<string, string>()
    const last = new Map<string, number>()
    for (const e of prior) {
      if (e.kind !== "outcome") continue
      const key = e.outcome.forecastId + "/" + String(e.outcome.targetAt)
      revisions.set(key, e.outcome.id)
      last.set(key, e.outcome.value)
    }
    const issued = yield* digest(seriesId + "/" + String(forecast.through))
    const toAppend: ForecastHistoryEvent[] = []
    for (const e of prior) {
      if (e.kind !== "forecast") continue
      for (const step of e.forecast.steps) {
        const value = observations[step.targetAt - first]
        if (value === undefined) continue
        const key = e.forecast.id + "/" + String(step.targetAt)
        if (last.get(key) === value) continue
        const supersedes = revisions.get(key)
        const id = yield* digest(key + "/" + snapshotVersion)
        toAppend.push({ kind: "outcome", recordedAt, outcome: {
          id, recordedAt, forecastId: e.forecast.id, targetAt: step.targetAt, value,
          ...(supersedes === undefined ? {} : { supersedes }),
        } })
        revisions.set(key, id); last.set(key, value)
      }
    }
    if (!prior.some(e => e.kind === "forecast" && e.forecast.id === issued)) {
      toAppend.push({ kind: "forecast", recordedAt, forecast: {
        id: issued, model: certificate.model, modelVersion: seriesId, issuedAt: forecast.through, evidenceDigest: forecast.evidenceDigest,
        steps: forecast.p50.map((p50, i) => ({
          horizon: i + 1, targetAt: forecast.through + i + 1, p10: forecast.p10[i]!, p50, p90: forecast.p90[i]!,
        })),
      } })
    }
    const all = toAppend.length === 0 ? read : yield* appendBatch(history, read, toAppend, signal)
    return evaluateForecastHistory(seriesEvents(all, seriesId), forecast.through, recordedAt)
  }))
}

export function trackCapacity<Row>(
  client: NornClient, view: ViewRead<string, Row>, goal: CapacityGoal<NoInfer<Row>>, history: ForecastHistory,
  receive: (result: DecisionResult, report: ForecastHistoryReport | null, archiveFailed: boolean) => void,
): () => void {
  const tracking = new AbortController()
  let generation = 0
  let queue = Promise.resolve()
  const stop = client.watchCapacity(view, goal, result => {
    if (tracking.signal.aborted) return
    const revision = ++generation
    receive(result, null, false)
    if (!result.ok || result.certificate.forecast === null || generation !== revision) return
    const before = queue
    queue = Effect.runPromise(Effect.gen(function* () {
      yield* Effect.promise(() => before)
      if (tracking.signal.aborted) return
      const score = yield* Effect.result(Effect.tryPromise(() => recordCapacity(history, result.certificate, tracking.signal)))
      if (generation === revision) receive(result, Result.isSuccess(score) ? score.success : null, Result.isFailure(score))
    }))
  })
  return () => {
    if (tracking.signal.aborted) return
    tracking.abort()
    generation++
    stop()
  }
}

const textEncoder = new TextEncoder()

function appendBatch(
  history: ForecastHistory,
  known: ReadonlyArray<ForecastHistoryEvent>,
  incoming: ReadonlyArray<ForecastHistoryEvent>,
  signal?: AbortSignal,
) {
  return Effect.gen(function* () {
    const meta = historyInternals(history)
    if (meta === undefined) {
      let current = known
      for (const event of incoming) current = yield* Effect.tryPromise(() => history.append(event, signal))
      return current
    }
    let index = createHistoryIndex(known)
    const namespace = yield* Effect.tryPromise(() => meta.namespace)
    for (const event of incoming) {
      if (signal?.aborted) return yield* Effect.fail(signal.reason)
      const status = yield* Effect.try(() => checkAppendToIndex(index, event))
      if (status === "duplicate") continue
      const eventId = event.kind === "forecast" ? event.forecast.id : event.outcome.id
      const id = yield* digest(eventId)
      const plaintext = textEncoder.encode(serializeForecastEvent(event))
      let committed = false
      for (let attempt = 0; attempt < 8; attempt++) {
        const expectedSequence = index.events.length
        const iv = crypto.getRandomValues(new Uint8Array(12))
        const ciphertext = yield* Effect.tryPromise(() => crypto.subtle.encrypt(
          { name: "AES-GCM", iv, additionalData: textEncoder.encode(`${meta.scopeJson}\u0000${id}\u0000${expectedSequence + 1}`) },
          meta.encryptionKey,
          plaintext,
        ))
        if (signal?.aborted) return yield* Effect.fail(signal.reason)
        const sequence = yield* Effect.tryPromise(() => meta.backend.append({ namespace, id, iv: iv.buffer, ciphertext }, expectedSequence))
        if (sequence !== null) {
          commitAppendToIndex(index, event)
          committed = true
          break
        }
        const refreshed = yield* Effect.tryPromise(() => history.read())
        index = createHistoryIndex(refreshed)
        const recheck = yield* Effect.try(() => checkAppendToIndex(index, event))
        if (recheck === "duplicate") {
          committed = true
          break
        }
      }
      if (!committed) return yield* Effect.fail(new Error("forecast history changed repeatedly while appending"))
    }
    return index.events as ReadonlyArray<ForecastHistoryEvent>
  })
}
