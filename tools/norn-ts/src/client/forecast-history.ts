/** Required fields: `cellScope`, `orgId`, `environmentId`, `actor`, `purpose`, `clearanceDigest`. */
export interface ForecastHistoryScope {
  readonly cellScope: string
  readonly orgId: string
  readonly environmentId: string
  readonly actor: string
  readonly purpose: string
  readonly clearanceDigest: string
}

/** Required fields: `targetAt`, `horizon`, `p10`, `p50`, `p90`. */
export interface ForecastStep {
  readonly targetAt: number
  readonly horizon: number
  readonly p10: number
  readonly p50: number
  readonly p90: number
}

/** Required fields: `id`, `model`, `modelVersion`, `evidenceDigest`, `issuedAt`, `steps`. */
export interface IssuedForecast {
  readonly id: string
  readonly model: string
  readonly modelVersion: string
  readonly evidenceDigest: string
  readonly issuedAt: number
  readonly steps: ReadonlyArray<ForecastStep>
}

/** Required fields: `id`, `forecastId`, `targetAt`, `recordedAt`, `value`. Optional fields: `supersedes`. */
export interface RealizedOutcome {
  readonly id: string
  readonly forecastId: string
  readonly targetAt: number
  readonly recordedAt: number
  readonly value: number
  readonly supersedes?: string
}

export type ForecastHistoryEvent =
  | { readonly kind: "forecast"; readonly recordedAt: number; readonly forecast: IssuedForecast }
  | { readonly kind: "outcome"; readonly recordedAt: number; readonly outcome: RealizedOutcome }

/** Required fields: `encryptionKey`. */
export interface ForecastHistoryIdentity extends ForecastHistoryScope {
  readonly encryptionKey: CryptoKey
}

/** Required fields: `namespace`, `id`, `sequence`, `iv`, `ciphertext`. */
export interface EncryptedHistoryRecord {
  readonly namespace: string
  readonly id: string
  readonly sequence: number
  readonly iv: ArrayBuffer
  readonly ciphertext: ArrayBuffer
}

/** Required fields: `read`, `append`. */
export interface ForecastHistoryBackend {
  readonly read: (namespace: string) => Promise<ReadonlyArray<EncryptedHistoryRecord>>
  readonly append: (record: Omit<EncryptedHistoryRecord, "sequence">, expectedSequence: number) => Promise<number | null>
}

type StoreRequest<T> = {
  readonly result: T
  readonly error?: { readonly name?: string; readonly message?: string } | null
  onsuccess: (() => void) | null
  onerror: (() => void) | null
}
type StoreIndex = { getAll: (query: string) => StoreRequest<Array<Record<string, unknown>>> }
type StoreObject = {
  createIndex: (name: string, keyPath: string, options: { readonly unique: boolean }) => void
  get: (key: string) => StoreRequest<Record<string, unknown> | undefined>
  index: (name: string) => StoreIndex
  add: (value: Record<string, unknown>) => StoreRequest<unknown>
}
type StoreTransaction = {
  objectStore: (name: string) => StoreObject
  oncomplete: (() => void) | null
  onabort: (() => void) | null
  onerror: (() => void) | null
  readonly error?: { readonly message?: string } | null
}
type StoreDatabase = {
  createObjectStore: (name: string, options: { readonly keyPath: string }) => StoreObject
  transaction: (names: string, mode: "readonly" | "readwrite") => StoreTransaction
}
export type ForecastHistoryIndexedDbFactory = {
  open: (name: string, version: number) => StoreRequest<StoreDatabase> & { onupgradeneeded: (() => void) | null }
}

/** Required fields: `horizon`, `count`, `missing`, `pending`, `meanAbsoluteError`, `intervalCoverage`. */
export interface HorizonScore {
  readonly horizon: number
  readonly count: number
  readonly missing: number
  readonly pending: number
  readonly meanAbsoluteError: number | null
  readonly intervalCoverage: number | null
}

/** Required fields: `forecasts`, `outcomes`, `corrections`, `duplicateEvents`, `stale`, `horizons`. */
export interface ForecastHistoryReport {
  readonly forecasts: number
  readonly outcomes: number
  readonly corrections: number
  readonly duplicateEvents: number
  readonly stale: number
  readonly horizons: ReadonlyArray<HorizonScore>
}

const textEncoder = new TextEncoder()

function invariant(value: unknown, detail: string): asserts value {
  if (!value) throw new TypeError(detail)
}

function finite(value: number, detail: string): void {
  invariant(Number.isSafeInteger(value), detail)
}

function canonicalScope(scope: ForecastHistoryScope): string {
  for (const value of [scope.orgId, scope.environmentId, scope.actor, scope.purpose, scope.clearanceDigest]) {
    invariant(typeof value === "string" && value.length > 0, "forecast history needs a complete scope")
  }
  invariant(typeof scope.cellScope === "string" && scope.cellScope.length > 0, "forecast history needs an authenticated cell scope")
  return JSON.stringify([scope.cellScope, scope.orgId, scope.environmentId, scope.actor, scope.purpose, scope.clearanceDigest])
}

function canonicalEvent(event: ForecastHistoryEvent): string {
  return formatCanonicalEvent(event)
}

function validateEvent(event: ForecastHistoryEvent): void {
  finite(event.recordedAt, "record time must be a safe integer")
  if (event.kind === "forecast") {
    const forecast = event.forecast
    invariant(forecast.id.length > 0 && forecast.model.length > 0 && forecast.modelVersion.length > 0,
      "forecast identity is required")
    invariant(SHA256_RE.test(forecast.evidenceDigest), "forecast evidence digest must be SHA-256")
    finite(forecast.issuedAt, "forecast issue time must be a safe integer")
    const steps = forecast.steps
    invariant(steps.length > 0, "forecast needs at least one future step")
    const keys = steps.length > 2 ? new Set<string>() : null
    for (const step of steps) {
      finite(step.targetAt, "forecast target time must be a safe integer")
      finite(step.horizon, "forecast horizon must be a safe integer")
      invariant(step.horizon > 0 && step.targetAt > forecast.issuedAt, "forecast target must follow issue time")
      invariant(Number.isFinite(step.p10) && Number.isFinite(step.p50) && Number.isFinite(step.p90) && step.p10 <= step.p50 && step.p50 <= step.p90,
        "forecast quantiles must be finite and ordered")
      if (keys !== null) { const key = `${step.horizon}:${step.targetAt}`; invariant(!keys.has(key), "forecast target and horizon must be unique"); keys.add(key) }
    }
    if (steps.length === 2) invariant(steps[0]!.horizon !== steps[1]!.horizon || steps[0]!.targetAt !== steps[1]!.targetAt, "forecast target and horizon must be unique")
    return
  }
  const outcome = event.outcome
  invariant(outcome.id.length > 0 && outcome.forecastId.length > 0, "outcome identity is required")
  invariant(outcome.recordedAt === event.recordedAt, "outcome knowledge clocks must agree")
  finite(outcome.targetAt, "outcome target time must be a safe integer")
  finite(outcome.recordedAt, "outcome record time must be a safe integer")
  invariant(Number.isFinite(outcome.value), "outcome value must be finite")
}

export function appendForecastHistory(
  events: ReadonlyArray<ForecastHistoryEvent>,
  incoming: ForecastHistoryEvent,
): ReadonlyArray<ForecastHistoryEvent> {
  validateEvent(incoming)
  const prior = events.find(event => (event.kind === "forecast" ? event.forecast.id : event.outcome.id) ===
    (incoming.kind === "forecast" ? incoming.forecast.id : incoming.outcome.id))
  if (prior !== undefined) {
    invariant(canonicalEvent(prior) === canonicalEvent(incoming), "history event id is already bound to different content")
    return events
  }
  if (incoming.kind === "forecast") return [...events, incoming]
  const { outcome } = incoming
  const forecast = events.find(event => event.kind === "forecast" && event.forecast.id === outcome.forecastId)
  invariant(forecast?.kind === "forecast", "outcome has no recorded forecast")
  invariant(incoming.recordedAt >= forecast.recordedAt, "outcome predates forecast")
  invariant(forecast.forecast.steps.some(step => step.targetAt === outcome.targetAt), "outcome target is outside forecast")
  if (outcome.supersedes !== undefined) {
    const replaced = events.find(event => event.kind === "outcome" && event.outcome.id === outcome.supersedes)
    invariant(replaced?.kind === "outcome" && replaced.outcome.forecastId === outcome.forecastId &&
      replaced.outcome.targetAt === outcome.targetAt, "correction must supersede an outcome for the same forecast target")
    invariant(outcome.recordedAt >= replaced.outcome.recordedAt, "corrections must follow the outcome they supersede")
    invariant(!events.some(event => event.kind === "outcome" && event.outcome.supersedes === outcome.supersedes),
      "outcome corrections cannot fork")
  } else {
    const active = hasActiveOutcome(events, outcome.forecastId, outcome.targetAt)
    invariant(!active,
      "a revised outcome must identify the outcome it supersedes")
  }
  return [...events, incoming]
}

export function evaluateForecastHistory(
  events: ReadonlyArray<ForecastHistoryEvent>,
  asOfPeriod: number,
  knowledgeCutoff = asOfPeriod,
): ForecastHistoryReport {
  finite(asOfPeriod, "evaluation period must be a safe integer")
  finite(knowledgeCutoff, "knowledge cutoff must be a safe integer")
  const ordered = collectReplayEvents(events, asOfPeriod, knowledgeCutoff)
  const index = createHistoryIndex()
  let duplicateEvents = 0
  for (let i = 0; i < ordered.length;) {
    const event = ordered[i]!
    if (event.kind !== "outcome") {
      if (!appendToIndex(index, event)) duplicateEvents++
      i++
      continue
    }
    const ts = event.recordedAt
    let end = i + 1
    while (end < ordered.length && ordered[end]!.kind === "outcome" && ordered[end]!.recordedAt === ts) end++
    if (end - i === 1) {
      if (!appendToIndex(index, event)) duplicateEvents++
    } else {
      for (const orderedEvent of orderSameTimestampOutcomes(ordered, i, end)) {
        if (!appendToIndex(index, orderedEvent)) duplicateEvents++
      }
    }
    i = end
  }
  const scores = new Map<number, { count: number; missing: number; pending: number; error: number; covered: number }>()
  let stale = 0
  for (const event of index.forecasts) {
    const forecastId = event.forecast.id
    for (const step of event.forecast.steps) {
      const score = scores.get(step.horizon) ?? { count: 0, missing: 0, pending: 0, error: 0, covered: 0 }
      const realized = index.activeTargets.get(`${forecastId}\u0000${step.targetAt}`)
      if (realized === undefined && step.targetAt <= asOfPeriod) {
        score.missing++
        stale++
      } else if (realized === undefined) {
        score.pending++
      } else {
        score.count++
        score.error += Math.abs(realized.value - step.p50)
        if (realized.value >= step.p10 && realized.value <= step.p90) score.covered++
      }
      scores.set(step.horizon, score)
    }
  }
  const horizons = [...scores.entries()].sort(([a], [b]) => a - b).map(([horizon, score]) => ({
    horizon,
    count: score.count,
    missing: score.missing,
    pending: score.pending,
    meanAbsoluteError: score.count === 0 ? null : score.error / score.count,
    intervalCoverage: score.count === 0 ? null : score.covered / score.count,
  }))
  return {
    forecasts: index.forecasts.length,
    outcomes: index.outcomesCount,
    corrections: index.correctionsCount,
    duplicateEvents,
    stale,
    horizons,
  }
}

export class EncryptedIndexedDbForecastHistory implements ForecastHistoryBackend {
  private readonly database: Promise<StoreDatabase>

  constructor(name = "norn-forecast-history", indexedDBFactory?: ForecastHistoryIndexedDbFactory) {
    const factory = indexedDBFactory ?? (globalThis as typeof globalThis & { readonly indexedDB?: ForecastHistoryIndexedDbFactory }).indexedDB
    invariant(factory !== undefined, "IndexedDB is unavailable")
    this.database = new Promise((resolve, reject) => {
      const request = factory.open(name, 1)
      request.onupgradeneeded = () => {
        const store = request.result.createObjectStore("events", { keyPath: "key" })
        store.createIndex("namespace", "namespace", { unique: false })
      }
      request.onsuccess = () => resolve(request.result)
      request.onerror = () => reject(request.error ?? new Error("unable to open forecast history"))
    })
  }

  async read(namespace: string): Promise<ReadonlyArray<EncryptedHistoryRecord>> {
    const database = await this.database
    return new Promise((resolve, reject) => {
      const request = database.transaction("events", "readonly").objectStore("events").index("namespace").getAll(namespace)
      request.onsuccess = () => resolve(request.result.map(({ key: _key, ...record }) => record as unknown as EncryptedHistoryRecord)
        .sort((a, b) => a.sequence - b.sequence))
      request.onerror = () => reject(request.error ?? new Error("unable to read forecast history"))
    })
  }

  async append(record: Omit<EncryptedHistoryRecord, "sequence">, expectedSequence: number): Promise<number | null> {
    const database = await this.database
    return new Promise((resolve, reject) => {
      const transaction = database.transaction("events", "readwrite")
      const store = transaction.objectStore("events")
      let sequence: number | null = null
      let duplicate = false
      const key = `${record.namespace}\u0000${record.id}`
      const existing = store.get(key)
      existing.onsuccess = () => {
        if (existing.result !== undefined) {
          duplicate = true
          return
        }
        const all = store.index("namespace").getAll(record.namespace)
        all.onsuccess = () => {
          const currentSequence = all.result.reduce((maximum, prior) => Math.max(maximum, prior.sequence as number), 0)
          if (currentSequence !== expectedSequence) return
          sequence = currentSequence + 1
          store.add({ ...record, sequence, key })
        }
      }
      transaction.oncomplete = () => resolve(duplicate ? null : sequence)
      transaction.onabort = () => reject(transaction.error ?? new Error("unable to append forecast history"))
      transaction.onerror = () => reject(transaction.error ?? new Error("unable to append forecast history"))
    })
  }
}

export class ForecastHistory {
  readonly scope: ForecastHistoryScope
  private readonly scopeJson: string
  private readonly encryptionKey: CryptoKey
  private readonly namespace: Promise<string>
  private readonly backend: ForecastHistoryBackend

  constructor(identity: ForecastHistoryIdentity, backend: ForecastHistoryBackend) {
    this.backend = backend
    invariant(identity.encryptionKey.algorithm.name === "AES-GCM" && identity.encryptionKey.usages.includes("encrypt") &&
      identity.encryptionKey.usages.includes("decrypt"), "forecast history requires a caller-held AES-GCM key")
    this.scope = Object.freeze({
      cellScope: identity.cellScope,
      orgId: identity.orgId,
      environmentId: identity.environmentId,
      actor: identity.actor,
      purpose: identity.purpose,
      clearanceDigest: identity.clearanceDigest,
    })
    this.scopeJson = canonicalScope(this.scope)
    this.encryptionKey = identity.encryptionKey
    this.namespace = crypto.subtle.digest("SHA-256", textEncoder.encode(this.scopeJson)).then(bytesToHex)
    historyMeta.set(this, {
      scopeJson: this.scopeJson,
      encryptionKey: this.encryptionKey,
      namespace: this.namespace,
      backend: this.backend,
    })
  }

  async read(): Promise<ReadonlyArray<ForecastHistoryEvent>> {
    const namespace = await this.namespace
    const stored = await this.backend.read(namespace)
    const index = createHistoryIndex()
    let seen = 0
    for (const record of [...stored].sort((a, b) => a.sequence - b.sequence)) {
      invariant(record.namespace === namespace && record.sequence === seen + 1, "forecast history scope or sequence mismatch")
      const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: record.iv,
        additionalData: textEncoder.encode(`${this.scopeJson}\u0000${record.id}\u0000${record.sequence}`) }, this.encryptionKey, record.ciphertext)
      const event: ForecastHistoryEvent = JSON.parse(textDecoder.decode(plaintext)) as ForecastHistoryEvent
      validateEvent(event)
      const eventId = event.kind === "forecast" ? event.forecast.id : event.outcome.id
      invariant(await crypto.subtle.digest("SHA-256", textEncoder.encode(eventId)).then(bytesToHex) === record.id,
        "forecast history record id mismatch")
      seen++
      appendToIndex(index, event)
    }
    return index.events
  }

  async append(event: ForecastHistoryEvent, signal?: AbortSignal): Promise<ReadonlyArray<ForecastHistoryEvent>> {
    signal?.throwIfAborted()
    validateEvent(event)
    let existing = await this.read()
    signal?.throwIfAborted()
    let next = appendForecastHistory(existing, event)
    if (next === existing) return existing
    const eventId = event.kind === "forecast" ? event.forecast.id : event.outcome.id
    const id = await crypto.subtle.digest("SHA-256", textEncoder.encode(eventId)).then(bytesToHex)
    const namespace = await this.namespace
    const plaintext = textEncoder.encode(canonicalEvent(event))
    for (let attempt = 0; attempt < 8; attempt++) {
      const expectedSequence = existing.length
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv,
        additionalData: textEncoder.encode(`${this.scopeJson}\u0000${id}\u0000${expectedSequence + 1}`) },
      this.encryptionKey, plaintext)
      signal?.throwIfAborted()
      const sequence = await this.backend.append({ namespace, id, iv: iv.buffer, ciphertext }, expectedSequence)
      if (sequence !== null) return next
      existing = await this.read()
      next = appendForecastHistory(existing, event)
      if (next === existing) return existing
    }
    throw new Error("forecast history changed repeatedly while appending")
  }

  async score(asOfPeriod: number, knowledgeCutoff = asOfPeriod): Promise<ForecastHistoryReport> {
    return evaluateForecastHistory(await this.read(), asOfPeriod, knowledgeCutoff)
  }
}

function bytesToHex(buffer: ArrayBuffer): string {
  return [...new Uint8Array(buffer)].map(value => value.toString(16).padStart(2, "0")).join("")
}

const SHA256_RE = /^[0-9a-f]{64}$/u
const textDecoder = new TextDecoder()

export type HistoryMeta = {
  readonly scopeJson: string
  readonly encryptionKey: CryptoKey
  readonly namespace: Promise<string>
  readonly backend: ForecastHistoryBackend
}

const historyMeta = new WeakMap<ForecastHistory, HistoryMeta>()

export function historyInternals(history: ForecastHistory): HistoryMeta | undefined {
  return history.append === ForecastHistory.prototype.append ? historyMeta.get(history) : undefined
}

export function serializeForecastEvent(event: ForecastHistoryEvent): string {
  return formatCanonicalEvent(event)
}

export type HistoryIndex = {
  readonly events: ForecastHistoryEvent[]
  readonly forecasts: Array<Extract<ForecastHistoryEvent, { readonly kind: "forecast" }>>
  readonly byId: Map<string, { readonly event: ForecastHistoryEvent; canonical?: string }>
  readonly forecastsById: Map<string, { readonly event: Extract<ForecastHistoryEvent, { readonly kind: "forecast" }>; readonly targets: Set<number> | null }>
  readonly outcomesById: Map<string, RealizedOutcome>
  readonly supersededIds: Set<string>
  readonly activeTargets: Map<string, RealizedOutcome>
  outcomesCount: number
  correctionsCount: number
}

export function createHistoryIndex(events: ReadonlyArray<ForecastHistoryEvent> = []): HistoryIndex {
  const index: HistoryIndex = {
    events: [],
    forecasts: [],
    byId: new Map(),
    forecastsById: new Map(),
    outcomesById: new Map(),
    supersededIds: new Set(),
    activeTargets: new Map(),
    outcomesCount: 0,
    correctionsCount: 0,
  }
  for (const event of events) appendToIndex(index, event)
  return index
}

function hasTarget(entry: { readonly event: Extract<ForecastHistoryEvent, { readonly kind: "forecast" }>; readonly targets: Set<number> | null }, targetAt: number): boolean {
  if (entry.targets !== null) return entry.targets.has(targetAt)
  for (const step of entry.event.forecast.steps) {
    if (step.targetAt === targetAt) return true
  }
  return false
}

export function checkAppendToIndex(index: HistoryIndex, incoming: ForecastHistoryEvent): "append" | "duplicate" {
  validateEvent(incoming)
  const id = incoming.kind === "forecast" ? incoming.forecast.id : incoming.outcome.id
  const prior = index.byId.get(id)
  if (prior !== undefined) {
    prior.canonical ??= canonicalEvent(prior.event)
    invariant(prior.canonical === canonicalEvent(incoming), "history event id is already bound to different content")
    return "duplicate"
  }
  if (incoming.kind === "forecast") return "append"
  const { outcome } = incoming
  const forecast = index.forecastsById.get(outcome.forecastId)
  invariant(forecast !== undefined, "outcome has no recorded forecast")
  invariant(incoming.recordedAt >= forecast.event.recordedAt, "outcome predates forecast")
  invariant(hasTarget(forecast, outcome.targetAt), "outcome target is outside forecast")
  if (outcome.supersedes !== undefined) {
    const replaced = index.outcomesById.get(outcome.supersedes)
    invariant(replaced !== undefined && replaced.forecastId === outcome.forecastId &&
      replaced.targetAt === outcome.targetAt, "correction must supersede an outcome for the same forecast target")
    invariant(outcome.recordedAt >= replaced.recordedAt, "corrections must follow the outcome they supersede")
    invariant(!index.supersededIds.has(outcome.supersedes), "outcome corrections cannot fork")
  } else {
    invariant(!index.activeTargets.has(`${outcome.forecastId}\u0000${outcome.targetAt}`),
      "a revised outcome must identify the outcome it supersedes")
  }
  return "append"
}

export function commitAppendToIndex(index: HistoryIndex, incoming: ForecastHistoryEvent): void {
  index.events.push(incoming)
  if (incoming.kind === "forecast") {
    const steps = incoming.forecast.steps
    let targets: Set<number> | null = null
    if (steps.length > 4) {
      targets = new Set<number>()
      for (const step of steps) targets.add(step.targetAt)
    }
    index.byId.set(incoming.forecast.id, { event: incoming })
    index.forecastsById.set(incoming.forecast.id, { event: incoming, targets })
    index.forecasts.push(incoming)
    return
  }
  const { outcome } = incoming
  const key = `${outcome.forecastId}\u0000${outcome.targetAt}`
  index.byId.set(outcome.id, { event: incoming })
  index.outcomesById.set(outcome.id, outcome)
  if (outcome.supersedes !== undefined) {
    index.supersededIds.add(outcome.supersedes)
    if (index.activeTargets.get(key)?.id === outcome.supersedes) index.activeTargets.set(key, outcome)
    index.correctionsCount++
  } else {
    index.activeTargets.set(key, outcome)
  }
  index.outcomesCount++
}

function hasActiveOutcome(events: ReadonlyArray<ForecastHistoryEvent>, forecastId: string, targetAt: number): boolean {
  const superseded = new Set<string>()
  for (const event of events) {
    if (event.kind === "outcome" && event.outcome.supersedes !== undefined) superseded.add(event.outcome.supersedes)
  }
  for (const event of events) {
    if (event.kind === "outcome" && event.outcome.forecastId === forecastId && event.outcome.targetAt === targetAt && !superseded.has(event.outcome.id)) {
      return true
    }
  }
  return false
}

function collectReplayEvents(
  events: ReadonlyArray<ForecastHistoryEvent>,
  asOfPeriod: number,
  knowledgeCutoff: number,
): ReadonlyArray<ForecastHistoryEvent> {
  const eligibleForecasts = new Set<string>()
  for (const event of events) {
    if (event.kind === "forecast" && event.recordedAt <= knowledgeCutoff && event.forecast.issuedAt <= asOfPeriod) {
      eligibleForecasts.add(event.forecast.id)
    }
  }
  const replay: ForecastHistoryEvent[] = []
  let sorted = true
  let prevAt = -Infinity
  let prevForecast = 1
  for (let i = 0; i < events.length; i++) {
    const event = events[i]!
    if (event.recordedAt <= knowledgeCutoff && (event.kind === "forecast"
      ? event.forecast.issuedAt <= asOfPeriod
      : event.outcome.targetAt <= asOfPeriod && eligibleForecasts.has(event.outcome.forecastId))) {
      const isForecast = event.kind === "forecast" ? 1 : 0
      if (event.recordedAt < prevAt || (event.recordedAt === prevAt && isForecast > prevForecast)) sorted = false
      prevAt = event.recordedAt
      prevForecast = isForecast
      replay.push(event)
    }
  }
  return sorted
    ? replay
    : replay.map((event, index) => ({ event, index }))
      .sort((a, b) => a.event.recordedAt - b.event.recordedAt ||
        Number(b.event.kind === "forecast") - Number(a.event.kind === "forecast") || a.index - b.index)
      .map(entry => entry.event)
}

function appendToIndex(index: HistoryIndex, incoming: ForecastHistoryEvent): boolean {
  if (checkAppendToIndex(index, incoming) === "duplicate") return false
  commitAppendToIndex(index, incoming)
  return true
}

function formatCanonicalEvent(event: ForecastHistoryEvent): string {
  if (event.kind === "forecast") {
    const { forecast } = event
    return JSON.stringify({
      kind: "forecast",
      recordedAt: event.recordedAt,
      forecast: {
        id: forecast.id,
        model: forecast.model,
        modelVersion: forecast.modelVersion,
        evidenceDigest: forecast.evidenceDigest,
        issuedAt: forecast.issuedAt,
        steps: forecast.steps.map(step => ({
          targetAt: step.targetAt,
          horizon: step.horizon,
          p10: step.p10,
          p50: step.p50,
          p90: step.p90,
        })),
      },
    })
  }
  const { outcome } = event
  return JSON.stringify({
    kind: "outcome",
    recordedAt: event.recordedAt,
    outcome: {
      id: outcome.id,
      forecastId: outcome.forecastId,
      targetAt: outcome.targetAt,
      recordedAt: outcome.recordedAt,
      value: outcome.value,
      ...(outcome.supersedes === undefined ? {} : { supersedes: outcome.supersedes }),
    },
  })
}

function orderSameTimestampOutcomes(
  ordered: ReadonlyArray<ForecastHistoryEvent>,
  start: number,
  end: number,
): ReadonlyArray<ForecastHistoryEvent> {
  const count = end - start
  const groupIds = new Set<string>()
  for (let k = start; k < end; k++) {
    const ev = ordered[k]!
    if (ev.kind === "outcome") groupIds.add(ev.outcome.id)
  }
  const dependents = new Map<string, number[]>()
  const ready: number[] = []
  for (let k = 0; k < count; k++) {
    const ev = ordered[start + k]!
    const dep = ev.kind === "outcome" ? ev.outcome.supersedes : undefined
    if (dep === undefined || !groupIds.has(dep)) {
      ready.push(k)
    } else {
      const list = dependents.get(dep)
      if (list === undefined) dependents.set(dep, [k])
      else list.push(k)
    }
  }
  const emitted = new Uint8Array(count)
  const released = new Set<string>()
  const out: ForecastHistoryEvent[] = []
  for (let head = 0; head < ready.length; head++) {
    const k = ready[head]!
    if (emitted[k]) continue
    emitted[k] = 1
    const ev = ordered[start + k]!
    out.push(ev)
    if (ev.kind === "outcome" && !released.has(ev.outcome.id)) {
      released.add(ev.outcome.id)
      const next = dependents.get(ev.outcome.id)
      if (next !== undefined) {
        for (const depIdx of next) ready.push(depIdx)
      }
    }
  }
  if (out.length < count) {
    for (let k = 0; k < count; k++) {
      if (!emitted[k]) out.push(ordered[start + k]!)
    }
  }
  return out
}
