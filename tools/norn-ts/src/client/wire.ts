import { Option, Schema } from "effect"
import type { MaskMode, MaskedField, PendingDecision, Refusal, RefusalCategory, RefusalDiagnostic, RefusalReason } from "../v2/hooks.ts"

export type JsonRecord = Readonly<Record<string, unknown>>

const numberTokens = new WeakMap<object, Map<string, string>>()

export function parseReadJson(text: string): unknown {
  return JSON.parse(text, function (this: object, key: string, value: unknown, context?: { source?: string }): unknown {
    if (typeof value === "number" && context?.source !== undefined) {
      const row = numberTokens.get(this)
      if (row === undefined) numberTokens.set(this, new Map([[key, context.source]]))
      else row.set(key, context.source)
    }
    return value
  })
}

export function exactMember(parent: object, key: string, value: unknown): unknown {
  if (typeof value !== "number") return value
  const token = numberTokens.get(parent)?.get(key)
  return token !== undefined && Object.is(value, Number(token)) ? token : value
}

export function actionReply(raw: unknown): unknown {
  function restore(parent: object, key: string, value: unknown): unknown {
    if (typeof value === "number") {
      const token = exactMember(parent, key, value)
      if (typeof token === "string") {
        return token === String(value) && (!Number.isInteger(value) || Number.isSafeInteger(value)) ? value : token
      }
      if (!Number.isSafeInteger(value)) throw new TypeError("Action result is missing exact numeric tokens")
    }
    if (Array.isArray(value)) return value.map((item, index) => restore(value, String(index), item))
    if (isRecord(value)) return Object.fromEntries(Object.entries(value).map(([field, item]) => [field, restore(value, field, item)]))
    return value
  }
  return restore({}, "", raw)
}

const Text = Schema.String
const Count = Schema.Natural
const Category = Schema.Literals(["visibility", "permission", "precondition", "conflict", "invalid", "limit", "internal"])
const Severity = Schema.Literals(["error", "warning", "info"])
const MODES = new Set<MaskMode>(["pseudonym", "redacted", "null", "last-n", "refuse"])

const ReceiptBody = Schema.Struct({
  outcome: Schema.Literals(["committed", "replayed"]),
  objectType: Text,
  objectId: Text,
  version: Count,
  receipt: Schema.Struct({ receiptHash: Text, commitSeq: Count, recordedAtMs: Count }),
})
const PendingBody = Schema.Struct({
  outcome: Schema.Literal("pending"),
  decision: Schema.Struct({ id: Text, expiresAtMs: Count }),
})
const DiagnosticBody = Schema.Struct({ severity: Severity, code: Text })

const ownEnum = Object.prototype.propertyIsEnumerable
export const isRecord = (value: unknown): value is JsonRecord => typeof value === "object" && value !== null && !Array.isArray(value)

export const field = (value: unknown, name: string): unknown => (isRecord(value) && ownEnum.call(value, name) ? value[name] : undefined)

const decoded = <A, I>(schema: Schema.Codec<A, I>) => {
  const decode = Schema.decodeUnknownOption(schema)
  return (value: unknown): A | null => Option.getOrNull(decode(value))
}
const text = (value: unknown, fallback: string): string => (typeof value === "string" ? value : fallback)
const count = (value: unknown): number | null => (typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null)
const category = decoded(Category)
const mode = (value: unknown): MaskMode | null => (typeof value === "string" && MODES.has(value as MaskMode) ? (value as MaskMode) : null)
const diagnosticHead = decoded(DiagnosticBody)
const receiptBody = decoded(ReceiptBody)
const pendingBody = decoded(PendingBody)

export const maskMode = (value: unknown): MaskMode | null => mode(value)

export const refusalCategory = (value: unknown): RefusalCategory | null => category(value)

export const clientRefusal = (code: string, message: string, category: RefusalCategory = "precondition", retryable = true): Refusal => ({
  format: "norn/refusal@2",
  retryable,
  reason: null,
  code,
  category,
  message,
  explanation: message,
})

const malformedRefusal = (): Refusal =>
  clientRefusal("transport.malformed_refusal", "the server answered with a body that is not a norn/refusal@2 document", "internal", false)

type DecodedReason = { readonly ok: true; readonly value: RefusalReason | null } | { readonly ok: false }

function decodeReason(raw: unknown, code: string): DecodedReason {
  const reason = field(raw, "reason")
  const payload = field(raw, "payload")
  if (payload !== undefined && payload !== null && (reason !== undefined || field(raw, "format") !== undefined)) return { ok: false }
  if (reason !== undefined && reason !== null) {
    if (!isRecord(reason)) return { ok: false }
    const values = field(reason, "values")
    const law = field(reason, "law")
    const subject = field(reason, "subject")
    if (!isRecord(values) || (law !== undefined && typeof law !== "string") || (subject !== undefined && typeof subject !== "string")) {
      return { ok: false }
    }
    const pin = field(reason, "pin")
    const base: RefusalReason = { law: law ?? code, subject: subject ?? "", values }
    return { ok: true, value: pin === undefined || pin === null ? base : { ...base, pin } }
  }
  if (payload === undefined || payload === null) return { ok: true, value: null }
  return isRecord(payload) ? { ok: true, value: { law: code, subject: "", values: payload } } : { ok: false }
}

function decodeDiagnostics(raw: unknown): ReadonlyArray<RefusalDiagnostic> | null {
  if (!Array.isArray(raw)) return null
  return raw.flatMap((item): ReadonlyArray<RefusalDiagnostic> => {
    const head = diagnosticHead(isRecord(item) ? { severity: field(item, "severity"), code: field(item, "code") } : undefined)
    if (head === null) return []
    const pointer = field(field(item, "span"), "pointer")
    return [{ code: head.code, severity: head.severity, message: text(field(item, "message"), head.code), span: typeof pointer === "string" ? { pointer } : null }]
  })
}

export function decodeRefusal(raw: unknown): Refusal {
  if (!isRecord(raw)) return malformedRefusal()
  const format = field(raw, "format")
  if (format !== undefined && format !== "norn/refusal@2") return malformedRefusal()
  const code = field(raw, "code")
  if (typeof code !== "string" || code.trim().length === 0 || code !== code.trim()) return malformedRefusal()
  const rawCategory = field(raw, "category")
  const decodedCategory = rawCategory === undefined ? "internal" : category(rawCategory)
  if (decodedCategory === null) return malformedRefusal()
  const rawRetryable = field(raw, "retryable")
  if (rawRetryable !== undefined && typeof rawRetryable !== "boolean") return malformedRefusal()
  const rawMessage = field(raw, "message")
  if (rawMessage !== undefined && typeof rawMessage !== "string") return malformedRefusal()
  const rawExplanation = field(raw, "explanation")
  if (rawExplanation !== undefined && typeof rawExplanation !== "string") return malformedRefusal()
  const reason = decodeReason(raw, code)
  if (!reason.ok) return malformedRefusal()
  const message = rawMessage !== undefined && rawMessage.trim().length > 0 ? rawMessage : code
  const explanation = rawExplanation !== undefined && rawExplanation.trim().length > 0 ? rawExplanation : message
  const refusal: Refusal = {
    format: "norn/refusal@2",
    retryable: rawRetryable === true,
    reason: reason.value,
    code,
    category: decodedCategory,
    message,
    explanation,
  }
  const rawDiagnostics = field(raw, "diagnostics")
  if (rawDiagnostics !== undefined && rawDiagnostics !== null && !Array.isArray(rawDiagnostics)) return malformedRefusal()
  const diagnostics = decodeDiagnostics(rawDiagnostics)
  return diagnostics === null ? refusal : { ...refusal, diagnostics }
}

/** Required fields: `outcome`, `objectType`, `objectId`, `version`, `receiptHash`, `commitSeq`, `recordedAtMs`. */
export interface ActionReceipt {
  readonly outcome: "committed" | "replayed"
  readonly objectType: string
  readonly objectId: string
  readonly version: number
  readonly receiptHash: string
  readonly commitSeq: number
  readonly recordedAtMs: number
}

const ownView = (raw: unknown, names: ReadonlyArray<string>): JsonRecord | undefined =>
  isRecord(raw) ? Object.fromEntries(names.flatMap((name) => {
    const value = field(raw, name)
    return value === undefined ? [] : [[name, value]]
  })) : undefined

export function decodeReceipt(raw: unknown): ActionReceipt | null {
  const head = ownView(raw, ["outcome", "objectType", "objectId", "version"])
  const body = receiptBody(head && { ...head, receipt: ownView(field(raw, "receipt"), ["receiptHash", "commitSeq", "recordedAtMs"]) })
  if (body === null) return null
  const { outcome, objectType, objectId, version, receipt: { receiptHash, commitSeq, recordedAtMs } } = body
  return { outcome, objectType, objectId, version, receiptHash, commitSeq, recordedAtMs }
}

export function decodePending(raw: unknown): PendingDecision | null {
  const head = ownView(raw, ["outcome"])
  const body = pendingBody(head && { ...head, decision: ownView(field(raw, "decision"), ["id", "expiresAtMs"]) })
  return body === null ? null : { id: body.decision.id, expiresAtMs: body.decision.expiresAtMs }
}

/** Required fields: `objectType`, `id`, `version`, `values`, `withheld`, `withheldProperties`, `maskedFields`. */
export interface ObjectEnvelope {
  readonly objectType: string
  readonly id: string
  readonly version: number | null
  readonly values: JsonRecord | null
  readonly withheld: boolean
  readonly withheldProperties: ReadonlyArray<string>
  readonly maskedFields: ReadonlyArray<MaskedField>
}

function decodeMasked(raw: unknown): ReadonlyArray<MaskedField> | null {
  if (raw === undefined) return []
  if (!isPlainRecord(raw)) return null
  const out: Array<MaskedField> = []
  for (const [property, entry] of Object.entries(raw)) {
    if (FORBIDDEN_MASK_KEYS.has(property) || !isPlainRecord(entry)) return null
    const decoded = decodeMaskedEntry(property, entry)
    if (decoded === null) return null
    out.push(...decoded)
  }
  return out
}

export function decodeEnvelope(raw: unknown, objectType: string, id: string): ObjectEnvelope | null {
  if (!isRecord(raw)) return null
  const withheld = field(raw, "withheld")
  const rawWithheldProperties = field(raw, "withheldProperties")
  const rawMasked = field(raw, "masked")
  if (withheld !== undefined && typeof withheld !== "boolean") return null
  if (rawWithheldProperties !== undefined && !isStringArray(rawWithheldProperties)) return null
  const maskedFields = decodeMasked(rawMasked)
  if (maskedFields === null) return null
  if (typeof withheld !== "boolean") {
    return rawWithheldProperties !== undefined || rawMasked !== undefined
      ? null
      : { objectType, id, version: null, values: raw, withheld: false, withheldProperties: [], maskedFields: [] }
  }
  const values = field(raw, "values")
  if (!withheld && !isRecord(values)) return null
  return decodeTypedEnvelope(raw, objectType, id, withheld, !withheld && isRecord(values) ? values : null, rawWithheldProperties ?? [], maskedFields)
}

/** Required fields: `count`, `approximate`. */
export interface QueryTotal {
  readonly count: number
  readonly approximate: boolean
}

/** Required fields: `records`, `next`, `total`, `quarantineCount`. */
export interface EnvelopePage {
  readonly records: ReadonlyArray<ObjectEnvelope>
  readonly next: string | null
  readonly total: QueryTotal | null
  readonly quarantineCount: number
}

export function decodePage(raw: unknown, objectType: string): EnvelopePage | null {
  const records = field(raw, "records")
  if (!Array.isArray(records)) return null
  const out: Array<ObjectEnvelope> = []
  for (const record of records) {
    const envelope = decodeEnvelope(record, objectType, text(field(record, "id"), ""))
    if (envelope === null || envelope.id === "") return null
    out.push(envelope)
  }
  const next = field(raw, "next")
  const total = field(raw, "total")
  const matched = count(field(total, "count"))
  return {
    records: out,
    next: typeof next === "string" ? next : null,
    total: matched === null ? null : { count: matched, approximate: field(total, "approximate") === true },
    quarantineCount: count(field(raw, "quarantineCount")) ?? 0,
  }
}

const MASKED_ENTRY_KEYS = new Set(["mode", "markings", "revealable"])
const FORBIDDEN_MASK_KEYS = new Set(["", "__proto__", "constructor", "prototype"])

function isPlainRecord(raw: unknown): raw is JsonRecord {
  if (!isRecord(raw)) return false
  const proto = Object.getPrototypeOf(raw)
  return proto === Object.prototype || proto === null
}

function isStringArray(raw: unknown): raw is ReadonlyArray<string> {
  return Array.isArray(raw) && raw.every((item): item is string => typeof item === "string")
}

function decodeMaskedEntry(property: string, entry: JsonRecord): ReadonlyArray<MaskedField> | null {
  const keys = Object.keys(entry)
  if (keys.length === 0 || !keys.every((k) => MASKED_ENTRY_KEYS.has(k))) return null
  const marked = mode(field(entry, "mode"))
  const rawRevealable = field(entry, "revealable")
  const rawMarkings = field(entry, "markings")
  if (marked === null || typeof rawRevealable !== "boolean") return null
  if (!Array.isArray(rawMarkings) || rawMarkings.length === 0 || !rawMarkings.every((m): m is string => typeof m === "string" && m.trim().length > 0)) return null
  return rawMarkings.map((marking): MaskedField => ({ pointer: `/${property}`, marking, revealable: rawRevealable, mode: marked }))
}

function decodeTypedEnvelope(
  raw: JsonRecord,
  objectType: string,
  id: string,
  withheld: boolean,
  values: JsonRecord | null,
  withheldProperties: ReadonlyArray<string>,
  maskedFields: ReadonlyArray<MaskedField>,
): ObjectEnvelope | null {
  const rawObjectType = field(raw, "objectType")
  if (rawObjectType !== undefined && (typeof rawObjectType !== "string" || rawObjectType.length === 0)) return null
  const rawId = field(raw, "id")
  if (rawId !== undefined && (typeof rawId !== "string" || rawId.length === 0)) return null
  const rawVersion = field(raw, "version")
  const version = rawVersion === undefined || rawVersion === null ? null : count(rawVersion)
  if (rawVersion !== undefined && rawVersion !== null && version === null) return null
  return {
    objectType: rawObjectType ?? objectType,
    id: rawId ?? id,
    version,
    values,
    withheld,
    withheldProperties,
    maskedFields,
  }
}
