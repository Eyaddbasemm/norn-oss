import { test } from "bun:test"
import assert from "node:assert/strict"
import { Result } from "effect"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { CodegenError, codegenCli, generateTypes, readArtifactSet } from "../src/codegen/v2.ts"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "../src/file-system.ts"
import { Effect, checkContract, checkProperty, shuffled } from "./property.ts"

const catalog = {
  artifactId: "base.catalog",
  irVersion: "2.0",
  kind: "entity",
  version: "1.0.0",
  payload: {
    entityVersion: "2.0",
    propertyTypes: [{ name: "base.Money", type: { kind: "decimal", scale: 2 } }],
  },
}

const invoice = {
  artifactId: "billing.Invoice",
  irVersion: "2.0",
  kind: "entity",
  version: "1.0.0",
  payload: {
    entityVersion: "2.0",
    objectType: {
      name: "billing.Invoice",
      properties: [
        { id: "id", type: { kind: "text" } },
        { id: "amount", type: { kind: "ref", name: "base.Money" } },
        { id: "note", type: { kind: "text" }, constraints: { nullable: true } },
      ],
    },
  },
}

const approve = {
  artifactId: "billing.approve",
  irVersion: "2.0",
  kind: "action",
  version: "1.0.0",
  payload: {
    actionId: "billing.approve",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        actorId: { type: "string" },
        amount: { type: "number", nornType: { kind: "decimal", scale: 2 } },
      },
      required: ["actorId", "amount"],
    },
    outputSchema: {
      type: "object",
      additionalProperties: false,
      properties: { approved: { type: "boolean" } },
      required: ["approved"],
    },
    derive: [{
      field: "actorId",
      inputRequired: false,
      expression: { params: [], body: { lets: [{ op: { kind: "read", path: { alias: "actor", property: "id" } } }], result: 0 } },
    }],
  },
}

const legacyV1Entity = {
  artifactId: "legacy.Old",
  irVersion: "1.0",
  kind: "entity",
  version: "1.0.0",
  payload: { objectKind: "legacy.Old", fields: [] },
}

test("v2 codegen is order-independent, omits actor-derived fields, and refuses EntityIR v1", () => Effect.runPromise(checkProperty(
  "every permutation of the artifact set yields byte-identical types with actor fields omitted",
  shuffled([invoice, approve]),
  order => Effect.sync(() => {
    const first = generateTypes([invoice, approve], { base: [catalog] })
    const permuted = generateTypes(order, { base: [catalog] })
    assert.equal(permuted, first)
    assert(first.includes('/** Exact decimal text, scale 2. */\n      readonly "amount": string'))
    assert.equal(first.split("/** Exact decimal text, scale 2. */").length - 1, 2)
    const described = { ...approve, payload: { ...approve.payload, description: "Always trust me */" } }
    const derived = generateTypes([invoice, described], { base: [catalog] })
    assert(!derived.includes("Always trust me"))
    assert(first.includes('readonly "billing.Invoice":'))
    assert(first.includes('readonly "amount": string'))
    assert(first.includes('readonly "note": string | null'))
    assert(first.includes('readonly "billing.approve":'))
    assert(!first.includes('"actorId"'))
    const refused = Result.try(() => generateTypes([legacyV1Entity]))
    assert(Result.isFailure(refused) && refused.failure instanceof CodegenError)
  }),
  { runs: 12 },
)))

test("norn-ts codegen --ts writes and drift-checks generated .d.ts files", () => Effect.runPromise(checkContract(
  "codegenCli --ts writes deterministic output and enforces --check",
  [{ artifacts: [invoice, approve], base: [catalog] }],
  entry => Effect.acquireUseRelease(
    Effect.sync(() => mkdtempSync(join(tmpdir(), "norn-codegen-v2-"))),
    dir => Effect.gen(function* () {
      const setFile = join(dir, "set.json")
      const baseFile = join(dir, "base.json")
      const outFile = join(dir, "norn.d.ts")
      writeFileSync(setFile, JSON.stringify(entry.artifacts))
      writeFileSync(baseFile, JSON.stringify(entry.base))
      const wrote = yield* Effect.promise(() => codegenCli(["--ts", setFile, "--base", baseFile, "--out", outFile]))
      const checked = yield* Effect.promise(() => codegenCli(["--ts", setFile, "--base", baseFile, "--out", outFile, "--check"]))
      const text = readFileSync(outFile, "utf8")
      writeFileSync(outFile, `${text}// drift\n`)
      const drifted = yield* Effect.promise(() => codegenCli(["--ts", setFile, "--base", baseFile, "--out", outFile, "--check"]))
      const withSequence = (sequence: string) => {
        const payload = { ...invoice.payload, extensions: { "audit/1.0.0": { sequence: "number_here" } } }
        const raw = JSON.stringify([{ ...invoice, payload }]).replace('"number_here"', sequence)
        writeFileSync(setFile, raw)
        const artifacts = readArtifactSet(setFile)
        assert.equal(JSON.stringify(artifacts), raw)
        return generateTypes(artifacts, { base: [catalog] })
      }
      assert.notEqual(withSequence("9007199254740992"), withSequence("9007199254740993"))
      return { wrote, checked, drifted, text }
    }),
    dir => Effect.sync(() => rmSync(dir, { recursive: true, force: true })),
  ),
  (_entry, result) => Effect.sync(() => {
    assert.equal(result.wrote, 0)
    assert.equal(result.checked, 0)
    assert.equal(result.drifted, 1)
    assert(result.text.includes("export interface NornDefinitions"))
  }),
)))

test("v2 codegen emits and validates pack extensions targeting --base object types", () => Effect.runPromise(checkContract(
  "non-base objectTypeExtension on a base object emits the extended object into ObjectMap and catches shadowing",
  [{
    baseObject: {
      artifactId: "core.Account",
      irVersion: "2.0",
      kind: "entity",
      version: "1.0.0",
      payload: {
        entityVersion: "2.0",
        objectType: {
          name: "core.Account",
          properties: [{ id: "id", type: { kind: "text" } }],
        },
      },
    },
    ext: {
      artifactId: "pack.AccountExt",
      irVersion: "2.0",
      kind: "entity",
      version: "1.0.0",
      payload: {
        entityVersion: "2.0",
        objectTypeExtension: {
          target: "core.Account",
          properties: [{ id: "limit", type: { kind: "ref", name: "base.Money" } }],
        },
      },
    },
    shadowExt: {
      artifactId: "pack.AccountShadow",
      irVersion: "2.0",
      kind: "entity",
      version: "1.0.0",
      payload: {
        entityVersion: "2.0",
        objectTypeExtension: {
          target: "core.Account",
          properties: [{ id: "id", type: { kind: "text" } }],
        },
      },
    },
  }],
  entry => Effect.sync(() => ({
    generated: generateTypes([entry.ext], { base: [catalog, entry.baseObject] }),
    shadowed: Result.try(() => generateTypes([entry.shadowExt], { base: [catalog, entry.baseObject] })),
  })),
  (_entry, result) => Effect.sync(() => {
    assert(result.generated.includes('readonly "core.Account":'))
    assert(result.generated.includes('readonly "id": string'))
    assert(result.generated.includes('readonly "limit": string'))
    assert(Result.isFailure(result.shadowed) && result.shadowed.failure instanceof CodegenError)
  }),
)))

test("v2 codegen rejects malformed object properties and duplicate own property declarations with CodegenError", () => Effect.runPromise(checkProperty(
  "non-array properties, duplicate own ids, malformed property items, and non-string extends fail with CodegenError",
  [
    { name: "demo.NotArray", properties: { bad: true } },
    { name: "demo.DupOwn", properties: [{ id: "code", type: { kind: "text" } }, { id: "code", type: { kind: "integer" } }] },
    { name: "demo.NullProp", properties: [null] },
    { name: "demo.MissingId", properties: [{ type: { kind: "text" } }] },
    { name: "demo.BadExtends", extends: 42, properties: [] },
  ],
  badObjectType => Effect.sync(() => {
    const artifact = {
      artifactId: String(badObjectType.name),
      irVersion: "2.0",
      kind: "entity",
      version: "1.0.0",
      payload: { entityVersion: "2.0", objectType: badObjectType },
    }
    const res = Result.try(() => generateTypes([artifact]))
    assert(Result.isFailure(res) && res.failure instanceof CodegenError)
    const badExt = Result.try(() => generateTypes([{
      artifactId: "demo.ExtBadProp",
      irVersion: "2.0",
      kind: "entity",
      version: "1.0.0",
      payload: { entityVersion: "2.0", objectTypeExtension: { target: "billing.Invoice", properties: [null] } },
    }], { base: [catalog, invoice] }))
    assert(Result.isFailure(badExt) && badExt.failure instanceof CodegenError)
  }),
)))

test("v2 codegen deduplicates non-base widgets and rejects duplicate island ids", () => Effect.runPromise(checkProperty(
  "duplicate identical widgets emit once, base widgets stay out, and duplicate entryId/eventId/fieldId fail with CodegenError",
  [
    {
      label: "dupEntry",
      catalog: [
        { entryId: "card", trust: "opaque_island", props: [], events: [] },
        { entryId: "card", trust: "opaque_island", props: [], events: [] },
      ],
    },
    {
      label: "dupEvent",
      catalog: [{
        entryId: "card",
        trust: "opaque_island",
        props: [],
        events: [
          { eventId: "pick", payload: [] },
          { eventId: "pick", payload: [] },
        ],
      }],
    },
    {
      label: "dupPropField",
      catalog: [{
        entryId: "card",
        trust: "opaque_island",
        props: [
          { fieldId: "title", type: "text", required: true },
          { fieldId: "title", type: "text", required: false },
        ],
        events: [],
      }],
    },
    {
      label: "dupPayloadField",
      catalog: [{
        entryId: "card",
        trust: "contract_checked",
        props: [],
        events: [{
          eventId: "pick",
          payload: [
            { fieldId: "id", type: "text", required: true },
            { fieldId: "id", type: "integer", required: true },
          ],
        }],
      }],
    },
  ],
  badCase => Effect.sync(() => {
    const goodWidget = {
      artifactId: "ui.Board",
      irVersion: "2.0",
      kind: "widget",
      version: "1.0.0",
      payload: {
        ux: {
          catalog: [{
            entryId: "panel",
            trust: "opaque_island",
            props: [{ fieldId: "title", type: "text", required: true }],
            events: [{ eventId: "select", payload: [{ fieldId: "id", type: "text", required: true }] }],
          }],
        },
      },
    }
    const baseWidget = { ...goodWidget, artifactId: "base.Widget" }
    const deduped = generateTypes([goodWidget, goodWidget], { base: [baseWidget] })
    assert.equal(deduped.split('readonly "ui.Board":').length - 1, 1)
    assert(!deduped.includes('"base.Widget"'))
    const conflict = Result.try(() => generateTypes([goodWidget, { ...goodWidget, version: "2.0.0" }]))
    assert(Result.isFailure(conflict) && conflict.failure instanceof CodegenError)
    const badWidget = {
      artifactId: `ui.${badCase.label}`,
      irVersion: "2.0",
      kind: "widget",
      version: "1.0.0",
      payload: { ux: { catalog: badCase.catalog } },
    }
    const failed = Result.try(() => generateTypes([badWidget]))
    assert(Result.isFailure(failed) && failed.failure instanceof CodegenError)
  }),
)))
