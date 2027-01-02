import { test } from "bun:test"
import assert from "node:assert/strict"
import { Agg, Norn, T } from "../src/v2/index.ts"
import { ValidationError } from "../src/validation.ts"
import { Effect, checkProperty } from "./property.ts"

const desk = Norn.domain({namespace:"desk", version:"1.0.0", scope:["org","environment"], access:"desk.read"})
const Ticket = Norn.object(desk,{
  name:"Ticket", implements:["core.Process"],
  title:"التذاكر", description:"Support requests", titleProperty:"subject", summaryColumns:["subject","rating"],
  properties:{subject:T.text({maxBytes:80}), rating:T.int({lo:1,hi:5}), source_id:T.text({maxBytes:64})},
  fields:{rating:{label:"Satisfaction"},source_id:{technical:true}},
})

test("only a declaring object owns its concept", () => {
  const Asset = Norn.object(desk, {name:"Asset", conceptId:"core.Asset", implements:["core.Resource"], properties:{code:T.text({maxBytes:64})}})
  const Device = Norn.object(desk, {name:"Device", extends:Asset, properties:{}})
  assert.equal(Asset.conceptId, "core.Asset")
  assert.equal(Object.hasOwn(Device, "conceptId"), false)
})

test("presentation keys refer to object properties or selected output columns", () => {
  const view = Norn.view(desk,{
    id:"score", from:Ticket, title:"Service quality", summaryColumns:["score"],
    fields:{score:{label:"Average satisfaction"}}, select:{score:Agg.avg("rating")},
  })
  assert.equal(Ticket.presentation?.title, "التذاكر")
  assert.equal(Ticket.presentation?.fields?.source_id?.technical, true)
  assert.deepEqual(view.presentation, {title:"Service quality",summaryColumns:["score"],fields:{score:{label:"Average satisfaction"}}})
  assert.deepEqual(view.select.score,{kind:"aggregate",fun:"avg",column:"rating"})
  const plain = Norn.view(desk,{id:"count",from:Ticket,select:{total:Agg.count()}})
  assert.equal(Object.hasOwn(plain, "presentation"), false)
  const detail = Norn.refusal(desk,{code:"closed",message:"This request is already closed.",payload:{days:T.int({lo:0,hi:30})}})
  assert.equal(detail.message,"This request is already closed.")
  assert.equal(detail.code,"desk.closed")
  const labels = Norn.lexicon(desk, {id:"reasons",entries:[
    {target:{kind:"refusal",code:"desk.closed"},label:{en:"Closed", ar:"مغلق"}},
  ]})
  assert.deepEqual(labels.entries[0]?.target,{kind:"refusal",code:"desk.closed"})
  assert.throws(() => Norn.lexicon({id:"desk.bad",entries:[
    {target:{kind:"refusal",code:"desk.BAD"},label:{en:"Invalid"}},
  ]}), /qualified code/)
  assert.equal(Object.hasOwn(Norn.refusal(desk,{code:"original"}), "message"), false)
})

test("lexicon validates non-empty identifier segments after stripping .labels", () => Effect.runPromise(checkProperty(
  "lexicon accepts valid segment ids and rejects empty, trailing-dot, or bare-namespace .labels ids",
  [
    { scoped: true, id: "reasons", expected: "desk.reasons" },
    { scoped: true, id: "reasons.labels", expected: "desk.reasons" },
    { scoped: true, id: "desk.reasons", expected: "desk.reasons" },
    { scoped: true, id: "desk.reasons.labels", expected: "desk.reasons" },
    { scoped: false, id: "desk.reasons", expected: "desk.reasons" },
    { scoped: false, id: "desk.reasons.labels", expected: "desk.reasons" },
    { scoped: true, id: "", expected: null },
    { scoped: true, id: ".labels", expected: null },
    { scoped: true, id: "desk.", expected: null },
    { scoped: true, id: "desk..labels", expected: null },
    { scoped: true, id: "desk.labels", expected: null },
    { scoped: true, id: ".reasons", expected: null },
    { scoped: true, id: "desk..reasons", expected: null },
    { scoped: true, id: "other.reasons", expected: null },
    { scoped: false, id: "", expected: null },
    { scoped: false, id: ".labels", expected: null },
    { scoped: false, id: "desk.", expected: null },
    { scoped: false, id: "desk", expected: null },
    { scoped: false, id: "desk.labels", expected: null },
    { scoped: false, id: "desk..reasons", expected: null },
  ],
  entry => Effect.sync(() => {
    if (entry.expected === null) {
      assert.throws(
        () => (entry.scoped ? Norn.lexicon(desk, { id: entry.id as never }) : Norn.lexicon({ id: entry.id })),
        ValidationError,
      )
      return
    }
    const def = entry.scoped ? Norn.lexicon(desk, { id: entry.id as never }) : Norn.lexicon({ id: entry.id })
    assert.equal(def.id, entry.expected)
  }),
)))
