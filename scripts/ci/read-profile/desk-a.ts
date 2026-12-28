import { Norn, T } from "@norn/authoring/v2"
export const desk = Norn.domain({ namespace: "desk", version: "1.0.0", scope: ["org", "environment"], access: "desk.floor" })
export const Bin = Norn.object(desk, { name: "Bin", implements: ["desk.Location"], properties: { quantity: T.int({ lo: 0, hi: 1000000 }) } })
export const Member = Norn.object(desk, { name: "Member", implements: ["desk.Person"], properties: { person: T.text({ maxBytes: 64 }), role: T.text({ maxBytes: 16 }), status: T.text({ maxBytes: 16 }), starts: T.option(T.date()), ends: T.option(T.date()) } })
export const receive = Norn.action(desk, { id: "receive", produces: { bin: Bin }, input: { qty: Bin.properties.quantity }, decide: (ctx) => ({ write: { bin: { quantity: ctx.input.qty } } }) })
export const count = Norn.action(desk, { id: "count", pins: { bin: Bin }, input: { qty: Bin.properties.quantity }, decide: (ctx) => ({ write: { bin: { quantity: ctx.input.qty } } }) })
export const join = Norn.action(desk, { id: "join", produces: { member: Member }, input: { person: Member.properties.person, role: Member.properties.role, status: Member.properties.status, starts: Member.properties.starts, ends: Member.properties.ends }, decide: (ctx) => ({ write: { member: { person: ctx.input.person, role: ctx.input.role, status: ctx.input.status, starts: ctx.input.starts, ends: ctx.input.ends } } }) })
export const change = Norn.action(desk, { id: "change", pins: { member: Member }, input: { status: Member.properties.status }, decide: (ctx) => ({ write: { member: { status: ctx.input.status } } }) })
export const floor = Norn.access(desk, { id: "floor", roles: ["clerk"] })
