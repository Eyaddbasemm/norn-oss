import { Norn, T } from "@norn/authoring/v2"

export const bench = Norn.domain({
  namespace: "bench",
  version: "1.0.0",
  scope: ["org", "environment"],
  access: "bench.access",
})

export const BenchTimer = Norn.object(bench, {
  name: "BenchTimer",
  implements: ["core.Process"],
  properties: {
    timer_id: T.text({ maxBytes: 128 }),
    scheduled_at: T.instant(),
    fired_at: T.option(T.instant()),
  },
  lifecycle: { states: ["armed", "fired"], initial: "armed" },
})

export const fire = Norn.action(bench, {
  id: "fire",
  pins: { item: BenchTimer },
  decide: ctx => ({
    write: { item: { status: "fired", fired_at: ctx.now } },
  }),
})

export const arm = Norn.action(bench, {
  id: "arm",
  produces: { item: BenchTimer },
  input: { timer_id: T.text({ maxBytes: 128 }) },
  timers: [{ id: "auto_fire", after: "PT1S", action: fire }],
  decide: ctx => ({
    write: { item: { timer_id: ctx.input.timer_id, scheduled_at: ctx.now, fired_at: null, status: "armed" } },
  }),
})

export const access = Norn.access(bench, {
  id: "access",
  roles: ["bench_runner"],
})
