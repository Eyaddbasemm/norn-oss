import { join } from "node:path"
import {
  type AppError,
  Effect,
  ScriptError,
  currentProcess,
  downloadWithCurl,
  repoRoot,
  runInherit,
  runInheritChecked,
  runMain,
  unameSm,
  verifySha256,
  withTempDir,
} from "./lib/runtime.ts"

const VERSION = "0.3.0"
const ASSET = "ael-x86_64-unknown-linux-gnu.tar.gz"
const DIGEST = "77fb50379f891f3ae3923cd16dbd9d64b5da8dfcbc3b19fc58583ac9240c4b4c"

export function aelCheck(targetDir: string = "."): Effect.Effect<number, AppError> {
  return Effect.gen(function* () {
    const repo = yield* repoRoot(targetDir)
    const platform = unameSm()
    if (platform !== "Linux x86_64") {
      return yield* Effect.fail(new ScriptError({ message: `ael check: no pinned ael for ${platform}`, exitCode: 1 }))
    }
    return yield* withTempDir("norn-ael-", work =>
      Effect.gen(function* () {
        const archive = join(work, ASSET)
        yield* downloadWithCurl(`https://github.com/0xff-ai/ael/releases/download/v${VERSION}/${ASSET}`, archive)
        yield* verifySha256(archive, DIGEST)
        yield* runInheritChecked(["tar", "-xzf", archive, "-C", work, "ael"])
        return yield* runInherit([join(work, "ael"), "check", "--root", repo, "--no-daemon"])
      }),
    )
  })
}

if (import.meta.main) {
  await Effect.runPromise(runMain(aelCheck(currentProcess().argv[2])))
}
