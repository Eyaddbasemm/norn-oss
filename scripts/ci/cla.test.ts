import { test } from "bun:test"
import assert from "node:assert/strict"
import { join } from "node:path"
import { existsSync, readFileSync } from "../../tools/norn-ts/src/file-system.ts"
import { Schema } from "../../tools/norn-ts/test/property.ts"
import { Effect, currentEnv, withTempDir, writeFileText } from "./lib/runtime.ts"

const Workflow = Schema.Struct({
  jobs: Schema.Struct({
    check: Schema.Struct({
      permissions: Schema.Record(Schema.String, Schema.String),
      steps: Schema.Array(
        Schema.Struct({
          env: Schema.Record(Schema.String, Schema.String),
          run: Schema.String,
        }),
      ),
    }),
    record: Schema.Struct({
      permissions: Schema.Record(Schema.String, Schema.String),
    }),
  }),
})

const text = readFileSync(join(import.meta.dir, "../../.github/workflows/cla.yml"), "utf8")
const workflow = Schema.decodeUnknownSync(Workflow)(Bun.YAML.parse(text))
const checkStep = workflow.jobs.check.steps[0]
const step = checkStep?.run ?? ""
const line = "I have read the Norn CLA v1 and agree to its applicable individual and corporate terms."
const signatures = btoa(JSON.stringify({ signedContributors: [{ name: "signed" }, { name: "signed-broken" }] }))

const bash = existsSync("/bin/bash")
  ? "/bin/bash"
  : existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : (Bun.which("bash") ?? "/bin/bash")

const baseEnv = currentEnv()
const hostPath = baseEnv["PATH"] ?? baseEnv["Path"] ?? ""

const api = `gh() {
  if [ "$1" = api ] && [ "\${2:-}" = "repos/owner/repository/contents/signatures/cla-v1.json?ref=cla-signatures" ]; then
    printf '%s\\n' "$SIGNED"
    return 0
  fi
  if [ "$1" = api ] && [ "\${2:-}" = graphql ]; then
    shift 2
    paginate=0
    slurp=0
    owner_val=""
    name_val=""
    number_val=""
    query_val=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --paginate) paginate=1; shift ;;
        --slurp) slurp=1; shift ;;
        -f)
          case "$2" in
            owner=*) owner_val=\${2#owner=} ;;
            name=*) name_val=\${2#name=} ;;
            query=*) query_val=\${2#query=} ;;
            *) return 1 ;;
          esac
          shift 2 ;;
        -F)
          case "$2" in
            number=*) number_val=\${2#number=} ;;
            *) return 1 ;;
          esac
          shift 2 ;;
        *) return 1 ;;
      esac
    done
    [ "$paginate" = 1 ] || return 1
    [ "$slurp" = 1 ] || return 1
    [ "$owner_val" = "owner" ] || return 1
    [ "$name_val" = "repository" ] || return 1
    [ "$number_val" = "7" ] || return 1
    case "$query_val" in
      *'$owner'*'$name'*'$number'*'$endCursor'*) ;;
      *) return 1 ;;
    esac
    [ "\${PAGES_UNAVAILABLE:-0}" = 0 ] || return 1
    cat "$PAGES_FILE"
    return 0
  fi
  case "$*" in
    "api repos/owner/repository/collaborators/admin/permission --jq .permission") echo admin ;;
    "api repos/owner/repository/collaborators/maintainer/permission --jq .permission") echo maintain ;;
    "api repos/owner/repository/collaborators/writer/permission --jq .permission") echo write ;;
    "api repos/owner/repository/collaborators/broken/permission --jq .permission" | "api repos/owner/repository/collaborators/signed-broken/permission --jq .permission") echo write; return 1 ;;
    "api repos/owner/repository/collaborators/"*"/permission --jq .permission") echo read ;;
    *) return 1 ;;
  esac
}
`

interface AuthorEntry {
  readonly user: { readonly login: string | null } | null
}

interface CommitNode {
  readonly commit: {
    readonly oid: string
    readonly authors: {
      readonly totalCount: number
      readonly authorPageInfo?: { readonly hasNextPage: boolean }
      readonly nodes: readonly AuthorEntry[]
    }
  }
}

interface GraphQLPage {
  readonly data?: {
    readonly repository?: {
      readonly pullRequest?: {
        readonly commits?: {
          readonly totalCount: number
          readonly pageInfo: { readonly hasNextPage: boolean; readonly endCursor: string | null }
          readonly nodes: readonly CommitNode[]
        }
      } | null
    } | null
  }
  readonly errors?: readonly { readonly message: string }[]
}

function makeCommit(
  index: number,
  authors: readonly (string | null)[],
  overrides?: {
    readonly oid?: string
    readonly totalCount?: number
    readonly hasNextPage?: boolean
    readonly omitAuthorPageInfo?: boolean
  },
): CommitNode {
  return {
    commit: {
      oid: overrides?.oid ?? String(index + 1).padStart(40, "0"),
      authors: {
        totalCount: overrides?.totalCount ?? authors.length,
        ...(overrides?.omitAuthorPageInfo ? {} : { authorPageInfo: { hasNextPage: overrides?.hasNextPage ?? false } }),
        nodes: authors.map(login => ({ user: login === null ? null : { login } })),
      },
    },
  }
}

function makePages(
  commits: readonly CommitNode[],
  options?: {
    readonly pageSize?: number
    readonly totalCount?: number
    readonly finalHasNextPage?: boolean
  },
): readonly GraphQLPage[] {
  const pageSize = options?.pageSize ?? 100
  const totalCount = options?.totalCount ?? commits.length
  const finalHasNextPage = options?.finalHasNextPage ?? false
  if (commits.length === 0) {
    return [
      {
        data: {
          repository: {
            pullRequest: {
              commits: {
                totalCount,
                pageInfo: { hasNextPage: finalHasNextPage, endCursor: null },
                nodes: [],
              },
            },
          },
        },
      },
    ]
  }
  const pages: GraphQLPage[] = []
  for (let start = 0; start < commits.length; start += pageSize) {
    const end = Math.min(start + pageSize, commits.length)
    const isLast = end >= commits.length
    pages.push({
      data: {
        repository: {
          pullRequest: {
            commits: {
              totalCount,
              pageInfo: {
                hasNextPage: isLast ? finalHasNextPage : true,
                endCursor: `cursor-${pages.length + 1}`,
              },
              nodes: commits.slice(start, end),
            },
          },
        },
      },
    })
  }
  return pages
}

function runCheck(options: {
  readonly opener: string
  readonly pages: unknown | "unavailable"
  readonly body?: string
  readonly commitCount?: string
  readonly event?: string
  readonly repository?: string
  readonly number?: string
  readonly ghScript?: string
}) {
  return Effect.runSync(
    withTempDir("norn-cla-test.", dir =>
      Effect.gen(function* () {
        const pagesPath = join(dir, "pages.json")
        const scriptPath = join(dir, "run.sh")
        if (options.pages !== "unavailable") {
          yield* writeFileText(pagesPath, JSON.stringify(options.pages))
        }
        yield* writeFileText(scriptPath, (options.ghScript ?? api) + step)
        const env: Record<string, string> = {
          PATH: hostPath,
          ...(baseEnv["SystemRoot"] ? { SystemRoot: baseEnv["SystemRoot"] } : {}),
          EVENT: options.event ?? "pull_request",
          REPOSITORY: options.repository ?? "owner/repository",
          NUMBER: options.number ?? "7",
          OPENER: options.opener,
          BODY: options.body ?? "",
          ALLOWLIST: '["allowed"]',
          SIGNED: signatures,
          PAGES_FILE: pagesPath.replaceAll("\\", "/"),
          PAGES_UNAVAILABLE: options.pages === "unavailable" ? "1" : "0",
        }
        if (options.commitCount !== undefined) {
          env["COMMIT_COUNT"] = options.commitCount
        }
        const result = Bun.spawnSync([bash, scriptPath.replaceAll("\\", "/")], { env })
        const errors = result.stderr.toString()
        const refused = Array.from(errors.matchAll(/::error::(\S+) has not signed/g), match => match[1] ?? "")
        for (const login of refused) {
          const advice = login === options.opener ? "add the signing line" : "they sign by merging a pull request of their own"
          assert.ok(errors.includes(`${login} has not signed the Norn CLA v1; ${advice}`), errors)
        }
        return {
          exitCode: result.exitCode,
          passes: result.exitCode === 0,
          refused,
          errors,
          stdout: result.stdout.toString(),
        }
      }),
    ),
  )
}

function check(opener: string, authors: readonly (string | null)[] | "unavailable", body = "") {
  const result = runCheck({
    opener,
    pages: authors === "unavailable" ? "unavailable" : makePages(authors.map((login, index) => makeCommit(index, [login]))),
    body,
    ...(authors === "unavailable" ? {} : { commitCount: String(authors.length) }),
  })
  assert.equal(
    result.errors.includes("a commit has no GitHub account as its author"),
    authors !== "unavailable" && authors.includes(null),
    result.errors,
  )
  return { passes: result.passes, refused: result.refused }
}

test("workflow contract preserves minimal permissions, env safety, merge_group, and input validation", () => {
  assert.deepEqual(workflow.jobs.check.permissions, {
    contents: "read",
    "pull-requests": "read",
  })
  assert.deepEqual(workflow.jobs.record.permissions, {
    contents: "write",
    "pull-requests": "read",
  })
  assert.equal(checkStep?.env["COMMIT_COUNT"], "${{ github.event.pull_request.commits }}")
  assert.equal(checkStep?.env["REPOSITORY"], "${{ github.repository }}")
  assert.equal(checkStep?.env["NUMBER"], "${{ github.event.pull_request.number }}")
  assert.equal(step.includes("${{"), false)
  assert.equal(step.includes("/pulls/"), false)
  assert.equal(step.includes("authorPageInfo: pageInfo { hasNextPage }"), true)
  assert.equal(step.match(/\bpageInfo\s*\{/g)?.length, 2)

  const mergeGroup = runCheck({
    opener: "",
    pages: "unavailable",
    event: "merge_group",
    repository: "",
    number: "",
    ghScript: "gh() { return 99; }\n",
  })
  assert.equal(mergeGroup.passes, true, mergeGroup.errors)

  for (const badRepo of ["", "only-owner", "a/b/c", "/repo", "owner/"]) {
    const res = runCheck({
      opener: "admin",
      pages: makePages([makeCommit(0, ["admin"])]),
      commitCount: "1",
      repository: badRepo,
      ghScript: "gh() { return 99; }\n",
    })
    assert.equal(res.passes, false)
    assert.ok(res.errors.includes("::error::"), res.errors)
  }

  for (const badNumber of ["", "0", "-1", "abc", "@file"]) {
    const res = runCheck({
      opener: "admin",
      pages: makePages([makeCommit(0, ["admin"])]),
      commitCount: "1",
      number: badNumber,
      ghScript: "gh() { return 99; }\n",
    })
    assert.equal(res.passes, false)
    assert.ok(res.errors.includes("::error::"), res.errors)
  }
}, 30_000)

test("every commit author is a collaborator with write access or has signed", () => {
  const passes = { passes: true, refused: [] }
  for (const collaborator of ["admin", "maintainer", "writer"]) {
    assert.deepEqual(check(collaborator, [collaborator]), passes)
    assert.deepEqual(check("signed", ["signed", collaborator]), passes)
    assert.deepEqual(check(collaborator, [collaborator, "signed"]), passes)
    assert.deepEqual(check(collaborator, [collaborator, "reader"]), { passes: false, refused: ["reader"] })
    assert.deepEqual(check("reader", [collaborator]), { passes: false, refused: ["reader"] })
  }
  assert.deepEqual(check("signed", ["allowed"]), passes)
  assert.deepEqual(check("admin", ["admin", "writer", "maintainer"]), passes)
  assert.deepEqual(check("reader", ["reader", "admin"], line), passes)
  assert.deepEqual(check("reader", ["reader", "other"], line), { passes: false, refused: ["other"] })
  assert.deepEqual(check("admin", ["admin", "other"], line), { passes: false, refused: ["other"] })
  assert.deepEqual(check("signed", ["signed-broken"]), passes)
  assert.deepEqual(check("signed", ["broken"]), { passes: false, refused: ["broken"] })
  assert.deepEqual(check("admin", ["admin", null]), { passes: false, refused: [] })
  assert.deepEqual(check("admin", "unavailable"), { passes: false, refused: [] })

  const withoutCommitCount = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin"]), makeCommit(1, ["signed"])]),
  })
  assert.equal(withoutCommitCount.passes, true, withoutCommitCount.errors)
}, 30_000)

test("paginates past 250 commits across multiple GraphQL pages and enforces CLA on the 251st commit", () => {
  const signed251 = Array.from({ length: 251 }, (_, index) => makeCommit(index, [index === 250 ? "signed" : "admin"]))
  const pages251 = makePages(signed251)
  assert.equal(pages251.length, 3)

  const ok = runCheck({
    opener: "admin",
    pages: pages251,
    commitCount: "251",
  })
  assert.equal(ok.passes, true, ok.errors)
  assert.deepEqual(ok.refused, [])

  const unsignedOn251 = Array.from({ length: 251 }, (_, index) => makeCommit(index, [index === 250 ? "other" : "admin"]))
  const refused = runCheck({
    opener: "admin",
    pages: makePages(unsignedOn251),
    commitCount: "251",
  })
  assert.equal(refused.passes, false)
  assert.deepEqual(refused.refused, ["other"])

  const unlinkedOn251 = Array.from({ length: 251 }, (_, index) => makeCommit(index, [index === 250 ? null : "admin"]))
  const unlinked = runCheck({
    opener: "admin",
    pages: makePages(unlinkedOn251),
    commitCount: "251",
  })
  assert.equal(unlinked.passes, false)
  assert.ok(unlinked.errors.includes("a commit has no GitHub account as its author"), unlinked.errors)

  const coauthorOn251 = Array.from({ length: 251 }, (_, index) =>
    makeCommit(index, index === 250 ? ["admin", "other"] : ["admin"]),
  )
  const refusedCoauthor = runCheck({
    opener: "admin",
    pages: makePages(coauthorOn251),
    commitCount: "251",
  })
  assert.equal(refusedCoauthor.passes, false)
  assert.deepEqual(refusedCoauthor.refused, ["other"])
}, 30_000)

test("enforces CLA on all commit co-authors including signed, unsigned, and unlinked entries", () => {
  const signedCoauthor = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin", "signed", "allowed"])]),
    commitCount: "1",
  })
  assert.equal(signedCoauthor.passes, true, signedCoauthor.errors)

  const openerCoauthorSigns = runCheck({
    opener: "reader",
    pages: makePages([makeCommit(0, ["admin", "reader"])]),
    commitCount: "1",
    body: line,
  })
  assert.equal(openerCoauthorSigns.passes, true, openerCoauthorSigns.errors)

  const unsignedCoauthor = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin", "other"])]),
    commitCount: "1",
  })
  assert.equal(unsignedCoauthor.passes, false)
  assert.deepEqual(unsignedCoauthor.refused, ["other"])

  const openerCannotSignForCoauthor = runCheck({
    opener: "reader",
    pages: makePages([makeCommit(0, ["admin", "other"])]),
    commitCount: "1",
    body: line,
  })
  assert.equal(openerCannotSignForCoauthor.passes, false)
  assert.deepEqual(openerCannotSignForCoauthor.refused, ["other"])

  const unlinkedCoauthor = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin", null])]),
    commitCount: "1",
  })
  assert.equal(unlinkedCoauthor.passes, false)
  assert.ok(unlinkedCoauthor.errors.includes("a commit has no GitHub account as its author"), unlinkedCoauthor.errors)

  const emptyLoginCoauthor = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin", ""])]),
    commitCount: "1",
  })
  assert.equal(emptyLoginCoauthor.passes, false)
  assert.ok(emptyLoginCoauthor.errors.includes("a commit has no GitHub account as its author"), emptyLoginCoauthor.errors)

  const mixedFailures = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin", "other", null])]),
    commitCount: "1",
  })
  assert.equal(mixedFailures.passes, false)
  assert.deepEqual(mixedFailures.refused, ["other"])
  assert.ok(mixedFailures.errors.includes("a commit has no GitHub account as its author"), mixedFailures.errors)

  const newlineLogin = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin", "signed\nother"])]),
    commitCount: "1",
  })
  assert.equal(newlineLogin.passes, false)
  assert.ok(newlineLogin.errors.includes("a commit has no GitHub account as its author"), newlineLogin.errors)

  const traversalLogin = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin", "../admin"])]),
    commitCount: "1",
  })
  assert.equal(traversalLogin.passes, false)
  assert.deepEqual(traversalLogin.refused, ["../admin"])
}, 30_000)

test("fails closed on truncated pagination, count mismatches, malformed pages, and incomplete or empty commit authors", () => {
  const truncatedPages = makePages(
    Array.from({ length: 100 }, (_, index) => makeCommit(index, ["admin"])),
    { totalCount: 251, finalHasNextPage: true },
  )
  const truncated = runCheck({
    opener: "admin",
    pages: truncatedPages,
    commitCount: "251",
  })
  assert.equal(truncated.passes, false)
  assert.ok(truncated.errors.includes("::error::"), truncated.errors)

  const trailingHasNextPage = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin"])], { totalCount: 1, finalHasNextPage: true }),
    commitCount: "1",
  })
  assert.equal(trailingHasNextPage.passes, false)
  assert.ok(trailingHasNextPage.errors.includes("truncated"), trailingHasNextPage.errors)

  const commitCountMismatch = runCheck({
    opener: "admin",
    pages: makePages(Array.from({ length: 250 }, (_, index) => makeCommit(index, ["admin"]))),
    commitCount: "251",
  })
  assert.equal(commitCountMismatch.passes, false)
  assert.ok(commitCountMismatch.errors.includes("commit count mismatch"), commitCountMismatch.errors)

  for (const badCount of ["abc", " ", "-1"]) {
    const res = runCheck({
      opener: "admin",
      pages: makePages([makeCommit(0, ["admin"])]),
      commitCount: badCount,
    })
    assert.equal(res.passes, false)
    assert.ok(res.errors.includes("COMMIT_COUNT"), res.errors)
  }

  const totalCountMismatch = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin"]), makeCommit(1, ["admin"])], { totalCount: 3 }),
    commitCount: "3",
  })
  assert.equal(totalCountMismatch.passes, false)
  assert.ok(totalCountMismatch.errors.includes("incomplete commit list"), totalCountMismatch.errors)

  const driftedPages: readonly GraphQLPage[] = [
    {
      data: {
        repository: {
          pullRequest: {
            commits: {
              totalCount: 2,
              pageInfo: { hasNextPage: true, endCursor: "cursor-1" },
              nodes: [makeCommit(0, ["admin"])],
            },
          },
        },
      },
    },
    {
      data: {
        repository: {
          pullRequest: {
            commits: {
              totalCount: 3,
              pageInfo: { hasNextPage: false, endCursor: "cursor-2" },
              nodes: [makeCommit(1, ["admin"])],
            },
          },
        },
      },
    },
  ]
  const drifted = runCheck({ opener: "admin", pages: driftedPages, commitCount: "2" })
  assert.equal(drifted.passes, false)
  assert.ok(drifted.errors.includes("changed during pagination"), drifted.errors)

  const duplicateOids = runCheck({
    opener: "admin",
    pages: makePages([
      makeCommit(0, ["admin"], { oid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }),
      makeCommit(1, ["admin"], { oid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }),
    ]),
    commitCount: "2",
  })
  assert.equal(duplicateOids.passes, false)
  assert.ok(duplicateOids.errors.includes("duplicate commit"), duplicateOids.errors)

  const prematureStop: readonly GraphQLPage[] = [
    {
      data: {
        repository: {
          pullRequest: {
            commits: {
              totalCount: 2,
              pageInfo: { hasNextPage: false, endCursor: "cursor-1" },
              nodes: [makeCommit(0, ["admin"])],
            },
          },
        },
      },
    },
    {
      data: {
        repository: {
          pullRequest: {
            commits: {
              totalCount: 2,
              pageInfo: { hasNextPage: false, endCursor: "cursor-2" },
              nodes: [makeCommit(1, ["admin"])],
            },
          },
        },
      },
    },
  ]
  const badMiddle = runCheck({ opener: "admin", pages: prematureStop, commitCount: "2" })
  assert.equal(badMiddle.passes, false)
  assert.ok(badMiddle.errors.includes("::error::"), badMiddle.errors)

  const graphqlErrors = runCheck({
    opener: "admin",
    pages: [{ errors: [{ message: "rate limited" }] }],
    commitCount: "1",
  })
  assert.equal(graphqlErrors.passes, false)
  assert.ok(graphqlErrors.errors.includes("GraphQL returned errors"), graphqlErrors.errors)

  for (const invalidPayload of [[], [{}], [{ data: { repository: { pullRequest: null } } }]]) {
    const res = runCheck({ opener: "admin", pages: invalidPayload, commitCount: "1" })
    assert.equal(res.passes, false)
    assert.ok(res.errors.includes("::error::"), res.errors)
  }

  const authorsHasNextPage = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin"], { totalCount: 1, hasNextPage: true })]),
    commitCount: "1",
  })
  assert.equal(authorsHasNextPage.passes, false)
  assert.ok(authorsHasNextPage.errors.includes("author pagination was truncated"), authorsHasNextPage.errors)

  const over100Authors = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin"], { totalCount: 101, hasNextPage: true })]),
    commitCount: "1",
  })
  assert.equal(over100Authors.passes, false)
  assert.ok(over100Authors.errors.includes("incomplete author list"), over100Authors.errors)

  const missingAuthorPageInfo = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin"], { omitAuthorPageInfo: true })]),
    commitCount: "1",
  })
  assert.equal(missingAuthorPageInfo.passes, false)
  assert.ok(missingAuthorPageInfo.errors.includes("author pagination was truncated"), missingAuthorPageInfo.errors)

  const incompleteAuthors = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin"], { totalCount: 2, hasNextPage: false })]),
    commitCount: "1",
  })
  assert.equal(incompleteAuthors.passes, false)
  assert.ok(incompleteAuthors.errors.includes("incomplete author list"), incompleteAuthors.errors)

  const zeroAuthors = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, [], { totalCount: 0, hasNextPage: false })]),
    commitCount: "1",
  })
  assert.equal(zeroAuthors.passes, false)
  assert.ok(zeroAuthors.errors.includes("has no authors"), zeroAuthors.errors)

  const truncatedWithoutCommitCount = runCheck({
    opener: "admin",
    pages: makePages([makeCommit(0, ["admin"])], { totalCount: 2, finalHasNextPage: true }),
  })
  assert.equal(truncatedWithoutCommitCount.passes, false)
  assert.ok(truncatedWithoutCommitCount.errors.includes("truncated"), truncatedWithoutCommitCount.errors)

  for (const badOpener of ["", "?", "admin\nother"]) {
    const res = runCheck({
      opener: badOpener,
      pages: makePages([makeCommit(0, ["admin"])]),
      commitCount: "1",
    })
    assert.equal(res.passes, false)
    assert.ok(res.errors.includes("opener"), res.errors)
  }
}, 30_000)
