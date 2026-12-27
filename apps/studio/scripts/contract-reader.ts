export type Token = { kind: "word" | "text" | "number" | "sign"; value: string; line: number; parts: Token[] }
export type Block = { tokens: Token[]; children: Block[]; indent: number }
export type State = "pending" | "failed"
export type Request = {
  file: string; component: string; name: string; kind: "resource" | "mutation"; source: string; line: number
  shown: Set<State>; read: boolean
}

type Sign = "yes" | "no" | "both"
type Mention = { name: string; state: State | "current"; sign: Sign }

const pair: Readonly<Record<string, string>> = { "(": ")", "[": "]", "{": "}" }
const signs = ["===", "!==", "...", "==", "!=", "<=", ">=", "=>", "->", "&&", "||", "??", "?."]
const predicates: Readonly<Record<string, Mention["state"]>> = {
  pending: "pending", pendingMore: "pending", failed: "failed", failedMore: "failed", failure: "failed", failureMore: "failed", current: "current",
}
const cases: Readonly<Record<string, Mention["state"]>> = { Pending: "pending", Failed: "failed", Ok: "current" }
const flip = (sign: Sign, by: Sign): Sign => sign === "both" || by === "both" ? "both" : sign === by ? "yes" : "no"

export function tokenize(source: string, file = "contract"): Token[] {
  const tokens: Token[] = []
  let at = 0
  let line = 1
  const fail = (what: string): never => { throw Error(`${file}:${line}: ${what}`) }
  while (at < source.length) {
    const c = source[at]!
    if (c === "\n") { line++; at++; continue }
    if (/\s/.test(c)) { at++; continue }
    if (source.startsWith("//", at)) {
      while (at < source.length && source[at] !== "\n") at++
      continue
    }
    const start = line
    if (c === "\"" || c === "`") {
      const quote = source.startsWith("\"\"\"", at) ? "\"\"\"" : c
      const parts: Token[] = []
      let value = ""
      at += quote.length
      while (!source.startsWith(quote, at)) {
        if (at >= source.length) fail("a string is not closed")
        if (source[at] === "\\") { value += source.slice(at, at + 2); at += 2; continue }
        if (c === "`" && source.startsWith("${", at)) {
          const from = at + 2
          let depth = 1
          let inner = ""
          for (at = from; depth; at++) {
            const x = source[at]
            if (x === undefined) fail("an expression in a string is not closed")
            if (inner) { if (x === "\\") at++; else if (x === inner) inner = "" }
            else if (x === "\"" || x === "`") inner = x
            else if (x === "{") depth++
            else if (x === "}") depth--
          }
          parts.push(...tokenize(source.slice(from, at - 1), file).map(token => ({ ...token, line: start })))
          value += "${}"
          continue
        }
        if (source[at] === "\n") line++
        value += source[at++]
      }
      at += quote.length
      tokens.push({ kind: "text", value, line: start, parts })
      continue
    }
    const word = /^[\p{L}_$@][\p{L}\p{N}_$]*/u.exec(source.slice(at, at + 200))?.[0]
    const number = /^\d[\d_]*(?:\.\d+)?/.exec(source.slice(at, at + 60))?.[0]
    const value = word ?? number ?? (source.startsWith("/-", at) ? "/-" : signs.find(sign => source.startsWith(sign, at)) ?? c)
    tokens.push({ kind: word ? "word" : number ? "number" : "sign", value, line, parts: [] })
    at += value.length
  }
  return tokens
}

export function readBlocks(source: string, file = "contract"): Block[] {
  const lines = source.split("\n")
  const root: Block = { tokens: [], children: [], indent: -1 }
  const open = [root]
  const closers: string[] = []
  let block: Block | undefined
  let last = 0
  for (const token of tokenize(source, file)) {
    if (!block || (token.line !== last && !closers.length)) {
      const indent = lines[token.line - 1]!.search(/\S/)
      while (open.at(-1)!.indent >= indent) open.pop()
      block = { tokens: [], children: [], indent }
      open.at(-1)!.children.push(block)
      open.push(block)
    }
    block.tokens.push(token)
    last = token.line + (token.kind === "text" ? token.value.split("\n").length - 1 : 0)
    if (token.kind !== "sign") continue
    if (pair[token.value]) closers.push(pair[token.value]!)
    else if (Object.values(pair).includes(token.value) && closers.pop() !== token.value) throw Error(`${file}:${token.line}: unbalanced ${token.value}`)
  }
  if (closers.length) throw Error(`${file}: ${closers.at(-1)} is missing`)
  const keep = (blocks: Block[]): Block[] => blocks.filter(item => item.tokens[0]!.value !== "/-").map(item => ({ ...item, children: keep(item.children) }))
  return keep(root.children)
}

export const flatten = (tokens: readonly Token[]): Token[] => tokens.flatMap(token => [token, ...flatten(token.parts)])
export const every = (blocks: readonly Block[]): Block[] => blocks.flatMap(block => [block, ...every(block.children)])
const head = (block: Block) => block.tokens[0]?.value ?? ""

export function closing(tokens: readonly Token[], open: number) {
  let depth = 0
  for (let i = open; i < tokens.length; i++) {
    if (tokens[i]!.kind !== "sign") continue
    if (pair[tokens[i]!.value]) depth++
    else if (Object.values(pair).includes(tokens[i]!.value) && !--depth) return i
  }
  throw Error("Unbalanced tokens")
}

function choosesAfter(tokens: readonly Token[], from: number) {
  for (let i = from; i < tokens.length; i++) {
    const { kind, value } = tokens[i]!
    if (kind !== "sign") continue
    if (value === "?") return true
    if (value === "=" || value === "," || value === ":") return false
    if (pair[value]) i = closing(tokens, i)
  }
  return false
}

function mentions(tokens: readonly Token[], children: readonly Block[], otherwise: boolean, derived: ReadonlyMap<string, readonly Mention[]>): Mention[] {
  const found: Mention[] = []
  const turned: boolean[] = []
  const passed: boolean[] = []
  tokens.forEach((token, i) => {
    found.push(...mentions(token.parts, [], false, derived))
    const before = tokens[i - 1]?.value
    const denied = before === "!" || before === "not"
    if (token.kind === "sign") {
      if (pair[token.value]) {
        turned.push(denied)
        passed.push(token.value === "(" && tokens[i - 1]?.kind === "word" && /^\p{Lu}/u.test(before!))
      } else if (Object.values(pair).includes(token.value)) { turned.pop(); passed.pop() }
      return
    }
    if (token.kind !== "word" || before === "." || before === "?.") return
    const wrong = turned.filter(Boolean).length % 2 === 1
    const sign = (reversed: boolean, end: number): Sign =>
      otherwise || passed.includes(true) || choosesAfter(tokens, end) ? "both" : wrong !== reversed ? "no" : "yes"
    const next = tokens[i + 1]?.value
    const target = tokens[i + 2]
    if (Object.hasOwn(predicates, token.value) && next === "(" && target?.kind === "word") {
      found.push({ name: target.value, state: predicates[token.value]!, sign: sign(denied, closing(tokens, i + 1) + 1) })
    } else if (next === "is" && target && Object.hasOwn(cases, target.value)) {
      found.push({ name: token.value, state: cases[target.value]!, sign: sign(denied, i + 3) })
    } else if (before === "match") {
      const arms = next === "{" ? tokens.slice(i + 2, closing(tokens, i + 1)) : children.flatMap(child => child.tokens.slice(0, 1))
      for (const arm of arms) if (arm.kind === "word" && Object.hasOwn(cases, arm.value))
        found.push({ name: token.value, state: cases[arm.value]!, sign: "yes" })
    } else if (next !== "=") {
      const own = sign(denied, i + 1)
      for (const mention of derived.get(token.value) ?? []) found.push({ ...mention, sign: flip(mention.sign, own) })
    }
  })
  return found
}

function shownBy(blocks: readonly Block[], derived: ReadonlyMap<string, readonly Mention[]>): Mention[] {
  return blocks.flatMap((block, i) => {
    let otherwise = false
    if (["if", "elif", "else"].includes(head(block))) for (let j = i + 1; j < blocks.length; j++) {
      const next = blocks[j]!
      if (head(next) === "else" && next.tokens[1]?.value !== "if") { otherwise = true; break }
      if (head(next) !== "elif" && head(next) !== "else") break
    }
    return [...mentions(block.tokens, block.children, otherwise, derived), ...shownBy(block.children, derived)]
  })
}

function sourceOf(tokens: readonly Token[]) {
  const open = tokens.findIndex(token => token.value === "(")
  const from = tokens.findIndex(token => token.value === "=") + 1
  return from && open > from ? tokens.slice(from, open).map(token => token.value).join("") : ""
}

export function readRequests(source: string, file: string): Request[] {
  return readBlocks(source, file).flatMap(component => {
    const declared = component.children.filter(block => ["resource", "mutation"].includes(head(block)) && block.tokens[1]?.kind === "word" &&
      ["=", "as"].includes(block.tokens[2]?.value ?? ""))
    if (!declared.length) return []
    const derived = new Map<string, readonly Mention[]>()
    for (const block of component.children) if (head(block) === "derive" && block.tokens[1])
      derived.set(block.tokens[1].value, mentions(block.tokens.slice(3), block.children, false, derived))
    const shown = shownBy(component.children.filter(block => head(block) === "view"), derived)
    return declared.map(block => {
      const name = block.tokens[1]!.value
      const states = new Set<State>()
      for (const mention of shown) if (mention.name === name) {
        if (mention.state === "current" ? mention.sign !== "yes" : mention.sign !== "no") states.add(mention.state === "failed" ? "failed" : "pending")
      }
      if (block.children.some(child => head(child) === "on" && child.tokens[1]?.value === "failed")) states.add("failed")
      const uses = component.children.filter(child => child !== block).flatMap(child => every([child])).flatMap(child => {
        const tokens = flatten(child.tokens)
        return tokens.filter((token, i) => token.kind === "word" && token.value === name && tokens[i - 1]?.value !== "." &&
          !(tokens[i - 1]?.value === "(" && Object.hasOwn(predicates, tokens[i - 2]?.value ?? "")))
      })
      return { file, component: component.tokens[1]?.value ?? "", name, kind: head(block) as Request["kind"], source: sourceOf(block.tokens),
        line: block.tokens[0]!.line, shown: states, read: uses.length > 0 }
    })
  })
}
