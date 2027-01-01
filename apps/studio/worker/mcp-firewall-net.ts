import { request as httpsRequest, type RequestOptions } from "node:https"
import type { LookupFunction } from "node:net"

const defaultTimeoutMs = 3000
const defaultMaxBytes = 16384

export type PinnedCimdOptions = {
  ca?:string|Buffer|readonly (string|Buffer)[]
  timeoutMs?:number
  maxBytes?:number
}

function fail():never { throw Error("Unavailable MCP firewall") }

function familyOf(address:string) {
  if (address.includes(":")) return 6
  if (/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(address)) return 4
  fail()
}

function pinnedLookup(hostname:string,addresses:readonly string[]):LookupFunction {
  return (requested,options,callback) => {
    if (requested !== hostname || !addresses.length) {
      callback(Error("Unavailable MCP firewall"),"",0)
      return
    }
    const address = addresses[0]!
    const family = familyOf(address)
    if (options && typeof options === "object" && "all" in options && options.all)
      callback(null,[{address,family}])
    else callback(null,address,family)
  }
}

async function readBounded(stream:AsyncIterable<Uint8Array>,maxBytes:number) {
  const chunks:Uint8Array[] = []
  let size = 0
  for await (const chunk of stream) {
    size += chunk.byteLength
    if (size > maxBytes) fail()
    chunks.push(chunk)
  }
  const bytes = new Uint8Array(size)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk,offset)
    offset += chunk.byteLength
  }
  return bytes
}

export function createPinnedCimdFetcher(options:PinnedCimdOptions = {}) {
  const timeoutMs = options.timeoutMs ?? defaultTimeoutMs
  const maxBytes = options.maxBytes ?? defaultMaxBytes
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || !Number.isInteger(maxBytes) || maxBytes < 1) fail()
  return async (url:string,init:RequestInit,addresses:readonly string[]) => {
    if (!addresses.length) fail()
    for (const address of addresses) familyOf(address)
    let parsed:URL
    try { parsed = new URL(url) } catch { fail() }
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) fail()
    const hostname = parsed.hostname.replace(/^\[|\]$/g,"")
    if (!hostname || hostname.includes(":")) fail()
    const method = (init.method ?? "GET").toUpperCase()
    if (method !== "GET") fail()
    const headers = new Headers(init.headers)
    const timeout = AbortSignal.timeout(timeoutMs)
    const signal = init.signal ? AbortSignal.any([init.signal,timeout]) : timeout
    if (signal.aborted) fail()
    const port = parsed.port ? Number(parsed.port) : 443
    if (!Number.isInteger(port) || port < 1 || port > 65535) fail()
    const fetched = await new Promise<{status:number;type:string;body:Uint8Array}>((resolve,reject) => {
      const requestOptions:RequestOptions = {
        protocol:"https:",
        hostname,
        servername:hostname,
        port,
        path:parsed.pathname + parsed.search,
        method,
        headers:Object.fromEntries(headers.entries()),
        rejectUnauthorized:true,
        agent:false,
        lookup:pinnedLookup(hostname,addresses),
      }
      if (options.ca !== undefined) requestOptions.ca = options.ca as NonNullable<RequestOptions["ca"]>
      const req = httpsRequest(requestOptions,res => {
        const status = res.statusCode ?? 0
        if (status >= 300 && status < 400) {
          res.resume()
          req.destroy()
          reject(Error("Unavailable MCP firewall"))
          return
        }
        const type = Array.isArray(res.headers["content-type"]) ? res.headers["content-type"][0] ?? "" :
          res.headers["content-type"] ?? ""
        readBounded(res,maxBytes).then(body=>resolve({status,type,body}),reject)
      })
      const abort = () => {
        req.destroy()
        reject(Error("Unavailable MCP firewall"))
      }
      signal.addEventListener("abort",abort,{once:true})
      req.on("error",reject)
      req.setTimeout(timeoutMs,abort)
      req.end()
    })
    const copy = fetched.body.slice()
    return new Response(copy.buffer.slice(copy.byteOffset,copy.byteOffset+copy.byteLength),{
      status:fetched.status,headers:fetched.type ? {"content-type":fetched.type} : {},
    })
  }
}

export const pinnedCimdFetch = createPinnedCimdFetcher()
