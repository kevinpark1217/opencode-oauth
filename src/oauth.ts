import { Credential, Integration } from "@opencode/plugin/effect"
import type {
  IntegrationOAuthAuthorization,
  IntegrationOAuthMethodRegistration,
} from "@opencode/plugin/effect/integration"
import { Deferred, Effect, Option, Schema, SchemaTransformation, type Scope } from "effect"
import { createServer, type ServerResponse } from "node:http"
import { failedField, quotable, toError } from "./errors.js"
import { deadline, explain, fetchJSON } from "./fetch.js"
import { discover, type PluginContext, storeBinding, type Target } from "./discovery.js"
import { type MetadataCache, metadataCache } from "./metadata.js"
import type { Options } from "./options.js"
import { endpointProblem, issuerProblem, resourceProblem } from "./url.js"

// expires_in is digits (RFC 6749 appendix A.14); some servers send them as a
// JSON string.
const DigitsAsNumber = Schema.String.check(Schema.isPattern(/^\d+$/)).pipe(
  Schema.decodeTo(Schema.Finite, SchemaTransformation.numberFromString),
)

// RFC 6749 section 5.1. expires_in is optional there, but OpenCode renews by it.
// Some servers send refresh_token: null for none.
const TokenResponse = Schema.Struct({
  access_token: Schema.NonEmptyString,
  token_type: Schema.NonEmptyString,
  expires_in: Schema.Union([Schema.Finite, DigitsAsNumber]).check(Schema.isGreaterThan(0)),
  refresh_token: Schema.optional(Schema.NullOr(Schema.NonEmptyString)),
})

const methodID = Integration.MethodID.make("oauth")
const callbackPath = "/callback"
// Ends a hung token request, and with it a renewal OpenCode stopped waiting for.
const tokenRequestTimeoutMs = 30_000

const base64url = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url")
const randomToken = () => base64url(crypto.getRandomValues(new Uint8Array(32)))

const reply = (response: ServerResponse, status: number, text: string) =>
  response
    .writeHead(status, {
      "Content-Type": "text/plain; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
    })
    .end(text)

interface Client {
  readonly clientID: string
  readonly resource: string | undefined
}

// From the options, or with none of the server's options set, from the API.
function signInTarget(host: PluginContext, options: Options, servers: MetadataCache): Effect.Effect<Target, Error> {
  const { issuer, authorizationEndpoint, tokenEndpoint, resource, scope } = options
  if (issuer !== undefined) return servers.get(issuer).pipe(Effect.map((server) => ({ server, resource, scope })))
  if (authorizationEndpoint !== undefined && tokenEndpoint !== undefined) {
    return Effect.succeed({ server: { authorizationEndpoint, tokenEndpoint }, resource, scope })
  }
  return discover(host, options, servers)
}

// Renewal goes only to the server that issued a credential (RFC 6749 section
// 10.4), for the resource it was granted for, so the credential's metadata keeps
// both. Fields this release doesn't know are kept as stored.
const recordKey = "opencode-oauth"
const IssuedBy = Schema.Struct({
  issuer: Schema.optional(Schema.String),
  tokenEndpoint: Schema.optional(Schema.String),
  resource: Schema.optional(Schema.String),
})
type IssuedBy = typeof IssuedBy.Type

const issuedBy = ({ issuer, tokenEndpoint, resource }: IssuedBy): IssuedBy => ({
  ...(issuer !== undefined ? { issuer } : { tokenEndpoint }),
  ...(resource !== undefined ? { resource } : {}),
})

// The one server a record names, if it passes the checks a configured one gets.
function serverIn({ issuer, tokenEndpoint, resource }: IssuedBy) {
  if (resource !== undefined && resourceProblem(resource) !== undefined) return undefined
  if (issuer !== undefined) return tokenEndpoint === undefined && issuerProblem(issuer) === undefined ? { issuer } : undefined
  return tokenEndpoint !== undefined && endpointProblem(tokenEndpoint) === undefined ? { tokenEndpoint } : undefined
}

// A credential from before the record renews once from the options, which
// become its record. Otherwise an option that's set must match the record, and
// one left unset defers to it.
function recorded(options: Options, current: Credential.OAuth) {
  return Effect.gen(function* () {
    const stored = current.metadata?.[recordKey]
    if (stored === undefined && options.issuer === undefined && options.tokenEndpoint === undefined) {
      return yield* Effect.fail(new Error("the credential has no record of the server that issued it; sign in again"))
    }
    const issued = stored === undefined ? issuedBy(options) : Option.getOrUndefined(Schema.decodeUnknownOption(IssuedBy)(stored))
    const server = issued && serverIn(issued)
    if (issued === undefined || server === undefined) {
      return yield* Effect.fail(new Error("the credential's record of the server that issued it is invalid; sign in again"))
    }
    if (stored === undefined) return { server, issued, metadata: { ...current.metadata, [recordKey]: issued } }
    for (const name of ["issuer", "tokenEndpoint", "resource"] as const) {
      if (options[name] !== undefined && options[name] !== issued[name]) {
        return yield* Effect.fail(new Error(`${name} has changed since this credential was signed in; sign in again`))
      }
    }
    return { server, issued, metadata: current.metadata }
  })
}

function postTokenRequest(client: Client, tokenEndpoint: string, grant: Record<string, string>) {
  const body = new URLSearchParams({ ...grant, client_id: client.clientID })
  // RFC 8707 section 2.2 lets a server limit a code or refresh token to the
  // resource it was granted for, and some refuse a request that omits it.
  if (client.resource !== undefined) body.set("resource", client.resource)
  const headers = { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" }
  return Effect.suspend(() =>
    fetchJSON(tokenEndpoint, { method: "POST", headers, body }, deadline(tokenRequestTimeoutMs)),
  ).pipe(
    Effect.mapError((failure) => {
      const code = failure.reason === "status" ? failure.error : undefined
      return new Error(`token endpoint ${explain(failure)}${quotable(code) ? `: "${code}"` : ""}`)
    }),
  )
}

// OpenCode sends the token as Bearer, and a client must not use a token type it
// doesn't understand, such as DPoP (RFC 6749 section 7.1).
function acceptTokenResponse(body: unknown) {
  return Effect.gen(function* () {
    const tokens = yield* Schema.decodeUnknownEffect(TokenResponse)(body).pipe(
      Effect.mapError((error) => {
        const field = failedField(error.issue, Object.keys(TokenResponse.fields))
        return new Error(
          field === undefined
            ? "token endpoint returned no JSON token response"
            : `token endpoint's response has no valid ${field}`,
        )
      }),
    )
    if (tokens.token_type.toLowerCase() !== "bearer") {
      const type = quotable(tokens.token_type) ? `of type "${tokens.token_type}"` : "of an unsupported type"
      return yield* Effect.fail(new Error(`token endpoint issued a token ${type}; only Bearer tokens are supported`))
    }
    return tokens
  })
}

// A refresh may omit refresh_token, which keeps the old one (RFC 6749 section 6).
function requestToken(
  client: Client,
  tokenEndpoint: string,
  grant: Record<string, string>,
  metadata: Credential.OAuth["metadata"],
  previousRefresh?: string,
) {
  return Effect.gen(function* () {
    const tokens = yield* postTokenRequest(client, tokenEndpoint, grant).pipe(Effect.flatMap(acceptTokenResponse))
    const refresh = tokens.refresh_token ?? previousRefresh
    if (refresh === undefined) {
      return yield* Effect.fail(
        new Error(
          "token endpoint returned no refresh token: grant the client one, often by adding offline_access to the scope option; " +
            'a provider that ignores offline_access without a consent prompt also needs authorizationParams { "prompt": "consent" }',
        ),
      )
    }
    return Credential.OAuth.make({
      type: "oauth",
      methodID,
      access: tokens.access_token,
      refresh,
      expires: Math.floor(Date.now() + tokens.expires_in * 1000),
      ...(metadata !== undefined ? { metadata } : {}),
    })
  })
}

// OpenCode gives a renewal 30 seconds, but this one can take longer (metadata,
// then the token request). One OpenCode stops waiting for still runs, and the
// server may rotate the refresh token after OpenCode has given up, while
// OpenCode's next try carries the old token. So this process keeps renewals
// keyed by the token they spend until OpenCode has the result, and the next try
// takes it rather than spending the old token again (RFC 6749 section 6), which
// a server may answer by revoking the active refresh token (RFC 9700 section
// 4.14.2). One OpenCode never asks about again, as after a sign-out, stays until
// the process exits.
const renewals = new Map<string, Promise<Credential.OAuth>>()

function refreshToken(options: Options, servers: MetadataCache, current: Credential.OAuth) {
  return Effect.suspend(() => {
    // The tokens this try's renewals spent.
    const spent: string[] = []
    return Effect.tryPromise({ try: () => renew(options, servers, current, spent), catch: toError }).pipe(
      // OpenCode interrupts a try it stops waiting for, so this runs only once
      // it has the result, and no renewal the try went through is needed again.
      Effect.tap(() =>
        Effect.sync(() => {
          for (const token of spent) renewals.delete(token)
        }),
      ),
    )
  })
}

async function renew(
  options: Options,
  servers: MetadataCache,
  current: Credential.OAuth,
  spent: string[],
): Promise<Credential.OAuth> {
  const kept = renewals.get(current.refresh)
  const next = await (kept ?? request(options, servers, current))
  if (next.refresh === current.refresh) return next
  spent.push(current.refresh)
  // A kept result's access token may have expired since; its refresh token is
  // the one to renew with. The spent check stops a server that hands back old
  // tokens from looping.
  const again = kept !== undefined && next.expires <= Date.now() && !spent.includes(next.refresh)
  return again ? renew(options, servers, next, spent) : next
}

function request(options: Options, servers: MetadataCache, current: Credential.OAuth): Promise<Credential.OAuth> {
  const next = Effect.runPromise(
    Effect.gen(function* () {
      const { server, issued, metadata } = yield* recorded(options, current)
      const tokenEndpoint = "issuer" in server ? (yield* servers.get(server.issuer)).tokenEndpoint : server.tokenEndpoint
      return yield* requestToken(
        { clientID: options.clientID, resource: issued.resource },
        tokenEndpoint,
        { grant_type: "refresh_token", refresh_token: current.refresh },
        metadata,
        current.refresh,
      )
    }),
  )
  renewals.set(current.refresh, next)
  const forget = () => renewals.delete(current.refresh)
  next.then((credential) => {
    if (credential.refresh === current.refresh) forget()
  }, forget)
  return next
}

function authorize(
  host: PluginContext,
  options: Options,
  { server: authServer, resource, scope }: Target,
): Effect.Effect<IntegrationOAuthAuthorization, Error, Scope.Scope> {
  return Effect.gen(function* () {
    const verifier = randomToken()
    const digest = yield* Effect.promise(() => crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)))
    const state = randomToken()
    const received = yield* Deferred.make<{ code: string; response: ServerResponse }, Error>()

    const server = createServer((request, response) => {
      const url = URL.parse(request.url ?? "/", "http://127.0.0.1")
      if (request.method !== "GET" || url?.pathname !== callbackPath) {
        reply(response, 404, "Not found")
        return
      }
      // Only the redirect carrying this attempt's state may finish it: anything
      // else on the port (another page, another process) is refused without
      // ending the sign-in or choosing the message it shows.
      if (url.searchParams.get("state") !== state) {
        reply(response, 400, "Sign-in state does not match")
        return
      }
      // From here on the redirect is this attempt's own, so a refusal ends the sign-in.
      const end = (message: string) => {
        reply(response, 400, message)
        Effect.runFork(Deferred.fail(received, new Error(message)))
      }
      const expected = authServer.issuer
      // RFC 6749 section 3.1 forbids repeating a parameter, and a repeat could
      // put a planted value ahead of the real one, such as an `iss` added to the
      // redirect URI where the server matches redirect URIs loosely. The first
      // `state` is the one compared above, so a response whose first `state` is
      // wrong got that 400 and ends nothing; only this attempt's redirect gets here.
      const repeated = ["state", "code", "error", "error_description", ...(expected === undefined ? [] : ["iss"])].find(
        (name) => url.searchParams.getAll(name).length > 1,
      )
      if (repeated !== undefined) return end(`Authorization response repeats ${repeated}`)
      // Mix-up defense (RFC 9207 section 2.4): a response naming another issuer
      // is refused, and so is one without an issuer from a server that sends it.
      // One loopback /callback serves every server, so the issuer, not the
      // redirect URI, tells servers apart: a deviation from RFC 8252 section 8.10.
      // RFC 9700 section 4.4.2.1 makes the issuer the mix-up defense, and section
      // 4.4.2.2 keeps distinct redirect URIs for when no other is available.
      const iss = url.searchParams.get("iss")
      if (expected !== undefined && (iss === null ? expected.inResponse : iss !== expected.id)) {
        return end(iss === null ? "Authorization response has no issuer" : "Authorization response came from another issuer")
      }
      const error = url.searchParams.get("error")
      const description = url.searchParams.get("error_description")
      const code = url.searchParams.get("code")
      if (error !== null || description !== null || code === null) {
        // Whatever sent the redirect wrote these words, so they're quoted rather than
        // shown as the plugin's own, and not credited to the server (RFC 9207 section 2.4).
        const named = quotable(error) ? `error "${error}"` : "an error"
        const detail = quotable(description, 256) ? `: "${description}"` : ""
        return end(
          error === null && description === null ? "No authorization code" : `Authorization response carried ${named}${detail}`,
        )
      }
      if (!Effect.runSync(Deferred.succeed(received, { code, response }))) {
        reply(response, 409, "This sign-in has already finished")
      }
    })
    // The attempt's scope closes on success, failure, cancel and expiry. close()
    // frees the port at once and lets a reply in flight reach the browser.
    yield* Effect.addFinalizer(() => Effect.sync(() => server.close()))
    const port = yield* Effect.callback<number, Error>((resume) => {
      const onError = (error: Error) => resume(Effect.fail(error))
      server.once("error", onError)
      server.listen(options.port ?? 0, "127.0.0.1", () => {
        server.off("error", onError)
        const address = server.address()
        resume(
          typeof address === "object" && address !== null
            ? Effect.succeed(address.port)
            : Effect.fail(new Error("loopback listener has no port")),
        )
      })
    })

    const redirect = `http://127.0.0.1:${port}${callbackPath}`
    const url = new URL(authServer.authorizationEndpoint)
    for (const [key, value] of Object.entries({
      ...options.authorizationParams,
      response_type: "code",
      client_id: options.clientID,
      redirect_uri: redirect,
      ...(scope !== undefined ? { scope } : {}),
      state,
      code_challenge: base64url(new Uint8Array(digest)),
      code_challenge_method: "S256",
    })) {
      url.searchParams.set(key, value)
    }
    if (resource !== undefined) url.searchParams.set("resource", resource)

    return {
      mode: "auto",
      url: url.toString(),
      instructions: "Finish signing in in your browser.",
      callback: Effect.gen(function* () {
        const { code, response } = yield* Deferred.await(received)
        const issuer = authServer.issuer?.id
        return yield* requestToken(
          { clientID: options.clientID, resource },
          authServer.tokenEndpoint,
          { grant_type: "authorization_code", code, redirect_uri: redirect, code_verifier: verifier },
          { [recordKey]: issuedBy({ issuer, tokenEndpoint: authServer.tokenEndpoint, resource }) },
        ).pipe(
          // The provider is bound to the issuer it signed in with, or to none.
          Effect.tap(() => storeBinding(host, options.provider, issuer)),
          Effect.tap(() => Effect.sync(() => reply(response, 200, "Signed in. You can close this tab."))),
          Effect.tapError((error) => Effect.sync(() => reply(response, 400, error.message))),
          Effect.onInterrupt(() => Effect.sync(() => response.destroy())),
        )
      }),
    }
  })
}

export function registration(host: PluginContext, options: Options): IntegrationOAuthMethodRegistration {
  const servers = metadataCache()
  return {
    integrationID: options.provider,
    method: { id: methodID, type: "oauth", label: "Sign in" },
    authorize: () => signInTarget(host, options, servers).pipe(Effect.flatMap((target) => authorize(host, options, target))),
    refresh: (current) => refreshToken(options, servers, current),
  }
}
