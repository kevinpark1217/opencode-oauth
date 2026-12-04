import { Credential, Integration } from "@opencode/plugin/effect"
import type {
  IntegrationOAuthAuthorization,
  IntegrationOAuthMethodRegistration,
} from "@opencode/plugin/effect/integration"
import { Deferred, Effect, Option, Schema, SchemaTransformation, type Scope } from "effect"
import { createServer, type ServerResponse } from "node:http"
import { failedField, quotable, toError } from "./errors.js"
import { deadline, explain, fetchJSON, type Failure } from "./fetch.js"
import { discover, type PluginContext, storeBinding, type Target } from "./discovery.js"
import { type MetadataCache, metadataCache, type Server } from "./metadata.js"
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

// RFC 8628 section 3.2: the device authorization response. expires_in bounds the
// device_code and user_code; interval is the minimum polling period, absent when
// the server wants the default (5 seconds, RFC 8628 section 3.5).
const DeviceAuthorizationResponse = Schema.Struct({
  device_code: Schema.NonEmptyString,
  user_code: Schema.NonEmptyString,
  verification_uri: Schema.NonEmptyString,
  verification_uri_complete: Schema.optional(Schema.NonEmptyString),
  expires_in: Schema.Union([Schema.Finite, DigitsAsNumber]).check(Schema.isGreaterThan(0)),
  interval: Schema.optional(Schema.Union([Schema.Finite, DigitsAsNumber]).check(Schema.isGreaterThan(0))),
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
  const { issuer, authorizationEndpoint, deviceAuthorizationEndpoint, tokenEndpoint, resource, scope } = options
  if (issuer !== undefined) return servers.get(issuer).pipe(Effect.map((server) => ({ server, resource, scope })))
  if (authorizationEndpoint !== undefined && tokenEndpoint !== undefined) {
    return Effect.succeed({
      server: {
        authorizationEndpoint,
        ...(deviceAuthorizationEndpoint !== undefined ? { deviceAuthorizationEndpoint } : {}),
        tokenEndpoint,
      },
      resource,
      scope,
    })
  }
  // A configured device endpoint takes the place of one the metadata publishes,
  // so a server that publishes none can still be signed in with the device grant.
  return discover(host, options, servers).pipe(
    Effect.map((target) =>
      deviceAuthorizationEndpoint === undefined ? target : { ...target, server: { ...target.server, deviceAuthorizationEndpoint } },
    ),
  )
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

// The credential's record of the server that issued it, as both sign-in flows write it.
const issuedRecord = (server: Server, resource: string | undefined) => ({
  [recordKey]: issuedBy({ issuer: server.issuer?.id, tokenEndpoint: server.tokenEndpoint, resource }),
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

// The server's token response becomes a credential: the access token, the
// refresh token (kept when the server returns none, RFC 6749 section 6), and the expiry.
function makeCredential(tokens: typeof TokenResponse.Type, metadata: Credential.OAuth["metadata"], previousRefresh?: string) {
  return Effect.gen(function* () {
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

// A refresh may omit refresh_token, which keeps the old one (RFC 6749 section 6).
function requestToken(
  client: Client,
  tokenEndpoint: string,
  grant: Record<string, string>,
  metadata: Credential.OAuth["metadata"],
  previousRefresh?: string,
) {
  return postTokenRequest(client, tokenEndpoint, grant).pipe(
    Effect.flatMap(acceptTokenResponse),
    Effect.flatMap((tokens) => makeCredential(tokens, metadata, previousRefresh)),
  )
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
          issuedRecord(authServer, resource),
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

// The device authorization grant (RFC 8628): the user signs in on any device and
// enters a short code, so the browser never needs to reach this machine (the
// loopback redirect's blocker). The client polls the token endpoint for the code.
function requestDeviceAuthorization(
  clientID: string,
  authorizationParams: Record<string, string> | undefined,
  scope: string | undefined,
  resource: string | undefined,
  endpoint: string,
) {
  // The extra parameters for the authorization request, as the loopback flow sends them;
  // the grant's own parameters below take their place, which authorizationParams can't set.
  const body = new URLSearchParams(authorizationParams ?? {})
  body.set("client_id", clientID)
  if (scope !== undefined) body.set("scope", scope)
  // RFC 8707: sent with the sign-in and every token request, as the loopback flow does.
  if (resource !== undefined) body.set("resource", resource)
  const headers = { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" }
  return Effect.gen(function* () {
    const result = yield* fetchJSON(endpoint, { method: "POST", headers, body }, deadline(tokenRequestTimeoutMs)).pipe(
      Effect.mapError((failure) => {
        const code = failure.reason === "status" ? failure.error : undefined
        return new Error(`device endpoint ${explain(failure)}${quotable(code) ? `: "${code}"` : ""}`)
      }),
    )
    return yield* Schema.decodeUnknownEffect(DeviceAuthorizationResponse)(result).pipe(
      Effect.mapError((error) => {
        const field = failedField(error.issue, Object.keys(DeviceAuthorizationResponse.fields))
        return new Error(
          field === undefined
            ? "device endpoint returned no valid device authorization response"
            : `device endpoint's response has no valid ${field}`,
        )
      }),
    )
  })
}

// One outcome of polling the token endpoint for a device code (RFC 8628 section 3.5).
// The device_code is confidential: it crosses to the token endpoint only, and never
// appears in an error or a log.
type DevicePollResult =
  | { readonly kind: "tokens"; readonly body: unknown }
  | { readonly kind: "pending" }
  | { readonly kind: "slow_down" }
  | { readonly kind: "expired" }
  | { readonly kind: "error"; readonly code: string | undefined }
  | { readonly kind: "retry"; readonly failure: Failure }

function deviceTokenRequest(client: Client, tokenEndpoint: string, deviceCode: string): Effect.Effect<DevicePollResult> {
  const body = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    device_code: deviceCode,
    client_id: client.clientID,
  })
  if (client.resource !== undefined) body.set("resource", client.resource)
  const headers = { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" }
  return fetchJSON(tokenEndpoint, { method: "POST", headers, body }, deadline(tokenRequestTimeoutMs)).pipe(
    // A 2xx without an access token is a broken response, not a status to act on.
    Effect.map((result): DevicePollResult =>
      result !== null && typeof result === "object" && "access_token" in (result as object)
        ? { kind: "tokens", body: result }
        : { kind: "error", code: undefined },
    ),
    // A status carrying one of the device grant's error codes is how the server
    // steers the polling, not a failure: authorization_pending and slow_down say
    // how to keep going, expired_token and the rest end it. A status without an
    // error code, such as a bare 503, says nothing the client can act on, so it
    // counts as a transport miss: back off, and give up on the fault if it persists.
    Effect.catch((failure): Effect.Effect<DevicePollResult> => {
      if (failure.reason === "status" && failure.error !== undefined) {
        switch (failure.error) {
          case "authorization_pending":
            return Effect.succeed({ kind: "pending" })
          case "slow_down":
            return Effect.succeed({ kind: "slow_down" })
          case "expired_token":
            return Effect.succeed({ kind: "expired" })
          default:
            return Effect.succeed({ kind: "error", code: failure.error })
        }
      }
      // A transport failure, such as a brief network blip: back off and try again.
      return Effect.succeed({ kind: "retry", failure })
    }),
  )
}

// Five consecutive misses: the endpoint is broken, and waiting out the code's
// lifetime to report it as expired would hide the fault.
const missedAnswers = 5

// Polls for the device code until it is authorized, the code expires, or the
// attempt is interrupted. slow_down lengthens the wait; an endpoint that stops
// answering is backed off, and given up on with its fault named
// (RFC 8628 section 3.5).
function pollDevice(client: Client, tokenEndpoint: string, deviceCode: string, waitSeconds: number, expiresAt: number) {
  return Effect.gen(function* () {
    let interval = waitSeconds
    let wait = waitSeconds
    let misses = 0
    const expired = new Error("the device code expired before you finished signing in; sign in again")
    while (true) {
      const result = yield* deviceTokenRequest(client, tokenEndpoint, deviceCode)
      if (result.kind === "tokens") return result.body
      if (result.kind === "expired") return yield* Effect.fail(expired)
      if (result.kind === "error") {
        const code = result.code
        return yield* Effect.fail(
          new Error(
            code === undefined
              ? "token endpoint's response has no access token"
              : quotable(code)
                ? `token endpoint answered with error "${code}"`
                : "token endpoint answered with an error",
          ),
        )
      }
      if (result.kind === "retry") {
        misses += 1
        if (misses === missedAnswers) return yield* Effect.fail(new Error(`token endpoint ${explain(result.failure)}`))
        // Reduce the polling frequency, as the section requires on a missed answer.
        wait *= 2
      } else {
        misses = 0
        if (result.kind === "slow_down") interval += 5
        wait = interval
      }
      yield* Effect.sleep(wait * 1000)
      if (Date.now() >= expiresAt) return yield* Effect.fail(expired)
    }
  })
}

function device(
  host: PluginContext,
  options: Options,
  { server: authServer, resource, scope }: Target,
): Effect.Effect<IntegrationOAuthAuthorization, Error, Scope.Scope> {
  return Effect.gen(function* () {
    const endpoint = authServer.deviceAuthorizationEndpoint
    if (endpoint === undefined) {
      return yield* Effect.fail(
        new Error(
          options.issuer !== undefined
            ? "the authorization server doesn't offer the device authorization grant; sign in where the browser can reach OpenCode, or use an issuer that does"
            : "the device authorization grant needs a device endpoint; set deviceAuthorizationEndpoint, or issuer for a server that publishes it",
        ),
      )
    }
    const authorization = yield* requestDeviceAuthorization(options.clientID, options.authorizationParams, scope, resource, endpoint)
    const wait = authorization.interval ?? 5
    const expiresAt = Date.now() + authorization.expires_in * 1000
    return {
      mode: "auto",
      url: authorization.verification_uri_complete ?? authorization.verification_uri,
      instructions: `Sign in at the URL and enter the code ${authorization.user_code}.`,
      expiresAt,
      callback: Effect.gen(function* () {
        const tokens = yield* pollDevice(
          { clientID: options.clientID, resource },
          authServer.tokenEndpoint,
          authorization.device_code,
          wait,
          expiresAt,
        ).pipe(Effect.flatMap(acceptTokenResponse))
        const issuer = authServer.issuer?.id
        return yield* makeCredential(tokens, issuedRecord(authServer, resource)).pipe(
          // The provider is bound to the issuer it signed in with, or to none.
          Effect.tap(() => storeBinding(host, options.provider, issuer)),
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
    authorize: () =>
      signInTarget(host, options, servers).pipe(
        Effect.flatMap((target) =>
          options.grant === "device_code" ? device(host, options, target) : authorize(host, options, target),
        ),
      ),
    refresh: (current) => refreshToken(options, servers, current),
  }
}
