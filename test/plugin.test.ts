import { describe, expect, test } from "bun:test"
import { Credential, Integration, Model, Provider } from "@opencode/plugin/effect"
import type { IntegrationEditor, IntegrationMethodRegistration } from "@opencode/plugin/effect/integration"
import type { ModelEditor } from "@opencode/plugin/effect/model"
import type { WebSearchDefinition, WebSearchEditor } from "@opencode/plugin/effect/websearch"
import { type Duration, Effect, Logger, Queue, Stream } from "effect"
import { TestClock } from "effect/testing"
import { readBaseURL } from "../src/baseurl.js"
import { transient } from "../src/fetch.js"
import { checkHost, minimumOpenCode } from "../src/host.js"
import plugin from "../src/index.js"
import type { Options } from "../src/options.js"

const options: Options = {
  provider: "example",
  clientID: "opencode",
  authorizationEndpoint: "https://auth.example/authorize",
  tokenEndpoint: "https://auth.example/token",
  scope: "openid offline_access",
  discoverModels: false,
}

type Context = Parameters<typeof plugin.effect>[0]

const app = { name: "opencode", version: "2.3.2", channel: "latest" }

describe("plugin", () => {
  test("registers one OAuth method for the provider, the same one on every rerun, and drops the key method", async () => {
    const updates: IntegrationMethodRegistration[] = []
    const removals: unknown[] = []
    const editor = {
      method: {
        update: (input: IntegrationMethodRegistration) => updates.push(input),
        remove: (integrationID: string, method: unknown) => removals.push([integrationID, method]),
      },
    } as unknown as IntegrationEditor
    const ctx = {
      app,
      options,
      integration: {
        transform: (callback: (editor: IntegrationEditor) => void) => {
          callback(editor)
          callback(editor)
          return Effect.succeed({ dispose: Effect.void })
        },
      },
    }
    await Effect.runPromise(Effect.scoped(plugin.effect(ctx as unknown as Context)))
    expect(updates).toHaveLength(2)
    expect(updates[0]).toMatchObject({ integrationID: "example", method: { id: "oauth", type: "oauth" } })
    expect(updates[1]).toBe(updates[0])
    expect(removals).toEqual([
      ["example", { type: "key" }],
      ["example", { type: "key" }],
    ])
  })

  test("refuses to load on OpenCode before 2.2.1, before any option error, quoting the host's version", async () => {
    const ctx = { app: { ...app, version: "2.2.0" }, options: { ...options, tokenEndpoint: "http://auth.example/token" } }
    const exit = await Effect.runPromiseExit(Effect.scoped(plugin.effect(ctx as unknown as Context)))
    expect(exit._tag).toBe("Failure")
    expect(String(exit)).toContain("needs OpenCode 2.2.1 or later; this host reports 2.2.0.")
    expect(String(exit)).not.toContain("tokenEndpoint")
  })

  test("refuses releases before 2.2.1, and loads on later ones and on hosts that report no release number", () => {
    for (const version of ["2.2.0", "2.1.9", "2.0.32", "1.99.99"]) expect(() => checkHost(version)).toThrow(version)
    for (const version of ["2.2.1", "2.2.10", "2.10.0", "3.0.0", "0.0.0-beta-202611220000", "local", "unknown"]) {
      expect(() => checkHost(version)).not.toThrow()
    }
  })

  test("has one minimum OpenCode: the code's, the peer range's floor and the README's", async () => {
    const manifest = await Bun.file(new URL("../package.json", import.meta.url)).json()
    expect(manifest.peerDependencies["@opencode/plugin"]).toBe(`^${minimumOpenCode}`)
    const readme = await Bun.file(new URL("../README.md", import.meta.url)).text()
    expect(readme).toContain(`**OpenCode ${minimumOpenCode} or later.**`)
  })

  test("does not load with invalid options, and says why", async () => {
    const ctx = { app, options: { ...options, tokenEndpoint: "http://auth.example/token" } }
    const exit = await Effect.runPromiseExit(Effect.scoped(plugin.effect(ctx as unknown as Context)))
    expect(exit._tag).toBe("Failure")
    expect(String(exit)).toContain("tokenEndpoint must be an https URL")
  })
})

describe("web search", () => {
  // Runs the plugin against a context whose connection resolves to `credential`,
  // and returns what it registered for web search.
  async function registerSearch(input: Options, credential: unknown) {
    const added: WebSearchDefinition[] = []
    let selection: string | false | undefined
    const editor: WebSearchEditor = {
      add: (definition) => added.push(definition),
      default: { get: () => selection, set: (value) => (selection = value) },
    }
    const ctx = {
      app,
      options: input,
      integration: {
        transform: () => Effect.succeed({ dispose: Effect.void }),
        connection: {
          active: () => Effect.succeed(credential === undefined ? undefined : { id: "connection" }),
          resolve: () => Effect.succeed(credential),
        },
      },
      websearch: {
        transform: (callback: (editor: WebSearchEditor) => void) => {
          callback(editor)
          return Effect.succeed({ dispose: Effect.void })
        },
      },
    }
    await Effect.runPromise(Effect.scoped(plugin.effect(ctx as unknown as Context)))
    return { added, selection }
  }

  test("searches with the signed-in token, and leaves the default to the config", async () => {
    const authorization: string[] = []
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (request) => {
        authorization.push(request.headers.get("authorization") ?? "")
        return Response.json({ results: [{ url: "https://example.org/", title: "Example", content: "An example" }] })
      },
    })
    try {
      const credential = Credential.OAuth.make({
        type: "oauth",
        methodID: Integration.MethodID.make("oauth"),
        access: "access-token",
        refresh: "refresh",
        expires: Date.now() + 60_000,
      })
      const { added, selection } = await registerSearch(
        { ...options, searchURL: `http://127.0.0.1:${server.port}/search` },
        credential,
      )

      expect(added.map((definition) => definition.id)).toEqual(["example"])
      expect(selection).toBeUndefined()
      const results = await Effect.runPromise(added[0]!.execute({ query: "example" }))
      expect(results).toEqual([{ url: "https://example.org/", title: "Example", content: "An example", time: {} }])
      expect(authorization).toEqual(["Bearer access-token"])
    } finally {
      server.stop(true)
    }
  })

  test("asks for a sign-in when there is no credential", async () => {
    const { added } = await registerSearch({ ...options, searchURL: "https://search.example/search" }, undefined)
    const error = await Effect.runPromise(Effect.flip(added[0]!.execute({ query: "q" })))
    expect(String(error)).toContain("not signed in: run opencode auth login example")
  })

  test("registers nothing without a searchURL", async () => {
    const { added, selection } = await registerSearch(options, undefined)
    expect(added).toEqual([])
    expect(selection).toBeUndefined()
  })
})

describe("baseURL", () => {
  test("is read as OpenCode reads it, then held to the URL rules", () => {
    process.env.OPENCODE_OAUTH_TEST_HOST = "https://llm.example/v1/"
    process.env.OPENCODE_OAUTH_TEST_EMPTY = ""
    process.env.OPENCODE_OAUTH_TEST_NESTED = "${OPENCODE_OAUTH_TEST_HOST}"
    try {
      expect(readBaseURL({ baseURL: "${OPENCODE_OAUTH_TEST_HOST}" })).toEqual({ url: "https://llm.example/v1" })
      expect(readBaseURL({ baseURL: "https://llm.example${OPENCODE_OAUTH_TEST_EMPTY}/v1//" })).toEqual({
        url: "https://llm.example/v1",
      })
      expect(readBaseURL({ baseURL: "https://bedrock.${AWS_REGION}.example", region: "eu-west-1" })).toEqual({
        url: "https://bedrock.eu-west-1.example",
      })
      expect(readBaseURL({ baseURL: "https://${OPENCODE_OAUTH_TEST_UNSET}/v1" })).toEqual({
        problem: "the provider's baseURL leaves ${OPENCODE_OAUTH_TEST_UNSET} unfilled",
      })
      expect(readBaseURL({ baseURL: "${OPENCODE_OAUTH_TEST_NESTED}" })).toEqual({
        problem: "the provider's baseURL leaves ${OPENCODE_OAUTH_TEST_HOST} unfilled",
      })
      expect(readBaseURL({ baseURL: "" })).toEqual({ problem: "the provider's baseURL is empty" })
      const insecure = "the provider's baseURL must be an https URL with a host and no user name, password or whitespace"
      expect(readBaseURL({ baseURL: "https://${OPENCODE_OAUTH_TEST_EMPTY}/v1" })).toEqual({ problem: insecure })
      expect(readBaseURL({ baseURL: "http://llm.example/v1" })).toEqual({ problem: insecure })
      expect(readBaseURL({})).toBeUndefined()
    } finally {
      delete process.env.OPENCODE_OAUTH_TEST_HOST
      delete process.env.OPENCODE_OAUTH_TEST_EMPTY
      delete process.env.OPENCODE_OAUTH_TEST_NESTED
    }
  })
})

describe("model discovery", () => {
  const providerID = Provider.ID.make("example")
  const signedIn = (id: string) => ({ type: "credential", id, label: id, method: "oauth" }) as const
  const credential = Credential.OAuth.make({
    type: "oauth",
    methodID: Integration.MethodID.make("oauth"),
    access: "access-token",
    refresh: "refresh",
    expires: Date.now() + 60_000,
  })

  // Waits in real time; the plugin's own waits run on a test clock, moved on by `adjust`.
  const pause = (ms: number) => Effect.promise(() => Bun.sleep(ms))
  const until = (done: () => boolean) =>
    Effect.gen(function* () {
      while (!done()) yield* pause(5)
    })

  // Runs the plugin against a /models answered by `respond`, with a provider that has one configured model.
  // Like OpenCode, loading or moving the provider rebuilds the models and publishes provider.updated.
  function discover(
    respond: (path: string) => Response | Promise<Response>,
    body: (harness: {
      // Each request also records the models OpenCode showed when it arrived.
      readonly requests: { readonly path: string; readonly authorization: string | null; readonly showing: string[] }[]
      // The signed-in account and the models OpenCode showed after each reload.
      readonly history: { readonly account: string; readonly models: string[] }[]
      readonly models: () => string[]
      readonly shown: () => Map<string, Model.Info>
      readonly reloaded: (count: number) => Effect.Effect<void>
      // Switches to another account, or signs out.
      readonly switchTo: (connection: ReturnType<typeof signedIn> | undefined) => Effect.Effect<void>
      readonly providerUpdated: () => Effect.Effect<void>
      readonly loadProvider: () => Effect.Effect<void>
      readonly moveProvider: (path: string) => Effect.Effect<void>
      // A step starting on a provider.
      readonly step: (provider: string) => Effect.Effect<void>
      readonly adjust: (duration: Duration.Input) => Effect.Effect<void>
      readonly resolves: () => number
      readonly logs: string[]
      readonly providerGets: () => number
      readonly releaseProviderGet: () => void
    }) => Effect.Effect<void>,
    setup: {
      readonly providerLoaded?: boolean
      readonly baseURL?: string | ((origin: string) => string)
      readonly credential?: Credential.OAuth
      // Which of OpenCode's provider lookups waits for releaseProviderGet.
      readonly holdProviderGet?: number
      // OpenCode can't hand out a token, as when renewing it fails.
      readonly noToken?: boolean
    } = {},
  ) {
    const requests: { path: string; authorization: string | null; showing: string[] }[] = []
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (request) => {
        const path = new URL(request.url).pathname
        requests.push({ path, authorization: request.headers.get("authorization"), showing: models() })
        return respond(path)
      },
    })
    let providerLoaded = setup.providerLoaded ?? true
    let active: ReturnType<typeof signedIn> | undefined = signedIn("first")
    let resolves = 0
    const logs: string[] = []
    let providerGets = 0
    let releaseProviderGet = () => {}
    const providerGetHeld = new Promise<void>((resolve) => (releaseProviderGet = resolve))
    const defaults = (model: string) => structuredClone(Model.Info.default(providerID, Model.ID.make(model)))
    const configuredOnly = () => new Map([["configured", defaults("configured")]])
    let shown = configuredOnly()
    let transform: ((editor: ModelEditor) => void) | undefined
    const history: { account: string; models: string[] }[] = []
    const models = () => [...shown.keys()]
    const origin = `http://127.0.0.1:${server.port}`
    const baseURL = typeof setup.baseURL === "function" ? setup.baseURL(origin) : (setup.baseURL ?? `${origin}/v1/`)
    const provider = { id: providerID, settings: { baseURL } }
    const editor = {
      update: (id: string, model: string, update: (draft: Model.Info) => void) => {
        if (id !== providerID) return
        const draft = shown.get(model) ?? defaults(model)
        update(draft)
        shown.set(model, draft)
      },
      provider: { get: (id: string) => (providerLoaded && id === providerID ? { provider } : undefined) },
    } as unknown as ModelEditor
    const rebuild = () => {
      shown = configuredOnly()
      transform?.(editor)
    }
    return Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const events = yield* Queue.unbounded<{ type: string; data: object }>()
          const ctx = {
            app,
            options: { ...options, discoverModels: undefined },
            integration: {
              transform: () => Effect.succeed({ dispose: Effect.void }),
              connection: {
                active: () => Effect.sync(() => active),
                resolve: () =>
                  Effect.sync(() => resolves++).pipe(
                    Effect.andThen(
                      setup.noToken
                        ? Effect.fail(new Error("renewal refused"))
                        : Effect.succeed(setup.credential ?? credential),
                    ),
                  ),
              },
            },
            provider: {
              get: () => {
                if (!providerLoaded) return Effect.fail(new Error("Provider not found"))
                if (++providerGets !== setup.holdProviderGet) return Effect.succeed({ data: provider })
                return Effect.promise(() => providerGetHeld).pipe(Effect.as({ data: provider }))
              },
            },
            model: {
              transform: (callback: (editor: ModelEditor) => void) => {
                transform = callback
                rebuild()
                return Effect.succeed({ dispose: Effect.void })
              },
              reload: () =>
                Effect.sync(() => {
                  rebuild()
                  history.push({ account: active?.id ?? "none", models: models() })
                }),
            },
            event: { subscribe: () => Stream.fromQueue(events) },
          }
          yield* plugin.effect(ctx as unknown as Context)
          const providerUpdated = () => Queue.offer(events, { type: "provider.updated", data: {} })
          yield* body({
            requests,
            history,
            models,
            shown: () => shown,
            reloaded: (count) =>
              Effect.gen(function* () {
                yield* until(() => history.length >= count)
              }),
            switchTo: (connection) =>
              Effect.gen(function* () {
                active = connection
                yield* Queue.offer(events, { type: "credential.switched", data: { integrationID: providerID } })
              }),
            providerUpdated,
            loadProvider: () => {
              providerLoaded = true
              rebuild()
              return providerUpdated()
            },
            moveProvider: (path) => {
              provider.settings.baseURL = `http://127.0.0.1:${server.port}${path}`
              rebuild()
              return providerUpdated()
            },
            step: (provider) =>
              Queue.offer(events, { type: "session.step.started", data: { model: { id: "any", providerID: provider } } }),
            adjust: (duration) => TestClock.adjust(duration),
            resolves: () => resolves,
            logs,
            providerGets: () => providerGets,
            releaseProviderGet,
          })
        }),
      ).pipe(
        Effect.provide(TestClock.layer()),
        Effect.provide(
          Logger.layer([Logger.make(({ message }) => logs.push([message].flat().join(" ")))]),
        ),
      ),
    ).finally(() => server.stop(true))
  }

  const listing = (...ids: unknown[]) => Response.json({ object: "list", data: ids })
  const unavailable = () => new Response("unavailable", { status: 503 })

  test("adds the models the config doesn't list, as if the config listed them by ID", () =>
    discover(
      () => listing({ id: "configured" }, { id: "discovered" }, { id: "" }, { name: "no id" }, { id: "discovered" }),
      ({ requests, shown, reloaded }) =>
        Effect.gen(function* () {
          yield* reloaded(1)
          expect(requests).toEqual([{ path: "/v1/models", authorization: "Bearer access-token", showing: ["configured"] }])
          expect([...shown().entries()]).toEqual([
            ["configured", Model.Info.default(providerID, Model.ID.make("configured"))],
            ["discovered", Model.Info.default(providerID, Model.ID.make("discovered"))],
          ])
        }),
    ))

  test("takes each model's context and output limit from /models, configured ones too, and only positive whole counts", () =>
    discover(
      () =>
        listing(
          { id: "configured", max_model_len: 262_144 },
          { id: "llama", meta: { n_ctx: 8192, n_ctx_train: 131_072 } },
          { id: "adapter", parent: "configured", max_model_len: null },
          { id: "odd", max_model_len: "8192", meta: { n_ctx: -1 } },
          { id: "fraction", max_model_len: 8192.5 },
          { id: "litellm", max_input_tokens: 128_000, max_output_tokens: 8192 },
          { id: "served", max_model_len: 65_536, max_input_tokens: 100 },
          { id: "odd-limits", max_input_tokens: 8192.5, max_output_tokens: "8192" },
        ),
      ({ shown, reloaded }) =>
        Effect.gen(function* () {
          yield* reloaded(1)
          const { context, output } = Model.Info.default(providerID, Model.ID.make("any")).limit
          expect([...shown()].map(([id, model]) => [id, model.limit.context, model.limit.output])).toEqual([
            ["configured", 262_144, output],
            ["llama", 8192, output],
            ["adapter", 262_144, output],
            ["odd", context, output],
            ["fraction", context, output],
            ["litellm", 128_000, 8192],
            ["served", 65_536, output],
            ["odd-limits", context, output],
          ])
        }),
    ))

  test("takes a loaded llama.cpp model's input types from /models, and keeps them once it unloads", () => {
    const answers = [
      () =>
        listing(
          { id: "vision", meta: { n_ctx: 8192 }, architecture: { input_modalities: ["text", "image"] } },
          { id: "text-only", meta: { n_ctx: 8192 }, architecture: { input_modalities: ["text"] } },
          { id: "unloaded", architecture: { input_modalities: ["text"] } },
          { id: "no-text", meta: {}, architecture: { input_modalities: ["image"] } },
          { id: "odd", meta: {}, architecture: { input_modalities: "text" } },
        ),
      () =>
        listing(
          { id: "vision", meta: { n_ctx: 8192 }, architecture: { input_modalities: ["text"] } },
          { id: "text-only", architecture: { input_modalities: ["text", "image"] } },
          { id: "unloaded", meta: { n_ctx: 4096 }, architecture: { input_modalities: ["text", "audio"] } },
        ),
    ]
    return discover(
      () => answers.shift()!(),
      ({ requests, shown, reloaded, step, adjust }) =>
        Effect.gen(function* () {
          yield* reloaded(1)
          const input = () => [...shown()].map(([id, model]) => [id, model.capabilities.input])
          const { input: defaults } = Model.Info.default(providerID, Model.ID.make("any")).capabilities
          expect(input()).toEqual([
            ["configured", defaults],
            ["vision", ["text", "image"]],
            ["text-only", ["text"]],
            ["unloaded", defaults],
            ["no-text", defaults],
            ["odd", defaults],
          ])
          yield* step("example")
          yield* pause(20)
          yield* adjust("30 seconds")
          yield* until(() => requests.length >= 2)
          yield* reloaded(2)
          expect(input()).toEqual([
            ["configured", defaults],
            ["vision", ["text"]],
            ["text-only", ["text"]],
            ["unloaded", ["text", "audio"]],
            ["no-text", defaults],
            ["odd", defaults],
          ])
        }),
    )
  })

  test("loads without waiting for /models", () =>
    discover(
      () => new Promise<Response>(() => {}),
      ({ models }) =>
        Effect.sync(() => {
          expect(models()).toEqual(["configured"])
        }),
    ))

  test("lists the models once OpenCode has loaded the provider", () =>
    discover(
      () => listing({ id: "discovered" }),
      ({ requests, models, reloaded, loadProvider }) =>
        Effect.gen(function* () {
          yield* pause(20)
          expect(requests).toEqual([])
          yield* loadProvider()
          yield* reloaded(1)
          expect(models()).toEqual(["configured", "discovered"])
        }),
      { providerLoaded: false },
    ))

  test("lists once per account, however often the providers update", () =>
    discover(
      () => listing({ id: "discovered" }),
      ({ requests, reloaded, switchTo, providerUpdated }) =>
        Effect.gen(function* () {
          yield* reloaded(1)
          yield* providerUpdated()
          yield* providerUpdated()
          yield* switchTo(signedIn("second"))
          yield* reloaded(3)
          expect(requests.map((request) => request.path)).toEqual(["/v1/models", "/v1/models"])
        }),
    ))

  test("never shows one account's models to another", () => {
    let calls = 0
    return discover(
      () => (++calls === 1 ? listing({ id: "discovered" }) : unavailable()),
      ({ requests, models, reloaded, switchTo }) =>
        Effect.gen(function* () {
          yield* reloaded(1)
          expect(models()).toEqual(["configured", "discovered"])
          yield* switchTo(signedIn("second"))
          yield* until(() => requests.length >= 2)
          expect(requests[1]!.showing).toEqual(["configured"])
          expect(models()).toEqual(["configured"])
        }),
    )
  })

  test("drops a list that arrives after the account switched", () => {
    let release = () => {}
    const held = new Promise<void>((resolve) => (release = resolve))
    let calls = 0
    return discover(
      () => (++calls === 1 ? held.then(() => listing({ id: "first-model" })) : listing({ id: "second-model" })),
      ({ requests, history, models, reloaded, switchTo }) =>
        Effect.gen(function* () {
          yield* until(() => requests.length >= 1)
          yield* switchTo(signedIn("second"))
          release()
          yield* reloaded(1)
          expect(history.filter((entry) => entry.models.includes("first-model"))).toEqual([])
          expect(models()).toEqual(["configured", "second-model"])
        }),
    )
  })

  test("drops a list whose last look at the account comes after the switch", () => {
    let release = () => {}
    const held = new Promise<void>((resolve) => (release = resolve))
    let calls = 0
    return discover(
      () => (++calls === 1 ? held.then(() => listing({ id: "first-model" })) : new Response("none", { status: 404 })),
      ({ requests, history, switchTo, providerGets, releaseProviderGet }) =>
        Effect.gen(function* () {
          yield* until(() => requests.length >= 1)
          release()
          yield* until(() => providerGets() >= 2)
          yield* switchTo(signedIn("second"))
          yield* until(() => requests.length >= 2)
          releaseProviderGet()
          yield* pause(20)
          expect(history.filter((entry) => entry.models.includes("first-model"))).toEqual([])
        }),
      { holdProviderGet: 2 },
    )
  })

  test("lists again from a new baseURL, without showing the old one's models", () =>
    discover(
      (path) => listing({ id: path === "/v1/models" ? "old-model" : "new-model" }),
      ({ models, reloaded, moveProvider }) =>
        Effect.gen(function* () {
          yield* reloaded(1)
          expect(models()).toEqual(["configured", "old-model"])
          yield* moveProvider("/v2")
          expect(models()).toEqual(["configured"])
          yield* reloaded(3)
          expect(models()).toEqual(["configured", "new-model"])
        }),
    ))

  test("lists from a baseURL with a variable, again when it changes, and stays loaded when one goes unset", async () => {
    process.env.OPENCODE_OAUTH_TEST_API = "v1/"
    try {
      await discover(
        (path) => listing({ id: path === "/v1/models" ? "old-model" : "new-model" }),
        ({ requests, models, reloaded, moveProvider, providerUpdated }) =>
          Effect.gen(function* () {
            yield* reloaded(1)
            expect(requests.map((request) => request.path)).toEqual(["/v1/models"])
            expect(models()).toEqual(["configured", "old-model"])
            process.env.OPENCODE_OAUTH_TEST_API = "v2"
            yield* providerUpdated()
            yield* reloaded(3)
            expect(requests.map((request) => request.path)).toEqual(["/v1/models", "/v2/models"])
            expect(models()).toEqual(["configured", "new-model"])
            yield* moveProvider("/${OPENCODE_OAUTH_TEST_UNSET}")
            expect(models()).toEqual(["configured"])
            yield* reloaded(4)
            expect(models()).toEqual(["configured"])
            expect(requests).toHaveLength(2)
          }),
        { baseURL: (origin) => `${origin}/\${OPENCODE_OAUTH_TEST_API}` },
      )
    } finally {
      delete process.env.OPENCODE_OAUTH_TEST_API
    }
  })

  test("lists again after a step on this provider, at most every 30 seconds, and not after another provider's", () =>
    discover(
      () => listing({ id: "discovered" }),
      ({ requests, history, reloaded, step, adjust }) =>
        Effect.gen(function* () {
          yield* reloaded(1)
          yield* step("another")
          yield* pause(20)
          yield* adjust("30 seconds")
          yield* pause(20)
          expect(requests).toHaveLength(1)
          yield* step("example")
          yield* until(() => requests.length >= 2)
          yield* pause(20)
          yield* step("example")
          yield* step("example")
          yield* pause(20)
          expect(requests).toHaveLength(2)
          yield* adjust("30 seconds")
          yield* until(() => requests.length >= 3)
          yield* pause(20)
          expect(requests).toHaveLength(3)
          expect(history).toHaveLength(1)
        }),
    ))

  test("keeps each model and what it last reported for the account and baseURL, and reloads only on a change", () => {
    const answers = [
      () => listing({ id: "llama", meta: { n_ctx: 8192 } }, { id: "adapter" }, { id: "litellm", max_output_tokens: 4096 }),
      () =>
        listing(
          { id: "llama", meta: { n_ctx: 16_384 } },
          { id: "added", max_model_len: 4096 },
          { id: "litellm", max_output_tokens: 2048 },
        ),
      () => listing({ id: "llama" }, { id: "litellm" }),
    ]
    return discover(
      () => answers.shift()!(),
      ({ requests, history, shown, reloaded, step, adjust }) =>
        Effect.gen(function* () {
          yield* reloaded(1)
          for (const count of [2, 3]) {
            yield* step("example")
            yield* pause(20)
            yield* adjust("30 seconds")
            yield* until(() => requests.length >= count)
            yield* pause(20)
          }
          expect(history).toHaveLength(2)
          const { context, output } = Model.Info.default(providerID, Model.ID.make("any")).limit
          expect([...shown()].map(([id, model]) => [id, model.limit.context, model.limit.output])).toEqual([
            ["configured", context, output],
            ["llama", 16_384, output],
            ["adapter", context, output],
            ["litellm", context, 2048],
            ["added", 4096, output],
          ])
        }),
    )
  })

  test("retries a listing that can pass with the token it started with, 30 seconds after each try", () => {
    const answers = [
      () => new Response("origin down", { status: 520 }),
      unavailable,
      () => listing({ id: "discovered" }),
    ]
    return discover(
      () => (answers.length > 1 ? answers.shift()! : answers[0]!)(),
      ({ requests, models, reloaded, step, adjust, resolves, logs }) =>
        Effect.gen(function* () {
          for (const count of [1, 2]) {
            yield* until(() => requests.length >= count)
            yield* pause(20)
            expect(logs).toEqual(
              ["/models answered 520", "/models answered 503"]
                .slice(0, count)
                .map((problem) => `model discovery failed: ${problem}`),
            )
            yield* step("example")
            yield* pause(20)
            yield* adjust("29 seconds")
            yield* pause(20)
            expect(requests).toHaveLength(count)
            yield* adjust("1 second")
          }
          yield* reloaded(1)
          expect(models()).toEqual(["configured", "discovered"])
          expect(resolves()).toBe(1)
          expect(requests.map((request) => request.authorization)).toEqual(Array(3).fill("Bearer access-token"))
          yield* step("example")
          yield* pause(20)
          expect(requests).toHaveLength(3)
          yield* adjust("30 seconds")
          yield* until(() => requests.length >= 4)
          expect(resolves()).toBe(2)
        }),
    )
  })

  test("tries at most every 30 seconds after use, even when OpenCode can't hand out a token", () =>
    discover(
      () => listing({ id: "discovered" }),
      ({ step, adjust, resolves }) =>
        Effect.gen(function* () {
          yield* until(() => resolves() >= 1)
          yield* step("example")
          yield* pause(20)
          expect(resolves()).toBe(1)
          yield* adjust("30 seconds")
          yield* until(() => resolves() >= 2)
        }),
      { noToken: true },
    ))

  test("stops listing at sign-out", () =>
    discover(unavailable, ({ requests, switchTo, adjust }) =>
      Effect.gen(function* () {
        yield* until(() => requests.length >= 1)
        yield* switchTo(undefined)
        for (let seconds = 0; seconds < 90; seconds += 30) {
          yield* pause(20)
          yield* adjust("30 seconds")
        }
        yield* pause(20)
        expect(requests).toHaveLength(1)
      }),
    ))

  test("stops retrying before the token expires, logs once, and never retries what can't pass", async () => {
    // On the test clock, which starts at 0.
    const expiring = Credential.OAuth.make({ ...credential, expires: 70_000 })
    const tries = (respond: () => Response, setup = {}) => {
      let requests = 0
      let logged = 0
      return discover(
        () => (requests++, respond()),
        ({ adjust, logs }) =>
          Effect.gen(function* () {
            for (let seconds = 0; seconds < 180; seconds += 30) {
              yield* pause(20)
              yield* adjust("30 seconds")
            }
            logged = logs.length
          }),
        setup,
      ).then(() => [requests, logged])
    }
    expect(await tries(unavailable, { credential: expiring })).toEqual([3, 1])
    expect(await tries(() => new Response("not found", { status: 404 }))).toEqual([1, 1])
  })

  test("retries only a failure that may pass", () => {
    const statuses = [408, 429, 500, 503, 520, 400, 401, 403, 404, 409]
    expect(statuses.filter((status) => transient({ reason: "status", status, error: undefined }))).toEqual([
      408, 429, 500, 503, 520,
    ])
    const reasons = [
      "unreachable",
      "redirect",
      "not JSON",
      "too large",
      "undecodable",
      "untrusted",
      "invalid certificate",
    ] as const
    expect(reasons.filter((reason) => transient({ reason }))).toEqual(["unreachable"])
    expect(transient({ reason: "timeout", seconds: 10 })).toBe(true)
  })

  test("never sends the token to a plain http provider", async () => {
    const original = globalThis.fetch
    const fetched: string[] = []
    globalThis.fetch = Object.assign(
      (input: string | URL | Request, init?: RequestInit) => {
        fetched.push(String(input instanceof Request ? input.url : input))
        return original(input, init)
      },
      { preconnect: original.preconnect },
    )
    try {
      await discover(
        () => listing({ id: "discovered" }),
        ({ models }) =>
          Effect.gen(function* () {
            yield* pause(50)
            expect(fetched).toEqual([])
            expect(models()).toEqual(["configured"])
          }),
        { baseURL: "http://llm.example/v1" },
      )
    } finally {
      globalThis.fetch = original
    }
  })
})
