import { type Plugin, Provider } from "@opencode/plugin/effect"
import { Clock, Duration, Effect, FiberHandle, Option, Queue, Schedule, Schema, Stream } from "effect"
import { readBaseURL } from "./baseurl.js"
import { explain, type Failure, getJSON, transient } from "./fetch.js"

const ModelList = Schema.Struct({ data: Schema.Array(Schema.Unknown) })
const isModel = Schema.is(Schema.Struct({ id: Schema.NonEmptyString }))

const Tokens = Schema.Int.check(Schema.isGreaterThan(0))
// The context the server serves: vLLM and SGLang report it as max_model_len, llama.cpp as meta.n_ctx (its
// n_ctx_train is the model's training context).
const hasMaxModelLen = Schema.is(Schema.Struct({ max_model_len: Tokens }))
const hasNCtx = Schema.is(Schema.Struct({ meta: Schema.Struct({ n_ctx: Tokens }) }))
const contextOf = (model: object) =>
  hasMaxModelLen(model) ? model.max_model_len : hasNCtx(model) ? model.meta.n_ctx : undefined
// vLLM and SGLang list a LoRA adapter without one, naming the base model it runs on as its parent.
const isAdapter = Schema.is(Schema.Struct({ parent: Schema.NonEmptyString }))
// LiteLLM reports the limits its model map or config knows. The input limit can be below the full window where the
// provider reserves room for output, so as the context it usually errs on the safe side; as limit.input it would leave
// OpenCode's room for output on the default context.
const hasMaxInputTokens = Schema.is(Schema.Struct({ max_input_tokens: Tokens }))
const hasMaxOutputTokens = Schema.is(Schema.Struct({ max_output_tokens: Tokens }))
// llama.cpp reports the input types of a loaded model, which it lists with meta. Its router reports ["text"] for a
// model it hasn't loaded, unless it finds a projector offline; before llama.cpp PR 29987 it kept that guess for a
// loaded model too. A list without text isn't a chat model's input.
const hasInputTypes = Schema.is(
  Schema.Struct({
    meta: Schema.Record(Schema.String, Schema.Unknown),
    architecture: Schema.Struct({ input_modalities: Schema.Array(Schema.String) }),
  }),
)
const inputTypesOf = (model: object) =>
  hasInputTypes(model) && model.architecture.input_modalities.includes("text")
    ? model.architecture.input_modalities
    : undefined

const listTimeoutMs = 10_000
// How often a listing after use or a retry may run, as OpenCode lists its local servers.
const interval = Duration.seconds(30)
// While the token the listing started with lasts.
const retries = (expires: number) =>
  Schedule.spaced(interval).pipe(Schedule.while(({ now, duration }) => now + Duration.toMillis(duration) < expires))

interface Listed {
  readonly id: string
  readonly context: number | undefined
  readonly output: number | undefined
  readonly inputTypes: readonly string[] | undefined
}

function readModels(body: unknown) {
  return Schema.decodeUnknownEffect(ModelList)(body).pipe(
    Effect.mapError(() => new Error("/models returned no model list")),
    Effect.map(({ data }): Listed[] => {
      const models = data.filter(isModel)
      const sizes = new Map(models.map((model) => [model.id, contextOf(model)]))
      return models.map((model) => ({
        id: model.id,
        context:
          sizes.get(model.id) ??
          (isAdapter(model) ? sizes.get(model.parent) : undefined) ??
          (hasMaxInputTokens(model) ? model.max_input_tokens : undefined),
        output: hasMaxOutputTokens(model) ? model.max_output_tokens : undefined,
        inputTypes: inputTypesOf(model),
      }))
    }),
  )
}

export function discoverModels(ctx: Plugin.Context, providerID: string) {
  return Effect.gen(function* () {
    // What was listed for one account at one baseURL; it shows only while both still apply.
    let found: { readonly key: string; readonly baseURL: string; readonly entries: readonly Listed[] } | undefined
    let listedFor: string | undefined
    let lastListed = Number.NEGATIVE_INFINITY
    let lastFailure: string | undefined
    // The one listing running or waiting.
    const listing = yield* FiberHandle.make<void, never>()

    // OpenCode applies the config's providers after plugins' provider transforms, so models are added in the model
    // chain. A new model starts from OpenCode's model defaults. The config's model entries apply later in the same
    // chain, field by field, so a model the config lists takes what /models reported too, unless its entry sets it.
    yield* ctx.model.transform((models) => {
      const read = readBaseURL(models.provider.get(providerID)?.provider.settings)
      if (!found || !read || !("url" in read) || found.baseURL !== read.url) return
      for (const { id, context, output, inputTypes } of found.entries)
        models.update(providerID, id, (model) => {
          if (context) model.limit.context = context
          if (output) model.limit.output = output
          if (inputTypes) model.capabilities.input = [...inputTypes]
        })
    })

    // The signed-in account and the provider's baseURL, once OpenCode has loaded the provider.
    const target = Effect.gen(function* () {
      const connection = yield* ctx.integration.connection.active(providerID)
      if (connection?.type !== "credential") return undefined
      const provider = yield* ctx.provider.get({ providerID: Provider.ID.make(providerID) }).pipe(Effect.option)
      const baseURL = readBaseURL(Option.getOrUndefined(provider)?.data.settings)
      if (!baseURL) return undefined
      return { connection, baseURL, key: `${connection.id} ${"url" in baseURL ? baseURL.url : baseURL.problem}` }
    })
    type Target = NonNullable<Effect.Success<typeof target>>

    // Logs a failure as it happens, and not again for the same reason until a listing succeeds or the account or
    // baseURL changes.
    const warn = (message: string) => {
      if (message === lastFailure) return Effect.void
      lastFailure = message
      return Effect.logWarning(`model discovery failed: ${message}`)
    }
    const problem = (failure: Failure) => `/models ${explain(failure)}`

    // Retries reuse the token and never ask again, since resolve() renews one close to expiry.
    const list = (to: Target) =>
      Effect.gen(function* () {
        if ("problem" in to.baseURL) return yield* Effect.fail(new Error(to.baseURL.problem))
        const baseURL = to.baseURL.url
        const credential = yield* ctx.integration.connection.resolve(to.connection)
        if (credential?.type !== "oauth") return undefined
        const body = yield* getJSON(new URL(`${baseURL}/models`), credential.access, listTimeoutMs).pipe(
          Effect.tapError((failure) => warn(problem(failure))),
          Effect.retry({ schedule: retries(credential.expires), while: transient }),
          Effect.mapError((failure) => new Error(problem(failure))),
        )
        return { baseURL, entries: yield* readModels(body) }
      })

    // For one account and baseURL, a listing only adds models and updates what they report. llama.cpp's router
    // reports a model's size, and the input types that count, only while the model is loaded, and a session on a
    // missing model fails before any step that could list again.
    const apply = (to: Target, listed: { readonly baseURL: string; readonly entries: readonly Listed[] }) =>
      Effect.gen(function* () {
        // A change while /models answered lists by itself. Nothing yields between this check and the write below.
        if ((yield* target)?.key !== to.key || listedFor !== to.key) return
        const merged = new Map(found?.key === to.key ? found.entries.map((entry) => [entry.id, entry]) : [])
        for (const { id, context, output, inputTypes } of listed.entries) {
          const before = merged.get(id)
          merged.set(id, {
            id,
            context: context ?? before?.context,
            output: output ?? before?.output,
            inputTypes: inputTypes ?? before?.inputTypes,
          })
        }
        const entries = [...merged.values()]
        if (found?.key === to.key && JSON.stringify(found.entries) === JSON.stringify(entries)) return
        found = { key: to.key, baseURL: listed.baseURL, entries }
        yield* ctx.model.reload()
      }).pipe(Effect.uninterruptible)

    // A step lists again 30 seconds after the last attempt ended, retries included.
    const attempt = (to: Target) =>
      list(to).pipe(
        Effect.flatMap((listed) => {
          if (!listed) return Effect.void
          lastFailure = undefined
          return apply(to, listed)
        }),
        Effect.catch((error) => warn(error instanceof Error ? error.message : String(error))),
        Effect.ensuring(
          Effect.map(Clock.currentTimeMillis, (now) => {
            lastListed = now
          }),
        ),
      )

    // At startup, sign-in, an account switch or a baseURL change: lists at once, in place of any listing waiting.
    const retarget = Effect.gen(function* () {
      const to = yield* target
      if (to?.key === listedFor) return
      listedFor = to?.key
      lastFailure = undefined
      if (found && found.key !== to?.key) {
        found = undefined
        yield* ctx.model.reload()
      }
      if (to) yield* FiberHandle.run(listing, attempt(to))
      else yield* FiberHandle.clear(listing)
    })

    // After a step on this provider, unless a listing is already running or waiting.
    const afterStep = FiberHandle.run(
      listing,
      Effect.gen(function* () {
        const wait = lastListed + Duration.toMillis(interval) - (yield* Clock.currentTimeMillis)
        if (wait > 0) yield* Effect.sleep(Duration.millis(wait))
        const to = yield* target
        if (to && to.key === listedFor) yield* attempt(to)
      }),
      { onlyIfMissing: true },
    )

    const retargets = yield* Queue.unbounded<void>()
    yield* ctx.event.subscribe({ types: ["credential.switched", "provider.updated", "session.step.started"] }).pipe(
      Stream.runForEach((event) => {
        switch (event.type) {
          // A step starts once the provider answers or the request fails; a model the request loaded reports its
          // size and input types by then.
          case "session.step.started":
            return event.data.model.providerID === providerID ? Effect.asVoid(afterStep) : Effect.void
          case "credential.switched":
            return event.data.integrationID === providerID ? Queue.offer(retargets, undefined) : Effect.void
          default:
            return Queue.offer(retargets, undefined)
        }
      }),
      Effect.forkScoped({ startImmediately: true }),
    )
    yield* Queue.offer(retargets, undefined)
    yield* Stream.fromQueue(retargets).pipe(Stream.runForEach(() => retarget), Effect.forkScoped)
  })
}
