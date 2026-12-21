import { Schema } from "effect"
import { endpointProblem, issuerProblem, resourceProblem, urlProblem } from "./url.js"

const OptionsSchema = Schema.Struct({
  provider: Schema.NonEmptyString,
  clientID: Schema.NonEmptyString,
  issuer: Schema.optional(Schema.NonEmptyString),
  authorizationEndpoint: Schema.optional(Schema.NonEmptyString),
  deviceAuthorizationEndpoint: Schema.optional(Schema.NonEmptyString),
  tokenEndpoint: Schema.optional(Schema.NonEmptyString),
  grant: Schema.optional(Schema.Literals(["authorization_code", "device_code"])),
  // OpenCode turns an unset {env:…} into an empty string, which stays an error.
  scope: Schema.optional(Schema.NonEmptyString),
  resource: Schema.optional(Schema.NonEmptyString),
  port: Schema.optional(Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 65535 }))),
  authorizationParams: Schema.optional(Schema.Record(Schema.String, Schema.String)),
  searchURL: Schema.optional(Schema.NonEmptyString),
  discoverModels: Schema.optional(Schema.Boolean),
})
export type Options = typeof OptionsSchema.Type

const reservedParams = [
  "response_type",
  "client_id",
  "redirect_uri",
  "scope",
  "state",
  "code_challenge",
  "code_challenge_method",
]

export function parseOptions(input: unknown): Options {
  const options = Schema.decodeUnknownSync(OptionsSchema, { onExcessProperty: "error" })(input)
  const check = (name: string, value: string | undefined, problemOf: (value: string) => string | undefined) => {
    const problem = value === undefined ? undefined : problemOf(value)
    if (problem !== undefined) throw new Error(`${name} ${problem}`)
  }
  check("issuer", options.issuer, issuerProblem)
  check("authorizationEndpoint", options.authorizationEndpoint, endpointProblem)
  check("deviceAuthorizationEndpoint", options.deviceAuthorizationEndpoint, endpointProblem)
  check("tokenEndpoint", options.tokenEndpoint, endpointProblem)
  check("searchURL", options.searchURL, urlProblem)
  const hasAuthorizationEndpoint = options.authorizationEndpoint !== undefined
  const hasDeviceAuthorizationEndpoint = options.deviceAuthorizationEndpoint !== undefined
  const hasTokenEndpoint = options.tokenEndpoint !== undefined
  const hasExplicitEndpoints = hasAuthorizationEndpoint || hasDeviceAuthorizationEndpoint || hasTokenEndpoint
  const grant = options.grant ?? "authorization_code"
  if (options.issuer !== undefined && hasExplicitEndpoints) {
    throw new Error("set issuer or explicit endpoints, not both")
  }
  if (options.issuer === undefined && hasExplicitEndpoints) {
    if (!hasTokenEndpoint) {
      throw new Error("explicit endpoints require tokenEndpoint")
    }
    if (grant === "authorization_code" && !hasAuthorizationEndpoint) {
      throw new Error("the authorization code grant requires authorizationEndpoint")
    }
    if (grant === "device_code" && !hasDeviceAuthorizationEndpoint) {
      throw new Error("the device authorization grant requires deviceAuthorizationEndpoint")
    }
  }
  check("resource", options.resource, resourceProblem)
  for (const key of Object.keys(options.authorizationParams ?? {})) {
    if (key === "resource") throw new Error("set resource as an option of its own, not in authorizationParams")
    if (reservedParams.includes(key)) throw new Error(`authorizationParams cannot set ${key}`)
  }
  return options
}
