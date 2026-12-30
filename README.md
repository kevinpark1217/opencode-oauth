<img src=".github/assets/logo.svg" width="96" align="right" alt="">

# opencode-oauth

> [!IMPORTANT]
> **This plugin is retired.** OpenCode 2.6.0 and later signs in to your identity
> provider itself: see [company sign-in](https://opencode.ai/docs/enterprise#company-sign-in).
> This repository is archived, so the plugin gets no more fixes, security fixes
> included, and nothing tests it against new OpenCode releases.

## Moving to OpenCode's sign-in

Remove the plugin's entry from `plugins`, and describe the sign-in under
`identities` instead. The redirect is the same `http://127.0.0.1:<port>/callback`,
so the client you registered for the plugin keeps working.

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "identities": {
    "my-idp": {
      "type": "oidc",
      "name": "My identity provider",
      "issuer": "https://auth.example.com", // the plugin's issuer
      "client_id": "opencode", // the plugin's clientID
      "scope": "openid offline_access", // the plugin's scope
      // "callback_port": 51121, // the plugin's port, if you set one
    },
  },
  "providers": {
    "my-llm": {
      "name": "My LLM",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": { "baseURL": "https://llm.example.com/v1" },
      "identity": "my-idp", // signs this provider in with the identity
      "discovery": { "format": "openai" }, // adds the models /models lists, by ID
    },
  },
}
```

Then sign in with `/connect`. The plugin also read each model's context size,
output limit and image input from `/models`; OpenCode's `openai` format reads
the IDs, so set those under the provider's `models` where they matter.

When the plugin was retired, at OpenCode 2.7.0, OpenCode's sign-in had no
equivalent for these options:

- `authorizationEndpoint` and `tokenEndpoint`. It reads the endpoints from the
  metadata the issuer publishes.
- `resource` and `authorizationParams`.
- Leaving `issuer` out, to find the server from the API.
- `searchURL`. Remove `websearch` from your config if it names this provider. A
  remote MCP server that names the identity can offer search as a tool instead.

For a sign-in it can't do, an identity of type `command` runs a program that
prints a token.

The rest of this page describes the plugin as it was.

## About the plugin

An [OpenCode](https://opencode.ai) plugin that signs in to an OpenAI-compatible
model provider with OAuth 2.0, for a provider whose API sits behind your own
identity provider, and adds the models it lists. It can also add web search
through a [SearXNG](https://docs.searxng.org) instance behind the same sign-in.

OpenCode opens the browser for the authorization code grant with PKCE
([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)) on a loopback redirect
([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)), stores the tokens, renews
them with the refresh token, and sends the access token to the provider as its
bearer. Nothing in the plugin is specific to one identity provider.

![Signing in through an identity provider with /connect, then chatting with the provider in OpenCode](.github/assets/demo.gif)

## Requirements

- **OpenCode 2.2.1 or later.** The plugin refuses to load on an older version.
- **An authorization server** (identity provider) that your browser and OpenCode
  can both reach. It need not be on the internet: a LAN or a VPN is enough, since
  the server never connects to your machine. It needs a client that:
  - is public, in OAuth's sense of having no client secret, and may use the
    authorization code grant with PKCE (`S256`) and the refresh token grant;
  - allows the redirect URI `http://127.0.0.1:<port>/callback`. A server that
    follows RFC 8252 section 7.3 accepts a loopback redirect on any port, so
    `port` can stay unset; otherwise register a fixed port and set `port` to it;
  - is issued refresh tokens, often by granting it the `offline_access` scope;
  - is issued Bearer access tokens, with `token_type` and `expires_in` in token
    responses. OpenCode sends the token as a Bearer token, so another type, such
    as a DPoP-bound token, is refused.
- **A provider that accepts the access token** as `Authorization: Bearer …`, such
  as an OpenAI-compatible server behind a gateway that validates the token (for
  example oauth2-proxy with `--skip-jwt-bearer-tokens`).

## Setup

Add the plugin and the provider to your OpenCode config
(`~/.config/opencode/opencode.jsonc`):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "opencode-oauth@latest",
      "options": {
        "provider": "my-llm",
        "clientID": "opencode",
        "issuer": "https://auth.example.com",
        "scope": "openid offline_access"
      }
    }
  ],
  "providers": {
    "my-llm": {
      "name": "My LLM",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": { "baseURL": "https://llm.example.com/v1" },
      // Optional: a model, by its ID, for what its server doesn't report.
      "models": {
        "qwen3": { "name": "Qwen3", "settings": { "reasoningEffort": "high" } }
      }
    }
  }
}
```

Then sign in once, with `/connect` in the TUI or `opencode auth login my-llm`.
The browser opens your identity provider, and after you sign in the tab says so.
OpenCode renews the token on its own from then on.

The plugin adds the models that the provider's `/models` lists, named by their
IDs, with the context size vLLM, SGLang or llama.cpp reports (from LiteLLM, its
input limit) and LiteLLM's output limit, and OpenCode's defaults otherwise. A
model llama.cpp has loaded also gets the input types it reports, so one without
a vision projector isn't offered images. A model you list under `models` keeps
these unless its entry's `limit` or `capabilities.input` sets them, and also
gets OpenCode's reasoning-effort variants; an entry under another key that sets
`modelID` starts from OpenCode's defaults. Set `model` to `"my-llm/<model ID>"`
to make one your default. The plugin reads the `baseURL` as OpenCode does,
filling `${NAME}` variables, and logs why when it can't.

The plugin lists again after the provider is used, at most every 30 seconds,
and, while its token is valid, retries a server it can't reach, so a model added
on the server shows up and one loaded later gets its size and input types. If
the server stays down longer, or the token can't be renewed, the models show up
after you use one the config lists, sign in again or restart OpenCode. A model
the server drops stays until you sign in again or restart.

Each plugin entry signs in to one provider, and replaces that provider's API key
method with the sign-in.

### Updates

OpenCode checks for a new plugin release when it starts and daily, and shows
"update available" in `/plugins`. Press `ctrl+u` there, or run
`opencode plugin update`. If the plugin then fails to load, `/plugins` shows
why: the release may need a newer OpenCode or a changed option.

Pinning a version (`opencode-oauth@<version>`) turns update checks off.

### Options

| Option | Required | Description |
|---|---|---|
| `provider` | yes | The key of the provider in `providers` that the plugin signs in to. |
| `clientID` | yes | The client ID registered with the authorization server. |
| `issuer` | no | The authorization server's issuer, such as `https://auth.example.com/realms/example`. The plugin reads the endpoints from the server's metadata (OpenID Connect Discovery or RFC 8414). Leave it and both endpoints out for the plugin to find the server from the API: see below. |
| `authorizationEndpoint`, `tokenEndpoint` | no, instead of `issuer` | The endpoints themselves, for a server that publishes no metadata, or whose metadata names a different issuer. |
| `scope` | no | The scopes to request, space-separated, such as `openid offline_access`. Include what gets you a refresh token. Unset, the plugin requests no scope of its own, which leaves the choice to the server, or the API's scopes when it finds the server from the API; set, it replaces the server's default. |
| `resource` | no | The API the access token is for, such as `https://llm.example.com`, for a server that issues tokens per resource (RFC 8707). It is sent with the sign-in and every token request, so sign in again after changing it. When the plugin finds the server from the API, it defaults to the `baseURL`. |
| `port` | no | The loopback redirect's port. Unset or `0` lets the OS pick one. |
| `authorizationParams` | no | Extra parameters for the authorization request, such as `{ "audience": "https://llm.example.com" }` for a server that picks the access token's audience from one. It cannot set `resource`, or replace the parameters the grant sets itself. |
| `searchURL` | no | A SearXNG search endpoint that accepts the same access token, such as `https://search.example.com/search`. See below. |
| `discoverModels` | no | `false` stops the plugin reading the provider's `/models`: it adds no models and takes nothing from the list. |

An option not listed here, such as a misspelled one, stops the plugin loading,
and `/plugins` names it.

Plain `http` is accepted for `issuer`, the endpoints and `searchURL` only on
`127.0.0.1` or `[::1]`, and models are listed only from a provider `baseURL`
that follows the same rule. Each of these URLs needs a host, and may not carry
a user name, password or whitespace; the endpoints may not have a fragment, and
an `https` issuer's metadata must name `https` endpoints.

### Finding the server from the API

With none of `issuer`, `authorizationEndpoint` and `tokenEndpoint` set, sign-in
reads the API's protected resource metadata (RFC 9728) for the provider's
`baseURL`: for `https://llm.example.com/v1`, at
`https://llm.example.com/.well-known/oauth-protected-resource/v1`. The
document must name one authorization server, which must advertise RFC 9207
(`authorization_response_iss_parameter_supported`) and list PKCE with `S256`;
Keycloak does, many don't yet. The plugin then sends the `baseURL` as
`resource` and requests the document's `scopes_supported`, plus
`offline_access` when the identity provider lists it. The plugin's options can
then be just `provider` and `clientID`.

- **Your first sign-in binds the provider** to that server, and a later sign-in
  refuses another one. To move to a new server, sign in once with `issuer` set
  to it, then remove `issuer`; a sign-in with the endpoints set clears the
  binding, and one whose binding can't be stored leaves it as it was. After
  pointing the provider at another API, sign in again: renewal keeps using the
  server and `resource` you signed in with.
- **When it fails**, the message says what and usually asks you to set `issuer`,
  as your identity provider's administrator gives it. An API that needs
  DPoP-bound tokens, or the token outside the `Authorization` header, can't be
  used. If the server refuses the `resource` (`invalid_target`), set `resource`,
  or `issuer` if it wants none; if it refuses the scopes (`invalid_scope`), set
  `scope`. A provider that ignores `offline_access` without consent also needs
  `authorizationParams` `{ "prompt": "consent" }`.
- **It trusts the API** to choose where you sign in. On a first sign-in, a
  compromised API could open a look-alike page, so check the address bar: the
  desktop app doesn't show the sign-in URL. The plugin contacts the API, the
  server it names and that server's endpoints, over https (or http on loopback),
  including ones on your LAN. With the default `resource`, a `searchURL` on
  another host may refuse the token. Setting `issuer` turns all of this off,
  with its defaults.

To publish the document, serve it without a token at that path:

```json
{
  "resource": "https://llm.example.com/v1",
  "authorization_servers": ["https://auth.example.com"],
  "scopes_supported": ["models"]
}
```

`resource` must be the `baseURL` without a trailing slash, and
`scopes_supported` only what clients need: the plugin requests it whole, and
adds `offline_access` itself. An API served at its host's root, such as
LiteLLM's, whose root document describes something else, needs `issuer`.

### Web search through SearXNG

With `searchURL`, the plugin adds a web search provider that sends each query to
that SearXNG with the signed-in access token. Select it in the config:

```jsonc
{
  "websearch": { "provider": "my-llm" }
}
```

The plugin does not make itself the default, so the choice stays in your config.
Without that line, OpenCode asks on its first search, and its "Allow" answer
spreads searches across every web search provider it has.

The SearXNG instance must allow JSON output (`json` in `search.formats` in its
`settings.yml`), and whatever is in front of it must accept the access token.

## What to expect

- **Sign in again** when the refresh token lapses or the server revokes it. A
  failed renewal does not open the browser: run `/connect` or
  `opencode auth login <provider>` again.
- **Renewal goes to the server you signed in with,** for the same `resource`, as
  the credential records them. Setting `issuer`, `tokenEndpoint` or `resource`
  to something other than what it records makes renewal fail until you sign in
  again, and a removed `resource` is still sent until then. A credential from an
  earlier release renews once from whatever the options name at that moment, and
  records it; if they name no server, sign in again.
- **During a sign-in only**, the plugin listens on `127.0.0.1` for the redirect,
  and closes the listener as soon as the attempt ends. The listener runs in
  OpenCode's server, so sign in where the browser is: an OpenCode server on
  another host (`opencode attach`, SSH) never receives the redirect.
- **A failed search** reaches the model only as "Unable to search the web for
  …": OpenCode keeps the reason, such as a needed sign-in, out of the tool's
  output.

## Security

- Tokens go only to the token endpoint, the provider (by OpenCode, and by the
  plugin to list models) and `searchURL`. None of the plugin's requests follows
  a redirect.
- The redirect listener accepts only the callback carrying this attempt's
  `state`; anything else on the port is refused without ending the sign-in.
- With `issuer`, the server's metadata must name that same issuer, and an
  authorization response from another issuer is refused (RFC 9207). Found from
  the API, the server must send its issuer in every response: one loopback
  `/callback` serves every server, so the issuer, not the redirect URI, tells
  them apart (RFC 9700 section 4.4.2).
- An authorization response that repeats a parameter the plugin reads ends the
  sign-in (RFC 6749 section 3.1), so a planted value can't hide the real one.
- A renewal OpenCode stops waiting for still finishes, and the same OpenCode
  server's next try, however much later, takes its result rather than sending
  the spent refresh token again, so a server that revokes a reused rotated
  refresh token doesn't sign you out.
- A JSON response is refused past 4 MiB, counted as it arrives and, if it
  comes compressed, as it decodes, so no server can make OpenCode hold a huge
  body.
- Error messages carry an HTTP status and, only when it is short plain text, an
  OAuth error code, the authorization response's error description, a refused
  token type or a metadata issuer, always quoted after where it came from; never
  a response body or the token endpoint's error description, which may echo the
  code or refresh token.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
