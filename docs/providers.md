# Model providers

Comet runs scans on Cursor (the default), OpenAI, Anthropic, and servers compatible with either API.

**Keys are read only from `~/.config/comet2/credentials.env`** (or the file named by `COMET_CREDENTIALS_FILE`) or from
environment variables. The web console never takes a key.

## Choosing a provider in the web console (phase 4)

1. Add the provider's settings to `credentials.env` (see the table below), for example `ANTHROPIC_API_KEY=sk-ant-...`.
   No restart is needed. Comet reads the file again when a scan or a model list needs it, and sets up a fresh
   connection when the settings change.
2. Open the profile menu next to the research box.
   - Every provider is listed. One that is not configured is greyed out and names the variable to add.
   - The menu also shows the credentials file's path.
3. Pick the provider, then choose a model in the model picker. The model list comes from that provider.
   - Cursor still picks Composer by default.
   - Other providers need a model chosen.
4. Start the scan.
   - The scan records its provider and always resumes on it.
   - If that provider's settings are removed, resuming is refused with the reason.

How it works ([comet/router.py](../comet/router.py)):
- **One router for all providers.** The web console runs on a router that holds Cursor plus every provider that has
  settings, and hands each call to the scan's own provider unchanged. Cursor scans therefore run exactly as they did
  when Cursor was the only provider.
- **Starting without Cursor.** If Cursor cannot start (no key, no SDK) but another provider is configured, the console
  starts on that provider and shows Cursor as unavailable. With nothing configured it refuses to start, as before.
- **Pausing and cancelling.** Pausing reaches every provider. Cancelling a saved run goes to the provider that made it.

The command line works as before: `comet scan|resume|doctor --provider <name>`. For `comet web`, `--provider`
only picks which provider the console selects first.

## Running a scan with OpenAI or an OpenAI-compatible server (phase 2)

1. **Save the key, and the endpoint for a compatible server,** in `~/.config/comet2/credentials.env`.
   - For example `OPENAI_API_KEY=sk-...`, or `OPENAI_COMPATIBLE_BASE_URL=http://localhost:11434/v1` with an optional
     `OPENAI_COMPATIBLE_API_KEY`.
   - For servers that cannot list their models, also add `OPENAI_COMPATIBLE_MODELS=model-a,model-b`.
   - Keep the file owner-only: `chmod 600 ~/.config/comet2/credentials.env`.
2. **Check the connection.** `comet doctor --provider openai` lists the models and runs none.
3. **Price the model**, so the dollar stage budgets can stop it. Add the model to `~/.config/comet2/prices.json`:
   `{"gpt-x": {"input": 1.25, "cached_input": 0.125, "output": 10}}`, in USD per million tokens. A model with no
   price still runs, but only a call limit can stop it, so the scan log warns about it.
4. **Run the scan.** `comet scan --provider openai --model gpt-x --repo /path/to/repo --max-calls 50` (`--expert`
   defaults to `--model`).
   - Resume with `comet resume --provider openai --session <id>`. A scan resumes only with the provider that created
     it.

How the transport behaves ([comet/openai_chat.py](../comet/openai_chat.py)):
- **Comet runs the tool loop.** The model calls read, search, outline, recall and submit, and Comet sends the results
  back. The run ends when submit completes, when the model answers without calling a tool, or after 40 rounds.
- **Bad tool arguments go back to the model.** Arguments that are not valid JSON are returned to the model with the
  error, and the host tools never see them.
- **Retries.** Rate limits, overload, 5xx responses and dropped connections are retried up to 4 times, following
  `Retry-After` for at most 60 s. After that the engine retries the task later.
- **Stops.**
  - Billing errors stop the scan as `quota_paused`.
  - A rejected key or an unknown model stops the scan with the reason.
  - Pausing cuts any request in flight.
- **A run cut short by a crash is not sent again on resume.** What it had already submitted is kept and the task is
  retried, as with Cursor's tool runs. The interrupted request may still have been billed.
- **Token usage is summed over every round.** If any round does not report usage, the run's usage is unknown, not zero.
- **No SDK.** It uses the Python standard library, so nothing retries behind Comet's back.
- **Test mode.** With `COMET_TEST_ONLY_COMPOSER=1` it only calls `composer-2.5`, and only on this machine. The
  offline tests use a local fake server (`tests/test_openai_chat.py`).

## What phase 1 provides

- **Transport contract** ([comet/transport.py](../comet/transport.py)). These are the members every transport must
  have and the guarantees the engine relies on. Cursor is the reference implementation.
- **Provider registry and saved keys** ([comet/providers.py](../comet/providers.py)). There are five providers:
  `cursor`, `openai`, `openai-compatible`, `anthropic` and `anthropic-compatible`. Only `cursor` is marked
  `available`, so the UI still offers Cursor alone.
- **Keys are kept in `~/.config/comet2/credentials.env`**, or in the file named by `COMET_CREDENTIALS_FILE`:
  - The file is written atomically and is owner-only (0600 file, 0700 folder).
  - Environment variables take precedence over the file.
  - The Cursor key is reported here but never edited; `comet/cursor.py` reads it exactly as before.
  - A key cannot contain whitespace, `=` or `#`, so it cannot add a second line to the file.
  - Base URLs must use `https://`. Plain `http://` is allowed only for localhost. A URL with a user name, password,
    query or fragment is refused.
- **Keys are never sent to or from the browser.**
  - `GET /api/providers` and `/api/config` report only whether each provider is configured, the key's last four
    characters and where it came from.
  - The web console has no endpoint that accepts a key. An early version had one; it was removed so that keys live
    only in the file.
- **Keys are redacted.** Every saved key is redacted from logs, events and errors by its exact value, which covers
  formats the `sk-…` pattern misses, such as `gsk_…` or plain hex.
- **Each scan records its provider** as `profile` and `profile_label`. A scan resumes only with the provider that
  created it, because its saved run identifiers and prices belong to that provider.
- **Cursor-only calls were moved out of the engine.** Explicit retry now calls `transport.cancel_remote(remote)`,
  and the quota message names the provider (`profile_of(transport)`).

| Provider | Key variable | Base URL variable | Default endpoint |
|---|---|---|---|
| cursor | `CURSOR_API_KEY` | none | Cursor SDK |
| openai | `OPENAI_API_KEY` | none | `https://api.openai.com/v1` |
| openai-compatible | `OPENAI_COMPATIBLE_API_KEY` (optional) | `OPENAI_COMPATIBLE_BASE_URL` (required) | none |
| anthropic | `ANTHROPIC_API_KEY` | none | `https://api.anthropic.com` |
| anthropic-compatible | `ANTHROPIC_COMPATIBLE_API_KEY` (optional) | `ANTHROPIC_COMPATIBLE_BASE_URL` (required) | none |

## Running a scan with Anthropic or an Anthropic-compatible endpoint (phase 3)

The steps are the same as for OpenAI, with these differences:
- **Settings.** `ANTHROPIC_API_KEY`, or `ANTHROPIC_COMPATIBLE_BASE_URL` with an optional
  `ANTHROPIC_COMPATIBLE_API_KEY` and optional `ANTHROPIC_COMPATIBLE_MODELS`.
- **Commands.** `comet doctor --provider anthropic`, then
  `comet scan --provider anthropic --model <id> --repo <path> --max-calls 50`.
- **Base URL.** Either `https://host` or `https://host/v1` works. Requests go to `/v1/messages` and
  `/v1/models`.

How the transport behaves ([comet/anthropic_messages.py](../comet/anthropic_messages.py)):
- **Shared plumbing.** It uses the same HTTP code as the OpenAI transport, so retries, pausing, interrupted runs and
  the test-mode guard work the same way.
- **Tool calls.** Each assistant turn is sent back unchanged, with its thinking blocks and their signatures in order.
  Then one user message carries a `tool_result` for every tool call in that turn, with `is_error` set when the host
  tool reported an error. Tool input that is not a JSON object goes back to the model as an error.
- **Request settings.**
  - `max_tokens` is 16384 by default.
  - Per-scan parameters: `max_tokens`, `effort` (`low`, `medium`, `high`, `xhigh` or `max`) and `thinking`
    (`adaptive` or `disabled`). Anything else is ignored, including `temperature`, which the current API version
    rejects.
  - `tool_choice` is always `auto`.
- **A paused turn (`pause_turn`) is continued** up to twice.
- **Prompt caching, official API only.**
  - The prompt and the newest tool results carry cache markers, so each later round reads the shared beginning at the
    cache price.
  - There are never more than two markers; the limit is four.
  - Compatible endpoints get no markers, because some of them reject the field.
- **Usage.**
  - Comet's `input_tokens` is `input_tokens + cache_read_input_tokens + cache_creation_input_tokens`.
  - Cache writes are priced at the normal input rate, although Anthropic charges 1.25x for them, so costs read
    slightly low.
- **Errors.**
  - Billing problems stop the scan as `quota_paused`: 402, `billing_error`, `enforced_spend_limit_reached`, and
    "credit balance" in the message.
  - A rejected key or an unknown model stops the scan with the reason.
  - Overload (529), rate limits (429) and API errors are retried, unless the response says `x-should-retry: false`.
- **API version.** `anthropic-version` is `2026-10-21` for the official API and `2023-06-01` for compatible endpoints.
  Override it with `COMET_ANTHROPIC_VERSION`.
- **Authentication.** The official API gets `x-api-key`. Compatible endpoints get both `x-api-key` and
  `Authorization: Bearer`.

## Wire formats for the later phases (checked against official docs, December 2026)

### OpenAI Chat Completions (`POST {base}/chat/completions`): OpenAI and OpenAI-compatible servers

**Tools**
- Send each tool as `{"type":"function","function":{"name","description","parameters"}}`.
- Leave `strict` off. It requires `additionalProperties:false` and every property listed in `required`, and Comet's
  schemas do not meet that.
- `parallel_tool_calls` defaults to true.

**Reply**
- The reply is in `choices[0].message`, with `tool_calls:[{id, type:"function", function:{name, arguments}}]`.
- `arguments` is a JSON *string* that may not be valid JSON. Parse it defensively and send parse errors back as
  tool results.
- `finish_reason` is one of `stop`, `length`, `tool_calls` or `content_filter`.

**Sending tool results**
- First echo the assistant message, including its `tool_calls`.
- Then send one `{"role":"tool","tool_call_id","content"}` message per call (text only).

**Usage**
- Fields: `prompt_tokens`, `completion_tokens`, `prompt_tokens_details.cached_tokens` and
  `completion_tokens_details.reasoning_tokens`.
- Cached tokens are *included* in `prompt_tokens`, which matches Comet's `input_tokens`, so map the fields directly.

**Parameters**
- Use `max_completion_tokens`; `max_tokens` is deprecated and reasoning models reject it.
- `reasoning_effort` supports different values on different models.
- Current reasoning models use the `developer` role in place of `system`.

**Errors**
- Errors arrive as `{"error":{message,type,param,code}}`.
- A 429 is a billing stop when `code` is one of `credit_balance_exhausted`, `*_spend_limit_exceeded` or
  `organization_usage_limit_exceeded`. Raise `QuotaStop` for these and do not retry.
- A 429 is a rate limit when `type` is `rate_limit_error`; it is retryable and may carry `Retry-After`.
- A 503 with `server_is_overloaded` is retryable.

**Models**
- `GET {base}/models` returns `{"data":[{"id",...}]}`.
- Many compatible servers do not implement it, so let users type a model id.

### OpenAI Responses API (`POST /v1/responses`): optional later, for OpenAI reasoning models

- Tools are flat: `{"type":"function","name","parameters"}`.
- A tool call arrives as an output item `{"type":"function_call","call_id","name","arguments"}`. Answer it with
  `{"type":"function_call_output","call_id","output"}`, and pass the reasoning items back with it.
- Usage fields are `input_tokens` (includes `input_tokens_details.cached_tokens`), `output_tokens` and
  `output_tokens_details.reasoning_tokens`.

### Anthropic Messages (`POST {base}/v1/messages`): Anthropic and Anthropic-compatible

**Headers**
- `anthropic-version: 2026-10-21` (the current version) and `content-type: application/json`.
- Auth is `x-api-key`, or `Authorization: Bearer` as used by OpenRouter and some proxies.

**Request**
- `max_tokens` is required.
- On `2026-10-21`, sending `temperature`, `top_p` or `top_k` returns a 400.

**Tools**
- Send each tool as `{"name","description","input_schema"}`. Comet's `SPECS` already have this shape.
- Use `tool_choice:{"type":"auto"}` only. `any` and `tool` are rejected with thinking and on current models.

**Reply**
- `content` blocks are `text`, `thinking` or `tool_use{id, name, input}`, where `input` is an *object*.
- `stop_reason` is one of `end_turn`, `tool_use`, `max_tokens`, `pause_turn`, `refusal` or
  `model_context_window_exceeded`.

**Sending tool results**
- Echo the assistant `content` back unchanged, thinking blocks included and in their original order.
- Then send one user message whose content starts with every `{"type":"tool_result","tool_use_id","content","is_error"}`
  for that turn.

**Usage**
- `input_tokens` *excludes* cache reads and writes, so Comet's `input_tokens` must be
  `input_tokens + cache_read_input_tokens + cache_creation_input_tokens`.
- Comet's `cache_read_tokens` is `cache_read_input_tokens`.
- The cache fields may be null.

**Caching**
- Put `cache_control:{"type":"ephemeral"}` on the shared prompt prefix, with at most 4 breakpoints.
- Writes cost 1.25x the input price and reads about 0.1x.
- Prompts below the model's minimum length are not cached, and no error is returned.

**Thinking**
- Use `thinking:{"type":"adaptive"}` with `output_config:{"effort"}`. The older form with `budget_tokens` is
  rejected by newer models.

**Errors**

Errors arrive as `{"type":"error","error":{type,message}}`.

| Status | Type | Handling |
|---|---|---|
| 401 | `authentication_error` | |
| 402 | `billing_error` | stop |
| 429 | `rate_limit_error` | retry, unless `error_code` is `enforced_spend_limit_reached`, which is a stop |
| 500 | `api_error` | |
| 529 | `overloaded_error` | retry |

- Follow the `retry-after` and `x-should-retry` headers.
- "Credit balance is too low" is reported as a 400 `invalid_request_error`. This is not in the official docs, so
  match it on the message.

**Models**
- `GET /v1/models?limit=1000` returns `{data, has_more, last_id}`; page with `after_id`.

### Anthropic-compatible endpoints

| Endpoint | Notes |
|---|---|
| LiteLLM proxy `/v1/messages` | |
| OpenRouter `https://openrouter.ai/api/v1/messages` | Bearer auth |
| Ollama `http://localhost:11434/v1/messages` | no `tool_choice` |

### Rules for every new transport

- With `COMET_TEST_ONLY_COMPOSER=1`, refuse any network call; tests use offline fake HTTP servers only.
- Add list prices to `comet/pricing.py`. A model with no price costs 0 in stage budgets, so dollar budgets would not
  stop anything.
- Resume:
  - Save the conversation after each finished tool round, and continue from that point on resume.
  - A request that was cut off has an unknown outcome. Resending it may charge twice, so log that it happened.
