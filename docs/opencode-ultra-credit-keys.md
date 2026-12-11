# OpenCode Ultra: Gemini API credit keys

Google AI Ultra includes a monthly Gemini API credit grant on an AI Studio
project. Those credits are spent through a plain Gemini API key, not through
the Ultra OAuth login. ccswap tracks both kinds of capacity under the
`opencode-ultra` provider:

1. Ultra OAuth slots (`ccswap opencode-ultra login`), picked first.
2. Gemini API credit keys (`ccswap opencode-ultra keys ...`), used only when no
   Ultra slot is available and the key's status is `ok`.
3. Otherwise `run --fail-closed` exits 3, as before.

## Enroll

Keys are enrolled from a key file, never from a pasted value. The key is
copied into `~/.claude-swap-backup/opencode-ultra/credit-keys/keys/<id>.key`
(mode 0600). Everything else, including logs and JSON, refers to the key by its
id.

```sh
ccswap opencode-ultra keys add a --key-file ~/.osc/gemini-api-key --reset-day 28 --ceiling 95
ccswap opencode-ultra keys import-osc        # import OSC's key pool, ledgers and state
ccswap opencode-ultra keys list --json
```

## Status

| status | meaning |
| --- | --- |
| `ok` | a probe or a real request succeeded and spend is under the ceiling |
| `depleted-until-reset` | Google answered 402 "prepayment credits are depleted"; out until the key's reset day, then re-probed |
| `free-tier-unavailable` | the project answers as free tier with quota limit 0; no reset day fixes it, re-probed every 6h |
| `ceiling-reached` | this cycle's ledger spend reached the key's ceiling (default $95 under a $100 grant) |
| `unknown` | enrolled but never verified |

`keys probe` sends one 5-token `gemini-4-hydrogen` request per key, at most once
every 6 hours per key (`--force` overrides for a manual check). Auto-pick
probes a key only when it is due.

## Running on a key

When `run --auto-pick` falls back to a key, OpenCode runs in an isolated XDG
dir (`credit-keys/xdg/<id>`) whose only provider is `gemini-credits`
(`@ai-sdk/google`, key passed as `GEMINI_CREDIT_KEY` in the child's
environment). `--model google-ai-plan/<m>` flags are rewritten to
`gemini-credits/<m>`.

Limitation: OpenCode 2.5.1 cannot remap a provider per request, so a server
client (T3) that sends `google-ai-plan/<m>` in each prompt gets "Model
unavailable" on a key-backed server. Pick a `gemini-credits/<m>` model in the
client for that session.

ccswap stays the parent process on a key (it does not `exec`), harvests the
session's usage into the key's ledger every 15 seconds with the same scanner
the Ultra slots use, and stops OpenCode when the key reaches its ceiling or
Google answers 402.

## Other tools

`keys record-spend ID --model M --input N --cached N --output N [--cost USD]`
and `keys record-status ID depleted|free-tier|ok` let another tool (OSC's
`gemini_api` engine, for example) record spend and Google's verdicts into
ccswap's ledger, and `keys list --json` gives it the current status.
