# Proposal for local inference

The [managed model proxy](architecture.md#protected-model-requests) has no local inference endpoint today. GigaChat 3.1 and ruBERT PII NER ran in separate tests outside the proxy. The current [host DLP filter](model-dlp.md) uses rules and requires neither model.

![Under the proposal, the host proxy could consult ruBERT and send local-only requests to GigaChat through Ollama without a cloud fallback.](images/local-inference-proposal.svg)

## Local chat

1. **Harness to proxy.** Harness would use the existing `POST /go/v1/chat/completions` endpoint over TLS on port `18443` with its VM token. The host would select the local-only route by policy. A DLP block would stop the request before generation.
2. **Proxy to Ollama.** The proxy would send the checked messages over a restricted Unix socket to an adapter in an isolated network namespace. The adapter would call Ollama's [`POST /api/chat`](https://docs.ollama.com/api/chat) over loopback with the preloaded GigaChat 3.1 model. Guest VMs would have no direct access to Ollama.
3. **Reply to Harness.** The adapter would convert the reply or stream back to Chat Completions format and return it through the proxy. A full queue, timeout or service failure would end the request without a retry against an external provider.

Each trust boundary would have one isolated service with two warm generation slots and a bounded queue. These slots would be independent of the [proxy request limits](architecture.md#capacity-limits). The model would stay warm when guests suspend and resume.

## Optional detection of names and addresses

[ruBERT PII NER](https://huggingface.co/redmadrobot-rnd/rubert-base-pii-ner) identifies personal data in Russian text. The proxy could use it to flag names and addresses before sending a request to a provider.

![Rust applies the existing DLP rules first. A local ruBERT process identifies names and addresses in checked text. Rust decides whether to stop the request or continue to audit and budget checks.](images/rubert-dlp-proposal.svg)

The Rust proxy would apply the [existing rules](model-dlp.md#what-reaches-the-provider) to the full request. A block would stop processing before ruBERT runs. The proxy would recheck any replacements, then send selected text fragments to a separate ruBERT process over a private Unix socket. The detector would return only the category and text range of each match.

- **Observation pilot.** For synthetic requests, the proxy would count matches by category without logging the text. The original DLP decision would stand, so names and addresses could still reach the provider.
- **Proposed blocking mode.** A match would block the whole request with HTTP 422. If a required check timed out, failed or covered only part of the text, the proxy would return HTTP 503. Neither case would consume provider budget.

The Rust proxy would validate the ranges and make the final decision. A detector result could never override a denial. Only `email` and `phone_ru` would remain eligible for masking.
