# Request / ground-truth correlation

The correlation primitive supports one narrow, defensible claim:

- `confirmed`: an exact 32-character proxy trace ID is present in an observation from a source in the separately managed trusted-source registry.
- `unverified`: an exact trace ID is present, but only from sources outside that registry.
- `no_match`: no observation contains the exact trace ID.

The trusted-source registry must be controlled by the ingestion service or deployment configuration. Do not accept a caller-supplied trust flag as proof.

This does **not** infer request-to-TCP-flow identity from IP address or timestamps. Nginx request IDs identify HTTP requests; connection reuse and HTTP/2 multiplexing make naive request/flow matching unsound. A target-side hook that receives the proxy-generated trace header and emits authenticated ground-truth records is still required before this can return a confirmed real target event.
