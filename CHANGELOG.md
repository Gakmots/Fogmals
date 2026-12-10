# Changelog

## 0.2.12

- Add SPACE ID .bnb content resolution using the BSC mainnet registry and each name's own resolver. Default bnb_rpc to https://bsc-dataseed.bnbchain.org and record_priority.bnb to ["ContentHash"]; empty RPC/order disables the resolver without traffic. Validate chain ID 56 lazily and keep matched failures out of ordinary fallback.
- Reuse existing generated EVM registry bindings, ENSIP-15/namehash, standard contenthash ABI and SDK CCIP Read with the protected runtime HTTP client. Decode IPFS/IPNS/Arweave/Swarm through the shared content decoder; do not introduce legacy content/text/address fallback or an Ethereum Universal Resolver on BSC.
- Extract the existing context-aware, retryable lazy initialization gate for reuse by ENS and BNB. Preserve one runtime dial policy, local proxy bypass, listener guards, bounded resolver/cache lifetimes, gateway mapping and HTTP/SOCKS5/TLS/h2 behavior.
- Add .bnb to new CA name constraints and issuance policy from one suffix catalog. Verify leaves against the loaded CA using crypto/x509; a previous CA that excludes .bnb produces an actionable CONNECT 503 instead of an invalid certificate. Keep old CA files and trust stores untouched and document manual initialization/trust using fresh paths.
- Add independent Space ID SDK normalization/namehash vectors, actual RPC/ABI/CCIP/proxy/disabled/error/cancellation coverage, .bnb HTTP/SOCKS5 HTTPS/h2 integration and old/new CA regressions. No new Go dependencies.

## 0.2.11

- Replace timer-backed expirable resolver caches with the existing bounded simple LRU and expiry timestamps, in a dedicated cache module. Preserve independent positive/negative capacities and TTLs; remove expired entries on access. Close cancels shared work, purges entries and rejects late writeback under one lock. No permanent cleanup workers or TTL-derived tickers remain; positive nanosecond TTLs are safe. Invalid cache construction now returns an error.
- Lazily initialize one Universal Resolver per ENS client. Reuse successful instances concurrently through an atomic pointer; a context-aware gate serializes initialization, allows canceled waiters to leave and permits retries after failed/canceled construction. Keep SDK chain checks, CCIP options and disabled-resolver behavior.
- Construct the runtime dial policy once in main and inject it into RPC/CCIP clients and the proxy handler. Remove the handler's duplicate dialer/interface snapshot construction and require an explicit shared dialer, preserving local bypass, listener guards, timeout and no-failure-fallback rules.
- Build each gateway attempt's URL and Host only where its endpoint is selected; Rewrite sanitizes headers without constructing a discarded first-gateway URL. Preserve raw path/query, gateway failover and redirect/content-root isolation.
- Add cache shutdown/leak/late-result/TTL regressions, actual-SDK concurrent initialization/retry/cancellation tests, shared dial-policy injection coverage and all-content-kind failover mapping tests. No dependency or JSON configuration changes.

## 0.2.10

- Share ASCII-only host canonicalization and localhost/loopback classification across config validation, routing and dialing. Reject localhost subdomains pointing at the listener, including case/root-dot and numeric-port variants. At the common direct TCP boundary, reject the actual listener peer before sending protocol bytes; this also catches DNS aliases and the outer proxy itself without another DNS lookup.
- Bound manually established HTTP(S) CONNECT response headers to the same 1 MiB limit as HTTP transports. Use standard limited/buffered/multi-readers to retain tunnel read-ahead and remove the handshake limit from subsequent transfer; keep existing cancellation and TCP half-close behavior.
- Preserve Unicode before ENSIP-15 and reject invalid names such as U+0130 rather than converting them to another ASCII destination. Apply the shared ASCII-only rule to HTTP routing, CONNECT/SOCKS authorities and TLS SNI checks; retain ASCII case/root-dot behavior and existing browser IDNA limitations.
- Add offline boundary, connection-cleanup, all-proxy-protocol, CONNECT header-size/read-ahead/large-transfer and invalid-name ingress regressions. Reinforce modularity and reuse conventions. No dependency or JSON configuration changes.

## 0.2.9

- Automatically bypass program_proxy for local/private upstreams across RPC, gateways and TON/fallback connections, without new settings. Recognize localhost/subdomains, common local names, IPv4/IPv6 private/loopback/link-local/shared/unspecified ranges, mapped IPv4 and scoped IPv6; include assigned interface addresses when enumeration is available.
- Resolve other hostnames locally to classify their route. Pin local results and try only those addresses, including mixed public/private DNS answers. Public and remote-only names retain original-name proxy dialing. Bound DNS classification and honor cancellation without a second lookup of pinned local addresses.
- Local connection failures never fall through to the program proxy; public proxy failures never cause direct dialing. Preserve HTTP Host/TLS identity, explicit next-hop rules and the independent CCIP public-address boundary. Restricted interface enumeration does not prevent startup.
- Add routing/boundary and real local HTTPS, actual ENS/SNS/NFT RPC, local content-gateway/next-hop regressions. Update the program-proxy documentation, including default local Bee gateway bypass. No dependency changes.

## 0.2.8

- Add ENS ContentHash Swarm support (bzz://): decode ENSIP-7 Swarm namespace, CIDv1 swarm-manifest and a 32-byte keccak-256 digest using existing CID/multihash libraries; normalize hexadecimal references and reject invalid roots/encodings.
- Add swarm_gateways, defaulting to http://localhost:1633, with the same one-or-two-origin validation, failover and program-proxy behavior as other content gateways.
- Map website paths to Bee /bzz/<reference>/<path>; share Arweave/Swarm content-root isolation and existing relative/HTTPS redirect handling, caching, credentials policy and streaming/Range/HEAD behavior. Consolidate content pool construction, selection and cleanup in one registry instead of duplicating a gateway path.
- Keep ENS ContentHash priority and SNS's supported records/order unchanged. Do not introduce legacy ENS content or old Swarm APIs, encrypted references or an OS URI handler. No new dependencies.
- Add official contenthash vectors, actual ENS/CCIP resolution, Bee path/root/redirect security, failover, HTTP/SOCKS5 with TLS/h2 and program-proxy regressions.

## 0.2.7

- Add program_proxy.enabled/url (disabled by default), supporting HTTP, HTTPS, SOCKS5 and SOCKS5h. Apply the explicit outer proxy to RPC/CCIP, configured content gateways and connections to TON/fallback next hops, including loopback endpoints. No environment inheritance, implicit bypass or failure-to-direct behavior.
- Inject one reusable dial policy into clients and transports; extract the existing HTTP CONNECT setup and buffered half-close adapter into netutil for reuse by the program proxy and fallback tunnels. Retain gateway socket pinning/content Host and original TON/fallback request targets.
- Keep CCIP HTTPS-only/public-address rules and DNS rebinding protection: validate all resolved addresses locally and proxy only the pinned public IP, with normal original-host TLS verification. Normalize mapped IPv4 socket addresses.
- Preserve raw TCP half-close capability after x/net SOCKS negotiation; keep timeouts, TLS verification, admission and shutdown behavior. Add offline actual SDK RPC/NFT, CCIP, gateway, mixed proxy chain, TLS/h2, cancellation and fail-closed tests using shared protocol fixtures. No new dependencies.

## 0.2.6

- Add listen_protocol (http by default, or socks5) for the loopback listener. SOCKS TCP port 80 reuses the HTTP routing pipeline; Web3 TLS/h2 and ordinary transparent tunnels share CONNECT policy and preparation.
- Accept socks5:// and socks5h:// TON/fallback next hops, preserving remote names, raw HTTP paths/queries, site credentials, and end-to-end ordinary TLS. Existing HTTP(S) proxy settings remain valid.
- Reuse things-go/go-socks5 for server negotiation and x/net/proxy for context-aware upstream dialing. Extend shared numeric endpoint helpers with SOCKS port 1080. Keep RPC/content endpoints HTTP(S)-only.
- Bound all SOCKS sessions before negotiation, enforce setup/reply deadlines and shared port/capacity/idle limits, reject BIND/UDP, bind HTTP Host/SNI to the target, preserve buffered bytes, and close active or negotiating sessions on exit.
- Share HTTP/CONNECT destination policy, preparation and per-request authority checks; retain fail-closed routing and consistent timeout classification, including a writable SOCKS timeout reply after upstream setup expires. Add offline mixed-protocol and lifecycle regressions.

## 0.2.5

- Restrict `https.enabled` to Web3 TLS termination for .eth/.sns/.ton. Ordinary HTTPS CONNECT is always available through the configured fallback proxy regardless of the flag.
- Always initialize a shared CONNECT session manager; load the signing CA only when Web3 HTTPS is enabled. Disabled Web3 HTTPS returns 501 on its matched route without resolving, signing or falling through to TON/fallback.
- Keep CONNECT port allowlists, setup/idle timeouts, capacity limits, half-close handling and shutdown cleanup active in both modes. Validate these active transport settings unconditionally, while CA paths remain optional when Web3 HTTPS is disabled.
- Clarify the switch and active-limit semantics in docs and startup logs. Add regressions for ordinary TLS certificate/HTTP2 preservation through HTTP and HTTPS next hops in both switch states, disabled Web3 boundaries, no-CA startup, and ordinary tunnel lifecycle/timeout behavior.

## 0.2.4

- Add `record_priority.ens` and `record_priority.sns` arrays. Entries enable record types and array order determines priority. Defaults are `["ContentHash"]` for ENS and `["IPFS", "IPNS", "Arweave"]` for SNS.
- Share supported record definitions, chain-field mapping and order validation through `internal/records`. Reject unknown, cross-chain, duplicate and null-array settings; explicit empty arrays disable a chain's record resolver without RPC traffic.
- Fetch only enabled SNS V2 records in configured order using one account batch, with the NFT mint index derived from batch layout rather than a fixed position.
- Preserve fail-closed record validation: missing records advance to the next enabled type; stale, unverified or malformed records report errors. Matched domain failures remain outside ordinary fallback.
- Add configuration round-trip, six SNS ordering permutations, subset/omission, missing/stale/malformed record, disabled resolver and single-record NFT regressions. Retain existing functionality without new dependencies.
- Fix an upload-idle timeout race found by the full race suite: record the watchdog timeout cause before forcing a blocked incoming body read to end, so server-side cancellation cannot turn a 504 into a 502.

## 0.2.3

- Use the shared 502/504 classification for fallback CONNECT and resolver transport errors as well as existing content/TON/fallback HTTP paths. Preserve CONNECT deadline causes across socket cancellation and retain an explicit next-hop 504.
- Validate HTTPS-only settings only when enabled. HTTP-only configurations may leave CA paths empty, CONNECT ports unset/invalid and HTTPS limits nonpositive; JSON types and duration syntax remain strict. Explicit CA initialization still requires nonempty, distinct paths.
- Extract numeric HTTP(S) port/address helpers used by endpoint validation, self-reference detection, content gateways and CONNECT dialing, including IPv6 and default ports. Compare listener/upstream ports numerically so leading zeroes cannot bypass self-reference checks.
- Share canonical ASCII DNS label/hostname validation between name resolution and certificate issuance while retaining ENS normalization, SNS subdomain limits and CA suffix restrictions.
- Retain v0.2.2's direct standard Transport and removal of redundant assignment/adapter. Add focused offline regressions and update documentation without new dependencies.

## 0.2.2

- Bound actual shared resolver work independently of browser waiters using `max_concurrent`; cancel detached work on shutdown and return 503 under overload.
- Add `stream_idle_timeout` (default 120s) for inactive uploads, stalled response bodies and blocked downstream writes, without a total download deadline or cross-stream HTTP/2 cancellation.
- Preserve TON/fallback site cache policies; apply no-store only to errors generated locally by the proxy.
- Propagate normal EOF as a half-close in both CONNECT relay directions, draining the remaining direction before full close.
- Preserve the exact incoming HTTP absolute request-target for TON/fallback, including empty paths, trailing question marks, parameter order, duplicate parameters, semicolons and original escapes. TON TLS termination retains its existing HTTP next-hop mapping while preserving path/query bytes.
- Acquire CONNECT admission before certificate generation so rejected sessions do not perform signing work.
- Allow literal percent filenames, harmless nested encoding and RFC 3986 relative redirects; validate gateway redirects after reference resolution and leave external navigation free of gateway-only restrictions. Retain content-root, encoded separator/control/traversal and gateway uri-override protections.
- Remove the redundant forwarding Transport adapter, share proxy error classification, and add offline regression coverage for the seven fixes.

## 0.2.1

- Use public Ethereum and Solana RPC endpoints by default.
- Increase the default response-header timeout to 120 seconds.
- Enable HTTPS by default; retain explicit overrides and the separate CA initialization step.

## 0.2.0

- Add opt-in HTTPS CONNECT, with ordinary HTTPS tunneled exclusively through fallback.
- Terminate TLS only for `.eth`, `.sns`, and `.ton`; negotiate browser-side h2 or HTTP/1.1 using Go's standard server.
- Add explicit `-init-ca`, installation-specific CA keys, restricted short-lived certificates and bounded caching; never install trust automatically.
- Bind SNI and per-request authority to the CONNECT destination, preserve HTTPS redirects and retain existing upstream protocol choices.
- Add tunnel limits/timeouts, buffered-byte and half-close handling, active-session cleanup and HTTPS integration tests.
- Replace the entry handler's default cache header when returning content, avoiding duplicate Cache-Control fields.

## 0.1.2

- Use a single internal destination-routing entrypoint for content, TON, and fallback requests.
- Remove the PAC endpoint and script; clients configure the local HTTP proxy directly.
- Add end-to-end coverage of all destination types through one HTTP proxy listener.
- Preserve JSON settings, timeout behavior, matched-domain priority, and HTTP-only ingress.

## 0.1.1

- Add optional JSON `fallback_proxy` for HTTP destinations outside the three special suffixes.
- Update PAC routing automatically when fallback is configured.
- Share HTTP(S) next-hop forwarding between TON and fallback, preserving request bodies and site authentication.
- Keep matched-domain failures on their existing route; reject CONNECT and invalid requests as before.
- Keep existing timeout defaults and behavior.

## 0.1.0

- Initial ENS / SNS V2 content proxy and TON next-hop forwarding.
