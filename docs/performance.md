# Authentication performance diagnostics

Set the server environment variable `PERFORMANCE_TIMING=true` to emit timing
headers and structured performance events for the fixed public login and OAuth
routes. Omit it or set it to false to disable these outputs. Browser telemetry
and its policy switch remain independent.

`Server-Timing` reports `app` elapsed time, `db` accumulated database-call time,
`db_calls` as the call count, and `db_replica_reads` as the number of queries
that D1 confirms ran on a read replica. The structured
`auth_performance` event contains the fixed route, HTTP status, total milliseconds,
database milliseconds and database-call count. Configure Workers Logs to retain
custom logs with invocation logging disabled and query-string redaction enabled.
Recovery paths and arbitrary URLs are excluded from the route allowlist.

Store operations include failed requests and guarded batches in these counters.
A batch counts as one network call. Database duration includes network wait and
database execution. Concurrent calls can overlap, so accumulated database time
can exceed request elapsed time. Calls made directly through the database binding,
outside Store, are not included. Scheduled work is outside these measurements.
The Workers clock advances during I/O and is not a CPU profiler. Use Cloudflare's
CPU and wall-time metrics alongside these measurements.

For end-to-end measurements, record the button press, WebAuthn invocation,
assertion return, verification response, OAuth completion, token exchange,
profile fetch, application bootstrap and usable UI. Report user approval time
separately. Virtual authenticators establish repeatable server and browser timing.
Physical authenticator tests establish actual device behavior.

Compare placement with identical code, database and test identity. Record the
database primary location, Worker execution location, sample count, network path,
cold/returning session state and failures. Preserve authorization checks and
transactional single-use consumption when reducing database calls.

The native homepage requests a flow token and options together with
`POST /auth/passkey/flow?options=1`. The older two-request flow is still supported.
For discoverable OAuth login, the authorize page includes the initial server
challenge in its uncached HTML. A retry fetches a fresh challenge. The native
OAuth page submits the assertion and OAuth request details to
`POST /oauth/authorize/verify`. The Worker first verifies and rotates the session,
then checks the OAuth request and issues the single-use code in its existing
guarded transaction. A refused OAuth grant can leave a verified local session.

The combined homepage request saves the flow and challenge in the same primary
transaction. Login options fetch display hints from a replica-eligible session
in parallel with that transaction. For a returning visitor, a single primary
query loads the session and checks the current account permissions and version.
