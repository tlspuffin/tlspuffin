---
title: 'How To'
---


## How to add a preset to a vendor library?

For a preset configuration 'P' of a library 'L':
1. add a section `[<P>]` to the presets file `puffin-build/vendors/<L>/presets.toml` with the appropriate configuration
2. edit the documentation's support matrix in `docs/docs/references/support-matrix.md`
3. add the preset to the CI test matrix in `.github/tlspuffin.matrix.json`

For more info about the preset configuration, see also the [mk_vendor documentation](../developer/build.md#mk_vendor)

## How to add a known vulnerability?

Add its entry to `puffin-build/vendors/<vendor>/vulnerabilities.toml`, its patch to `puffin-build/vendors/<vendor>/patches/`
and annotate the trace that triggers it with `#[puffin::witness("<ID>")]`. The catalogue test
(`cargo test -p tlspuffin --features cputs --test catalogue`) checks the witness with and without the patch; see
`puffin-build/README.md`, section "Adding a known bug".

## How to read an agent's claims in a term?

A claim is what a PUT reports of its own state (`tlspuffin-claims/claim-interface.h`), such as the hash of its handshake
transcript. A term reads it through a variable whose source is an agent: when no knowledge matches the variable, it
resolves on the claims of that agent (`Claim::resolve`). By default it takes the agent's last claim of the variable's
type, e.g. `((server, 0)/Finished)`; the counter selects nothing, and a counter other than `0` logs a warning.

The claims are read **when the term is evaluated**: a term of a step sees the claims of the steps already executed, in
this trace and in its prior traces, not those its own step causes. To keep a value as of an earlier step, compute it in a
precomputation of that step and read it later by its label (`(!"label", 0)`). Claims belong to the name the agent had
when it emitted them: an agent reused under a new name claims under that name, and two traces that use one name share
its claims.

**Transcripts.** The variable `((agent, 0)/ClaimedTranscripts)` holds every transcript the agent claimed so far, each
at its point; `fn_claimed_transcript(transcripts, point)` gives the last one claimed at that point, as a
`HandshakeHash` (SHA-256 or SHA-384, by the length of the hash):

```rust
fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)
```

The points are constants that the mutators swap (`fn_transcript_point_*`): a point is the transcript hash up to and
including that message, whichever peer sent it.

| Point                | Transcript                         | Claimed in TLS 1.3 by                                               |
|----------------------|------------------------------------|---------------------------------------------------------------------|
| `server_hello`       | ClientHello .. ServerHello         | both peers                                                          |
| `certificate`        | .. Certificate                     | the peer that reads it; OpenSSL also when it writes its CertificateVerify |
| `certificate_verify` | .. CertificateVerify               | the peer that reads it                                              |
| `server_finished`    | .. the server's Finished           | both peers                                                          |
| `client_finished`    | .. the client's Finished           | both peers                                                          |
| `latest`             | the last transcript claimed        |                                                                     |

An agent claims a point in the step that handles its message, alone or in a flight
(`tlspuffin/tests/claimed_transcripts.rs` checks every claimed transcript against the one the attacker rebuilds, on
each PUT). An attacker that needs the transcript up to a message it sends, to compute the next one, sends them in
separate steps, as `seed_server_attacker` does. Reading a transcript the agent did not claim yet is an error of the
term. A PUT may claim a message it then rejects.

Limits:

- A claimed transcript is a hash: it cannot be extended. `fn_append_transcript` on it changes nothing, silently.
- TLS 1.2 transcripts are not claimed consistently (none by OpenSSL), nor is the ClientHello alone: no constant offers
  these points.
- `fn_server_hello_transcript`, `fn_certificate_transcript`, `fn_server_finished_transcript` and
  `fn_client_finished_transcript` read a variable typed by one kind of transcript claim (`TranscriptServerHello`, ...);
  they remain for existing traces. A `TranscriptServerFinished` variable also takes a CertificateVerify's transcript.
