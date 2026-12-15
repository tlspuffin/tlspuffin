---
title: 'Traces, prior traces and mutations'
---

This page describes how a trace is structured and executed, and how the mutations address and change
it, prior traces included.

## A trace and its prior traces

A [`Trace`](https://tlspuffin.github.io/api/puffin/trace/struct.Trace.html) has:

- `descriptors`: the agents the trace spawns (or reuses, see below);
- `steps`: the steps of the trace, each an input to an agent (a recipe term, with its
  precomputations) or an output of an agent read by the attacker;
- `prior_traces`: traces executed before the trace, in the same execution context;
- `metadata_trace`: the focus of the bit-level mutations (see [the focus](#the-focus)).

A prior trace is a whole trace, with its own agents, steps and prior traces. It models an earlier
session the trace depends on: for example, the session resumption seeds run a full TLS 1.3 handshake
as a prior trace, and the trace itself resumes it with the ticket the server sent.

### Execution

The execution of a trace runs its prior traces first, each in full and each with its own prior
traces first, then spawns the agents of the trace and runs its steps. All of them share one
[`TraceContext`](https://tlspuffin.github.io/api/puffin/trace/struct.TraceContext.html): the
knowledge store, the claims and the agents. The trace reads what a prior trace produced by the name of
its agent (`(initial_server, 1)/MessageFlight`). An agent of the trace may take over the PUT of an agent
of a prior trace when their configurations allow it (see [the agent configuration](./agent-configuration)):
it is reset, takes the name and configuration of its new descriptor, and keeps what its library keeps
across connections (e.g. the keys of its session tickets). An agent is taken over once at most, and a
new agent replaces an earlier one of the same name that no descriptor took over.

Each sub-trace (the trace and its prior traces, recursively) has a number, the order in which it
executes: the prior traces of a trace, each with its own first, then the trace itself, which has the
last number. A [`StepNumber`](https://tlspuffin.github.io/api/puffin/trace/struct.StepNumber.html)
`{ trace, step }` names a step: the number of its sub-trace, and its index in the steps of that
sub-trace. The same numbers date the knowledges and the claims of an execution, and address the steps
the mutations change. `Trace::sub_traces()` lists the sub-traces in that order, `Trace::step(n)` finds
a step, `Trace::numbered_steps()` walks every step with its number.

An execution can stop before any step, of the trace or of a prior trace (`Trace::execute_until`): the
sub-traces before it run in full, those after it do not run. `TraceContext::executed_until` counts the
steps of the trace itself that ran (0 when a prior trace fails), and `TraceContext::executed_steps`
those of each sub-trace.

## How the mutations address a trace

A mutation changes a term of a recipe. It addresses it with a
[`TracePath`](https://tlspuffin.github.io/api/puffin/fuzzer/utils/type.TracePath.html)
`(StepNumber, TermPath)`: the step, which may be a step of a prior trace, and the path of the sub-term
in its recipe. A sub-term of a precomputation has a `PrecomputationPath`
`(StepNumber, index of the precomputation, TermPath)`.

The selection of a term (`reservoir_sample` and the `choose*` helpers) draws uniformly among the
sub-terms of every recipe of every sub-trace that satisfy the constraints of the mutation. A trace
without prior trace draws exactly as before prior traces could be mutated.

### Scopes of a replacement

The replacement mutations (`ReplaceMatch`, `ReplaceReuse`, `Generate`) draw a scope:

| Scope        | Weight | Occurrences replaced                                                                          |
|--------------|--------|-----------------------------------------------------------------------------------------------|
| `Individual` | 3      | the chosen one only                                                                           |
| `Step`       | 2      | every occurrence of the chosen term in the recipe of its step (which may be in a prior trace) |
| `Session`    | 1      | every occurrence in the sub-trace of the chosen term, precomputations included                |
| `Global`     | 1      | every occurrence in the trace and in its prior traces, precomputations included               |

The `Session` scope is drawn only in a trace with prior traces: a trace without draws among the three
others exactly as before it existed.

A global replacement keeps the sessions of a trace coherent: replacing the key exchange group of a
session resumption seed everywhere replaces it in the first session and where the resumed session
derives its PSK from it, so the resumption still succeeds. A session replacement changes one session
only, and the narrower scopes keep making mismatches between the sessions.

When the replaced term and its replacement are two constants of a type that an option of the agent
configurations holds (`fn_cipher_suite13_aes_128_gcm_sha256` and `fn_cipher_suite13_aes_256_gcm_sha384`:
the cipher suites of an agent), the `Global` and `Session` replacements change that value in the
configurations of their scope too (`ScopedTargets::descriptors`): one draw changes the terms, the
configurations and the prior traces.

### Mutations of the configurations

`ConfigMutator` changes the configurations of the agents of the trace and of its prior traces
([the agent configuration](./agent-configuration)). It draws a local change of one option (weight 3), a
pattern between the two ends of a connection (2), or a coherent replacement of a value in the
configurations and the constants of the terms (1). The values a constant can take come from evaluating
once the constants of the signature. `MutationConfig::with_config` (`--wo-config`) turns it off.

### Structural mutations

- `Skip` removes a step of any sub-trace that has more than `min_trace_length` steps: each sub-trace
  keeps that many.
- `Repeat` copies a step within its own sub-trace (a step copied into another session would address
  agents that are not there yet). `max_result_trace_length` bounds the steps of all the sub-traces
  together, since every execution runs them all.
- `Swap` and `RemoveAndLift` take their terms anywhere in the trace and its prior traces.

### Size caps

The caps of
[`TermConstraints`](https://tlspuffin.github.io/api/puffin/fuzzer/utils/struct.TermConstraints.html)
apply to each recipe, those of the prior traces included: `max_term_size` bounds a selected sub-term,
`max_result_term_size` the recipe a replacement produces, `threshold_max_payloads_per_term` the
payloads of a recipe. `Trace::size()` and the length of a trace for LibAFL's schedulers (`HasLen`)
count the steps of every sub-trace.

### Bit-level mutations

`MakeMessage` gives a term the payload of its encoding as the execution evaluates it: it runs the
trace until the step of the term (the sub-traces before it in full, then the steps of its sub-trace
before it), runs the precomputations of the step, and evaluates the term in its sub-trace as the
protocol preprocesses it. `ReadMessage` evaluates and reads back a term the same way. The havoc
mutations change a payload chosen among those of every sub-trace, and the crossover and splice
mutations take a payload of another corpus entry, of its prior traces too.

### The focus

The focus stage of the bit-level mutations stores the `TracePath` of the payload it works on in
`metadata_trace`: `MakeMessage` sets it, the havoc mutations change that payload, `ReadMessage` clears
it before the trace runs. A trace in a corpus therefore has no focus, and its serialization (postcard)
is the same as before prior traces could be mutated. A trace file written with a focus by an earlier
version of the fuzzer (the `TracePath` had a step index instead of a `StepNumber`) cannot be read
back.

## Tools

`execute` (and its JSON export) reports each prior trace like the trace itself: its agents, its steps,
the knowledges and claims of its steps, and the steps it ran. `plot` draws the steps of the prior
traces before those of the trace, and `binary-attack` writes the inputs of the prior traces first.
