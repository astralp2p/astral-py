# CLAUDE.md

`astral-py` is an asyncio client for the astrald **apphost IPC** protocol.
Distribution `astral-ipc`, import package `astral`, standard library only,
Python >= 3.11. The tree is a from-scratch rewrite; commit `e580b03` deleted the
synchronous SDK, and no file in it is a reference for anything.

Architecture reference: `docs/architecture.md`. It is the binding specification;
section numbers below cite it. Section 11 holds
amendments that supersede the sections they name. **Section 11.4 is deferred**:
the wire core's `Any`/nil behaviour stays as it is.

Authorities, in precedence order: the live node, astral-go
(`../astral-go/main` @ `cb72c2ce`, main with the interim ports, which carries
the register and manager requests and the `RequestID` fields below), astrald
(`411e9fce`, the tip of the SwarmState chain, astrald pull request #774, which
requires astral-go `cb72c2ce` at `go.mod:7`), astral-docs (`.ai/system` @
`280d6dff`, the pin of that tip). The SDK supports the node at the tip and no
older one.

**The test pins have not moved.** `tests/reference.py` still reads every
`path:line` citation in `astral/api/*.py` at astrald `6974d9e7` and astral-go
`1ec701ca`, the revisions the package was last read at in full; only the claims
that name `411e9fce` or an interim revision are read there. A citation read at
a pin is a claim about that pin, not about the tip, and moving the pins is a
re-read of the whole package. `astral.api.auth.Contract.signable_text` is read
at astral-go `951d5dbd`, whose `SignableText` is the line astrald `da2d816a`
checks; `test_api_auth.ContractTextGoVectorTest` holds it to astral-go's own
output (`tests/vectors/contract_text.json`).

**The removed admission model has no client here** (design 11.14). astrald
`9d90aaea` replaced node-local grants, the five admission policies and their
delegates, `user.adopt` and the membership ops with SwarmState. The pins still
carry those ops; this SDK declares none of their ops, types or setters, and
`sys.register_manager` always sends `Policies` empty. The same holds for the
two user ops the chain deleted after that: `user.accept_contract` and
`user.new_node_contract` (astrald `089386f2`).
`User.join` takes the `powers` astrald `0254e00c`'s op reads (a comma list of
`manage_swarm` and `manage_user_data`; the earlier `tier` is gone) and answers
after the issuer has. `user.adopt` and `user.introduce` are the two exceptions,
since decisions D124 and D125 (2026-12-10). `User.adopt` is the inviting side of
the join, sent as `join` is (`node`, `powers`) to the member that carries it.
`User.introduce(node)` makes this node and `node` exchange their memberships
with `user.exchange_membership` and answers once this node counts `node` as a
member; it pushes no contract. Both are read from astrald `0254e00c`
(`mod/user/src/op_adopt.go` and `op_introduce.go`). The pin's `user.adopt` took
`identity=` and pushed a contract, and the pin's `user.introduce` pushed the
active contract, which this SDK does not drive.

**Every type is read at the pins.** `mod.objects.repository_info`'s `Kind`,
`Children` and `Concurrent` were the one exception: they arrived in astrald
`c520482e`, hours after the previous astrald pin `d5bb0bbd` was cut, so no
citation to them resolved and their evidence was a byte corpus instead. The pin
bump onto `f6d3de71` ended that — the fields are cited in `api/objects.py` and
read by `test_api_objects.CitationTest` like every other claim.
`mod.sys.register_manager_request` and `mod.sys.policy_binding` were the last
exception; since the bump onto `4a3e111c`, `test_api_sys.CitationTest` reads
their names and fields at the pin beside astral-go's own output.
**`mod.auth.contract` and `mod.user.expulsion` are read ahead of the pins.**
On astral-go's `astrald-interim` line, `91639546` appends
`RequestID *astral.ObjectID` to `auth.Contract` after `ExpiresAt`, in the place
and with the encoding astral-go main gives it, and `a338ea87` appends the same
field to `user.Expulsion` after `ExpelledAt`. A contract or an expulsion
without the field no longer decodes, so one from a node at the astrald pin is
refused. The evidence is those revisions' output
(`tests/vectors/request_id.json`, which carries astral-go's own golden bytes),
read by `test_api_auth.RequestIdGoVectorTest` and
`test_api_user.ExpulsionGoVectorTest`; the fields' citations are read at those
revisions. The captures of contracts from earlier nodes stay verbatim; the
tests decode them with the nil flag inserted
(`test_api_user.with_nil_request_id`). Moving the pins to an astrald and an
astral-go that carry both fields ends this exception.
**`mod.apphost.register_request` is read ahead of the pins too.** On the same
line, astral-go `8bfa2352` drops `GrantPermits` and `ContractPermits`, so the
request is `Name`, `Vfs` and `Evaluator`, and `apphost.register` presents a
registrant nonce as its `nonce` argument, one per module client until a call
receives its token. A node at the astrald pin still reads the permit lists and
cannot read the request. The evidence is that revision's output
(`REGISTER_GO_VECTORS` in
`tests/test_api_apphost.py`, which holds astral-go's own golden hex), and the
request's citations are read there (design 11.15). The same revision drops
`GrantPermits` from `mod.sys.register_manager_request`, which the SDK reads
there as well (`MANAGER_GO_VECTORS` in `tests/test_api_sys.py`). Moving the
pins to an astrald and an astral-go without the permit lists ends this
exception.
**The authorization model is read at astrald `0254e00c` and astral-go
`7d6b9d6c`** (design 11.20), master at the merge of astrald pull request #835
and the astral-go it requires (`go.mod:7`): contracts carry `mod.auth.clause`
(`Type`, `Constraints`, `Delegation`) in `Clauses`, every action embeds
`auth.Check` (`mod.auth.check`), every role embeds `auth.RoleCheck`
(`mod.auth.role_check`, which adds the polymorphic `AuthorizesFor`), and each op
asks an action of its own. `user.join` and `user.adopt` send `powers`, not
`tier`. The SDK declares `Clause`, `Contract`, `SignedContract`, the
`Check`/`RoleCheck` bases, `mod.user.see_swarm_action`, the three swarm roles
and `mod.services.discover_service_action`, and no action type astral-go
dropped. Every claim about that model names `0254e00c` or `7d6b9d6c`; the
wire vectors are that revision's own output (`tests/vectors/auth_types.json`,
`contract_text.json`, `request_id.json`; the JSON of the action `RoleFor` carries
is astral-go `95921c24`'s, flat), and the line citations of
`api/auth/contract.go`, `api/user/roles.go` and the sys request are read
there. `RegisterManagerRequest.ContractPermits` keeps its name and now holds
clauses. Prose that cites the pins by `path:line` stays a claim about the pins;
a claim that names `0254e00c` cites the file by name.
**`astral.api.vfs` is read ahead of every revision** (design 11.21). Named
VFSes, `mod.vfs.ref`, the `Name` field of `mod.vfs.info` and of the three vfs
actions, the identity cap fields of `mod.vfs.info` and
`vfs.set_identity_quota` come from the wire spec of the ticket "VFS: add named
VFSes (every op takes a name)", which no astral-go, astrald or astral-docs
revision carried when the module was written. Everything else in it is read at
astral-go `e74fe6bd`, astrald `6e1d92d7` and astral-docs `40d3a2a5`, by file
name. `tests/vectors/vfs_types.json` is astral-go `e74fe6bd`'s codec over the
spec's field lists (`tests/vectors/vfs_types.go`); regenerating it against the
astral-go revision that declares the types ends the exception.
Where the docs disagree with the node, the node wins and the disagreement is a
bug report in design section 9.2. A wire fact sourced from astral-docs alone is
not established.

## Three layers, one arrow

| Layer | Modules | Rule |
|---|---|---|
| Wire core | `errors`, `wire`, `types`, `spec`, `record`, `registry`, `object`, `primitives`, `objectid`, `querystring`, `blueprint`, `bip39`, `codec/{binary,jsoncodec,text}` | synchronous, I/O-free |
| Transport and session | `transport/{base,socket,mem,websocket,http}`, `channel/{binary,jsonl,lines,textchan,canonical}`, `session`, `conn`, `context` | async |
| Client and modules | `client`, `stream`, `serve`, `registrar`, `api/*` | async |

The arrow points one way: module clients → session → channel → transport, and
every one of them → wire core. The wire core imports nothing from the other two,
and **no `asyncio` import may reach it**.

The wire core is synchronous because every framing the SDK speaks is length- or
line-delimited, so a complete payload is in memory before decoding starts. An
`await` in a scalar decoder buys nothing and costs a coroutine per field.
Corollary, and a hard rule: a type that reads to EOF (`Blob`, `UnparsedObject`)
receives a `Reader` bounded to exactly one frame's payload and never sees the
socket.

## The schema drives all four encodings

A wire type is a dataclass under `@record("mod.x.y")` whose fields carry their
`Spec` in `field(metadata=…)` via `record.wire(name, spec)`. The Spec tree is the
single source of truth, and `codec/binary.py`, `codec/jsoncodec.py`,
`codec/text.py` and `objectid.py` all walk that one declaration. Schema
derivation from type hints does not exist and is not to be added: `str` cannot
distinguish `string8` from `string32`, `bytes` cannot distinguish `bytes8` from
`identity` (design 2.5).

Consequence: one declaration yields the binary, JSON, text and canonical forms
and the ObjectID. A hand-written `write_payload` on a record is a defect; the
escape hatch for a shape the Spec tree cannot express is design 2.5's, and
`mod.tor.digest` is the one type in the tree that takes it (design 11.7).

`@record` registers into `registry.default_blueprints()`, and registration is a
side effect of import. `astral/api/__init__.py` therefore imports every module
eagerly and `astral/__init__.py` imports `astral.api` on its last line.
**Whether an object decodes must never depend on which module a caller imported
or which `client.<module>` property it touched.** Construction of a module client
is lazy; registration is not.

## The wire facts that were expensive to establish

Four containers carry a type tag, and it sits in a different place in each.
Conflating the first two is the most common reimplementation error: they invert.

| Container | Layout |
|---|---|
| Binary channel frame | `string8(type) ++ bytes32(payload)` — type **outside** the length |
| Bundle element | `bytes32( string8(type) ++ payload )` — type **inside** the length |
| Canonical | `Stamp ++ string8(type) ++ payload` — no length at all |
| Polymorphic (`Any`) field | `string8(type) ++ payload` — no length |

**`identity` is 33 flat bytes.** No presence flag, no length prefix. A `0x01`
seen in front of an identity belongs to the enclosing slot — a `Ptr(identity)`
field, or a container element or map value. Verified live: `apphost.whoami`
answers a frame whose `bytes32` length is exactly 33, and the `mod.dir.alias_map`
payload is `00000001 000a "furry-bolt" 01 <33B>` where the `01` is the map
value's. Pinned by `tests/test_risk_register.py::R1IdentityWidth`. The width is
load-bearing for every op that answers an identity — `dir.resolve`,
`apphost.whoami`, `objects.find`, `user.list_siblings` among them: one extra byte
desynchronises the payload and every field after it decodes as something else.

**The presence byte belongs to the container, and is encoded from the spec and
never from the value** (design 2.3). `Ptr` emits its own nil flag; `Any` emits
its own type tag and a zero-length tag is nil; everything else in a slice
element, an array element or a **map value** slot is preceded by a synthesized
`0x01`. **Map keys never carry one.** Write `0x01`; on read accept `0x01` and
also accept `0x00` as absent, because a blueprint-built peer legally emits it.

**A bare Go `string` struct field is `string32`**, and a bare `[]byte` field is a
slice of `uint8`, not `bytesN`. The docs never state a width. This is the
highest-impact silent-corruption trap in the corpus (design 9.2, D-9);
`routing.op_spec` is the pinned instance,
`tests/test_risk_register.py::R14OpSpecStringWidth`.

**Map order is the wire format.** Encode each key and each value into separate
buffers, sort the pairs by `bytes` comparison of the encoded key, then emit.
Python dict insertion order never reaches the wire; content hashes depend on it.

**`eos` is a per-op convention emitted by the op handler, not a transport
signal.** `apphost.whoami` and `dir.alias_map` end at a bare EOF with no `eos`;
`dir.filters` ends at an `eos`. Terminate on `eos` **or** EOF, never block
waiting for `eos`, and read `Stream.terminated_by` to learn which happened.

**`mod.nodes.node_info` is a plain record.** astral-go encodes it through
`astral.Objectify` from `4b18f24` on, so its `*astral.Identity` carries a
presence byte like every other pointer field and each endpoint carries its own
type tag (`api/nodes.py`, design 11.7).

Global rules: big-endian everywhere, two's complement, IEEE 754, no varints, no
padding, no field names on the binary wire — order is the schema. Codecs do not
return byte counts; derive from `Reader.pos`, because astral-go's `n` is wrong
for eight types.

## Op modes

Six modes. **Op shape is a per-op contract that nothing on the wire reveals**, so
every module-client method declares its own and no code infers one.

| Mode | Shape | Helper |
|---|---|---|
| RR | args in the query string, exactly one object | `Client.call_one` |
| ST | zero or more objects, `eos` or EOF | `Client.call`, `Client.stream` |
| ST+follow | the first `eos` is a snapshot/live separator | `Client.follow` → `Stream.follow/snapshot/live` |
| WA | the client sends objects on the channel body | `Client.call_with` |
| BD | the caller drives both directions | `Client.query` → raw `Stream` |
| RAW | the response body is unframed bytes | `Client.call_raw` |

The mode declaration exists to prevent two failures that used to be silent:

1. **Body input passed as a query argument.** A query argument on
   `crypto.verify_*` never verifies and never says so. The confirmed body-input
   op set is design 4.7's.
2. **The wrong reader on a follow stream.** `async for` over a follow stream
   drops every live object; `snapshot()` on an op with no separator — `tree.get`
   — blocks to the deadline holding one of the node's 32 workers. `Stream`
   refuses the reader its op does not have.

`objects.read` and `vfs.read` are the two RAW ops. A session that cannot carry raw bytes
(`astral.json.v1` WebSocket, HTTP) raises `TransportUnsupported` rather than
answering with something approximate.

## Connection hygiene is a correctness property

astrald's apphost module runs `Workers: 32` pulling from an unbuffered channel,
shared by every app on the machine, and never notices a peer that vanished. A
leaked `Client`, `Stream` or service therefore burns one worker until the node
restarts, and thirty-two leaks wedge the node for every app on the box. This was
observed, not predicted: the node was found in exactly that state, 32 sockets in
`CLOSE-WAIT`, during design (design 3.9).

- `Client` and `Stream` are async context managers. `async with` is the contract
  and there is no `__del__` fallback.
- `DEFAULT_MAX_CONCURRENCY = 8` and `DEFAULT_MAX_PERSISTENT = 4` are a
  shared-resource budget, not a performance knob.
- `connect()` closes its greeting connection before returning.
- `CONNECT_TIMEOUT` covers reading `host_info_msg`, not merely the TCP connect,
  so a saturated node surfaces as `NodeUnavailable` in seconds rather than
  hanging forever.
- Every test closes what it opens; `mock_apphost.leaked_sockets` asserts it.

Two structural rules follow from the channel→raw handover at
`query_accepted_msg`, and both are load-bearing (design 3.2):

1. **A channel that can be handed over holds no read buffer of its own.** Every
   framing read goes through the same `asyncio.StreamReader` the raw stream will
   use, so `detach()` is a no-op handover of the identical object. Do not port
   astral-go's `streams.ContextReader`. `detach()` is legal on `BinaryChannel`
   alone; a line-oriented channel keeps surplus bytes and refuses it.
2. **One `write()` per object.** A frame is serialised whole and issued in one
   call, so frames cannot interleave and cancellation cannot land mid-frame.
   **No write lock exists anywhere in the SDK.** Do not add one.

## Tests

```bash
cd /home/intern0/work/astralp2p/astral-py/<worktree>
PYTHONPATH=src python3 -m unittest discover -s tests
```

stdlib `unittest`, `IsolatedAsyncioTestCase` for async. No pytest, no
third-party test dependency. Verified this run: the whole suite passes with no
node and no network. **That is the invariant — the suite must stay green with no
node reachable, and every async test must be bounded.**

The invariant is about the machine, not only the socket, and stating it as "no
node reachable" is what let it be read as satisfied when it was not. A node is
reachable on the machine this suite is developed on, and design section 3.3 makes
`connect()` fall back to `ASTRAL_ENDPOINT` / `ASTRALD_ENDPOINT` and to
`ASTRALD_APPHOST_TOKEN` / `ASTRALD_TOKEN` / `ASTRAL_AUTH_TOKEN` / `ASTRAL_TOKEN`
when it is handed neither — so an exported token is offered to a mock host that
has none and the test dies on `AuthFailed` with no node involved at all. So the
invariant in full: **green whatever the ambient environment holds, node running
or not.** `mock_apphost.blank_ambient_environment()` runs at import and blanks
those six; `test_mock_apphost.AmbientEnvironmentTest` pins both that it ran and
that every test module calling `connect` imports it, because an import-time guard
is worth exactly its reach. Tier C is unaffected: its opt-ins are
`ASTRAL_TEST_ENDPOINT`, `ASTRAL_TEST_NODE_TOKEN` and `ASTRAL_TEST_TOKEN`,
deliberately different names.

- **Tier A — byte vectors, no node.** `tests/vectors/wire_vectors.json` is pure
  data and **must never import the SDK**: a corpus generated by the thing it
  validates checks nothing. Every vector names its authority and its `ref`.
  Never edit that file to make a test pass.
- **Tier B — in-process mocks, no node.** `mock_apphost.py` is the host the
  client dials, served over both `MemTransport` and a real loopback listener;
  `mock_dialer.py` is the host that dials **us** for register-handler;
  `mock_web.py` is HTTP/1.1 and RFC 6455. Framing in all three is hand-rolled on
  purpose, so a wrong layout in the SDK cannot agree with a wrong layout in the
  harness.
- **Tier C — live node.** Every case subclasses `live_support.LiveCase`, which
  builds one client per test at `max_concurrency=4` and counts descriptors. One
  shared precheck, bounded at `CONNECT_TIMEOUT * 3`, decides the tier through
  `live_support.gate()`: with `ASTRAL_TEST_ENDPOINT` unset the tier skips whole,
  and with it set a node that does not greet **fails** every live test on the
  cached reason. An opted-in run that skipped the tier would still end `OK`, so
  opting in buys a verdict (design 11.6).

```bash
ASTRAL_TEST_ENDPOINT=unix:/home/intern0/.apphost.sock \
ASTRAL_TEST_NODE_TOKEN=<a token the node maps to localnode> \
    PYTHONPATH=src python3 -m unittest discover -s tests
```

`ASTRAL_TEST_NODE_TOKEN` is required against a node at the pin: astrald's
apphost gate confines a session without a token to `gate.tokenless`, which
names none of the read-only ops the tier runs, and the tier's assertions name
the node as the caller. The gate's state lists bind a token too: under the
defaults a fresh or unclaimed node admits `user.info` and the setup ops alone,
so the tier runs against a claimed node or one whose `gate.states` admit its
reads. The removed `allow_anonymous` and `anonymous_allowlist` keys no longer
stop the node; they have no effect, so configure `gate:` (design 11.8, 11.11).

A citation to a sibling repository is read through `tests/reference.py`, which
runs `git show <rev>:<path>`, so an upstream pull cannot turn this suite red.

`tests/test_live_interop.py` is a fourth opt-in, `ASTRAL_LIVE_ENDPOINT`,
`ASTRAL_LIVE_NODE_TOKEN` and `ASTRAL_LIVE_USER_TOKEN`, and it **mutates** (it
registers an app and has the User answer a contract request), unlike Tier C. It
is verified against astrald `0254e00c` + astral-go `95921c24` (astrald PR #836),
2026-12-18.

### Live-node discipline

- Never leave a follow stream undrained, `log.listen` above all.
- Reuse one session for many ops and close it explicitly. Read-only ops only; the
  excluded mutating set is design 7.3's.
- Never restart or reconfigure the node. If it stops answering, stop and report.

## Adding a module client

Read `api/dir.py` and `api/objects.py` before writing one; they are the pattern.
The op inventory is `survey-go-api.md`, derived from the live `shell.spec`
registry. Implement what it lists and invent nothing.

1. One file, `api/<module>.py`: wire types as `@record` dataclasses, op-name
   constants (`OP_ALIAS_MAP: Final = "dir.alias_map"`), a `<MODULE>_TYPES`
   sequence, then a `ModuleClient` subclass whose `TYPES` names them.
2. Every op is argument marshalling plus **one** call to `call`, `call_one`,
   `call_raw`, `call_with`, `stream` or `follow`. No op has a hand-written
   transport path. The docstring states the mode and the termination; the answer
   goes through `self._expect`, which raises `ProtocolError` because a wrong type
   is the remote breaking its own contract.
3. Method name is the op name with `.` for `_`; the batch form is `<op>_many`;
   the follow form is `<op>_follow` — never a bare `follow`, which collides with
   the `Stream.follow()` reader.
4. Every method takes `**kw` and passes the query keywords through unread, so a
   misspelled one fails in `query()` instead of being dropped.
5. Arguments are the server's field names snake-cased and **lowercase**: matching
   is case-sensitive and unknown keys are silently dropped. Values go through
   `self._param` / `self._encode`, which is the bare payload half of the text
   encoding with no `#[type]` header. Query strings are built with sorted keys.
6. Type names are module-prefixed (`mod.dir.alias_map`); op names are not
   (`dir.alias_map`). `mod.` is never part of an op name. The literal exceptions
   to the prefix rule are design 5.1 rule 6's.
7. Add the module to `api/__init__.py` **and** a `functools.cached_property` to
   `Client`. Both are enforced by tests walking the directory
   (`tests/test_api_apphost.py`, `tests/test_client.py::ModuleClientAttachmentTest`),
   because the unenforced version of this rule let five modules land with no
   property while the suite stayed green. A module that declares no op —
   `endpoints`, `exonet` — has neither client nor property; excluding a module
   means excluding its ops, not its types.
8. Never port an astral-go client bug. The known set is design 5.1 rule 7's.

## Prose in this repository

Comments and docs follow `~/.claude/STYLE.md`. Every claim about the wire, a
reference repository or the node carries its support: **verified** (cite the live
exchange or the test that pins it), **sourced** (cite `path:line` at a pinned
revision) or **inferred** (state the basis). A comment that states something
untrue is a defect and is fixed on sight. A claim of enforcement that is not
enforced is worse than no claim, because it stops the next reader looking.

## Never

- Import `asyncio` in the wire core.
- Apply design section 11.4, or change the wire core's `Any`/nil behaviour.
- Edit `tests/vectors/wire_vectors.json`.
- Widen `astral/__init__.py`. The facade is `connect`, `Client`, `Identity`,
  `ObjectID`, `Zone` and the exception hierarchy; everything else is named where
  it lives, so an internal rename is not a breaking change.
- Uncomment `[project.scripts]` in `pyproject.toml` before `src/astral/cli.py`
  exists; it puts an `astral-query` on the user's PATH that fails with
  `ModuleNotFoundError`.
