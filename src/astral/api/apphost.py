"""`apphost.*` -- the module that hosts the SDK's own connection.

apphost is the node module the IPC protocol is named after: it owns the guest
sessions, the access tokens that authenticate them, the inbound-handler
registrations, and the object holds a local app uses to keep an object from
being collected. Ten ops have a client below. `register` was run through its
client on an isolated astrald built from `a499928a`; the others were confirmed
present on the live node's `shell.spec` registry. astrald's apphost
registry holds more than this SDK drives; *Authorization* counts it at a named
revision. The manager appointment is `sys.register_manager`, in
`astral.api.sys`; apphost has no `register_manager` op.

| Op | Mode | Answer | Notes |
|---|---|---|---|
| `apphost.whoami` | RR | `identity` | read-only |
| `apphost.list_tokens` | ST | `apphost.access_token`* + `eos` | local-only, admin action, see below |
| `apphost.list_held_objects` | ST | `object_id.sha256`* + `eos` | local-only, per caller |
| `apphost.create_token` | RR | `apphost.access_token` | local-only, admin action, see below |
| `apphost.register` | WA | `apphost.access_token` \\| `error_message` | local-only, no token needed, **mutates** |
| `apphost.hold_object` | RR | `ack` | local-only, needs a caller, `store_objects` |
| `apphost.unhold_object` | RR | `ack` | local-only, needs a caller |
| `apphost.register_handler` | RR | `ack` | local-only, `serve_apps` |
| `apphost.bind` | BD | `ack`, then held open | local-only |
| `apphost.cancel` | RR | `ack` \\| `error_message` | local-only, owner or admin |

Op mode is a per-op contract and is **not discoverable from the wire** (design
section 4.7), so every method below declares its own and none of them infers
one. The two shapes sit side by side here and were both observed on the same
node in the same run: `whoami` answers with one object and a bare EOF, while
`list_tokens` and `list_held_objects` answer with zero or more and an `eos`.

**"Local-only" is the node's word, not a hint.** Those ops accept the query
and answer `origin not allowed: network` when `q.Origin()` is the network, so
they work from an IPC guest and never from a peer.

**The `mod.apphost.*_msg` control types are declared in `astral.session`** and
re-exported here. Design section 1 files them under this module, but they are
the layer-2 state machine's own vocabulary and the dependency arrow runs module
clients -> session, never back. They are re-exported rather than redeclared so
there is exactly one `mod.apphost.route_query_msg` class in the process.

**Two wire types exist on the node and are unavailable as surface**, and that is
a property of astrald rather than an omission here:

- `mod.apphost.register_handler_msg` is registered in astral-go and astrald has
  an `onRegisterHandlerMsg` method for it, but `Guest.Serve`'s dispatch switch
  never routes to it (astrald bug G-16). Nothing can reach that method, so the
  type is not declared anywhere in this SDK; registering a handler is the
  `apphost.register_handler` **op**, which is `register_handler()` below.
- `mod.apphost.ping_msg` is a registered type with no handler at all: sending
  one gets `error_msg{protocol_error}` and the connection closed (astrald bug
  G-17). It is declared in `astral.session` for decode completeness and is never
  sent. **There is no keepalive on this protocol.**

## Authorization

**Every `path:line` in this module is read at the revisions `tests/reference.py`
pins, astrald `84f6ad75` and astral-go `1ec701ca`, except the register
request's, which are read at astral-go `8bfa2352` (see `RegisterRequest`), and
the hosted_app contract's, which are read at astral-go `9fb021e` and astrald
`63c94b69` (see `HostedAppAction`).** An identity argument travels under the
key `identity` and `apphost.cancel`'s nonce under `query_id`.

**Every op accepts the query before it refuses one.** A refused caller reads an
`error_message` inside the accepted stream, which surfaces as `RemoteError`, and
never a `query_rejected_msg`: `origin not allowed: network` for a network
origin, `not permitted` for a caller the action check refuses
(`astral-go/api/auth/errors.go`, `astral-go/astral/errors.go`
`NewErrOriginNotAllowed`).

**The gate decides which queries a session may send at all.** apphost's
`gate` in `apphost.yaml` holds an op list for a session without a token and one
op list per node state, and an entry `*` matches every op
(`mod/apphost/src/config.go:37-52`). A session without a token reaches the node
alone, and only the ops `gate.tokenless` lists. A query to the node, with a
token or without, reaches only the ops `gate.states` lists for the node's
state. A query with a token to another identity passes the gate
(`mod/apphost/src/gate.go:20-31`). The gate runs before routing, IPC and
WebSocket alike, and a refusal is `error_msg{denied}`, which surfaces as
`Denied` (`mod/apphost/src/guest.go:148-151`); the HTTP handler applies the
state lists and answers 403 (`mod/apphost/src/http_query_handler.go:81-88`).
The defaults are `.spec`, `apphost.register`, `sys.register_manager` and
`user.info` without a token; `.spec`, `sys.register_manager` and `user.info`
on a fresh node; `.spec`, `user.info`, `user.derive_identity`,
`user.bootstrap`, `user.join`, `apphost.register`, `apphost.bind`,
`apphost.register_handler`, `apphost.cancel`, `nodes.resolve_endpoints` and
`crypto.register_signer` on an unclaimed node; and `*` on a claimed node
(`mod/apphost/src/config.go:94-122`). `user.StateFresh`,
`StateUnclaimed` and `StateClaimed` are the states
(`astral.api.user.STATE_FRESH`). The gate keys replaced `allow_anonymous` and
`anonymous_allowlist`; the node no longer names those keys, so an
`apphost.yaml` that still sets them loads and they have no effect. Under the
defaults, of the ops below a fresh node admits none, and an unclaimed node
admits `register`, `bind`, `register_handler` and `cancel` to a session with a
token and `register` alone to one without; a claimed node admits every op to a
session with a token and `register` to one without.

**`apphost.list_tokens` and `apphost.create_token` are administration, not
introspection.** Each accepts, then answers a network origin and then asks
`mod.auth.admin_manage_apps_action`, in that order, before it reads a token --
`op_list_tokens.go:25,31` and `op_create_token.go:22,26`. Each op asks the
action itself, through `mod.Auth.Authorize` on an `AdminManageAppsAction`
built from `q.Caller()`, with the query's origin on the context; there is no
shared helper between the op and the authority. The origin decides whether the
appointed manager holds the action: a local query only
(`AuthorizeAdminManageApps` in `mod/sys/src/authorizers.go`). The action's name is astral-go's
`AdminManageAppsAction.ObjectType()`,
`api/auth/admin_manage_apps_action.go:19`.

`apphost.delete_token` carries the same pair (`op_delete_token.go:24,28`) and
has no client here. `apphost.cancel` refuses the network origin too
(`op_cancel.go:35`) and authorizes on ownership instead:
a session cancels what it launched, and the action is the way past that
(`op_cancel.go:63-69`).

**The two questions are not the same question.** `apphost.bind` and
`apphost.cancel` reach the action through `mayManageApps`
(`authorize_admin_manage_apps.go:23-31`), which refuses a zero principal before
it asks the authority (`authorize_admin_manage_apps.go:24-26`) and takes the
session's authenticated identity rather than `q.Caller()`, with the query's
origin. The token ops do not use it.

**The guards, read at `84f6ad75`.** Of the ops with a client here, `whoami`
alone refuses no network origin. `create_token` and `list_tokens` ask
`mod.auth.admin_manage_apps_action`, and so do `delete_token` and
`withdraw_hosted_app`, which have no client here. `withdraw_hosted_app`, the
op astrald `63c94b69` renamed from `apphost.withdraw_relay`, takes back every
hosted_app contract this node issued to an app or a mailbox, behind the same
two guards, and answers `hosted_app contract not found` when there is none
(`op_withdraw_hosted_app.go:18-22,35-41,48-55`). `sys.register_manager` is
served by mod/sys, not apphost. One asks `mod.auth.serve_apps_action`:
`register_handler` (`op_register_handler.go:33`). One asks
`mod.user.see_swarm_action`: `hosts` (`op_hosts.go:38`), which names the nodes
that host an app, finds them through their hosted_app contracts, and has no
client here. One asks `mod.auth.store_objects_action`: `hold_object`
(`op_hold_object.go:36`). `bind` and `cancel` reach the action through
`mayManageApps`. The other four -- `list_held_objects`, `register`,
`unhold_object` and `whoami` -- ask no action of their caller; `register` on a
node no user has claimed asks whether this node may approve the registration
itself (`op_register.go:192-196`).

**The manager appointment is the sys protocol's.** `sys.register_manager`
replaces `apphost.register_manager`, `mod.sys.register_manager_request` and
`mod.sys.policy_binding` replace the `mod.apphost.*` types of the same fields,
and `node is not fresh` moves with them; `astral.api.sys` declares them all
and cites its sources.

**`apphost.register` reads one object off the channel after it accepts.** The
query carries one argument, the registrant `nonce`, and
`mod.apphost.register_request` carries the app's name and its VFS switches
and no permit. astral-go `8bfa2352` sends both: its client presents one nonce
per client and sends the object even when it is empty
(`api/apphost/client/register.go:32-36,48-49,56` there). A node at the astrald
pin reads that request (see `RegisterRequest`).

**The node reads the object and refuses the removed query arguments.** It
reads its object and fails on EOF (`op_register.go:490-493`), and refuses a
query that still names `name`, `grant_permits` or `contract_permits`
(`op_register.go:486`) with an `error_message`, so a caller sending the old
form is answered rather than left waiting for an object
(`refuse_removed_args.go:9-15`). The op answers a network origin with
`origin not allowed: network` (`op_register.go:106-109`).

**A session holding a token that names the node passes every action check.**
`mod/user/src/authorize_user_or_node.go:26-31` allows the user identity and the
node's own identity and nobody else; any other identity reaches the action
through a signed contract permit
(`authorize_user_or_node.go:14-15`). An authenticated session's empty caller
is its own identity (`mod/apphost/src/guest.go:153-157`), and a token-less
session's nil caller is rewritten to the node's identity by
`core/router.go:47-49` -- but such a session reaches no op outside
`gate.tokenless`, and none of the token ops is on the default list. **Whoever
holds the node's token reads every access token on the node in plaintext and
mints one for any identity it names.** The two guards stop the caller off a
link, and the authenticated app that holds no contract permit for the
action.

An access token is a bearer credential: whoever reads one authenticates as the
identity it was issued for. That is what makes reading the list administration,
and it is why an SDK caller is told here that the value coming back is a secret.
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import secrets
from typing import Any, Final, Sequence

from .. import querystring
from ..client import Client
from ..errors import BadArgument, BadArgumentType, ProtocolError
from ..object import Ack
from ..record import record, wire
from ..session import (
    HANDSHAKE_TIMEOUT,
    OP_BIND,
    OP_CANCEL,
    OP_REGISTER_HANDLER,
    OP_WHOAMI,
    AttachQueryMsg,
    AuthSuccessMsg,
    AuthTokenMsg,
    BindMsg,
    ErrorMsg,
    HandleQueryMsg,
    HostInfoMsg,
    IncomingQueryMsg,
    PingMsg,
    QueryAcceptedMsg,
    QueryRejectedMsg,
    RegisterServiceMsg,
    RejectIncomingMsg,
    RouteQueryMsg,
)
from ..spec import Primitive, Ptr, Spec
from ..stream import Stream
from ..types import Duration, Identity, Nonce, ObjectID, Time, Zone
from .auth import Action
from .base import ModuleClient

__all__ = [
    "AccessToken",
    "APPHOST_TYPES",
    "Apphost",
    "apphost_types",
    "AttachQueryMsg",
    "AuthSuccessMsg",
    "AuthTokenMsg",
    "BindMsg",
    "ErrorMsg",
    "HandleQueryMsg",
    "HostInfoMsg",
    "HostedAppAction",
    "IncomingQueryMsg",
    "OP_BIND",
    "OP_CANCEL",
    "OP_CREATE_TOKEN",
    "OP_HOLD_OBJECT",
    "OP_LIST_HELD_OBJECTS",
    "OP_LIST_TOKENS",
    "OP_REGISTER",
    "OP_REGISTER_HANDLER",
    "OP_UNHOLD_OBJECT",
    "OP_WHOAMI",
    "PingMsg",
    "QueryAcceptedMsg",
    "QueryRejectedMsg",
    "RegisterRequest",
    "RegisterServiceMsg",
    "RejectIncomingMsg",
    "RouteQueryMsg",
]

# --- op names ------------------------------------------------------------
#
# The four the session state machine already routes are imported rather than
# respelled: two spellings of "apphost.cancel" is one typo away from a cancel
# that silently never cancels.

OP_CREATE_TOKEN: Final = "apphost.create_token"
OP_HOLD_OBJECT: Final = "apphost.hold_object"
OP_LIST_HELD_OBJECTS: Final = "apphost.list_held_objects"
OP_LIST_TOKENS: Final = "apphost.list_tokens"
OP_REGISTER: Final = "apphost.register"
OP_UNHOLD_OBJECT: Final = "apphost.unhold_object"

# --- parameter specs -----------------------------------------------------
#
# Design section 5.1 rule 2 makes `querystring.encode_param(spec, value)` the
# single implementation of parameter encoding, and a spec is what makes it one:
# without a declared spec the encoder dispatches on the *value*, so a
# wrong-typed argument is encoded rather than refused. `encode_param(
# Primitive("string8"), b"ab")` raises `SchemaError`; `param_text(b"ab")`
# silently sends `YWI=`. The two agree on every value these ops actually send
# today, which is what makes the gap latent rather than loud, and latent is how
# it survives into eleven more modules.
#
# Three specs name three different things on the node:
# `apphost.hold_object`/`unhold_object` take an `object_id.sha256` under `id`,
# the identity ops take a `string8` under `identity`, and `apphost.cancel` takes
# a `nonce64` under `query_id` (`opCreateTokenArgs.Identity` and
# `opCancelArgs.QueryID`). The node resolves `identity` through its
# directory; `list_tokens` and `create_token` send the hex of an identity this
# client has already resolved.

_IDENTITY: Final[dict[str, Spec]] = {
    "identity": Primitive("string8"),
    "duration": Primitive("duration"),
}
_OBJECT_ID: Final[dict[str, Spec]] = {
    "id": Primitive("object_id.sha256"),
    "duration": Primitive("duration"),
}
_HANDLER: Final[dict[str, Spec]] = {
    "endpoint": Primitive("string8"),
    "token": Primitive("nonce64"),
}
_CANCEL: Final[dict[str, Spec]] = {
    "query_id": Primitive("nonce64"),
    "cause": Primitive("string8"),
}
_REGISTRANT: Final[dict[str, Spec]] = {"nonce": Primitive("string8")}

_STRING8_MAX: Final = 255
"""The longest `string8` astral-go writes (`astral/string_types.go:25-27`)."""


# --- the data types -------------------------------------------------------


@record("apphost.access_token")
class AccessToken:
    """One bearer credential: an identity, the secret that authenticates as it,
    and when it stops doing so.

    The type name has **no `mod.` prefix**. That is not a slip in this
    declaration: astral-go's `AccessToken.ObjectType()` returns
    `apphost.access_token`, and the registry name is what travels on the wire, so
    a `mod.` here would make every token frame undecodable.

    `Token` is a secret in the same sense a password is. astrald mints it as
    `randomString(32)` over `math/rand` rather than `crypto/rand`, and hands the
    whole table to a caller holding `mod.auth.admin_manage_apps_action`, which a
    session holding the node's token does hold (see the module docstring), so treat
    one that arrives here as compromised the moment it is logged.

    `ExpiresAt` is advisory as far as the node is concerned:
    `Module.AuthenticateToken` looks the token up and returns its identity
    without ever comparing the expiry, so an expired token still authenticates.
    """

    identity: Identity | None = wire("Identity", Ptr("identity"))
    token: str = wire("Token", Primitive("string8"))
    expires_at: Time = wire("ExpiresAt", Primitive("time"))

    @property
    def expired(self) -> bool:
        """Whether `ExpiresAt` has passed. **The node does not check this.**"""
        return int(self.expires_at) <= Time.now()


# --- the register request -------------------------------------------------
#
# The object `apphost.register` reads off the channel. It is read ahead of the
# pins: it is astral-go's `api/apphost` type at `8bfa2352`, on the
# astrald-interim line, whose field order is the wire order, and its field
# list is `astral.BlueprintOf`'s answer there, which is what a node's
# `objects.get_blueprint` sends (`mod/objects/src/module.go:238-256` at
# astrald `84f6ad75`).


@record("mod.apphost.register_request")
class RegisterRequest:
    """What an app sends `apphost.register`, as astral-go `8bfa2352` declares
    it (`api/apphost/register_request.go:9-27` there).

    `name` is the app's own claim and the node does not verify it. The request
    asks for no permits: registration gives the app one contract alone, and the
    app asks for other permits with `apphost.request_contract`
    (`register_request.go:13-16`). That contract is the host's hosted_app
    contract to the app from astral-go `9fb021e` on (`register_request.go:14-15`
    there, `HostedAppAction`); `8bfa2352` names the app's `RelayFor` contract
    to the host.

    `vfs` asks the node to create a VFS for the app, and `evaluator` asks it to
    name the app the evaluator of that VFS. Each is a `Ptr(bool)`: `None` is
    nil, `0x00` on the wire, and the node reads nil as true; a set value is
    `0x01` then the `bool` byte. `evaluator` has no effect when `vfs` is false
    (`register_request.go:18-22,25-26,30-37`).

    **A node at the astrald pin reads this request; astral-go's pin does not
    declare it.** astrald `84f6ad75` reads the type astral-go `9fb021e`
    declares (`go.mod:7` there), `Name`, `Vfs` and `Evaluator`, as `8bfa2352`
    does. astral-go `1ec701ca`, the astral-go pin, declares `GrantPermits` and
    `ContractPermits` between `Name` and `Vfs`
    (`api/apphost/register_request.go:24-30` at `1ec701ca`), so a node built on
    it reads the bytes after `Name` as the length of a permit list and cannot
    decode the request (inferred from the two field lists; design 11.12 records
    the same break with the field counts the other way round). Moving the
    astral-go pin onto `9fb021e` ends the read ahead.
    """

    name: str = wire("Name", Primitive("string8"))
    vfs: bool | None = wire("Vfs", Ptr("bool"))
    evaluator: bool | None = wire("Evaluator", Ptr("bool"))


# --- the hosted_app action ------------------------------------------------
#
# A string a `mod.auth.permit` names, not an object any op here exchanges. It
# is read ahead of the pins, at astral-go `9fb021e`
# (`api/apphost/hosted_app_action.go`), which astrald `63c94b69` requires.


@record("mod.apphost.hosted_app_action")
class HostedAppAction(Action):
    """Whether `host` hosts the actor, an app: whether `host` issued the app an
    active hosted_app contract.

    That contract has the node as issuer, the app as subject, and one permit
    for this action with delegation 0 and no constraints; both sign it, and
    its signable text reads `<node> grants <app> hosted_app depth 0 until <t>`
    (`api/apphost/hosted_app_action.go:10-14` at astral-go `9fb021e`). A host
    issues it when it registers or mints the app, in place of the app's
    `RelayFor` contract to the host, and no contract request may ask for it
    (`hosted_app_action.go:23-24`). A peer asks the action before it admits a
    query the host relays for the app. The authority walks from the app to the
    contract's issuer and allows only when that issuer is `host`, so the
    contract attests that the node hosts the app and gives the app none of the
    node's power (`hosted_app_action.go:16-21`).

    `auth.Action`'s fields come first, then `Host` behind its presence flag
    (`hosted_app_action.go:28-31`), so the zero payload is ten bytes.
    """

    host: Identity | None = wire("Host", Ptr("identity"))

    def apply_constraints(self, constraints: Any) -> bool:
        """astral-go's `ApplyConstraints`: any constraint at all refuses
        (`hosted_app_action.go:26-27,44`)."""
        return constraints is None or len(constraints) == 0


# --- argument coercion ---------------------------------------------------
#
# Every parameter goes onto the query string in the bare payload half of its
# type's text encoding, which `querystring.build` produces from the value's own
# `text()`. So the coercions below are about accepting what a caller naturally
# holds, and about refusing what would be misread rather than rejected.


def _duration(value: Duration | int | _dt.timedelta | None) -> Duration | None:
    """A `duration` parameter, in nanoseconds.

    A plain `int` is **nanoseconds**, because that is what `Duration` is and
    reinterpreting it as seconds here would make `Duration(5)` and `5` mean
    different things at the same call site. A `float` is refused outright rather
    than read as nanoseconds: every caller who writes `duration=1.5` means
    seconds, and silently sending 1.5 nanoseconds is a token that expires
    before the reply arrives.
    """
    if value is None:
        return None
    if isinstance(value, _dt.timedelta):
        return Duration(int(value // _dt.timedelta(microseconds=1)) * 1_000)
    if isinstance(value, bool) or not isinstance(value, int):
        raise BadArgumentType(
            f"duration: expected a Duration, an int of nanoseconds or a "
            f"timedelta, got {type(value).__name__}"
            + (
                "; seconds are Duration(int(seconds * 1e9))"
                if isinstance(value, float)
                else ""
            )
        )
    return Duration(int(value))


def _app_name(value: str | None, op: str = OP_REGISTER) -> str | None:
    """`RegisterRequest.name`: a `string8`, so a name over 255 UTF-8 bytes
    cannot be encoded and is refused here with the op named."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise BadArgumentType(
            f"{op}: name expects a str, got {type(value).__name__}"
        )
    if len(value.encode("utf-8")) > _STRING8_MAX:
        raise BadArgument(
            f"{op}: name is {len(value.encode('utf-8'))} bytes; it is a "
            f"string8 of at most {_STRING8_MAX}"
        )
    return value


def _switch(value: bool | None, key: str, op: str = OP_REGISTER) -> bool | None:
    """`RegisterRequest.vfs` and `.evaluator`: a `Ptr(bool)`, so `None` is
    nil and anything but a `bool` is refused here with the op named. An `int`
    is refused too, so `0` cannot pass for false."""
    if value is None or isinstance(value, bool):
        return value
    raise BadArgumentType(f"{op}: {key} expects a bool or None, got {type(value).__name__}")


# One implementation, on `ModuleClient`. These names stay because the call sites
# and the tests spell them, but the bodies are the base class's: four spellings
# of one encoder across six modules is how thirteen dialects start.
_encode = ModuleClient._encode


def _object_id(value: ObjectID | str, op: str) -> ObjectID:
    """An `object_id.sha256` parameter, naming the op that refused it."""
    return ModuleClient._object_id(value, op)


class Apphost(ModuleClient):
    """The `apphost.*` ops, bound to one client.

    Reached as `client.apphost`, a cached property built on first use;
    `Apphost(client)` constructs the same object directly. The scaffolding and
    the `**kw` contract are `ModuleClient`'s.

    Two methods -- `list_tokens` and `create_token` -- take an identity that may be a **directory name**, which costs
    one `dir.resolve` before the op's own query. That resolution runs inside the
    caller's `timeout` -- `kw` is forwarded into it -- so a name target cannot
    make a bounded call unbounded.
    """

    __slots__ = ("_registrant",)

    def __init__(self, client: Client) -> None:
        super().__init__(client)
        # The nonce the next `register` of this module client presents. A call
        # after a dropped one re-attaches to the registration the dropped call
        # filed only when it presents the same nonce, and an app calls again
        # with the client it called with, as astral-go's client does
        # (`api/apphost/client/client.go:18-23,38` at `8bfa2352`). `register`
        # draws the next one once a token arrives for this one.
        self._registrant = secrets.token_hex(16)

    # --- read-only ---

    async def whoami(self, **kw: Any) -> Identity:
        """The identity the node sees this connection as. RR.

        Answers one `identity` and then **closes with no `eos`** -- astral-docs
        bug D-23, verified live. An authenticated session that sends a nil
        `Caller` is told its guest identity, because apphost names an empty
        caller after the session's token (`mod/apphost/src/guest.go:153-157`).
        A session without a token is denied this op, and under the default
        gate so is every session on a node that is not claimed: no default
        list but the claimed one names it (`mod/apphost/src/config.go:85-111`).
        """
        return self._expect(await self._c.call_one(OP_WHOAMI, **kw), Identity, OP_WHOAMI)

    async def list_tokens(
        self, id: Identity | str | None = None, **kw: Any  # noqa: A002
    ) -> list[AccessToken]:
        """Access tokens on the node, optionally for one identity. ST.

        **This is a privileged read and the result is secret.** Local-only, and
        gated on `mod.auth.admin_manage_apps_action`; the node accepts, then
        answers a caller off a link with `origin not allowed: network` and a
        caller without the action with `not permitted`, each a `RemoteError`.
        With no `id` the node returns every token it holds, with the token
        strings in plaintext, and a session holding the node's token passes the
        gate as the node (see the module docstring). Passing `id` filters
        server-side, under the wire key `identity`; it does not authorize
        anything.

        `id` accepts an `Identity`, 66 hex characters, `anyone`, or a directory
        name, which costs one `dir.resolve` before this query is sent; the query
        carries the resolved identity's hex. `anyone` names the zero identity,
        which the node refuses with `missing identity`.
        """
        params: dict[str, Any] = {}
        if id is not None:
            params["identity"] = (await self._c.resolve_identity(id, **kw)).text()
        qs = querystring.build(OP_LIST_TOKENS, _encode(_IDENTITY, params))
        return [
            self._expect(obj, AccessToken, OP_LIST_TOKENS)
            for obj in await self._c.call(qs, **kw)
        ]

    async def list_held_objects(self, **kw: Any) -> list[ObjectID]:
        """The objects this caller is holding. ST, local-only.

        Scoped to `q.Caller()` and to unexpired holds, so it is the read side of
        `hold_object` and never a view of anyone else's holds. A session holding
        the node's token reads the node's holds; a session without a token is
        denied the op.
        """
        return [
            self._expect(obj, ObjectID, OP_LIST_HELD_OBJECTS)
            for obj in await self._c.call(OP_LIST_HELD_OBJECTS, **kw)
        ]

    # --- tokens ---

    async def create_token(
        self,
        id: Identity | str,  # noqa: A002
        *,
        duration: Duration | int | _dt.timedelta | None = None,
        **kw: Any,
    ) -> AccessToken:
        """Mint an access token for an identity. RR.

        Local-only, and gated on `mod.auth.admin_manage_apps_action`; the node
        accepts, then answers a caller off a link with
        `origin not allowed: network` and a caller without the action with
        `not permitted`, each a `RemoteError`. The token
        authenticates as `id` whoever asked for it, so this is the node handing
        out a credential for an identity the caller need not control.

        `id` travels under the wire key `identity`, as the hex of the identity
        this client resolves; a directory name costs one `dir.resolve` first. The
        node refuses the zero identity, `anyone`, with `missing identity`.

        `duration` omitted leaves the node's default of one year. astral-go's
        client sends the identity alone and has no way to ask for anything else.
        """
        resolved = await self._c.resolve_identity(id, **kw)
        params: dict[str, Any] = {"identity": resolved.text()}
        span = _duration(duration)
        if span is not None:
            params["duration"] = span
        qs = querystring.build(OP_CREATE_TOKEN, _encode(_IDENTITY, params))
        return self._expect(await self._c.call_one(qs, **kw), AccessToken, OP_CREATE_TOKEN)

    # --- registration ---

    async def register(
        self,
        *,
        name: str | None = None,
        vfs: bool | None = None,
        evaluator: bool | None = None,
        **kw: Any,
    ) -> AccessToken:
        """Provision a fresh guest identity and a token for it. WA: one
        `mod.apphost.register_request` in, one `apphost.access_token` out, then
        EOF. **Mutates.**

        Once the registration is approved, the node generates a key pair,
        issues the new identity its hosted_app contract, which both sign, and
        answers with the token (`api/apphost/client/register.go:22-24` at
        astral-go `9fb021e`), so this is the bootstrap an app with no
        credentials starts from. The request asks for no permits; an app asks
        for them with `apphost.request_contract`
        (`api/apphost/client/register.go:22-29` at astral-go `8bfa2352`). The default gate admits it on an unclaimed
        or claimed node, to a session with a token or without, and denies it
        on a fresh one, where `sys.register_manager` is the first app
        (`mod/apphost/src/config.go:94-122`). `name` is the app's own claim
        and the node does not verify it. A node no user has claimed files no
        request: it registers the app when it may approve the registration
        itself, which `register_self_approve` in `apphost.yaml` allows and
        which is off by default, and declines the call otherwise
        (`op_register.go:87-90`).

        Every call presents this module client's registrant nonce as the
        `nonce` argument: 128 random bits as 32 hex digits. A call after a
        dropped one therefore re-attaches to the registration the dropped call
        filed and receives its token, instead of filing another
        (`register.go:32-36` there). The nonce outlives a call that ends
        without a token, dropped or refused, so the next call re-attaches to a
        registration still open under it, whatever that call asks for. Once a
        token arrives the module client draws a new nonce, so one module client
        registers several apps one after another, each with a registration of
        its own. A token retires only the nonce its call presented, and a nonce
        drawn since stays. astral-go's client does both from `91d12dae` on
        (`api/apphost/client/register.go:38-41,76` and `client.go:64-76`
        there). Two calls in flight at once present one nonce and re-attach to
        one registration, so registering apps at the same time takes an
        `Apphost(client)` each, which draws a nonce of its own. The `nonce`
        query keyword is the query's correlator, not this nonce. The nonce is a
        bearer credential while the registration is open. astrald redacts the
        `nonce` argument in its query log, as it redacts `token` and
        `passphrase` (`core/query_log.go:14`).

        `vfs` asks the node to create a VFS for the new identity, and
        `evaluator` asks it to name the app the evaluator of that VFS at
        `astral://<app identity>:vfs.authorize`. `None` sends the field nil,
        which the node reads as true, so a request that names neither gets a
        VFS the app evaluates; `evaluator` has no effect when `vfs` is false
        (`api/apphost/register_request.go:18-22,30-37` at `8bfa2352`). The
        node acts on the switches of the request it filed, which the approver
        approved, once it has the app, so a call that re-attaches with other
        switches gets the first call's (`op_register.go:140-142,497-523`).

        All three are keyword-only, and the request travels as one object even
        when every field is empty (`register.go:48-49` there). A `name` over 255
        UTF-8 bytes raises `BadArgument` before a query leaves; a `vfs` or
        `evaluator` that is neither a `bool` nor `None` raises
        `BadArgumentType`. The removed `grant_permits` and `contract_permits`
        fall through to the query keywords, which refuse them with `TypeError`.
        """
        req = RegisterRequest(
            name=_app_name(name) or "",
            vfs=_switch(vfs, "vfs"),
            evaluator=_switch(evaluator, "evaluator"),
        )
        nonce = self._registrant
        qs = querystring.build(OP_REGISTER, _encode(_REGISTRANT, {"nonce": nonce}))
        answers = await self._c.call_with(qs, req, expect=1, **kw)
        if not answers:
            raise ProtocolError(
                f"{OP_REGISTER}: the stream ended without answering the request"
            )
        token = self._expect(answers[0], AccessToken, OP_REGISTER)
        # The registration this nonce filed has delivered its token, so the
        # next call is another app and must not re-attach to it. A nonce that a
        # call in flight beside this one has drawn since is not this one's.
        if self._registrant == nonce:
            self._registrant = secrets.token_hex(16)
        return token

    # --- object holds ---

    async def hold_object(
        self,
        id: ObjectID | str,  # noqa: A002
        *,
        duration: Duration | int | _dt.timedelta | None = None,
        **kw: Any,
    ) -> None:
        """Keep an object from being collected. RR, local-only.

        `duration` omitted is a **permanent** hold, not a defaulted one: astrald
        stores a null expiry for it. The node accepts, then asks
        `mod.auth.store_objects_action` for `q.Caller()` and answers
        `not permitted` when it is refused (`op_hold_object.go:36-38`). The hold
        is recorded against `q.Caller()`, so a session holding the node's token
        holds objects as the node, and an object may be held before this node
        has ever fetched it.

        astral-go's client cannot pass `duration` at all.
        """
        params: dict[str, Any] = {"id": _object_id(id, OP_HOLD_OBJECT)}
        span = _duration(duration)
        if span is not None:
            params["duration"] = span
        qs = querystring.build(OP_HOLD_OBJECT, _encode(_OBJECT_ID, params))
        self._expect(await self._c.call_one(qs, **kw), Ack, OP_HOLD_OBJECT)

    async def unhold_object(self, id: ObjectID | str, **kw: Any) -> None:  # noqa: A002
        """Release this caller's hold on an object. RR, local-only.

        Releases only the calling identity's own hold; another app's hold on the
        same object survives, and the node answers `ack` either way -- a delete
        of no rows is not an error there, so this is not a report that a hold
        existed.
        """
        qs = querystring.build(
            OP_UNHOLD_OBJECT, _encode(_OBJECT_ID, {"id": _object_id(id, OP_UNHOLD_OBJECT)})
        )
        self._expect(await self._c.call_one(qs, **kw), Ack, OP_UNHOLD_OBJECT)

    # --- inbound handlers ---

    async def register_handler(
        self, endpoint: str, token: Nonce | int, **kw: Any
    ) -> None:
        """Tell the node where to dial this app, and with which token. RR.

        `endpoint` is a `<proto>:<addr>` string the **node** must be able to
        reach -- it dials one connection per inbound query and sends
        `mod.apphost.handle_query_msg` as the first frame, with no greeting --
        and `token` is the unguessable value that frame must carry back for the
        listener to trust it.

        Registration is scoped to the calling identity and is **not** scoped to
        this connection. It survives this stream closing; what removes it is
        `bind()` ending with the same token, or the node failing to dial the
        endpoint. So this call alone leaves a registration behind that outlives
        the process (astral-docs bug D-13 is the claim that closing unregisters).

        Local-only, then `mod.auth.serve_apps_action` for the identity the
        handler answers for (`op_register_handler.go:33`); the node accepts
        first and answers either refusal with an `error_message`, which arrives
        as `RemoteError`. It registers under `q.Caller()`, and
        `mod/user/src/authorize_serve_apps.go:8,15` allows the node's identity,
        so a session holding the node's token registers as the node. A session
        without a token never reaches the op: it is not on the gate's default
        tokenless list. `register_service_msg` is the message-level
        counterpart, and astrald refuses it outright from a token-less guest
        (`mod/apphost/src/guest.go:270-272`).
        """
        qs = querystring.build(
            OP_REGISTER_HANDLER,
            _encode(_HANDLER, {"endpoint": endpoint, "token": Nonce(int(token))}),
        )
        self._expect(await self._c.call_one(qs, **kw), Ack, OP_REGISTER_HANDLER)

    async def bind(
        self,
        *tokens: Nonce | int,
        ack_timeout: float | None = HANDSHAKE_TIMEOUT,
        **kw: Any,
    ) -> Stream:
        """Open the session that scopes handler registrations. BD, local-only.

        The returned stream is **held open for as long as the registrations
        should live**. When it closes -- deliberately, or because the process
        died -- the node removes every handler registered under every token sent
        on it. That is the whole point of the op: crash-safe deregistration that
        does not depend on the app getting to run any cleanup.

        Each `bind_msg` is additive and the stream stays writable, so further
        tokens are `await stream.send(BindMsg(token=Nonce(t)))` at any time.
        astrald collects them all and runs the removals in one deferred sweep;
        the docs read as though one message were expected.

        `ack_timeout` bounds the `ack` and the token sends, and it is a separate
        knob from `timeout` because they bound different things: `timeout` covers
        the route, and this covers an op that was **accepted and then said
        nothing**. That is a state the wire reaches whenever the op goroutine
        stalls between two statements -- `op_bind.go` does `ch := q.Accept(...)`
        and only then `ch.Send(&astral.Ack{})` -- and this stream is opened on
        the persistent lane, so an unbounded wait here would be invisible to the
        client's own budget and would hold one of the node's 32 workers for as
        long as the process lived. `Session.bind()` bounds the same wait with the
        same default and the same message; the two must not drift.

        Opened on the client's **persistent lane**, which spends none of the
        query budget: a permit held for the process's lifetime is a permit the
        client can never reuse, and eight of them is a client that has deadlocked
        itself (design section 3.7). It is still registered with the client, so
        `Client.aclose()` closes it -- which is why this is not
        `Session.bind()`, whose stream no client knows about and which therefore
        outlives its client, holding one of the node's 32 workers.
        """
        kw.setdefault("persistent", True)
        stream = await self._c.query(querystring.build(OP_BIND), **kw)
        try:
            first = await stream.first(timeout=ack_timeout)
            if first is None:
                raise ProtocolError(f"{OP_BIND}: the stream closed before the ack")
            self._expect(first, Ack, OP_BIND)
            for token in tokens:
                await stream.send(BindMsg(token=Nonce(int(token))), timeout=ack_timeout)
        except BaseException:
            # Including cancellation: a bind stream abandoned here would hold a
            # node worker with no tokens registered on it, which is the worst of
            # both.
            await stream.aclose()
            raise
        return stream

    # --- cancellation ---

    async def cancel(
        self, id: Nonce | int, *, cause: str | None = None, **kw: Any  # noqa: A002
    ) -> bool:
        """Cancel a query that is still en route, by its nonce. RR.

        The protocol has no in-band cancel: a query is cancelled from a
        **different** connection, naming the nonce the original `route_query_msg`
        carried, after which that query's caller sees `error_msg{canceled}` or
        EOF. `Stream.cancel()` is the same op reached from the stream that owns
        the nonce, and the SDK issues it itself when an in-flight query is
        cancelled. The nonce travels under the wire key `query_id`.

        Returns whether the node had that query en route. `False` is the ordinary
        outcome for a query that has already been answered, and for a local
        caller it is the only `error_message` this op sends, so the message is
        not inspected. It is
        also what a caller that may not cancel the query is told, deliberately:
        a session cancels what it launched, `mod.auth.admin_manage_apps_action`
        is the way past that, and a refusal reads as "not found" so a caller
        learns nothing about the nonces other apps hold (`op_cancel.go:41-45`).

        Local-only. A query off a link is answered `origin not allowed: network`
        before any of that (`op_cancel.go:35-37`).

        `zone=device` by default, matching astral-go: cancelling is a local act
        and a cancel that left the machine would be routed as a query of its own.
        """
        kw.setdefault("zone", Zone.DEVICE)
        params: dict[str, Any] = {"query_id": Nonce(int(id))}
        if cause:
            params["cause"] = cause
        qs = querystring.build(OP_CANCEL, _encode(_CANCEL, params))
        async with self._one_shot(qs, kw) as (s, budget):
            # `raw_objects()` rather than `first()`: the `error_message` is the
            # answer here, not a failure, and the iterator that raises on one
            # would turn "already finished" into an exception. The budget is the
            # client's one-shot budget, so an accepted-and-silent cancel costs
            # `timeout` and not the connection.
            answers = s.raw_objects()
            try:
                async with asyncio.timeout(budget.remaining):
                    answer = await anext(answers, None)
            finally:
                await answers.aclose()
        return isinstance(answer, Ack)


APPHOST_TYPES: Final[Sequence[type]] = (
    AccessToken,
    AttachQueryMsg,
    AuthSuccessMsg,
    AuthTokenMsg,
    BindMsg,
    ErrorMsg,
    HandleQueryMsg,
    HostInfoMsg,
    HostedAppAction,
    IncomingQueryMsg,
    PingMsg,
    QueryAcceptedMsg,
    QueryRejectedMsg,
    RegisterRequest,
    RegisterServiceMsg,
    RejectIncomingMsg,
    RouteQueryMsg,
)
"""Every wire type this module declares or re-exports, for a registry sweep.

Useful to a caller building a private `Blueprints` rather than the default one:
`registry.add(*Apphost.TYPES)` puts the whole apphost vocabulary in it.
`mod.apphost.register_handler_msg` is absent because it is unreachable on the
node (bug G-16), and `ping_msg` is present because it decodes even though nothing
ever sends it (bug G-17).
"""

Apphost.TYPES = APPHOST_TYPES


def apphost_types() -> Sequence[type]:
    """`APPHOST_TYPES`, as a call. Kept for the callers that already spell it."""
    return APPHOST_TYPES
