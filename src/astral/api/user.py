"""`user.*` -- the swarm a node belongs to: membership, siblings, bans.

Tier 2 and the largest module of it: eleven ops and ten wire types. The ops other than
`user.contract`, `user.introduce` and `user.adopt` are on the `shell.spec` registry of an
isolated astrald built from `5f17900d`, each verified there, and the argument names and types were read out of
`routing.op_spec`. `user.contract` arrived later and is read from the sources at the pin
alone (`mod/user/src/op_contract.go:24`). `user.join` changed after that node: it
waits for the issuer, and at astrald `0254e00c` it takes the `powers` asked for
besides the Membership. `user.adopt` and `user.introduce` returned
after astrald `411e9fce` (decisions D124 and D125) as SwarmState ops. The three are
read from astrald `84d76155`, a later revision of the SwarmState chain,
`mod/user/src/op_join.go`, `mod/user/src/op_adopt.go` and
`mod/user/src/op_introduce.go` there, and their arguments, `powers` and the
authorization from `0254e00c`. The invitation rule of `join` is from
`c767c007` on; `2a42b5ab` admits an invitation of any origin.
`test_adopt_and_introduce_arguments_astrald_declares` reads the arguments of
`adopt` and `introduce` and the texts `ERR_NODE_ALREADY_MEMBER` and
`ERR_INTRODUCE_SELF` at astrald `0254e00c` and at the astral-go it requires.

A node belongs to at most one user. The membership is a `mod.auth.contract`
signed by its issuer, the user or a node holding the swarm manager role, and by
the node as subject; it carries the swarm member role and at most one higher
role (astral-go `7d6b9d6c`, `NewMembership`). The node's copy of it is
the **active contract**, and three ops here answer `no active contract` when
there is none. The user's other nodes are **siblings**; the set of them is the **swarm**.
An **expulsion** is an identity-level, irreversible ban.

**Op surface, and the shape each one declares** (design section 4.7; a shape is a
per-op contract and is **not** discoverable from the wire):

| Op | Mode | Answer | Effect |
|---|---|---|---|
| `user.bootstrap` | WA | `mod.user.bootstrap_result` \\| `error_message` | **mutates** |
| `user.expel` | RR | `mod.user.signed_expulsion` \\| `error_message` | **irreversible** |
| `user.info` | RR | `mod.user.info` | read-only |
| `user.introduce` | RR | `ack` \\| `error_message` | **mutates** |
| `user.contract` | RR | `mod.auth.signed_contract` \\| `error_message` | read-only |
| `user.list_expelled` | ST | `mod.user.signed_expulsion` x n ++ `eos` | read-only |
| `user.list_siblings` | ST | `identity` x n ++ `eos` | read-only |
| `user.swarm_status` | ST | `mod.users.swarm_member` x n ++ `eos` | read-only |
| `user.derive_identity` | WA | `mod.user.derive_identity_result` \\| `error_message` | read-only |
| `user.join` | RR | `mod.auth.signed_contract` \\| `error_message` | **mutates** |
| `user.adopt` | RR | `mod.auth.signed_contract` \\| `error_message` | **mutates** |

**Three ops end at `eos` and eight end at a bare EOF.**
`list_expelled`, `list_siblings` and `swarm_status` each close with
`ch.Send(&astral.EOS{})`; the six RR ops and the two write-and-answer ops
each send their objects and return. Confirmed live for `list_siblings` and
`list_expelled` (`terminated_by == "eos"`, both empty on this node). Nothing
here waits for `eos` unconditionally.

**Type names are singular for `mod.user.*` and plural for one of them.**
`mod.users.swarm_member` carries the plural segment and `mod.user.info`,
`mod.user.expulsion`, `mod.user.signed_expulsion`,
`mod.user.bootstrap_result`,
`mod.user.derive_identity_result` and the action and role types do not. The names are spelled literally, as design
section 5.1 rule 6 requires; both spellings are on the live registry, verified
this session through `objects.blueprints`.

The field order below is the node's own, read from
`objects.get_blueprint?type=mod.user.info` on `furry-bolt`. The same query answered for
`mod.user.expulsion`, `mod.user.signed_expulsion` and `mod.users.swarm_member`,
and every field order below is that answer, save the `RequestID` that
`Expulsion` appends ahead of the pins; `mod.user.bootstrap_result`'s is the
same query's answer on an isolated astrald built from `5f17900d`.
The action and role types' field order is astral-go `7d6b9d6c`'s
`astral.BlueprintOf` (`tests/vectors/auth_types.json`).

**The swarm's authorization vocabulary is astral-go `7d6b9d6c`'s** (`api/user`
there; module docstring of `astral.api.auth`). A Membership carries
`mod.user.swarm_member_role` and at most one more role, the highest its powers
name: `mod.user.swarm_trusted_member_role` for `manage_user_data` and
`mod.user.swarm_manager_role` for `manage_swarm` (`NewMembership` in
`api/user/membership.go`, `PowerRole` in `api/user/roles.go`). This module
declares those three roles and `mod.user.see_swarm_action`, the one action
every read here asks. The writes ask per-op actions that no op sends and this
module does not declare: `mod.user.expel_node_action`,
`mod.user.introduce_node_action`, `mod.user.adopt_node_action` and
`mod.user.claim_node_action` (`api/user/actions.go`). A clause naming a type
astral-go dropped grants nothing (`astral.api.auth`).

**The op's own target argument is `node`, never `target`.** `user.expel`
declares `Identity string`, resolved by the node's directory and sent as
`identity=`; it declares no `target`, and the binder drops the key.
`target` is the routing keyword every module-client method forwards to
`Client.query`, and on this op the routing target (the node running the op)
and the op's target (the node being expelled) are different nodes.
`Nodes.new_link` names the same distinction the same way.

**An empty target is the zero identity, and the node refuses it.**
`user.expel` tags `Identity string` with
`query:"required"`, and the tag tests that the key is present, not that it
holds a value (`lib/routing/op.go` `checkRequired` at astral-go `1ec701ca`). An
`identity=` carrying no value therefore reaches `Dir.ResolveIdentity("")`,
which maps the empty string to the zero identity
(`astrald/mod/dir/src/module.go:56`) rather than failing. The op tests
the identity it resolves and answers the zero identity with `zero identity`
and a name that does not resolve with `unknown identity` (`op_expel.go`).
The argument is mandatory here and an empty name is refused client-side.

**`user.list_siblings`'s `zone` is inert on astrald `6974d9e7`.** It builds a
context the op then never uses -- `mod.getSiblings()` takes none
(`astrald/mod/user/src/op_list_siblings.go:27`). It is still sent when the caller
names one, because a declared argument is the op's own statement of its
interface, and the value is forwarded to the routing zone too, where it is not
inert. Defect filed against astrald.

**Every refusal is an `error_message` after the op accepts.** No op here
rejects a query; each surfaces as `RemoteError` with the node's text.
`no active contract` (`ERR_NO_ACTIVE_CONTRACT`) answers `expel`, `introduce`,
`adopt`, `list_expelled` and `swarm_status` on a node no user owns, and
`node already claimed` (`ERR_ALREADY_CLAIMED`) answers `bootstrap` and `join`
on a node one does. `unknown identity` and `zero identity` answer an unusable
target on `expel`, `introduce`, `join` and `adopt`.
`not permitted` answers an unauthorized caller on every op that authorizes, and
on `bootstrap` and `join` a caller that is neither the node itself nor the
manager. 
**Every op authorizes its own action** (the `op_*.go` files and
`Authorizers` in `mod/user/src/authorizers.go` at astrald `0254e00c`).
`info` on a claimed node, `list_siblings`, `list_expelled` and `swarm_status`
ask `mod.user.see_swarm_action`, which the swarm member role answers for, so
the user and every member pass. `expel` asks `mod.user.expel_node_action` and
`introduce` `mod.user.introduce_node_action`, each naming the node, and the
user holds them. `adopt` asks `mod.user.adopt_node_action`, naming the
node and the roles of `powers`: the user holds it, and so does a holder of the
swarm manager role unless `powers` names `manage_swarm`. `bootstrap` and
`join` ask `mod.user.claim_node_action`, which the node holds, and the manager
over a local query (`mod/sys/src/authorizers.go`). `contract` and
`derive_identity` authorize nothing. The user is unknown and no member role
answers on a node with no active contract, so the order of the checks decides
which text an unclaimed node answers: `list_expelled`, `swarm_status` and
`expel` test the contract first and answer `no active contract`, while
`list_siblings` authorizes first and answers `not permitted`. Verified on an
isolated astrald built from `5f17900d`, unclaimed, with a session holding the
node's token: `no active contract` from `list_expelled` and `swarm_status`,
`not permitted` from `list_siblings`; the order is the same at `0254e00c`.
`info` authorizes only on a claimed node and answers the node state without
an active contract (`mod/user/src/op_info.go:34-41`).

**Two ops read their input off the channel body and neither takes an `eos`.**
`bootstrap` and `derive_identity` each read one `string16` of words unless
`generate` is set, through one helper that calls
`ch.Switch(channel.Expect(&phrase), channel.FailOnEOF())` with no
`channel.BreakOnEOS` (`astral-go/astral/channel/switch.go`: `Switch` returns
`ErrUnexpectedObject` for an object no handler takes, and under `FailOnEOF`
returns `io.ErrUnexpectedEOF` for a stream that closes first), so a terminator
in place of an input is answered with an `error_message` rather than ignored,
and so is a missing input. Passing that input as a query argument instead is the
single most common way to get an op wrong (design section 4.7), and neither
declares a parameter to put it in.

**`user.bootstrap` claims an unclaimed node in one call.** The node derives the
user's key from BIP-39 words along `m/1791'/0'/0'/0/0`, the path a Coldcard
derives its Astral key on (`mod/user/module.go:16-18`, `UserKeyPath`), signs
the claim contract as that user and as itself, stores and indexes the user's
key, then stores the contract and makes it active
(`mod/user/src/op_bootstrap.go:124-139`), and answers with an access token it
issues for the user (`mod/user/src/op_bootstrap.go:79`). At astrald `0254e00c`
the contract is the user's Membership of the node, the swarm member role and
the swarm manager role, valid for `DEFAULT_CONTRACT_VALIDITY` (`signClaim` in
`mod/user/src/op_bootstrap.go` there, `user.NewMembership`). The pin built it
another way and passed it through a claim rule of `auth.sign_contract` first
(`mod/user/src/op_bootstrap.go:172,177`, with the node as the claim's caller,
`:69-71`); `0254e00c` has no such rule.

**The words travel on the channel body, never in the query string.** astrald
writes every routed query string to its log (`astrald/core/router.go:83`) and
replaces the value of `token` and `passphrase` there and of nothing else
(`astrald/core/query_log.go:12`; the chain tip `411e9fce` adds `nonce`), so the
passphrase travels as the `passphrase` argument and the words as one `string16` the op reads off the
channel (`mod/user/src/op_bootstrap.go:104`). With `generate=true` the node reads
no input, generates 24 words from 256 bits of entropy
(`mod/user/src/op_bootstrap.go:96`), and answers with them in
`mod.user.bootstrap_result`; words the caller sent never come back
(`mod/user/src/op_bootstrap.go:85`). The node keeps no copy of generated words,
so a reply lost after a generated claim leaves the node owned by a user whose
words exist nowhere. Verified on an isolated astrald built from `5f17900d`: the
node logged the routed queries as `user.derive_identity?passphrase=<redacted>`
and `user.bootstrap?generate=true&passphrase=<redacted>`, and no word of the
generated mnemonic appears in its log. **Only an omitted `words` asks the node to generate.**
`bootstrap()` refuses empty or blank words before it sends anything, so an empty
form field cannot claim a node for words its caller never sees. astral-go's
client reads an empty string as the request to generate
(`api/user/client/bootstrap.go:20`); this client does not.

**The node itself and the manager are the two callers `user.bootstrap`
admits.** It accepts, then answers a query of any origin other than local with
`origin not allowed: <origin>`, an already-claimed node with
`node already claimed`, and a caller that is neither the node identity nor the
manager `sys.register_manager` appointed with `not permitted`, in that
order (`mod/user/src/op_bootstrap.go:47-62,196-204`). At astrald `0254e00c` the
caller rule is `mod.user.claim_node_action`, which the node holds and the
manager holds over a local query (`OpBootstrap`, and `Authorizers` in
`mod/user/src/authorizers.go` and `mod/sys/src/authorizers.go` there). The apphost gate decides
first which sessions reach the op at all: on an unclaimed node the default
state list names `user.bootstrap` (`mod/apphost/src/config.go:102`), a fresh
node's does not (`mod/apphost/src/config.go:93-97`), and the default tokenless
list does not name it (`mod/apphost/src/config.go:86-91`), so a token-less
session is denied the op in every state (`mod/apphost/src/gate.go:24-26`).
The manager reaches it with its App token and the node with the node's token. An app that authenticates with its
own token and is not the manager is its own caller and is answered
`not permitted`. Verified on an isolated astrald built from `5b4dde12` with
the default gate: a token-less session was denied `user.derive_identity` on
the fresh node, the manager's token claimed the unclaimed node with the
BIP-39 test words and received a token for the user, and after the claim
`apphost.register_manager` answered `node is not fresh`; that node predates the
rename to `sys.register_manager`, and `mayClaim` now reads the manager from the
sys module (`mod/user/src/op_bootstrap.go:202`). The browser path is
inferred from the sources above.

Reached as `client.user`, a `functools.cached_property` on `Client` built on
first use (design section 5.1). Every `path:line` citation that names no other
revision resolves at astrald `6974d9e7` and astral-go `1ec701ca`, the revisions
`tests/reference.py` pins; `tests/test_api_user.py` reads every `path:line` back
and fails when it stops landing.
"""

from __future__ import annotations

from typing import Any, Final, Sequence

from .. import bip39, querystring
from ..errors import BadArgument, BadArgumentType, ProtocolError
from ..object import Ack
from ..objectid import object_id
from ..primitives import String16
from ..record import record, wire
from ..spec import Primitive, Ptr, Spec
# `Nonce` and `Any` annotate the fields the role and action types inherit from
# `Check` and `RoleCheck`; the annotations are strings and resolve in this
# module's namespace.
from ..types import Duration, Identity, Nonce, ObjectID, Time, Zone  # noqa: F401
from .auth import Check, RoleCheck, SignedContract
from .base import ModuleClient
from .crypto import Signature

__all__ = [
    "BootstrapResult",
    "DEFAULT_CONTRACT_VALIDITY",
    "DeriveIdentityResult",
    "ERR_ALREADY_CLAIMED",
    "ERR_EXPELLED",
    "ERR_INTRODUCE_SELF",
    "ERR_JOIN_SELF",
    "ERR_NO_ACTIVE_CONTRACT",
    "ERR_NODE_ALREADY_MEMBER",
    "Expulsion",
    "Info",
    "MINIMAL_CONTRACT_LENGTH",
    "OP_ADOPT",
    "OP_BOOTSTRAP",
    "OP_CONTRACT",
    "OP_DERIVE_IDENTITY",
    "OP_EXPEL",
    "OP_INFO",
    "OP_INTRODUCE",
    "OP_JOIN",
    "OP_LIST_EXPELLED",
    "OP_LIST_SIBLINGS",
    "OP_SWARM_STATUS",
    "SeeSwarmAction",
    "STATE_CLAIMED",
    "STATE_FRESH",
    "STATE_UNCLAIMED",
    "SignedExpulsion",
    "SwarmManagerRole",
    "SwarmMember",
    "SwarmMemberRole",
    "SwarmTrustedMemberRole",
    "USER_TYPES",
    "User",
]

# --- op names ------------------------------------------------------------

OP_ADOPT: Final = "user.adopt"
OP_BOOTSTRAP: Final = "user.bootstrap"
OP_CONTRACT: Final = "user.contract"
OP_DERIVE_IDENTITY: Final = "user.derive_identity"
OP_EXPEL: Final = "user.expel"
OP_INFO: Final = "user.info"
OP_INTRODUCE: Final = "user.introduce"
OP_JOIN: Final = "user.join"
OP_LIST_EXPELLED: Final = "user.list_expelled"
OP_LIST_SIBLINGS: Final = "user.list_siblings"
OP_SWARM_STATUS: Final = "user.swarm_status"

# --- the constants astrald fixes -----------------------------------------

DEFAULT_CONTRACT_VALIDITY: Final = Duration(365 * 24 * 3600 * 1_000_000_000)
"""One year, the validity of the membership `user.bootstrap` issues.

`astrald/mod/user/module.go:27`, `365 * 24 * time.Hour`. Its text form is
`8760h0m0s`, which is what Go's `ParseDuration` reads back; there is no year
unit in that syntax.
"""

MINIMAL_CONTRACT_LENGTH: Final = Duration(3600 * 1_000_000_000)
"""One hour, the shortest remaining validity the node accepts on a membership.

`astrald/mod/user/module.go:23`. The check is the node's and runs on the
remaining validity, not on the contract's total span.
"""

STATE_FRESH: Final = "fresh"
"""`Info.state` of a node with no manager and no ownership history.

The one state in which `sys.register_manager` appoints a manager
(`api/user/info.go:12-14` at astral-go `1ec701ca`). astrald reads fresh when no
user contract is active, the node was never owned, and no manager is appointed
(`mod/sys/src/state.go:42-60`, `NodeState`).
"""

STATE_UNCLAIMED: Final = "unclaimed"
"""`Info.state` of a node without an active user contract whose appointment is
closed: a manager is appointed, or a user owned the node before
(`api/user/info.go:15-17`). An expired or expelled claim leaves the node
unclaimed, never fresh (`mod/sys/src/state.go:39-40,52-54`).
"""

STATE_CLAIMED: Final = "claimed"
"""`Info.state` of a node with an active user contract (`api/user/info.go:18-19`)."""

# --- the error texts this module's ops answer with ------------------------
#
# Every one arrives as an `error_message` object and surfaces as `RemoteError`,
# whose `message` is the responder's text verbatim. They are named here because
# a caller that must tell "declined" from "expelled" has nothing else to match
# on: the wire carries a string and no code. `astral-go/api/user/errors.go`
# declares them, save `ERR_NODE_ALREADY_MEMBER`, which astrald declares in
# `mod/user/errors.go`.

ERR_NO_ACTIVE_CONTRACT: Final = "no active contract"
"""The node belongs to no user: `expel`, `introduce`, `adopt`, `list_expelled`
and `swarm_status` answer it.

`info` does not: it answers the node state in every state, so `Info.state`, not
this refusal, is how a caller learns whether the node is claimed
(`mod/user/src/op_info.go:34-37`)."""

ERR_EXPELLED: Final = "identity expelled from swarm"
"""astral-go's `ErrExpelled`: the user has expelled the node in question.

`join` answers it when this node holds its own expulsion by the carrier's
user, `adopt` and `introduce` when this node holds a ban of the node named,
and a carrier's `user.carry_join` when it holds a ban of the joiner."""

ERR_ALREADY_CLAIMED: Final = "node already claimed"
"""`bootstrap` and `join`: the node already has an active contract, and
claiming a node is a one-time transition. `adopt` hands it on when the node it
brings in has one."""

ERR_JOIN_SELF: Final = "cannot join self"
"""`join` and `adopt`: the node named is this node itself."""

ERR_INTRODUCE_SELF: Final = "cannot introduce to self"
"""`introduce`: the node named is this node or its user."""

ERR_NODE_ALREADY_MEMBER: Final = "node is already a swarm member"
"""`adopt`: SwarmState holds a membership of the node named that is in force.

astrald's `ErrNodeAlreadyMember` (`mod/user/errors.go` at astrald `2a42b5ab`);
astral-go declares no such error."""

# The parameter specs, so every value travels as the bare payload half of its
# type's text encoding and nothing re-derives one (design section 5.1, rule 2).
_BOOL: Final[Spec] = Primitive("bool")
_STRING8: Final[Spec] = Primitive("string8")
_ZONE: Final[Spec] = Primitive("zone")


# --- wire types ----------------------------------------------------------


@record("mod.user.info")
class Info:
    """The node state, the manager, and on a claimed node whose node it is and
    under which contract.

    `user.info`'s whole answer, in every node state. `state` is `STATE_FRESH`,
    `STATE_UNCLAIMED` or `STATE_CLAIMED`. `manager` is the App identity
    `sys.register_manager` appointed, and `None` while none is. The first
    four fields are empty unless `state` is `STATE_CLAIMED`
    (`api/user/info.go:22-37` at astral-go `1ec701ca`). `State` and `Manager`
    follow the four older fields on the wire, so a claimed node's payload is the
    four fields' bytes, then `string8(state)`, then the manager's presence byte
    and identity. Verified on an isolated astrald built from `5b4dde12`:
    `0000000005667265736800` from a fresh node, and the unclaimed and claimed
    answers that `tests/test_api_user.py` pins as byte vectors.

    `node_alias` and `user_alias` are the
    directory's **display names** for the contract's subject and issuer at the
    moment of the query, so neither is a stable identifier and neither is part
    of the contract. `Dir.DisplayName` is an alias when there is one, else a
    resolver's name, else the identity's fingerprint -- eight hex characters, a
    colon, eight hex characters (`astrald/mod/dir/src/module.go:105`); the zero
    identity renders as `<anyone>`. Verified live: `furry-bolt` for the node,
    `03a40290:839f941d` for the user, which is a fingerprint and not a name.

    `contract_id` is the ObjectID of `contract`, which the node computes with
    `astral.ResolveObjectID` before sending. `astral.objectid.object_id
    (info.contract)` recomputes it locally and the two agree on any contract
    this SDK decoded correctly, because a content hash has no slack -- verified
    live and pinned as a byte vector.
    """

    node_alias: str = wire("NodeAlias", Primitive("string8"))
    user_alias: str = wire("UserAlias", Primitive("string8"))
    contract_id: ObjectID | None = wire("ContractID", Ptr("object_id.sha256"))
    contract: SignedContract | None = wire(
        "Contract", Ptr("mod.auth.signed_contract")
    )
    state: str = wire("State", Primitive("string8"))
    manager: Identity | None = wire("Manager", Ptr("identity"))

    @property
    def user_id(self) -> Identity | None:
        """The active contract's issuer: the User, or the manager node that
        issued this node's membership when a manager carried its join
        (astrald #823). `user.info` sends no identity of the swarm User; only
        `user_alias` names it."""
        if self.contract is None or self.contract.contract is None:
            return None
        return self.contract.contract.issuer

    @property
    def node_id(self) -> Identity | None:
        """The node the contract names: the active contract's subject."""
        if self.contract is None or self.contract.contract is None:
            return None
        return self.contract.contract.subject


@record("mod.users.swarm_member")
class SwarmMember:
    """One node of the swarm, with its alias and whether it is linked now.

    `linked` is liveness at the instant of the query -- `Nodes.IsLinked` --
    and not membership: an unlinked member is still a member. Membership comes
    from the node's SwarmState (`activeNodes` in `mod/user/src/contracts.go` at
    astrald `9d90aaea`, sourced).

    The type name carries the **plural** `mod.users` segment while the op that
    sends it and every other type here is singular. Spelled literally, verified
    on the live registry.
    """

    identity: Identity | None = wire("Identity", Ptr("identity"))
    alias: str = wire("Alias", Primitive("string8"))
    linked: bool = wire("Linked", Primitive("bool"))


@record("mod.user.expulsion")
class Expulsion:
    """The unsigned body of a ban: `issuer` bans `subject`, permanently.

    Identity-level and irreversible: astrald has no op that lifts one, and the
    ban is re-checked on every membership path -- `IssueMembership` refuses an
    expelled subject.

    `expelled_at` is the moment the ban was signed, not an expiry. A ban does
    not expire.

    `request_id` names the expel request the ban answers: the entry ID
    (`object_id`) of the stored signed request. It is `None` when the user
    expels with no request. It is read at astral-go `a338ea87`, ahead of the
    pins: `api/user/expulsion.go:31` there appends `RequestID
    *astral.ObjectID` after `ExpelledAt` on the `astrald-interim` line, and
    astral-go main has no such field. An expulsion encoded without it does not
    decode here, and astral-go `a338ea87` refuses it the same way
    (`TestExpulsionOldLayoutDoesNotDecode`). `signable_text` leaves it out;
    `signable_hash` covers it, and so does a text signature, whose
    commitment prefix is taken from that hash (astral-go's comment on the
    field).

    `SignedExpulsion` is the wire, stored and propagated form. This body alone
    authorizes nothing.
    """

    issuer: Identity | None = wire("Issuer", Ptr("identity"))
    subject: Identity | None = wire("Subject", Ptr("identity"))
    expelled_at: Time = wire("ExpelledAt", Primitive("time"))
    request_id: ObjectID | None = wire("RequestID", Ptr("object_id.sha256"))

    def signable_hash(self) -> bytes:
        """The 32 bytes a hash signature covers. astral-go's `SignableHash`.

        `ResolveObjectID(expulsion).Hash`, the content hash of this object's
        canonical form, and the same construction `mod.auth.contract` uses.
        """
        return object_id(self).hash

    def signable_text(self) -> str:
        """The one line a text signature covers. astral-go's `SignableText`.

        Reproduced verbatim from `api/user/expulsion.go:39`, because a
        signature is over the bytes of this string and one character is a
        signature that never verifies::

            <issuer> expels <subject> from the swarm

        An absent identity renders as 66 zeros, which is what Go's
        `(*Identity).String()` returns for a nil receiver.
        """
        return (
            f"{_identity_text(self.issuer)} expels "
            f"{_identity_text(self.subject)} from the swarm"
        )


@record("mod.user.signed_expulsion")
class SignedExpulsion:
    """A ban with the issuer's signature beside it. One signature, not two.

    `expulsion` is Go's embedded `*Expulsion`, declared as an ordinary pointer
    field for the reason `mod.auth.signed_contract` is: the two spellings
    produce identical bytes and identical JSON, and the node's own blueprint
    carries `ptr_spec -> mod.user.expulsion` under the name `Expulsion`,
    verified live.

    Attribute lookups do **not** forward into the body: `signed.issuer` is an
    `AttributeError` and `signed.expulsion.issuer` is the issuer.

    The subject never signs. A ban is issued against an identity, not agreed
    with it, so `fully_signed` has no counterpart here.
    """

    expulsion: Expulsion | None = wire("Expulsion", Ptr("mod.user.expulsion"))
    issuer_sig: Signature | None = wire("IssuerSig", Ptr("mod.crypto.signature"))


@record("mod.user.bootstrap_result")
class BootstrapResult:
    """`user.bootstrap`'s answer: the user that now owns the node, the words,
    and a token for that user.

    `identity` is the user, the issuer of the node's new active contract.
    `mnemonic` is the BIP-39 words the node generated, separated by single
    spaces, and is empty when the caller sent the words
    (`mod/user/src/op_bootstrap.go:85-87`). The node keeps no copy of generated
    words, so this object holds the only one. `token` is an access token the
    node issued for the user (`mod/user/src/op_bootstrap.go:79`): a session
    without a token reaches only the apphost gate's tokenless list
    (`mod/apphost/src/gate.go:24-26`), so the token is how the claiming app goes
    on as the user.

    **The repr shows the word count and never the words or the token.** The
    words are the master secret of the user's key and the token is a bearer
    credential for the user, and a repr reaches a log or a traceback without
    anybody choosing to put it there. `mnemonic` and `token` are the way to
    read them, and each is an explicit attribute access.

    Field order is astral-go's `api/user/bootstrap_result.go:15-17`, encoded
    through `astral.Objectify`, and the node's `objects.get_blueprint` answer
    on an isolated astrald built from `5f17900d`: `Identity` a pointer,
    `Mnemonic` a `string16`, `Token` a `string8`. The zero payload is
    `00000000` there, verified.
    """

    identity: Identity | None = wire("Identity", Ptr("identity"))
    mnemonic: str = wire("Mnemonic", Primitive("string16"))
    token: str = wire("Token", Primitive("string8"))

    def __repr__(self) -> str:
        return (
            f"BootstrapResult(identity={self.identity!r}, "
            f"mnemonic=<{len(self.mnemonic.split())} words>, "
            f"token=<{'set' if self.token else 'empty'}>)"
        )


@record("mod.user.derive_identity_result")
class DeriveIdentityResult:
    """`user.derive_identity`'s answer: the user BIP-39 words derive, and the words.

    `identity` is the user `user.bootstrap` would claim the node for with the
    same words and passphrase. `mnemonic` is the words the node generated and is
    empty when the caller sent them (`mod/user/src/op_derive_identity.go:48-51`).
    The node keeps no copy of generated words.

    **The repr shows the word count and never the words**, for the reason
    `BootstrapResult`'s does.

    Field order is astral-go's `api/user/derive_identity_result.go:14-15`,
    encoded through `astral.Objectify`, and the node's `objects.get_blueprint`
    answer on an isolated astrald built from `5f17900d`: `Identity` a pointer,
    `Mnemonic` a `string16`.
    """

    identity: Identity | None = wire("Identity", Ptr("identity"))
    mnemonic: str = wire("Mnemonic", Primitive("string16"))

    def __repr__(self) -> str:
        return (
            f"DeriveIdentityResult(identity={self.identity!r}, "
            f"mnemonic=<{len(self.mnemonic.split())} words>)"
        )


# --- the role and action types ------------------------------------------
#
# Each embeds `auth.Check` by value, a role through `auth.RoleCheck`, so `Nonce`
# and `ActorID` come first and the payload flattens. They are the strings a
# `mod.auth.clause` names, not objects any op here exchanges: `Clause.allows`
# matches on the type name.


@record("mod.user.see_swarm_action")
class SeeSwarmAction(Check):
    """Permission for the actor to read what the swarm is.

    One action for every read in this module: `info`, `list_siblings`,
    `list_expelled` and `swarm_status`. `entry_id` narrows the read to one
    SwarmState entry, and `None` asks for the whole swarm; no op here sets it
    (`api/user/see_swarm_action.go` at astral-go `7d6b9d6c`). The zero payload
    is ten bytes, a nonce and two nil flags, astral-go's too
    (`tests/vectors/auth_types.json`). The swarm member role answers for it.
    It takes no constraints, so only a clause without one allows it.
    """

    entry_id: ObjectID | None = wire("EntryID", Ptr("object_id.sha256"))


@record("mod.user.swarm_member_role")
class SwarmMemberRole(RoleCheck):
    """The role of a swarm member: every Membership carries it.

    Its clause word is `member` (`api/user/roles.go:54` at astral-go
    `7d6b9d6c`). It answers for `mod.user.see_swarm_action`, among others.
    """


@record("mod.user.swarm_trusted_member_role")
class SwarmTrustedMemberRole(RoleCheck):
    """The role of a member trusted with the user's data, the power
    `manage_user_data` names. It also answers for the member role.

    Its clause word is `manage_user_data` (`api/user/roles.go:35` at astral-go
    `7d6b9d6c`).
    """


@record("mod.user.swarm_manager_role")
class SwarmManagerRole(RoleCheck):
    """The role of a node that manages the swarm, the power `manage_swarm`
    names. It also answers for the trusted member and member roles.

    Its clause word is `manage_swarm` (`api/user/roles.go:18` at astral-go
    `7d6b9d6c`). Only the user grants it.
    """


# --- the client -----------------------------------------------------------


class User(ModuleClient):
    """The `user` module's eleven ops, over one `Client`.

    Reached as `client.user`, a cached property built on first use;
    `User(client)` constructs the same object directly. The scaffolding and the
    `**kw` contract are `ModuleClient`'s.

    Six of the eleven are read-only: `info`, `contract`, `list_siblings`,
    `list_expelled`, `swarm_status` and `derive_identity`. The other five,
    `expel`, `introduce`, `bootstrap`, `join` and `adopt`, change who a node
    belongs to or which members know each other, and `expel` is irreversible.
    """

    __slots__ = ()

    # --- reads ---

    async def info(self, **kw: Any) -> Info:
        """The node state, the manager, and on a claimed node its membership.
        RR, one object, no `eos`.

        Answers an `Info` in every node state. On a fresh or unclaimed node the
        answer carries `state` and `manager` alone and goes to every caller the
        apphost gate admits; there is no active contract to refuse on
        (`mod/user/src/op_info.go:29-37`). On a claimed node it carries the
        contract too, and a caller without `mod.user.see_swarm_action` is
        answered `not permitted`, a `RemoteError`
        (`mod/user/src/op_info.go:39-47`). The user and every swarm sibling are
        authorized implicitly. **`state` is the setup probe**: `no active
        contract` is not an answer this op gives at the pin. `user.info` is on
        the gate's default tokenless list and on every default state list
        (`mod/apphost/src/config.go:86-110`), so a session without a token
        reaches it in every state.

        Verified on an isolated astrald built from `5b4dde12`: a token-less
        session read `state` `fresh`, then `unclaimed` with the manager after
        `apphost.register_manager`, the op `sys.register_manager` replaces,
        then the claimed answer with the contract;
        on the claimed node the manager's own token was answered
        `not permitted`.
        """
        return self._expect(await self._c.call_one(OP_INFO, **kw), Info, OP_INFO)

    async def list_siblings(
        self, *, zone: Zone | int | str | None = None, **kw: Any
    ) -> list[Identity]:
        """The identities of the currently linked sibling nodes. ST, `eos`.

        Two filters, both of them: linked **now**, and not the local node. An
        unlinked member of the swarm is a member and is not in this list, and
        the node answering is never in it. `swarm_status` is the list that
        carries every member with its liveness beside it.

        `zone` is sent as the op's argument **and** as the routing zone, the
        way `Objects` sends its one scope to both levers. The op's own
        argument is inert on astrald `6974d9e7` -- the context built from it is
        never used (`mod/user/src/op_list_siblings.go:27`) -- and the routing
        zone is not.

        The op has no active-contract guard of its own, but it authorizes the
        caller first, and the authorizer refuses on a node with no active
        contract, so an unclaimed node answers `not permitted`. Verified on an
        isolated astrald built from `5f17900d`. Verified live on a claimed node
        with no linked sibling: a bare `eos`.
        """
        params: dict[str, Any] = {}
        if zone is not None:
            scope = _zone(zone)
            params["zone"] = scope
            kw["zone"] = scope
        qs = querystring.build(
            OP_LIST_SIBLINGS, self._encode({"zone": _ZONE}, params)
        )
        return [
            self._expect(obj, Identity, OP_LIST_SIBLINGS)
            for obj in await self._c.call(qs, **kw)
        ]

    async def swarm_status(self, **kw: Any) -> list[SwarmMember]:
        """Every active node of the swarm, with its alias and liveness. ST, `eos`.

        The membership list, where `list_siblings` is the linked subset of it:
        `SwarmMember.linked` carries the fact `list_siblings` filters on, so one
        query answers both questions. **The local node is in this list** and is
        never in `list_siblings` -- verified live, where `swarm_status` answered
        one member, the node itself, with `linked=False`.

        Answers `no active contract` when the node has none, and
        `not permitted` when the caller may not see the swarm.
        """
        return [
            self._expect(obj, SwarmMember, OP_SWARM_STATUS)
            for obj in await self._c.call(OP_SWARM_STATUS, **kw)
        ]

    async def list_expelled(self, **kw: Any) -> list[SignedExpulsion]:
        """Every ban the active user has issued. ST, ends at `eos`.

        Scoped to the active contract's issuer, so it is the swarm's ban list
        and not this node's. Answers `no active contract` without an active
        contract, and `not permitted` when the caller may not see the swarm.
        """
        return [
            self._expect(obj, SignedExpulsion, OP_LIST_EXPELLED)
            for obj in await self._c.call(OP_LIST_EXPELLED, **kw)
        ]

    # --- the swarm ---

    async def expel(self, node: Identity | str, **kw: Any) -> SignedExpulsion:
        """Ban a node from the swarm, permanently. RR, one object.
        **Irreversible.**

        The ban is identity-level and astrald has no op that lifts one. The
        answer is the signed expulsion, which the node propagates; a sibling
        that receives it stops treating the subject as a member.

        Answers `no active contract` without an active contract,
        `unknown identity` when `node` does not resolve, `zero identity` for the
        zero identity, and `not permitted` when the caller does not hold
        `mod.user.expel_node_action` for `node`, which the user holds.

        **`node`, not `target`.** The op's wire argument is `identity=`;
        `target` in `**kw` keeps meaning the node this query is routed to,
        which on this op is a different node.

        `node` is a directory name or an identity, and an empty one is refused
        here: it resolves to the zero identity, which the op answers with
        `zero identity`.
        """
        return self._expect(
            await self._c.call_one(_targeted(OP_EXPEL, node), **kw),
            SignedExpulsion,
            OP_EXPEL,
        )

    async def introduce(self, node: Identity | str, **kw: Any) -> None:
        """Make this node and `node`, two members of one swarm, meet through
        SwarmState. RR, one `ack`. **Mutates.**

        For two members that no member links yet, such as two nodes that share
        no peer. This node finds a route to `node` and calls
        `user.exchange_membership` on it as itself, sending its own membership.
        `node` admits that membership by its signatures and its anchor,
        authorizes this node under `mod.user.see_swarm_action` and answers its
        own, which this node admits in turn. Each node then follows the other's
        SwarmState as it follows every member, reading the entries it lacks,
        a manager's Membership among them, with `vfs.read`. **No contract is
        pushed** (decision D125): every entry a node admits arrives through a
        query it makes or answers.

        The `ack` arrives once this node counts `node` as a member. The route,
        the exchange and that wait share one bound of 30 seconds; past it the
        node answers an error that starts with `wait for the membership of`.
        `timeout` bounds the whole call (`Client.call_one`).

        The op adds no node without an active contract to the swarm: such a
        node enters through `join` or `adopt`. A node restored from the user's
        words holds a membership the user key signed, and enters through this
        op, called on it for a member or on a member for it.

        The node accepts, then refuses in this order: a query of the network
        origin (`origin not allowed: network`), a node with no active contract
        (`ERR_NO_ACTIVE_CONTRACT`), a `node` that does not resolve (`unknown
        identity`) or is the zero identity (`zero identity`), `node` naming
        this node or its user (`ERR_INTRODUCE_SELF`), a caller without
        `mod.user.introduce_node_action` over `node` or one the user has expelled
        (`not permitted`; the user holds the action), an active contract past
        its expiry (`contract expired`), and a `node` the user has expelled
        (`ERR_EXPELLED`). After the checks it answers `route not found` when it
        finds no route to `node`, `node`'s refusal of the exchange, and the
        `wait for the membership of` error above. Each is a `RemoteError`
        whose message is the node's text.

        Sourced from astrald `0254e00c`: `mod/user/src/op_introduce.go`
        (`OpIntroduce`, `introduce`, `awaitMember`), and astral-docs
        `69e02c5f` `protocols/user/ops/user.introduce.md`.

        **`node`, not `target`.** `node` is a directory name or an identity,
        sent under the wire key `identity` for the node to resolve, as `expel`
        sends it; an empty one is refused here. `target` in `**kw` keeps meaning
        the node this query is routed to, which is the node that links and
        exchanges.
        """
        self._expect(
            await self._c.call_one(_targeted(OP_INTRODUCE, node), **kw),
            Ack,
            OP_INTRODUCE,
        )

    async def contract(self, **kw: Any) -> SignedContract:
        """The node's active contract. RR, one object. Read-only.

        The node answers only a caller with a direct link to it; any other
        caller is answered `not permitted`, and then a node without an active
        contract `no active contract` (`mod/user/src/op_contract.go:28-37`).
        No action gates the op: a node of the user reads the contract of a peer
        it found nearby before it holds a permit for that peer. A local app is
        not linked, so the op is meant for a node querying another; route it
        with `target=`.
        """
        return self._expect(
            await self._c.call_one(OP_CONTRACT, **kw),
            SignedContract,
            OP_CONTRACT,
        )

    async def bootstrap(
        self,
        words: str | Sequence[str] | None = None,
        *,
        passphrase: str = "",
        **kw: Any,
    ) -> BootstrapResult:
        """Claim this unclaimed node for the user BIP-39 words derive. WA, one
        object. **Mutates.**

        The node derives the user's key from `words` and `passphrase` along
        `m/1791'/0'/0'/0/0`, signs the claim contract as that user and as
        itself, stores and indexes the user's key, and makes the contract its
        active contract. The answer names the user and carries an access token
        the node issued for that user.

        **`words` travels on the channel body**, as one `string16`, and never in
        the query string, which astrald logs. It is validated here first by the
        rules the node applies, so a typo names the word that is wrong rather
        than answering `invalid mnemonic`. No `eos` follows it: see the
        module docstring on the two ops that read the channel body.

        **`words=None` asks the node to generate**: the query carries
        `generate=true` and the body carries nothing. The node answers with 24
        new words in `BootstrapResult.mnemonic`, the only copy anywhere; a reply
        lost after that leaves the node owned by a user whose words exist
        nowhere. An empty string, a blank one or an empty sequence is refused
        with `BadArgument` and no query is sent, so an empty form field cannot
        claim a node for words its caller never sees. astral-go's client
        generates on an empty string; this one does not.

        `passphrase` is the BIP-39 passphrase and travels as the `passphrase`
        argument, whose value the node's query log replaces with `<redacted>`.
        An empty passphrase is not sent. Both inputs are NFKD-normalised, as
        `Bip137Sig.seed` normalises them, so the user derived here is the one
        BIP-39 defines for the same input.

        Answers `origin not allowed: <origin>` for a query whose origin is not
        local, `node already claimed` when the node already has an active
        contract, and `not permitted` when the caller does not hold
        `mod.user.claim_node_action`, which the node holds and the manager
        holds over a local query. A token-less session arrives as the node and
        reaches the op while the node is unclaimed; an app authenticated with
        its own token is its own caller. Words the node refuses, a node
        without the `bip137sig` module, and a claim that completed first are
        each an `error_message` and arrive as `RemoteError`.
        """
        if not isinstance(passphrase, str):
            raise BadArgumentType(
                f"{OP_BOOTSTRAP}: passphrase must be str, got "
                f"{type(passphrase).__name__}"
            )
        params: dict[str, Any] = {}
        inputs: tuple[String16, ...] = ()
        if words is None:
            params["generate"] = True
        else:
            inputs = (_mnemonic(words, OP_BOOTSTRAP),)
        if passphrase:
            params["passphrase"] = bip39.normalize(passphrase)
        qs = querystring.build(
            OP_BOOTSTRAP,
            self._encode({"generate": _BOOL, "passphrase": _STRING8}, params),
        )
        answers = await self._c.call_with(qs, *inputs, eos=False, **kw)
        if not answers:
            raise ProtocolError(
                f"{OP_BOOTSTRAP}: the stream ended without an answer"
            )
        return self._expect(answers[0], BootstrapResult, OP_BOOTSTRAP)

    async def derive_identity(
        self,
        words: str | Sequence[str] | None = None,
        *,
        passphrase: str = "",
        **kw: Any,
    ) -> DeriveIdentityResult:
        """The user BIP-39 words derive, the user `bootstrap` claims the node
        for with the same words. WA, one object. Changes no state.

        The node derives the key along `m/1791'/0'/0'/0/0` exactly as
        `bootstrap` does and answers the identity; it stores and signs nothing
        (`mod/user/src/op_derive_identity.go:20-22`). `words`, `words=None` and
        `passphrase` travel and are validated as on `bootstrap`, and
        `words=None` answers 24 generated words in
        `DeriveIdentityResult.mnemonic`, the only copy anywhere.

        No action gates the op. It answers `origin not allowed: <origin>` for a
        query whose origin is not local, and words the node refuses or a node
        without the `bip137sig` module are an `error_message`; each arrives as
        `RemoteError`. `user.derive_identity` is on the gate's default list
        for an unclaimed node (`mod/apphost/src/config.go:101`) and on neither
        the fresh list nor the tokenless one, so a session with a token reaches
        it while the node is unclaimed and a session without one never does
        (`mod/apphost/src/gate.go:24-30`). Verified on an isolated astrald built
        from `5b4dde12`: a token-less session was denied the op on a fresh
        node.
        """
        if not isinstance(passphrase, str):
            raise BadArgumentType(
                f"{OP_DERIVE_IDENTITY}: passphrase must be str, got "
                f"{type(passphrase).__name__}"
            )
        params: dict[str, Any] = {}
        inputs: tuple[String16, ...] = ()
        if words is None:
            params["generate"] = True
        else:
            inputs = (_mnemonic(words, OP_DERIVE_IDENTITY),)
        if passphrase:
            params["passphrase"] = bip39.normalize(passphrase)
        qs = querystring.build(
            OP_DERIVE_IDENTITY,
            self._encode({"generate": _BOOL, "passphrase": _STRING8}, params),
        )
        answers = await self._c.call_with(qs, *inputs, eos=False, **kw)
        if not answers:
            raise ProtocolError(
                f"{OP_DERIVE_IDENTITY}: the stream ended without an answer"
            )
        return self._expect(answers[0], DeriveIdentityResult, OP_DERIVE_IDENTITY)

    async def join(
        self,
        node: Identity | str,
        *,
        powers: str | Sequence[str] | None = None,
        **kw: Any,
    ) -> SignedContract:
        """Join the swarm of a user through `node`, a member of it. RR, one
        object. **Mutates.**

        This node has no active contract. It asks `node`, the carrier, to carry
        the join with `user.carry_join` as itself, signs the proposal of its
        Membership with its node key, and stays connected while the issuer
        answers. The issuer, the user or a manager node that carries the join,
        approves by answering the request, and the node then stores the
        Membership the carrier hands over, sets it as its active contract and
        answers it. A decline does not end the join: the issuer may still
        approve until the request's timeout, one hour after it was filed, and
        past it the carrier answers `request expired`.

        `node` travels under the wire key `node` and is resolved by this node's
        directory: an alias, `localnode` or 66 hex characters all reach it. An
        empty name is refused here.

        `powers` are the powers asked for besides the Membership: `None` or an
        empty one asks for the Membership alone, and a word list or a comma
        list names `manage_user_data`, `manage_swarm` or both, each once. It
        travels as the `string8` argument `powers`, the words comma separated
        in the order given. The Membership carries the swarm member role and
        the highest role the powers name: `manage_swarm` names the swarm
        manager role and `manage_user_data` the swarm trusted member role, and
        only the user approves `manage_swarm` (astral-go `7d6b9d6c`,
        `PowerRole` in `api/user/roles.go` and `NewMembership` in
        `api/user/membership.go`). The node checks the words, so a misspelling
        reaches it and is refused there with astral-go's `ParsePowers` text,
        `"<word>" is not a power` or `power "<word>" named twice`
        (`api/user/management.go` there). A join through the same carrier with
        the same powers after a dropped call re-attaches to the same request;
        another carrier files a new one.

        **The answer comes when the issuer has answered.** `timeout` bounds the
        whole call (`Client.call_one`) and defaults to the client's
        `query_timeout`, 60 seconds (`QUERY_TIMEOUT`), so a caller that waits
        for the user passes a `timeout` as long as it will wait. A call that ends
        before the issuer answers disconnects; the op stops and keeps no state
        on the node, and the next call re-attaches.

        The node accepts, then refuses in this order: `not permitted` when the
        caller does not hold `mod.user.claim_node_action`, which the node holds
        and the manager holds over a local query, `origin not allowed:
        <origin>` for a query of an origin other than local, `node already
        claimed` (`ERR_ALREADY_CLAIMED`) when it has an active contract,
        `unknown identity` and `zero identity` for an unusable `node`, `cannot
        join self` (`ERR_JOIN_SELF`) when `node` is this node, and the powers
        refusal above. The carrier's `user.carry_join` can refuse as well:
        `not permitted`, `no active contract`, `identity expelled from swarm`,
        `too many open join requests` and `request expired`. The node itself
        answers `route not found` when it knows no route to `node`, `identity
        expelled from swarm` when it holds its own expulsion by the user of
        the carrier's membership, and `carrier shows no membership of its
        own`, `membership does not match the join` or `carrier ended the join
        without a membership` when the carrier's part of the exchange is wrong.
        Each is a `RemoteError`.

        **The invitation.** The op also serves the other side of `adopt`: an
        invitation is a query over a link from the carrier it names, which
        `user.adopt` on that carrier sends as itself. It has the network origin
        and the carrier as its caller, and this node holds a link to the
        carrier. The node checks it before the caller rule and admits it while
        it holds no active contract (`node already claimed` otherwise) and is
        not in nearby mode Silent (`not permitted` otherwise). Any other query,
        a local session that names its own identity or a network caller with
        no link among them, is not an invitation and meets the refusals above.
        This method never sends one.

        `user.join` is on the gate's default list for an unclaimed node and
        not on the default tokenless list, so the manager reaches it with its
        App token while the node is unclaimed and a token-less session does
        not.

        Sourced from astrald `0254e00c`: `mod/user/src/op_join.go` (`OpJoin`)
        and `mod/user/errors.go`, and astral-docs `69e02c5f`
        `protocols/user/ops/user.join.md`, whose powers refusal text the node
        does not send (astral-go's `ParsePowers` text above is what it
        sends). `test_the_powers_are_an_argument_astrald_declares` reads the
        argument at `0254e00c`.

        **`node`, not `target`.** `target` in `**kw` keeps meaning the node this
        query is routed to, which is the node that joins.
        """
        qs = _node_and_powers(OP_JOIN, node, powers)
        return self._expect(await self._c.call_one(qs, **kw), SignedContract, OP_JOIN)

    async def adopt(
        self,
        node: Identity | str,
        *,
        powers: str | Sequence[str] | None = None,
        **kw: Any,
    ) -> SignedContract:
        """Bring `node` into the swarm from this node, a member of it. RR, one
        object. **Mutates.**

        The inviting side of `join`, called on the member that carries the join
        (route it with `target=`). The node finds a route to `node` and asks it,
        as itself and over a link, to join the swarm through this node
        (`user.join`) with `powers`. `node` then calls `user.carry_join` on this
        node, which files the join request and the proposal of its Membership,
        and `node` signs the proposal. The issuer approves the request, and the
        answer is the Membership `node`'s join returns.

        **Who approves.** When the caller is the user and this node can sign as
        the issuer of the proposal, the call is the approval. When the caller
        is this node, which holds the swarm manager role, and this node issued
        the proposal, this node approves with its own key. For any other
        caller the request stays open until the issuer answers it with
        `user.answer_request` on a node that holds its key, so a caller that
        waits for that passes a `timeout` as long as it will wait, as for
        `join`. The op waits while the caller stays connected. A call that ends
        before the issuer answers stops the op, which keeps no state, and the
        next call for `node` with the same powers re-attaches to the same
        request. Past the request's timeout, one hour after it was filed, the
        answer is `request expired`.

        `node` travels under the wire key `node`, resolved by this node's
        directory: an alias, `localnode` or 66 hex characters all reach it. An
        empty name is refused here, because the resolver reads it as the zero
        identity. `powers` travels as `join`'s does, and is left out when it
        is `None` or empty, so `node` gets the Membership alone. The node
        checks the words, so a misspelling reaches it and is refused there.

        The node accepts, then refuses in this order: a query of the network
        origin (`origin not allowed: network`), a node with no active contract
        (`ERR_NO_ACTIVE_CONTRACT`), powers that are not powers (`join`'s
        refusal text), a `node` that does not resolve (`unknown identity`) or
        is the zero identity (`zero identity`), `node` naming this node
        (`ERR_JOIN_SELF`), a caller without `mod.user.adopt_node_action` for
        `node` and the roles of `powers` (`not permitted`: the user holds it,
        and so does a holder of the swarm manager role unless `powers` names
        `manage_swarm`), a `node` this node holds a ban of (`ERR_EXPELLED`), and
        a `node` whose Membership in force SwarmState holds
        (`ERR_NODE_ALREADY_MEMBER`). After the checks it answers `route not
        found` when it finds no route to `node`, and hands on what `node`
        answers to the invitation: `node already claimed`
        (`ERR_ALREADY_CLAIMED`) when `node` holds an active contract, `not
        permitted` when `node` is in nearby mode Silent, and the refusals of
        `node`'s join, `identity expelled from swarm` among them when `node`
        holds its own expulsion by the user. That last one comes after this
        node has filed the request and the proposal, which stay in SwarmState.
        Each is a `RemoteError` whose message is the node's text.

        Sourced from astrald `0254e00c`: `mod/user/src/op_adopt.go`
        (`OpAdopt`, `adoptAction`), `managerMayAdopt` in
        `mod/user/src/authorizers.go`, `mod/user/errors.go`, and astral-docs
        `69e02c5f` `protocols/user/ops/user.adopt.md`.

        **`node`, not `target`.** `target` in `**kw` keeps meaning the node this
        query is routed to, which is the node that carries the join.
        """
        qs = _node_and_powers(OP_ADOPT, node, powers)
        return self._expect(await self._c.call_one(qs, **kw), SignedContract, OP_ADOPT)


# --- argument and answer discipline --------------------------------------


_param = ModuleClient._param
"""One parameter value, in its text form. `ModuleClient`'s, not a copy."""


def _name(value: Identity | str, op: str, key: str) -> str:
    """A name argument the node resolves: an alias, `localnode`, or a hex key.

    An empty string is refused: the node's resolver maps it to the zero
    identity, so an accidental empty name expels or contracts
    `anyone`.
    """
    if isinstance(value, Identity):
        return value.text()
    if not value:
        raise BadArgument(
            f"{op}: the empty name resolves to the zero identity on the node, "
            f"so {key}= would name `anyone`; pass Identity.ANYONE to mean that "
            "identity"
        )
    return value


def _node_and_powers(
    op: str, node: Identity | str, powers: str | Sequence[str] | None
) -> str:
    """The query of `join` and `adopt`: `node` and, when any are asked for,
    `powers` as one comma list.

    A `str` is sent as given and a sequence of `str` is joined with commas;
    the node checks the words. `None`, an empty string and an empty sequence
    leave the argument out, which asks for the Membership alone.
    """
    params: dict[str, Any] = {"node": _name(node, op, "node")}
    if powers is not None:
        if isinstance(powers, (bytes, bytearray, memoryview)) or not isinstance(
            powers, (str, Sequence)
        ):
            raise BadArgumentType(
                f"{op}: powers expects a str or a sequence of str, got "
                f"{type(powers).__name__}"
            )
        if not isinstance(powers, str):
            for word in powers:
                if not isinstance(word, str):
                    raise BadArgumentType(
                        f"{op}: powers expects str words, got {type(word).__name__}"
                    )
            powers = ",".join(powers)
        if powers:
            params["powers"] = powers
    return querystring.build(
        op, ModuleClient._encode({"node": _STRING8, "powers": _STRING8}, params)
    )


def _mnemonic(words: str | Sequence[str], op: str) -> String16:
    """BIP-39 words, validated, as the one `string16` the op reads off the body.

    Split and NFKD-normalised the way `Bip137Sig.seed` sends them, and checked
    against the wordlist, the word count and the checksum, so an invalid
    mnemonic fails here naming what is wrong. Empty and blank words are refused:
    an omitted `words` is the one request to generate.
    """
    if isinstance(words, (bytes, bytearray, memoryview)) or not isinstance(
        words, Sequence
    ):
        raise BadArgumentType(
            f"{op}: words expects a str or a sequence of str, got "
            f"{type(words).__name__}"
        )
    split = bip39.words_of(words)
    if not split:
        raise BadArgument(
            f"{op}: the words are empty; pass words=None to have the node "
            "generate them"
        )
    bip39.mnemonic_to_entropy(split)
    return String16(" ".join(split))


def _targeted(op: str, node: Identity | str) -> str:
    """`<op>?identity=<name>`, the query string `expel` and `introduce` share."""
    return querystring.build(
        op, {"identity": _param(_STRING8, _name(node, op, "identity"))}
    )


def _zone(value: Zone | int | str) -> Zone:
    """A zone argument, from a `Zone`, its bits, or its `dvn` letters."""
    if isinstance(value, Zone):
        return value
    if isinstance(value, str):
        return Zone.parse(value)
    return Zone(int(value))


def _identity_text(value: Identity | None) -> str:
    """An identity as `SignableText` renders it: 66 zeros for an absent one.

    Go's `(*Identity).String()` maps a nil receiver and the zero key to the
    same 66 zeros, so the signed text cannot distinguish them either.
    """
    return Identity.ANYONE.text() if value is None else value.text()


USER_TYPES: Final[Sequence[type]] = (
    BootstrapResult,
    DeriveIdentityResult,
    Expulsion,
    Info,
    SeeSwarmAction,
    SignedExpulsion,
    SwarmManagerRole,
    SwarmMember,
    SwarmMemberRole,
    SwarmTrustedMemberRole,
)
"""Every wire type this module declares, for a private-registry sweep.

`mod.auth.contract`, `mod.auth.signed_contract` and `mod.crypto.signature` are
answered by ops here and declared by `astral.api.auth` and `astral.api.crypto`;
a private registry that wants to decode this module needs
`registry.add(*User.TYPES, *Auth.TYPES, *Crypto.TYPES)`. Registration into the
default registry has already happened at import
(`astral/api/__init__.py`); this is the list, not the act.
"""

User.TYPES = USER_TYPES
