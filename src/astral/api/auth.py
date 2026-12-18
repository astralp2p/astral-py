"""`auth`: contracts, clauses, checks and roles -- the node's authorization vocabulary.

Tier 1, four ops, four wire types and two field bases. One op signs contracts
and three administer external authorizers; the types are the largest
part of the module, because
`mod.auth.contract` and `mod.auth.signed_contract` are what two other modules
exchange -- `user.contract` and `user.join` both answer with one.

**Op surface, and the shape each one declares** (design section 4.7; a shape is
a per-op contract and is not discoverable from the wire):

| Op | Mode | Answer | Effect |
|---|---|---|---|
| `auth.list_authorizers` | ST | `mod.auth.authorizer_assignment` x n ++ `eos` | read-only |
| `auth.remove_authorizer` | RR | `ack` \\| `error_message` | **mutates** |
| `auth.set_authorizer` | RR | `ack` \\| `error_message` | **mutates** |
| `auth.sign_contract` | WA | `mod.auth.signed_contract` \\| `error_message`, one per input | privileged, no state written |

The four are the module's client surface. astrald `6974d9e7`'s
`mod/auth/src` declares an `Op` method for each of the four and no other, and
astral-go's `api/auth/module.go` declares one op-name constant for each of the
four; astrald `0254e00c` declares the same four.

## Where the claims point

**The authorization model is read at astrald `0254e00c` and astral-go
`7d6b9d6c`**, the merge of astrald pull request #835 and the astral-go it
requires: contracts carry clauses, every op authorizes its own action, and a
role is a clause that answers for the actions a module maps to it. Every
claim below that names neither revision is read at the pins
`tests/reference.py` holds; `tests/test_api_auth.py` reads the
`api/auth/contract.go` lines at `7d6b9d6c`.

## Clauses, checks and roles

**A contract grants clauses.** `mod.auth.contract` carries `Clauses`, a slice
of `mod.auth.clause` `{Type, Constraints, Delegation}`; `Type` is the object
type of a role or an action (`api/auth/contract.go:15-44` at astral-go
`7d6b9d6c`). `7d6b9d6c` renamed the element type, the slice and the element's
first field and kept every width and the order, so a contract's bytes are what
they were; only the blueprint and the JSON keys carry the new names, and a JSON
contract under the earlier keys does not read here.

**A clause is a role at `Delegation` 0 or a registered action.** astral-go's
`ValidateClause` refuses any other clause as `invalid clause: <type>:
<detail>`, among them a type the registry does not know, a bare
`mod.auth.role_check`, a role with a nonzero `Delegation`, a role in a
request, constraints on an action that takes none, and none on an action that
needs them (`api/auth/validate_clause.go` and `api/auth/errors.go` at
`7d6b9d6c`). astrald applies it when a contract is signed, indexed or found,
and to the clauses an app or a manager asks for (`mod/auth/src/contracts.go`
`IndexContract`, `mod/auth/src/contract_query.go`,
`mod/auth/src/op_sign_contract.go`, `mod/apphost/src/op_request_contract.go`
and `mod/apphost/src/provision_app.go` at `0254e00c`). A contract naming a type
astrald dropped therefore grants nothing: there is no shim.

**Every action embeds `auth.Check` by value.** `Check` is `{Nonce, ActorID}`
and is registered as `mod.auth.check` (`api/auth/check.go` at `7d6b9d6c`). A
role embeds `auth.RoleCheck`, registered as `mod.auth.role_check`, which is
`Check` and `AuthorizesFor`, the action the role is asked to answer for, a
polymorphic object (`api/auth/role_check.go`). Both bases flatten in binary,
so a role's zero payload is ten bytes: a nonce, a nil flag and a zero-length
type tag. `Check` and `RoleCheck` below are field bases and not wire types, for
the reason the embed paragraph gives; this module declares neither name.

**A clause allows an action when the types match and the constraints
pass.** An action that implements `Constrainable` decides on the constraints
itself, and any other action is allowed only by a clause without constraints
(`api/auth/contract.go:57-65` at `7d6b9d6c`, `Allows`). A role's
`ApplyConstraints` is the same rule. Before `7d6b9d6c` such an action was
allowed whatever the constraints said.

## The ops

**An external authorizer is the last word on one action type.** The node asks
its handlers, then the contract chain, and then the authorizer assigned to the
action type -- the actor's own assignment when one exists, otherwise the
action-wide one (`astrald/mod/auth/src/authorize.go`). `auth.set_authorizer`
creates or replaces the assignment for an `action` and an optional `actor`,
`auth.remove_authorizer` removes it and succeeds on an absent one, and
`auth.list_authorizers` streams every persisted assignment with its token value
blanked (`astrald/mod/auth/src/op_list_authorizers.go`). The `endpoint` is an
`http://` or `https://` URL or `astral://<identity-or-alias>:<op>`, and an
astral endpoint naming the actor itself is refused
(`astrald/mod/auth/src/authorizer_assignments.go`). All three accept the
query, then authorize `mod.auth.manage_authorizer_action` and answer
`auth.ErrNotPermitted`, an `error_message` reading `not permitted`, when it is
refused; `set_authorizer` and `remove_authorizer` name the `action` and the
`actor` in it (`mod/auth/src/op_set_authorizer.go`, `op_remove_authorizer.go`,
`op_list_authorizers.go` at astrald `0254e00c`; the text is
`astral-go/api/auth/errors.go`).

**The op that signs a contract does not store it.** `auth.sign_contract`
builds a fresh `SignedContract` around the contract it reads, signs it as issuer
and as subject, sends it back, and writes nothing
(`astrald/mod/auth/src/op_sign_contract.go`). `objects.store` makes the answer
durable and answers with its object ID, and
`astral.objectid.object_id(signed)` computes the same ID locally without a
query.

**`auth.sign_contract` signs both halves or fails.** The node signs as the
issuer *and* as the subject, so it must hold both private keys; `signAs` resolves
each identity to a key it owns (`astrald/mod/auth/src/signing.go`). It cannot
countersign: the op discards any signatures on its input by wrapping the contract
in a **new** `SignedContract`, and `SignIssuer`/`SignSubject` refuse a signature
that is already set (`auth.ErrAlreadySigned`), which this op can never reach.
A contract between two identities whose keys live on different nodes is signed
one half at a time on each node, not here.

**`auth.sign_contract` signs only valid clauses, for a caller entitled to both
parties.** The op accepts the query and answers one whose origin is neither
local nor empty, a link's and MCP's included, with an `error_message` reading
`origin not allowed: <origin>`. Then, for each contract, it answers
`invalid contract` for an absent issuer or subject, the `invalid clause`
refusal above for a clause `ValidateClause` refuses, and then the caller must
pass crypto's signer rule for the issuer and then for the subject, or the
answer opens `authorize issuer:` or `authorize subject:`
(`mod/auth/src/op_sign_contract.go` at astrald `0254e00c`). The rule is
`AuthorizeSigner`'s (`mod/crypto/src/sign_guard.go` there): sign as itself, or
as an identity the caller holds `mod.shell.sudo_action` for, and never as the
node's own key on the self branch. The node's own session has no exception for
the contract that claims it: `user.bootstrap` signs that one.

**`auth.sign_contract` is a batch op, and takes an `eos` that is not inferable
from the wire.** Its reader is `channel.Batch`
(`astrald/mod/auth/src/op_sign_contract.go`): it reads contracts until `eos` or
EOF, answers one
`mod.auth.signed_contract` or `error_message` per input in input order, and
**mirrors the input stream's terminator** -- an explicit `eos` is answered with a
final `eos`, a stream ended by EOF is not (`astral/channel/batch.go` at astral-go
`1ec701ca`). A body-input op whose reader omits an `eos` branch answers the same
terminator with an `error_message`
(`astral-go/astral/channel/switch.go:110`), so the terminator is a per-op
contract rather than a protocol rule.

`sign_contract()` sends one contract and reads one answer. The node's batch form
is reachable, and no `sign_contract_many` is declared here: signing is
privileged and every caller in this SDK signs one contract at a time.

## Encoding

**An embedded struct nests in JSON when it is a pointer and flattens when it is a
value.** `mod.auth.signed_contract` was verified live against `furry-bolt`, and
`mod.shell.sudo_action` is astral-go `7d6b9d6c`'s `json.Marshal` of its zero
value:

    mod.auth.signed_contract  {"Contract":null,"IssuerSig":null,"SubjectSig":null}
    mod.shell.sudo_action     {"Nonce":"0","ActorID":null,"AsID":null}

`SignedContract` embeds `*Contract`, a pointer, and the contract's own keys
are absent from the outer object -- the key is `Contract`, the embedded type's
name. Every action type embeds `auth.Check` by value, and the base's two fields
are promoted into the concrete type's key set. Binary flattens both: the signed
contract's zero payload is `000000`, three nil flags, and the sudo action's
is `00000000000000000000`, a nonce and two nil flags. So `Check` below
is a **field base and not a wire type**, and `SignedContract.contract` is a
declared pointer field.

The mechanism differs from the shape and is worth naming, because it is the
reason an SDK cannot derive one rule from the other. astral-go marshals a type
that declares `MarshalJSON` through its own reflection walker, which keys every
immediate field by the Go field name -- an embedded field's name is its type's
name (`astral-go/astral/struct_value.go:163`). No action type declares
`MarshalJSON`, so every one of them is marshalled by `encoding/json`, which
promotes anonymous fields. The nesting is astral-go's rule; the flattening is
Go's default showing through a gap. `RoleCheck` declares one that keeps
`Nonce`, `ActorID` and `AuthorizesFor` at the top level, and every role
inherits it, so a role flattens too (`api/auth/role_check.go` at `7d6b9d6c`).
The action inside `AuthorizesFor` goes through astral-go's walker and nests its
`Check` under that key; this SDK flattens it. No op sends a role, and
`test_api_auth.DivergenceTest` pins the difference.

**`mod.crypto.signature` is declared by `astral.api.crypto`, not here.** Both
signature fields are `Ptr("mod.crypto.signature")`, resolved by name through the
registry at decode time, so this module states the dependency and does not own
it. A `SignedContract` whose signatures are absent decodes with `crypto` absent
too; one carrying a signature raises `StreamCorrupted` naming the unregistered
type until that module is imported. Importing `astral.api` imports both.

**A contract's validity window is one field wide.** astrald's active-contract
query is `starts_at <= now AND expires_at > now` (`mod/auth/src/db.go` at
astrald `0254e00c`; the pin's added `withdrawn_at IS NULL`,
`astrald/mod/auth/src/db.go:16-21`, a mark no object carries and `0254e00c`
dropped), and `storeSignedContract` never assigns `starts_at`, so the lower
bound is the Go zero time and always passes. `ExpiresAt` is the whole of the
window the contract carries, and `Contract.expired` reads it.

**The zero contract carries a timestamp astral-go cannot round-trip.**
`astral.Time.WriteTo` writes `UnixNano()` and `ReadFrom` reads
`time.Unix(0, nsec)` (`astral-go/astral/time.go:16`), and Go's zero
`time.Time` -- year 1 -- overflows int64 nanoseconds. The node's own
`objects.new?type=mod.auth.contract` answers `ExpiresAt` as
`a1b203eb3d1a0000`, which is `1754-08-30T22:43:41.128654848Z`, while the same
object in JSON says `0001-01-01T00:00:00Z`: the two façades disagree about the
same value. The SDK reproduces the bytes exactly and reads the instant they
encode. Verified live, both façades, and astral-go `7d6b9d6c` writes the same
bytes.

Reached as `client.auth`, the property design section 5.1 specifies, or as
`Auth(client)`, which constructs the same object; a test pins this docstring to
what `Client` actually carries, so the two cannot drift apart.
"""

from __future__ import annotations

import dataclasses
from typing import Any, Final, Sequence

from .. import querystring
from ..errors import BadArgument, BadArgumentType, ProtocolError
from ..object import Ack, Bundle
from ..objectid import object_id
from ..record import record, wire
from ..spec import AnySpec, Primitive, Ptr, Slice, Spec
from ..types import Duration, Identity, Nonce, ObjectID, Time
from .base import ModuleClient

__all__ = [
    "AUTH_TYPES",
    "Auth",
    "AuthorizerAssignment",
    "Check",
    "Clause",
    "Contract",
    "MAX_CONTRACT_TEXT_LEN",
    "OP_LIST_AUTHORIZERS",
    "OP_REMOVE_AUTHORIZER",
    "OP_SET_AUTHORIZER",
    "OP_SIGN_CONTRACT",
    "RoleCheck",
    "SignedContract",
]

OP_LIST_AUTHORIZERS: Final = "auth.list_authorizers"
OP_REMOVE_AUTHORIZER: Final = "auth.remove_authorizer"
OP_SET_AUTHORIZER: Final = "auth.set_authorizer"
OP_SIGN_CONTRACT: Final = "auth.sign_contract"

MAX_CONTRACT_TEXT_LEN: Final = 240 - 23
"""The longest `Contract.signable_text`, in bytes. A text signer such as a
Coldcard signs at most 240 bytes, and the commitment prefix `[<20 base64
characters>] ` takes 23 of them. astral-go's `MaxContractTextLen`
(`api/auth/contract.go:96-99` at `7d6b9d6c`)."""

# The parameter specs, so every value travels as the bare payload half of its
# type's text encoding and nothing re-derives one (design section 5.1, rule 2).
_AUTHORIZER: Final[dict[str, Spec]] = {
    "action": Primitive("string8"),
    "endpoint": Primitive("string8"),
    "actor": Primitive("string8"),
    "timeout": Primitive("duration"),
    "token": Primitive("string8"),
}


# --- the field bases ------------------------------------------------------


@dataclasses.dataclass(slots=True, kw_only=True)
class Check:
    """The two fields every concrete action type carries, and no wire type.

    astral-go's `auth.Check` is embedded by value into every action type,
    `mod.user.see_swarm_action` and `mod.services.discover_service_action`
    among them. A value embed flattens in binary **and** in JSON, so a concrete
    action inherits this class rather than referencing it:

        @record("mod.objects.read_object_action")
        class ReadObjectAction(Check):
            object_id: ObjectID | None = wire("ObjectID", Ptr("object_id.sha256"))
            repo: str = wire("Repo", Primitive("string8"))

    `dataclasses.fields()` returns base fields first, which is Go's promotion
    order, so `FIELDS` is `Nonce, ActorID, ObjectID, Repo` and the payload is
    `0000000000000000000000` for the zero value -- eleven bytes: an eight-byte
    nonce, two absent pointers and an empty `string8`. astral-go `7d6b9d6c`
    writes the same bytes (`tests/vectors/auth_types.json`).

    Not decorated with `@record`: this SDK declares no `mod.auth.check`, and a
    record would nest these two fields in JSON under a key nothing sends.
    astral-go registers the name (`api/auth/check.go` at `7d6b9d6c`); the SDK
    carries the fields inline, as every concrete action inherits them.

    `Nonce` is a fresh 64-bit value per action, not a query correlator.
    `Nonce.random()` is what astral-go's `NewCheck` calls; the zero value is a
    zero nonce, and a caller that reuses one hands the node two actions it
    cannot tell apart.

    astral-go's `Authorizable` interface -- `Id()`, `Actor()`, `SetActor()` --
    has no counterpart here: the two fields are public and mutable, so an
    accessor would be a second name for one of them.
    """

    nonce: Nonce = wire("Nonce", Primitive("nonce64"))
    actor_id: Identity | None = wire("ActorID", Ptr("identity"))


@dataclasses.dataclass(slots=True, kw_only=True)
class RoleCheck(Check):
    """`Check` and the action a role is asked to answer for, and no wire type.

    astral-go's `auth.RoleCheck` is embedded by value into every role type,
    `mod.user.swarm_member_role` among them (`api/auth/role_check.go` at
    `7d6b9d6c`). `authorizes_for` is the action, written as a polymorphic
    object: its type tag, then its payload, and a zero-length tag when absent.
    A role's zero payload is therefore ten bytes, astral-go's too
    (`tests/vectors/auth_types.json`).

    Not a record, for the reason `Check` is not: this SDK declares no
    `mod.auth.role_check`, which astral-go registers only to refuse a bare one
    as a clause (`ValidateClause`).
    """

    authorizes_for: Any = wire("AuthorizesFor", AnySpec())

    def apply_constraints(self, constraints: Any) -> bool:
        """astral-go's `RoleCheck.ApplyConstraints`: a role clause carries no
        constraints, so any constraint at all refuses."""
        return _no_constraints(constraints)


# --- wire types -----------------------------------------------------------


@record("mod.auth.clause")
class Clause:
    """One grant: a role or an action type, its constraints, and how far it
    delegates.

    `type` is the **object type name** of a role or an action, not a verb:
    `mod.user.swarm_member_role`, `mod.objects.read_object_action`. A clause
    whose type the node does not register is refused where the node validates
    clauses, and grants nothing where it does not (module docstring).

    `constraints` is a `bundle` of arbitrary objects, interpreted by the action
    type and by nothing else. An action that does not implement
    `Constrainable` is allowed only by a clause without constraints
    (`api/auth/contract.go:57-65` at astral-go `7d6b9d6c`).

    `delegation` is the number of hops allowed *below* a link carrying this
    clause; 0 is non-delegable, and a role is always 0. astrald checks
    `int(p.Delegation) < hopsBelow` at every link of the chain and constraints
    apply at every link too, so authority attenuates and never widens
    (`astrald/mod/auth/src/authorize.go`).

    Field order and widths are astral-go `7d6b9d6c`'s
    (`api/auth/contract.go:40-44`), and so is the zero payload, `000000`.
    """

    type: str = wire("Type", Primitive("string8"))  # noqa: A003
    constraints: Bundle | None = wire("Constraints", Ptr("bundle"))
    delegation: int = wire("Delegation", Primitive("uint8"))

    def allows(self, action: Any) -> bool:
        """Whether this clause covers one concrete action or role object.

        astral-go's `Clause.Allows`: the object's type must equal `type`, an
        object that declares `apply_constraints` -- Go's `Constrainable` --
        decides on the constraints for itself, and any other object is allowed
        only when the clause carries no constraint.
        """
        if self.type != getattr(action, "ASTRAL_TYPE", ""):
            return False
        apply = getattr(action, "apply_constraints", None)
        if callable(apply):
            return bool(apply(self.constraints))
        return _no_constraints(self.constraints)


@record("mod.auth.contract")
class Contract:
    """An unsigned authorization grant from one identity to another.

    Field order is astral-go's: `Issuer`, `Subject`, `Clauses`, `ExpiresAt`,
    `RequestID` (`api/auth/contract.go:15-38` at `7d6b9d6c`). The first four
    were read from `objects.get_blueprint?type=mod.auth.contract` on
    `furry-bolt`, under the earlier names `7d6b9d6c` replaced, with the same
    widths in the same order. `RequestID` arrived after
    `ExpiresAt` at astral-go `91639546`. The golden contracts of
    `tests/vectors/request_id.json` are astral-go `7d6b9d6c`'s, and
    `test_api_auth.RequestIdGoVectorTest` decodes them. The zero value's
    payload is fifteen bytes -- two nil flags, a zero count, eight bytes of
    timestamp, and `RequestID`'s nil flag.

    `request_id` names the request the contract answers: the entry ID
    (`object_id`) of the stored signed request, not the ID of the request
    body. An offer, a contract only its issuer has signed, and the contract its
    subject completes from it carry the same `request_id`. It is `None` when
    the contract answers no stored request. The link never adds or redirects
    authority: a contract has authority only when both its issuer and its
    subject signed it. A contract encoded without the field, as astrald
    `6974d9e7` writes it, does not decode here, and astral-go `91639546`
    refuses it the same way (`TestLegacyContractDoesNotDecode`).

    A clause is `None` where the wire carried a nil element: `Clauses` is
    `[]*Clause` in Go, whose elements each carry their own nil flag, so absence
    is expressible and is surfaced rather than dropped. A decode this SDK
    accepts must re-encode to the bytes it came from.

    The contract itself is the signing preimage in both schemes: `signable_hash`
    is the ObjectID hash of **this** object and `signable_text` its one-line
    form, so a signature covers the unsigned body and never the signatures
    around it.
    """

    issuer: Identity | None = wire("Issuer", Ptr("identity"))
    subject: Identity | None = wire("Subject", Ptr("identity"))
    clauses: list[Clause | None] = wire("Clauses", Slice("mod.auth.clause"))
    expires_at: Time = wire("ExpiresAt", Primitive("time"))
    request_id: ObjectID | None = wire("RequestID", Ptr("object_id.sha256"))

    @property
    def expired(self) -> bool:
        """Whether `expires_at` has passed.

        astrald's active-contract query requires `expires_at > now`, so an expired
        contract is inert rather than invalid: it stays in the index, verifies
        as before, and authorizes nothing.
        """
        return int(self.expires_at) <= Time.now()

    def has_clause(self, typ: Any) -> list[Clause]:
        """Every clause of one role or action type. astral-go's
        `Contract.HasClause`.

        `typ` is a type name or an object that carries one. An empty result
        means the contract grants no such clause; it does **not** mean the
        action is refused, because another contract in the chain may grant it.
        """
        name = typ if isinstance(typ, str) else getattr(typ, "ASTRAL_TYPE", "")
        return [c for c in self.clauses if c is not None and c.type == name]

    def signable_hash(self) -> bytes:
        """The 32 bytes a hash signature covers. astral-go's `SignableHash`.

        `ResolveObjectID(contract).Hash`, i.e. the content hash of this object's
        canonical form. `crypto.sign_hash` and `crypto.verify_hash_signature`
        take it in hex.
        """
        return object_id(self).hash

    def signable_text(self) -> str:
        """The one line a text signature covers. astral-go's `SignableText`.

        Ported from `api/auth/contract.go:96-265` at astral-go `7d6b9d6c`,
        which astrald `0254e00c` requires, so this is the line the node
        checks. A signature is over the bytes of this string, and a difference
        of one character is a signature that never verifies:

            <issuer> grants <subject> <actions> depth <d> until <YYYY-MM-DD HH:MM:SS>

        `<actions>` lists the distinct clause types in clause order, comma
        separated. A swarm role shows its clause word: `member`,
        `manage_user_data` or `manage_swarm` (astral-go's `ClauseWord`,
        `api/user/roles.go:18,35,54` there). Another type
        `mod.<module>.<name>_action` whose two parts are in `[a-z0-9_]` shows
        as `<module>.<name>`. Any other type is counted and not named. When
        the line has no room for every type, or a type has no name, the
        list ends with `+<n>`, the number of types not shown. A contract
        without clauses shows `none`. `<d>` is the largest `delegation`.
        Constraints and `request_id` are not shown. A text signer puts a
        commitment in front of the line, the first 15 bytes of
        `signable_hash` in base64 (`signableLine` in astral-go's
        `api/auth/contract_text_test.go`), and the commitment binds them.
        The line is at most `MAX_CONTRACT_TEXT_LEN` bytes.

        An absent identity renders as 66 zeros, which is what Go's
        `(*Identity).String()` returns for a nil receiver. The timestamp is UTC
        and truncated to the second. A contract decoded from binary renders the
        instant its eight bytes encode, which for a Go zero time is
        `1754-08-30 22:43:41` rather than year 1 -- see the module docstring.
        `test_api_auth.ContractTextGoVectorTest` checks the line against
        astral-go's own output.
        """
        words, hidden, depth = _summarize(self.clauses)
        return _contract_text(self, words, hidden, depth)


@record("mod.auth.signed_contract")
class SignedContract:
    """A contract with the issuer's and the subject's signatures beside it.

    `contract` is Go's embedded `*Contract`. It is declared as an ordinary
    pointer field rather than through `record.embed`, because the two spellings
    would produce identical bytes and identical JSON here -- the node's own
    blueprint for this type carries `ptr_spec -> mod.auth.contract` under the
    name `Contract`, verified live -- and one field is one thing.

    Attribute lookups do **not** forward into the contract: `signed.issuer` is
    an `AttributeError`, `signed.contract.issuer` is the issuer. The embedded
    pointer is nullable and a forwarding hop through `None` is a worse error
    message than the direct one.

    Either signature may be absent, and both are absent on a contract that has
    only been constructed. `auth.sign_contract` answers with both set or with an
    `error_message`; astrald's index refuses a contract missing either
    (`VerifyIssuer`/`VerifySubject` in `astrald/mod/auth/src/signing.go`).
    """

    contract: Contract | None = wire("Contract", Ptr("mod.auth.contract"))
    issuer_sig: Any = wire("IssuerSig", Ptr("mod.crypto.signature"))
    subject_sig: Any = wire("SubjectSig", Ptr("mod.crypto.signature"))

    @property
    def fully_signed(self) -> bool:
        """Whether both signatures are present.

        The condition astrald's index requires: `contractExists` treats a row
        with either signature empty as not indexed, and `VerifyContract` checks
        both. Presence is not validity -- verification needs the public keys and
        happens on the node.
        """
        return self.issuer_sig is not None and self.subject_sig is not None


@record("mod.auth.authorizer_assignment")
class AuthorizerAssignment:
    """The external authorizer the node asks about one action type.

    `actor` absent makes the assignment action-wide; an assignment naming an
    actor answers for that actor alone and takes precedence. `endpoint` selects
    the transport by scheme, and an http endpoint authenticates with at most one
    of `token_file`, `token_env` and `token_value`. `timeout` bounds one
    question, and zero takes the node's default. Field order is the node's
    `objects.get_blueprint` answer on astrald `1286a469` and astral-go's
    `api/auth/authorizer_assignment.go`.

    `token_value` is a bearer credential. `auth.list_authorizers` never sends
    one; nothing here redacts a value a caller sets, and `repr` prints it.
    """

    action: str = wire("Action", Primitive("string8"))
    actor: Identity | None = wire("Actor", Ptr("identity"))
    endpoint: str = wire("Endpoint", Primitive("string8"))
    timeout: Duration = wire("Timeout", Primitive("duration"))
    token_file: str = wire("TokenFile", Primitive("string8"))
    token_env: str = wire("TokenEnv", Primitive("string8"))
    token_value: str = wire("TokenValue", Primitive("string8"))


# --- the client -----------------------------------------------------------


class Auth(ModuleClient):
    """The `auth` module's four ops, over one `Client`.

    Constructed as `Auth(client)`. The scaffolding and the `**kw` contract are
    `ModuleClient`'s.
    """

    __slots__ = ()

    async def sign_contract(self, contract: Contract, **kw: Any) -> SignedContract:
        """Sign a contract as both issuer and subject. WA. **Privileged.**

        **The contract travels on the channel body, not in the query string.**
        That is the single most common way to get an op wrong (design section
        4.7) and this op has no parameters at all, so a caller who reaches for
        one has nowhere to put it.

        The caller must be entitled to sign as both identities named in the
        contract, and the node must hold both private keys; it signs as the
        issuer, then as the subject, and any refusal or failure is an
        `error_message` and a `RemoteError` here. It writes
        nothing: the answer is durable only after `objects.store`, and it
        authorizes nothing until astrald indexes it.

        An `eos` terminates the input, because this op's reader is
        `channel.Batch` and breaks on one. A body-input op whose reader omits an
        `eos` branch answers the same terminator with an `error_message`, so the
        terminator is a per-op contract.

        `expect=1` rather than `expect=None`, for the reason `Client.call_with`
        states: `expect=n` interleaves, one send then one read, and this op
        answers as it goes. The op mirrors the terminator, so the stream does
        end in a final `eos`; reading to it would be `expect=None`, and the
        exchange is one contract and one answer, so there is nothing to wait
        for after it. The mirrored `eos` is left unread.
        """
        if not isinstance(contract, Contract):
            raise BadArgumentType(
                f"{OP_SIGN_CONTRACT}: expected a Contract, got "
                f"{type(contract).__name__}; this op reads the unsigned body and "
                "answers the signed one"
            )
        answers = await self._c.call_with(
            OP_SIGN_CONTRACT, contract, eos=True, expect=1, **kw
        )
        if not answers:
            raise ProtocolError(
                f"{OP_SIGN_CONTRACT}: the stream ended without answering the contract"
            )
        return self._expect(answers[0], SignedContract, OP_SIGN_CONTRACT)

    # --- external authorizers ---

    async def list_authorizers(self, **kw: Any) -> list[AuthorizerAssignment]:
        """Every persisted external authorizer assignment. ST, ends at `eos`.

        Each assignment's `token_value` arrives empty; a token file or variable
        arrives by name. Accepts, then answers `not permitted` when the caller
        lacks `mod.auth.manage_authorizer_action`.
        """
        return [
            self._expect(obj, AuthorizerAssignment, OP_LIST_AUTHORIZERS)
            for obj in await self._c.call(OP_LIST_AUTHORIZERS, **kw)
        ]

    async def set_authorizer(
        self,
        action: str,
        endpoint: str,
        *,
        actor: Identity | str | None = None,
        timeout: Duration | str | None = None,
        token: str | None = None,
        **kw: Any,
    ) -> None:
        """Create or replace the authorizer for an action type. RR, one `ack`.
        **Mutates.**

        `action` is the action's object type name and `endpoint` the
        authorizer's address; both are required by the op. `actor` scopes the
        assignment to one identity or alias the node resolves, and omitted it
        is action-wide. `timeout` is Go's duration syntax. `token` is the bearer
        token for an http endpoint and travels in the query string.

        Accepts, then answers `not permitted` when the caller lacks
        `mod.auth.manage_authorizer_action` for `action` and `actor`. An
        assignment the node cannot
        build, an unknown actor, or an astral endpoint naming the actor is an
        `error_message` too; every one arrives as `RemoteError`.
        """
        params: dict[str, Any] = {
            "action": _required(action, "action", OP_SET_AUTHORIZER),
            "endpoint": _required(endpoint, "endpoint", OP_SET_AUTHORIZER),
        }
        if actor is not None:
            params["actor"] = _actor(actor, OP_SET_AUTHORIZER)
        if timeout is not None:
            params["timeout"] = Duration.parse(timeout) if isinstance(timeout, str) else timeout
        if token is not None:
            params["token"] = token
        qs = querystring.build(
            OP_SET_AUTHORIZER, querystring.encode_params(_AUTHORIZER, params)
        )
        self._expect(await self._c.call_one(qs, **kw), Ack, OP_SET_AUTHORIZER)

    async def remove_authorizer(
        self, action: str, *, actor: Identity | str | None = None, **kw: Any
    ) -> None:
        """Remove the authorizer for an action type. RR, one `ack`. **Mutates.**

        `actor` names an actor-specific assignment, and omitted the action-wide
        one is removed. Removing an absent assignment answers `ack`. Removing an
        actor's assignment makes the action-wide one apply to it again.
        """
        params: dict[str, Any] = {
            "action": _required(action, "action", OP_REMOVE_AUTHORIZER)
        }
        if actor is not None:
            params["actor"] = _actor(actor, OP_REMOVE_AUTHORIZER)
        qs = querystring.build(
            OP_REMOVE_AUTHORIZER, querystring.encode_params(_AUTHORIZER, params)
        )
        self._expect(await self._c.call_one(qs, **kw), Ack, OP_REMOVE_AUTHORIZER)


# --- argument discipline --------------------------------------------------


def _required(value: str, key: str, op: str) -> str:
    """A required string argument. Empty is refused: the op requires a value."""
    if not isinstance(value, str):
        raise BadArgumentType(f"{op}: {key} expects a str, got {type(value).__name__}")
    if not value:
        raise BadArgument(f"{op}: {key} is required and empty")
    return value


def _actor(value: Identity | str, op: str) -> str:
    """An `actor` argument the node resolves: an identity or a name.

    Empty is refused: the op reads an empty actor as action-wide, which is what
    omitting the argument says.
    """
    if isinstance(value, Identity):
        return value.text()
    if not value:
        raise BadArgument(
            f"{op}: an empty actor means the action-wide assignment; omit actor "
            "to name that one"
        )
    return value


def _identity_text(value: Identity | None) -> str:
    """An identity as `SignableText` renders it: 66 zeros for an absent one.

    Go's `(*Identity).String()` maps a nil receiver and the zero key to the same
    66 zeros (`astral-go/astral/identity.go:90`), so the signed text cannot
    distinguish them either.
    """
    return Identity.ANYONE.text() if value is None else value.text()


def _no_constraints(constraints: Any) -> bool:
    """astral-go's `NoConstraints`: an absent or empty bundle
    (`api/auth/check.go` at `7d6b9d6c`)."""
    return constraints is None or len(constraints) == 0


_MAX_CLAUSE_WORD_LEN: Final = 17
"""The longest clause word, in bytes. astral-go's `MaxClauseWordLen`
(`api/auth/contract.go:128-133` at `7d6b9d6c`): the signable text's worst
case is sized for a 17-byte word, and `manage_user_data`, 16 bytes, is the
longest word declared."""

_CLAUSE_WORDS: Final[dict[str, str]] = {
    "mod.user.swarm_manager_role": "manage_swarm",
    "mod.user.swarm_trusted_member_role": "manage_user_data",
    "mod.user.swarm_member_role": "member",
}
"""The `ClauseWord` of each type that declares one.

astral-go declares the word on the role type (`api/user/roles.go:18,35,54` at
`7d6b9d6c`) and finds it through its type registry (`ClauseWorder`). The
three swarm roles are the only registered types that declare one there, so
the words are a table here.
"""

_WORD_CHARS: Final = frozenset("abcdefghijklmnopqrstuvwxyz_")
_PART_CHARS: Final = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")


def _valid_clause_word(word: str) -> bool:
    """Whether a word may name its type: 1 to 17 characters in `[a-z_]`.
    astral-go's `validClauseWord`."""
    return 0 < len(word) <= _MAX_CLAUSE_WORD_LEN and all(c in _WORD_CHARS for c in word)


def _action_word(action: str) -> str | None:
    """How a contract's signable text names a clause type. astral-go's
    `actionWord`.

    The clause word of a type that declares a valid one, else `<module>.<name>`
    for a type `mod.<module>.<name>_action` whose two parts are in
    `[a-z0-9_]`, else `None`: the text counts that type and does not name it.
    A word holds no `.` and a shortened type holds one, so the two never read
    alike, and neither can hold the line's separators.
    """
    word = _CLAUSE_WORDS.get(action)
    if word is not None and _valid_clause_word(word):
        return word
    if not action.startswith("mod."):
        return None
    rest = action[len("mod.") :]
    if not rest.endswith("_action"):
        return None
    module, dot, name = rest[: -len("_action")].partition(".")
    if not dot or not _action_part(module) or not _action_part(name):
        return None
    return f"{module}.{name}"


def _action_part(part: str) -> bool:
    """A nonempty string in `[a-z0-9_]`. astral-go's `actionPart`."""
    return bool(part) and all(c in _PART_CHARS for c in part)


def _summarize(clauses: Sequence[Clause | None]) -> tuple[list[str], int, int]:
    """What the signable text shows of `clauses`. astral-go's `summarize`.

    The name of each distinct type that has one, in clause order; the
    number of distinct types without one; and the largest delegation. An
    absent clause is skipped.
    """
    words: list[str] = []
    hidden = depth = 0
    seen: set[str] = set()
    for clause in clauses:
        if clause is None:
            continue
        depth = max(depth, clause.delegation)
        if clause.type in seen:
            continue
        seen.add(clause.type)
        word = _action_word(clause.type)
        if word is None:
            hidden += 1
        else:
            words.append(word)
    return words, hidden, depth


def _contract_text(contract: Contract, words: list[str], hidden: int, depth: int) -> str:
    """The signable text of `contract` with its clauses summarized as given.
    astral-go's `contractText`, which takes the summary apart from the contract
    so a test can render the worst case without building its clauses."""
    moment = contract.expires_at.datetime
    head = f"{_identity_text(contract.issuer)} grants {_identity_text(contract.subject)} "
    tail = (
        f" depth {depth} until "
        f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d} "
        f"{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}"
    )
    budget = MAX_CONTRACT_TEXT_LEN - len(head) - len(tail)
    return head + _action_list(words, hidden, budget) + tail


def _action_list(words: list[str], hidden: int, budget: int) -> str:
    """The longest prefix of `words` that fits in `budget` characters with the
    `+<n>` count of the types left out. astral-go's `actionList`.

    Go sums the two counts in a `uint64`, and an int does not wrap. The sums
    agree for every contract: a slice carries a `uint32` count, so a contract
    has fewer than 2**32 clauses.
    """
    if not words and hidden == 0:
        return "none"
    total = len(words) + hidden
    shown = used = 0
    for word in words:
        after = used + len(word) + (1 if shown else 0)  # the comma before word
        if after + _overflow_len(shown + 1, total) > budget:
            break
        shown, used = shown + 1, after
    text = ",".join(words[:shown])
    left = total - shown
    if left:
        text += ("," if shown else "") + f"+{left}"
    return text


def _overflow_len(shown: int, total: int) -> int:
    """The length of the `,+<n>` or `+<n>` a list of `shown` words out of
    `total` types ends with, or 0 when every type is shown."""
    left = total - shown
    if left == 0:
        return 0
    return 1 + len(str(left)) + (1 if shown else 0)


AUTH_TYPES: Final[Sequence[type]] = (
    AuthorizerAssignment,
    Clause,
    Contract,
    SignedContract,
)
"""Every wire type this module declares, for a private-registry sweep.

`Check` and `RoleCheck` are absent because they are field bases rather than
types, and `mod.auth.check`, `mod.auth.role_check`,
`mod.auth.manage_authorizer_action`, `mod.auth.use_gateway_action` and
`mod.auth.authorizer_assignments` because this module does not declare them.
"""

Auth.TYPES = AUTH_TYPES
