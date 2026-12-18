"""`sys.*` -- the node's lifecycle: its manager and the manager's appointment.

sys is the node module that holds the node state and the manager. One op has a
client below.

| Op | Mode | Answer | Notes |
|---|---|---|---|
| `sys.register_manager` | WA | `apphost.access_token` \\| `error_message` | local-only, fresh node only, no token needed, **mutates** |

## Where the citations point

**Every `path:line` in this module is read at the revisions `tests/reference.py`
pins, astrald `6974d9e7` and astral-go `1ec701ca`**, which carry `mod/sys`
and `api/sys` (`tests/test_api_sys.py`, `CitationTest`), **except the
manager request's, which are read at astral-go `7d6b9d6c`** (see
`RegisterManagerRequest`). A claim that names astrald `0254e00c`, the merge of
astrald pull request #835, is read there by path and function. The protocol
text is astral-docs `protocols/sys/`.

## The appointment

**`sys.register_manager` appoints the node's manager, once.** The op replaces
`apphost.register_manager` with the same arguments, input, answer and errors,
and its types replace `mod.apphost.register_manager_request` and
`mod.apphost.policy_binding` (`api/sys/module.go:10`). astral-go `8bfa2352`
then left the request one list, `ContractPermits`, and astral-go `7d6b9d6c`
keeps that name for a list of `mod.auth.clause`
(`api/sys/register_manager_request.go:10-22` there). The op provisions a new
App identity as `apphost.register` does, holding the clauses the request asks
for, writes the manager record last and answers the access token
(`mod/sys/src/op_register_manager.go:38-63`, `OpRegisterManager`;
`appointManager`, `:67-88`). The request's `Policies` field stays on the wire,
and this client always sends it empty. The op refuses a network origin
(`mod/sys/src/op_register_manager.go:43-45`), then answers a request it
refuses with an `error_message` (`validateManagerRequest`,
`mod/sys/src/op_register_manager.go:93-118`), and a node that is not fresh
with `node is not fresh` (`api/sys/errors.go:7`, `ErrNotFresh`). At astrald
`0254e00c` the op tests the node state first and then validates each clause
as a requested clause, so a role, or a clause astral-go's `ValidateClause`
refuses, is answered `invalid clause: <type>: <detail>`
(`mod/sys/src/op_register_manager.go` `appointManager` and
`mod/apphost/src/provision_app.go` `ProvisionApp` there).

The node stores the manager at `/mod/sys/manager`, and a node with no record
there reads the one at `/mod/apphost/manager`, where an apphost-appointed
manager was stored (`mod/sys/src/state.go:27-32`, `Manager`). The node state
moved with it: claimed while a user contract is active; else unclaimed when a
manager is appointed or a user owned the node before; else fresh
(`mod/sys/src/state.go:42-60`, `NodeState`).

**The gate.** The default gate lists `sys.register_manager` on
`gate.tokenless` and on `gate.states.fresh`
(`mod/apphost/src/config.go:89,95`). So a fresh node admits the op to a
session with a token or without, an unclaimed node's list does not name it and
denies it, and a claimed node's `*` admits it and the op answers
`node is not fresh`.

**The manager holds a fixed list of per-op actions in every node state,
claimed included** (`mod/sys/src/authorizers.go` `Authorizers` at astrald
`0254e00c`). Over a query of local origin alone it holds
`mod.user.claim_node_action`, `mod.user.manage_mnemonic_action`,
`mod.user.answer_request_action`, `mod.apphost.manage_token_action`,
`mod.apphost.manage_handler_action`, `mod.apphost.cancel_query_action`,
`mod.mcp.manage_agent_action`, `mod.messaging.manage_mailbox_action`,
`mod.auth.manage_authorizer_action`, and `mod.shell.sudo_action` as the node
alone. From any origin it holds `mod.user.file_expel_request_action`,
`mod.tree.write_action`, `mod.dir.set_alias_action`,
`mod.vfs.manage_action` and `mod.vfs.read_action`, and no
`mod.vfs.write_action`; and `mod.crypto.register_signer_action` while the node
is unclaimed. The manager claims the node with `user.bootstrap` or
`user.join` through `mod.user.claim_node_action` (`mayClaim`,
`mod/user/src/op_bootstrap.go:198-204` at the pin).

**What was verified, and against which node.** The answers
`tests/test_api_sys.py` pins were captured from `apphost.register_manager` on
an isolated astrald built from `5b4dde12`, before the rename: a token-less
session on the fresh node received the manager's token, and the claimed node
answered `node is not fresh`. Neither frame names the op, and the handler
moved to `mod/sys` with its answers unchanged, so the captures stand for
`sys.register_manager` by inference from the astrald diff; no node running the
sys module was queried. The `mod.sys.policy_binding` vectors were produced by
a Go program linked against astral-go branch `intern0/dev/sys-api`, which
merged as `4a3e111c`, which the pin `1ec701ca` carries. The
`mod.sys.register_manager_request` vectors were produced by a Go program
linked against astral-go `7d6b9d6c`, whose request carries clauses; the
binding's bytes there are the ones `4a3e111c` wrote. The test reads the two
types' names and fields at `7d6b9d6c`.
"""

from __future__ import annotations

from typing import Any, Final, Iterable, Sequence

from ..errors import BadArgument, BadArgumentType, ProtocolError
from ..record import record, wire
from ..spec import Primitive, Slice
from ..types import Duration
from .apphost import _STRING8_MAX, AccessToken, _app_name
from .auth import Clause
from .base import ModuleClient

__all__ = [
    "ERR_NOT_FRESH",
    "OP_REGISTER_MANAGER",
    "PolicyBinding",
    "RegisterManagerRequest",
    "SYS_TYPES",
    "Sys",
]

OP_REGISTER_MANAGER: Final = "sys.register_manager"
"""astral-go's `MethodRegisterManager` (`api/sys/module.go:10`)."""

ERR_NOT_FRESH: Final = "node is not fresh"
"""`register_manager`: a manager is appointed, or a user owns or owned the node.

Sent as an `error_message` after the op accepts, which surfaces as
`RemoteError` with this `message` (`api/sys/errors.go:7`, `ErrNotFresh`, sent by
`appointManager`, `mod/sys/src/op_register_manager.go:72`). An unclaimed node
under the default gate denies the query instead, which surfaces as `Denied`.
"""

@record("mod.sys.policy_binding")
class PolicyBinding:
    """One element of `RegisterManagerRequest.policies`
    (`api/sys/register_manager_request.go:44-48` at astral-go `7d6b9d6c`,
    `PolicyBinding`; unchanged since the pin).

    Declared so the request's wire form stays complete. The node refuses a
    request that carries any binding, and `Sys.register_manager` sends none.
    """

    policy: str = wire("Policy", Primitive("string8"))
    operation: str = wire("Operation", Primitive("string8"))
    timeout: Duration = wire("Timeout", Primitive("duration"))


@record("mod.sys.register_manager_request")
class RegisterManagerRequest:
    """What an app sends `sys.register_manager` to become the node's manager,
    as astral-go `7d6b9d6c` declares it
    (`api/sys/register_manager_request.go:18-22` there,
    `RegisterManagerRequest`).

    `name` means what it means in `astral.api.apphost.RegisterRequest`.
    `contract_permits` are the clauses the manager asks to hold in a signed
    node-to-manager contract, each a `Clause` with its constraints; the field
    keeps its name in astral-go `7d6b9d6c` and on the wire. They are the
    request's one list, and astral-go records as open whether the manager
    keeps them (`api/sys/register_manager_request.go:10-17` there). Each is
    a requested clause: an action, never a role.
    `policies` is a wire field the node refuses when it is not empty; this
    SDK always sends it empty.

    **A node at the astrald pin cannot read this request.** astrald
    `6974d9e7` reads the type astral-go `1ec701ca` declares, which has a
    second list between `Name` and `ContractPermits`
    (`api/sys/register_manager_request.go:36-41` at `1ec701ca`), so it reads
    the clauses as that list, the empty `Policies` as `ContractPermits`, and
    then finds no `Policies` left to read (inferred from the two field
    lists). astrald `0254e00c` reads this request.
    """

    name: str = wire("Name", Primitive("string8"))
    contract_permits: list[Clause | None] = wire("ContractPermits", Slice("mod.auth.clause"))
    policies: list[PolicyBinding | None] = wire(
        "Policies", Slice("mod.sys.policy_binding")
    )


class Sys(ModuleClient):
    """The `sys.*` ops, bound to one client.

    Reached as `client.sys`, a cached property built on first use; `Sys(client)`
    constructs the same object directly. The scaffolding and the `**kw`
    contract are `ModuleClient`'s.
    """

    __slots__ = ()

    async def register_manager(
        self,
        *,
        name: str | None = None,
        contract_permits: Iterable[Clause | str] | None = None,
        **kw: Any,
    ) -> AccessToken:
        """Provision a fresh App identity and appoint it the node's manager. WA:
        one `mod.sys.register_manager_request` in, one `apphost.access_token`
        out, then EOF. **Mutates**, once per node.

        The node provisions the identity as `apphost.register` does, records
        the appointment last and answers the manager's token
        (`api/sys/client/register_manager.go:26-42`,
        `mod/sys/src/op_register_manager.go:67-88`). The node is then unclaimed,
        `user.info` names the manager, and the manager may claim the node with
        `user.bootstrap` or `user.join`.

        `name` is `Apphost.register`'s, with its coercion and refusal.
        `contract_permits` are the clauses the manager asks for; each entry is
        a `Clause`, constraints and all, or an action name, and an action name
        that is empty or over 255 UTF-8 bytes raises `BadArgument` before a
        query leaves. Both are keyword-only. The removed `grant_permits` falls
        through to the query keywords, which refuse it with `TypeError`. The
        query carries no argument and the request travels on the channel as
        one object, as astral-go's client sends it, here even when every field
        is empty. A node at the astrald pin cannot read the request (see
        `RegisterManagerRequest`).

        The default gate admits the op on a fresh node, to a session with a
        token or without, and denies it on an unclaimed node, which surfaces
        as `Denied` (`mod/apphost/src/config.go:93-109`). Past
        the gate the node accepts, then answers a network origin, a node that
        is not fresh (`ERR_NOT_FRESH`) and a clause it refuses (`invalid
        clause: <type>: <detail>`) with an `error_message`, each a
        `RemoteError` (`mod/sys/src/op_register_manager.go:43-58` at the pin;
        that order is astrald `0254e00c`'s, see the module docstring).
        """
        req = RegisterManagerRequest(
            name=_app_name(name, OP_REGISTER_MANAGER) or "",
            contract_permits=_contract_permits(contract_permits),
            policies=[],
        )
        answers = await self._c.call_with(OP_REGISTER_MANAGER, req, expect=1, **kw)
        if not answers:
            raise ProtocolError(
                f"{OP_REGISTER_MANAGER}: the stream ended without answering the request"
            )
        return self._expect(answers[0], AccessToken, OP_REGISTER_MANAGER)


def _contract_permits(values: Iterable[Clause | str] | None) -> list[Clause | None]:
    """`RegisterManagerRequest.contract_permits`: whole `mod.auth.clause`s.

    `None` is the empty list. A `Clause` is sent as given, constraints and all;
    a `str` names an action and becomes `Clause(type=...)` with no
    constraints. A bare `str`, `bytes` or `Clause` is refused rather than read
    as a list, and so is an entry of any other type. A type is a `string8`
    in `mod.auth.clause`, so an empty one or one over 255 UTF-8 bytes raises
    `BadArgument` before a query leaves. Whether the node accepts the type is
    the node's to say (`invalid clause`, see the module docstring).
    """
    if values is None:
        return []
    prefix = f"{OP_REGISTER_MANAGER}: contract_permits"
    if isinstance(values, (str, bytes, Clause)):
        raise BadArgumentType(
            f"{prefix} expects a list of clauses, got {type(values).__name__}"
        )
    clauses: list[Clause | None] = []
    for value in values:
        if isinstance(value, str):
            value = Clause(type=value)
        elif not isinstance(value, Clause):
            raise BadArgumentType(
                f"{prefix} expects Clause or action-name entries, got "
                f"{type(value).__name__}"
            )
        size = len(value.type.encode("utf-8"))
        if not size or size > _STRING8_MAX:
            raise BadArgument(
                f"{prefix} entry names a type of {size} bytes; a type "
                f"is a string8 of 1 to {_STRING8_MAX}"
            )
        clauses.append(value)
    return clauses


SYS_TYPES: Final[Sequence[type]] = (
    PolicyBinding,
    RegisterManagerRequest,
)
"""Every wire type this module declares, for a registry sweep.

`apphost.access_token`, the op's answer, is `astral.api.apphost`'s.
"""

Sys.TYPES = SYS_TYPES
