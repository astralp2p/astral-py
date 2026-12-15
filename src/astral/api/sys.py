"""`sys.*` -- the node's lifecycle: its manager and the manager's appointment.

sys is the node module that holds the node state and the manager. One op has a
client below.

| Op | Mode | Answer | Notes |
|---|---|---|---|
| `sys.register_manager` | WA | `apphost.access_token` \\| `error_message` | local-only, fresh node only, no token needed, **mutates** |

## Where the citations point

**Every `path:line` in this module is read at the revisions `tests/reference.py`
pins, astrald `84f6ad75` and astral-go `1ec701ca`**, which carry `mod/sys`
and `api/sys` (`tests/test_api_sys.py`, `CitationTest`), **except the
manager request's, which are read at astral-go `8bfa2352`** (see
`RegisterManagerRequest`). The protocol text is astral-docs
`protocols/sys/`.

## The appointment

**`sys.register_manager` appoints the node's manager, once.** The op replaces
`apphost.register_manager` with the same arguments, input, answer and errors,
and its types replace `mod.apphost.register_manager_request` and
`mod.apphost.policy_binding` (`api/sys/module.go:10`). astral-go `8bfa2352`
then drops `GrantPermits` from the request, so the manager asks for its
permits in `ContractPermits` alone
(`api/sys/register_manager_request.go:31-44` there). The op provisions a new
App identity as `apphost.register` does, holding the permits the request asks
for, writes the manager record last and answers the access token
(`mod/sys/src/op_register_manager.go:33-58`, `OpRegisterManager`;
`appointManager`, `:62-81`). The request's `Policies` field stays on the wire,
and this client always sends it empty. The op refuses a network origin
(`mod/sys/src/op_register_manager.go:38-40`), then answers with an
`error_message` a request that names a policy binding (`validateManagerRequest`,
`mod/sys/src/op_register_manager.go:83-94`, `policies are removed: send no
Policies`), a node that is not fresh (`node is not fresh`, `api/sys/errors.go:7`,
`ErrNotFresh`) and a permit provisioning refuses.

The node stores the manager at `/mod/sys/manager`, and a node with no record
there reads the one at `/mod/apphost/manager`, where an apphost-appointed
manager was stored (`mod/sys/src/state.go:27-32`, `Manager`). The node state
moved with it: claimed while a user contract is active; else unclaimed when a
manager is appointed or a user owned the node before; else fresh
(`mod/sys/src/state.go:42-60`, `NodeState`).

**The gate.** The default gate lists `sys.register_manager` on
`gate.tokenless` and on `gate.states.fresh`
(`mod/apphost/src/config.go:98,104`). So a fresh node admits the op to a
session with a token or without, an unclaimed node's list does not name it and
denies it, and a claimed node's `*` admits it and the op answers
`node is not fresh`.

**The manager holds `mod.auth.configure_node_state_action` in every node state,
claimed included** (`mod/sys/src/authorizers.go:11-20,71-75`,
`AuthorizeConfigureNodeState` and `isManager`). It also holds
`mod.vfs.manage_action` and `mod.vfs.read_action` over every VFS of the node,
in every node state, and no `mod.vfs.write_action`
(`mod/sys/src/authorizers.go:22-38`, `AuthorizeVFSManage` and
`AuthorizeVFSRead`; astral-go `api/vfs/actions.go:16,54`),
`mod.auth.register_signer_action` while the node is unclaimed, and
`mod.auth.admin_manage_apps_action` for a query that originates on the node
(`mod/sys/src/authorizers.go:40-69`, `AuthorizeRegisterSigner` and
`AuthorizeAdminManageApps`). The manager may claim the node with
`user.bootstrap` or `user.join` (`isNodeOrManager`,
`mod/user/src/op_bootstrap.go:298-303`).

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
linked against astral-go `8bfa2352`; the same program linked against
`1ec701ca` reproduces the four-field vectors they replace byte for byte. The
test reads the two types' names and fields at `8bfa2352`.
"""

from __future__ import annotations

from typing import Any, Final, Iterable, Sequence

from ..errors import BadArgument, BadArgumentType, ProtocolError
from ..record import record, wire
from ..spec import Primitive, Slice
from ..types import Duration
from .apphost import _STRING8_MAX, AccessToken, _app_name
from .auth import Permit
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
`appointManager`, `mod/sys/src/op_register_manager.go:67`). An unclaimed node
under the default gate denies the query instead, which surfaces as `Denied`.
"""

@record("mod.sys.policy_binding")
class PolicyBinding:
    """One element of `RegisterManagerRequest.policies`
    (`api/sys/register_manager_request.go:67-71` at astral-go `8bfa2352`,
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
    as astral-go `8bfa2352` declares it
    (`api/sys/register_manager_request.go:40-44` there,
    `RegisterManagerRequest`).

    `name` means what it means in `astral.api.apphost.RegisterRequest`.
    `contract_permits` are the permits the manager asks to hold in a signed
    node-to-manager contract, each with its constraints. They are the
    request's one permit list, and astral-go records as open whether the
    manager keeps them (`api/sys/register_manager_request.go:31-39` there).
    `policies` is a wire field the node refuses when it is not empty; this
    SDK always sends it empty.

    **A node at the astrald pin reads this request; astral-go's pin does not
    declare it.** astrald `84f6ad75` reads the type astral-go `9fb021e`
    declares (`go.mod:7` there), `Name`, `ContractPermits` and `Policies`, as
    `8bfa2352` does. astral-go `1ec701ca`, the astral-go pin, declares
    `GrantPermits` between `Name` and `ContractPermits`
    (`api/sys/register_manager_request.go:36-41` at `1ec701ca`), so a node built
    on it reads the contract permits as grant permits, the empty `Policies` as
    the contract permits, and then finds no `Policies` left to read (inferred
    from the two field lists). Moving the astral-go pin onto `9fb021e` ends the
    read ahead.
    """

    name: str = wire("Name", Primitive("string8"))
    contract_permits: list[Permit | None] = wire("ContractPermits", Slice("mod.auth.permit"))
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
        contract_permits: Iterable[Permit | str] | None = None,
        **kw: Any,
    ) -> AccessToken:
        """Provision a fresh App identity and appoint it the node's manager. WA:
        one `mod.sys.register_manager_request` in, one `apphost.access_token`
        out, then EOF. **Mutates**, once per node.

        The node provisions the identity as `apphost.register` does, records
        the appointment last and answers the manager's token
        (`api/sys/client/register_manager.go:26-42`,
        `mod/sys/src/op_register_manager.go:62-81`). The node is then unclaimed,
        `user.info` names the manager, and the manager may claim the node with
        `user.bootstrap` or `user.join`.

        `name` is `Apphost.register`'s, with its coercion and refusal.
        `contract_permits` are the permits the manager asks for; each entry is
        a `Permit`, constraints and all, or an action name, and an action name
        that is empty or over 255 UTF-8 bytes raises `BadArgument` before a
        query leaves. Both are keyword-only. The removed `grant_permits` falls
        through to the query keywords, which refuse it with `TypeError`. The
        query carries no argument and the request travels on the channel as
        one object, as astral-go's client sends it, here even when every field
        is empty. A node at the astrald pin reads the request (see
        `RegisterManagerRequest`).

        The default gate admits the op on a fresh node, to a session with a
        token or without, and denies it on an unclaimed node, which surfaces
        as `Denied` (`mod/apphost/src/config.go:102-119`). Past
        the gate the node accepts, then answers a network origin, a request
        that names a policy binding, a node that is not fresh
        (`ERR_NOT_FRESH`) and a permit provisioning refuses with an
        `error_message`, each a `RemoteError`
        (`mod/sys/src/op_register_manager.go:38-53`).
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


def _contract_permits(values: Iterable[Permit | str] | None) -> list[Permit | None]:
    """`RegisterManagerRequest.contract_permits`: whole `mod.auth.permit`s.

    `None` is the empty list. A `Permit` is sent as given, constraints and all;
    a `str` names an action and becomes `Permit(action=...)` with no
    constraints. A bare `str`, `bytes` or `Permit` is refused rather than read
    as a list, and so is an entry of any other type. An action is a `string8`
    in `mod.auth.permit`, so an empty one or one over 255 UTF-8 bytes raises
    `BadArgument` before a query leaves.
    """
    if values is None:
        return []
    prefix = f"{OP_REGISTER_MANAGER}: contract_permits"
    if isinstance(values, (str, bytes, Permit)):
        raise BadArgumentType(
            f"{prefix} expects a list of permits, got {type(values).__name__}"
        )
    permits: list[Permit | None] = []
    for value in values:
        if isinstance(value, str):
            value = Permit(action=value)
        elif not isinstance(value, Permit):
            raise BadArgumentType(
                f"{prefix} expects Permit or action-name entries, got "
                f"{type(value).__name__}"
            )
        size = len(value.action.encode("utf-8"))
        if not size or size > _STRING8_MAX:
            raise BadArgument(
                f"{prefix} entry names an action of {size} bytes; an action "
                f"is a string8 of 1 to {_STRING8_MAX}"
            )
        permits.append(value)
    return permits


SYS_TYPES: Final[Sequence[type]] = (
    PolicyBinding,
    RegisterManagerRequest,
)
"""Every wire type this module declares, for a registry sweep.

`apphost.access_token`, the op's answer, is `astral.api.apphost`'s.
"""

Sys.TYPES = SYS_TYPES
