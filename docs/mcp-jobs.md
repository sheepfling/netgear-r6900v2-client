# Protected MCP jobs

The [focused server](interfaces.md#focused-mcp-tools) has eleven automatic
reads and previews. A fixed backup destination enables the twelfth tool.
A separate operator policy enables four job launchers. They never submit
router forms. A Semaphore job may change device settings.

| MCP tool | Required approval | Responsibility of the reviewed template |
|---|---|---|
| `apply_dhcp_reservation` | Scoped or explicit | Apply one fixed reservation operation and check the resulting table. |
| `configure_ip_passthrough` | Explicit | Change a fixed upstream gateway and verify the downstream WAN. |
| `change_firewall_rules` | Explicit | Apply the reviewed rule change and verify its effect. |
| `restore_router_config` | Explicit | Validate a specific trusted archive and device, restore and check recovery. |

The dispatcher has offline test coverage. This repository supplies no live
templates or upstream writer. The SDK restore method has offline submission
coverage only. Provision the
actual jobs separately. Keep the launchers disabled until the jobs are reviewed.

## Operator setup

1. In Semaphore UI, prepare a dedicated template per approved change with
   fixed inventory, inputs and a pinned workflow revision. Restrict template
   editing and API token privileges. The dispatcher trusts the template ID
   and cannot detect edits to the template. Keep device credentials, archives,
   preflight checks, backup, readback and recovery in the reviewed workflow.
2. Run the server under an isolated account. Keep the token, policy directory
   and consumed approval markers outside the agent's writable workspace.
   An agent with unrestricted shell access as the server account could bypass
   file-based authorization. MCP annotations do not enforce OS permissions.
3. Provide `NETGEAR_SEMAPHORE_TOKEN` through the server process environment.
   Do not put it in tool arguments or the JSON policy. Use an HTTPS origin
   trusted by the server. Router `--insecure` does not relax Semaphore TLS.
4. Place a policy in an owner-only directory (mode 0700) as a regular file
   (mode 0600). Use a canonical absolute path without symlinks. Supply one
   fresh random UUIDv4 and a short timezone-aware expiration per approval.
   The following example is deliberately expired and uses a reserved host.

```json
{
  "origin": "https://jobs.example.invalid",
  "project_id": 7,
  "grants": [
    {
      "operation": "apply_dhcp_reservation",
      "authorization": "scoped",
      "approval_id": "a0313ebe-9e22-4e1b-b4c1-6566c8b85676",
      "template_id": 10,
      "expires_at": "2000-01-01T00:00:00Z"
    }
  ]
}
```

Start the complete profile with operator-chosen paths.

```sh
uv run --locked netgear mcp --target-only \
  --backup-file "$HOME/router-backups/new.cfg" \
  --job-policy "$HOME/router-approvals/jobs.json"
```

The four launchers accept only `approval_id`. A tool with no matching
current grant cannot dispatch. Distribute approvals only for the specific
reviewed action. Restart after changing the policy. Revocation before a
claim blocks new launches but cannot cancel a task already dispatched.

## Execution and recovery

The server checks the operation and expiry and creates an exclusive
`.consumed-<uuid>` file in the policy directory before sending one
[Semaphore UI task request](https://semaphoreui.com/docs/admin-guide/api).
Only the approved template ID is submitted. Never reuse a UUID, move a
live policy to a new directory or delete consumption markers while approval
could still be presented. A timeout, unexpected response or interrupted
launch consumes the grant. Inspect Semaphore before issuing another.

A receipt with `status="submitted"` identifies a task whose project and
template matched. It says nothing about job completion or router state.
Use the [Semaphore task record](https://semaphoreui.com/docs/user-guide/tasks)
and independent device readback to verify the result.
