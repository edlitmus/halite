# windows-lab: Windows Server nodes joining a hub on another host

The Windows rows of SPEC 31's integration matrix (plan.md item 36, step 4;
DIVERGENCE 5.1016). The hub and the API are Linux and FreeBSD only (SPEC
27.1), so a Windows row is real Windows Server nodes joining a hub on a
separate host over a real network. GitHub's hosted runners cannot reach
each other, so this is a lab, scripted and repeatable, run by hand once per
release. It is not CI.

**It bills from `winlab-up` until `winlab-down`.** At the default sizes that
is about $0.22 an hour: three t3.medium Windows nodes at about $0.06 each,
licence included, a t3.small hub and a t3.micro Linux node. Tear it down in
the same session.

## What it raises

In a VPC of its own (`10.77.0.0/16`, one subnet, one availability zone),
tagged `Project=halostat-windows-lab` on every resource and root volume:

- `hub`: Amazon Linux 2023, runs the hub, the API and the scenario.
- `win2019`, `win2022`, `win2025`: Amazon's newest English Full Base image
  of each release (`windows_versions` picks them).
- `lnx1`: Amazon Linux 2023, a Linux node in the same network, as a control.
  A step that fails on Windows and passes here is about Windows; one that
  fails on both is about crossing hosts.
- An S3 bucket, a gateway endpoint for it, and a security group open only
  between its own members.

No internet gateway, no NAT, no public address, IMDSv2 required. Each
instance halts itself `ttl_minutes` after first boot (default 180), and a
halt terminates it. That is a dead man's switch, not a replacement for
`winlab-down`.

## How the hosts are driven

Not through SSM, and not through SSH or RDP. The step was designed for SSM
Run Command, but the profile it was first run with was refused
`ssm:SendCommand` and `iam:CreateRole`, so it could neither drive SSM nor
make the instance profile SSM needs. Each instance's user data starts a
small agent instead. The agent polls the bucket for `cmd/<name>/<n>.sh` (or `.ps1`),
runs it as root or SYSTEM, and writes `out/<name>/<n>.txt`, whose first line
is `exit=<status>`. The bucket's policy grants access only to requests that
come through the lab's endpoint, so the mailbox is reachable from these
instances and from the operator's own credentials, and from nothing else.

On Windows the agent is a scheduled task running as SYSTEM, and so is the
node: halostat-node has no Windows service wrapper yet.

## The scenario

`lab.sh run` posts one command to the hub host. It fetches the binaries and
runs `TestWindowsNodesJoinAHubOnAnotherHost` (`internal/integration`) as
root, verbosely. The test drives everything else: each node through the
mailbox, and the fleet through the hub. In order:

1. **Enrollment and cold start.** Every node is reset and staged first. Then
   the hub starts, every node is sent its fingerprint at once, each request
   is accepted as it arrives, and each node's first highstate runs as soon
   as it answers. The log prints, per node, the time from the hub process
   starting to that highstate's return.
2. **Pillar and highstate.** `file.managed` writes the pillar's value to
   `C:\halostat-lab\out\motd.txt` on Windows and `/opt/halostat-lab/out/motd`
   on Linux, from one tree that branches on the `kernel` grain. It is read
   back through halostat (`file.read`) and again through the mailbox, which
   is not halostat.
3. **Beacon to reactor**, on each Windows node. `watchdirs`, the beacon the
   registry marks Windows-only, watches `C:\halostat-lab\watch`. The hub
   writes a file there, and the hub's reactor applies `reacted` to that
   node as `reactor:react`. The assertion is the file that state writes,
   read on the node, and the reactor's job in the job cache.
4. **Orchestration**: one requisite chain across the first Windows node,
   the Linux node and the other Windows nodes, written last step first, so
   that the order the run takes can only come from the requisites.
5. **The API**: `POST /v1/run` of `test.version` on `win*`, then the job
   read back by `GET /v1/jobs/{jid}` and in `GET /v1/jobs`.

## Use

From the repository root, with a profile that can create EC2, VPC and S3
resources:

```sh
export AWS_PROFILE=<profile>
make winlab-up       # raise it; bills from here
make winlab-build    # `make cross` for linux/amd64 and windows/amd64, and the test binary; staged in the bucket
make winlab-wait     # until every agent reports in; Windows takes 5 to 10 minutes
make winlab-run      # the scenario; exits non-zero if any step failed
make winlab-break    # the scenario with the reaction refused by policy; fails unless the run fails
make winlab-down     # destroy everything
make winlab-check    # list anything still tagged; every list should be empty
```

`lab.sh` keeps each command's output under `WINLAB_WORK` (default
`/tmp/halostat-windows-lab`). The tofu state is in this directory, and
`.gitignore` keeps it out of the repository.

`tofu test` in this directory checks the module against a mocked provider:
every instance private and tagged, the security group open only to its own
members, and the bucket's grant limited to the endpoint.

## What this does not cover

- No Windows service. Both the node and the agent run as scheduled tasks.
- Agentless mode against Windows. `internal/sshexec` drives its target with
  POSIX `sh`, requires absolute `/` paths, and pushes one binary for every
  target, so it cannot target a Windows host (DIVERGENCE 5.1016).
- amd64 only, one availability zone, no relay, no WebSocket transport.
- Run by hand, not in CI.
