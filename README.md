# gozero

gozero: the wannabe zero dependency [language-here] runtime for Go developers

## Isolation

Confinement is provided by the `confine` package. Every backend denies network
access by default, keeps the host home directory out of reach, passes a minimal
environment, and fails closed: when confinement is requested but the backend is
unavailable, execution is refused instead of falling back to the host.
Bubblewrap also uses private namespaces, drops all capabilities, sets
no-new-privileges, and mounts only an allowlist of system directories read-only.
Docker also drops all capabilities, sets no-new-privileges, mounts a read-only
root filesystem, applies cpu/memory/pids limits, and runs as a non-root user.
The native backends apply no resource limits, run the payload as the calling
user, and refuse to run as root.

Backends:

- Linux: bubblewrap (`bwrap`).
- macOS: Seatbelt (`sandbox-exec`).
- Any OS with a Docker daemon: a hardened, single-shot container.

Source is passed to the interpreter as bytes, never interpolated into a shell.

## Usage

Confinement is off by default. Enable it per executor:

```go
opts := &gozero.Options{Engines: []string{"python3"}, Sandbox: true}
g, err := gozero.New(opts) // fails closed if no backend is available
```

Tune the posture with `Options.Confinement` (a `*confine.Policy`), or pick a
backend per call with `Gozero.EvalWithVirtualEnv`.

Every security switch in `confine.Policy` is an opt-out whose zero value is the hardened setting, so a sparse policy such as `&confine.Policy{Backend: confine.BackendDocker}` is fully hardened. The opt-outs are `AllowNetwork`, `AllowCapabilities`, `AllowNewPrivileges` and `WritableRootfs`.

### Home directory

The native backends hide `$HOME` from the payload. Seatbelt denies reads under it, and bubblewrap mounts only an allowlist of system directories read-only (`/usr`, `/etc`, `/bin`, `/sbin`, `/lib*`, `/opt`), leaving `/home`, `/root`, `/run`, `/var`, `/srv`, `/mnt` and `/media` absent. The payload cannot read `~/.ssh`, shell history or credentials, or reach daemon sockets such as Docker, LXD or Incus. The workspace and the script file stay reachable.

On macOS, Seatbelt also denies reads of other users' homes (`/Users`, `/var/root`) and blocks unix sockets when network is denied.

Each native backend runs a probe once before use and refuses to run when the caller is root (`euid 0`). If bubblewrap cannot create its namespaces (for example in an unprivileged container, or under Landlock, which forbids mounts), or if `sandbox-exec` cannot apply a profile, `New` returns `ErrConfinementUnavailable`.

If the interpreter lives under `$HOME` (pyenv, nvm, a Homebrew prefix in the home directory), list it in `ReadOnlyPaths`. Each entry is exposed read-only. A leading `~` is expanded. Paths outside `$HOME` are already readable and need no entry.

```go
policy := confine.DefaultPolicy()
policy.ReadOnlyPaths = []string{"~/.pyenv"}
opts := &gozero.Options{Engines: []string{"python3"}, Sandbox: true, Confinement: &policy}
```

### Docker user

The Docker backend runs the payload as `65534:65534` (nobody), not as the image user, which is root for most base images. `RunAsUID`/`RunAsGID` select another uid/gid, and `DockerUser` overrides the user verbatim (for example `"1000:1000"`).
