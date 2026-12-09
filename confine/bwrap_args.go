package confine

import (
	"fmt"
	"path/filepath"
	"sort"
)

// bwrapArgs builds the full bubblewrap (bwrap) command line that wraps argv.
//
// Posture (deny-by-default):
//
//   - --unshare-all creates fresh user, mount, PID, IPC, UTS, cgroup and network
//     namespaces, so the payload sees none of the host's processes, IPC, or
//     network. --share-net is added back only when the policy allows network.
//   - --die-with-parent tears the sandbox down if gozero exits (no orphans).
//   - --new-session detaches the controlling terminal (blocks TIOCSTI injection).
//   - --clearenv drops the inherited environment; only the explicitly allowed
//     variables are re-added with --setenv, so ambient secrets never leak in.
//   - Only a minimal allowlist of system directories (/usr, /etc, /bin, /sbin,
//     /lib*, /opt) is bind-mounted READ-ONLY so interpreters and shared
//     libraries are reachable without exposing /home, /root, /run, /var, /srv,
//     /mnt, or /media (where daemon sockets such as Docker, LXD, and Incus
//     live). Fresh /proc, /dev and a tmpfs /tmp are laid on top. Exactly one
//     path — the workspace — is bound writable. The script file alone is bound
//     read-only (its directory is usually the host temp dir, which must stay
//     hidden behind the private /tmp).
//   - Paths in the policy's ReadOnlyPaths allowlist (e.g. ~/.pyenv) are bound
//     read-only on top.
//   - --cap-drop ALL removes every capability as defense in depth on top of the
//     user namespace.
//
// Flag order matters: bwrap applies binds left-to-right and later binds win for
// overlapping paths, so the read-only system dirs are laid down before the
// writable workspace re-binds over them.
//
// bwrap is a transparent wrapper: stdin/stdout/stderr and the child's exit code
// pass straight through.
var bwrapSystemDirs = []string{
	"/usr",
	"/etc",
	"/bin",
	"/sbin",
	"/lib",
	"/lib64",
	"/lib32",
	"/libx32",
	"/opt",
}

func bwrapArgs(bin string, p Policy, workspace, scriptPath string, env map[string]string, argv []string) []string {
	ws := canonicalPath(workspace)

	out := []string{
		bin,
		"--unshare-all",
		"--die-with-parent",
		"--new-session",
		"--clearenv",
	}
	if p.AllowNetwork {
		out = append(out, "--share-net")
	}
	if !p.AllowCapabilities {
		out = append(out, "--cap-drop", "ALL")
	}

	// Mount only the allowlisted system directories read-only, then overlay
	// pseudo-filesystems. Because "/" is never mounted, /home, /root, /run,
	// /var (including LXD/Incus sockets), /srv, /mnt and /media stay absent.
	for _, dir := range bwrapSystemDirs {
		out = append(out, "--ro-bind-try", dir, dir)
	}
	out = append(out,
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
	)

	if p.AllowNetwork {
		// Keep DNS working when /etc/resolv.conf points into /run (systemd-resolved).
		out = append(out, "--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve")
	}

	// Bind explicit ReadOnlyPaths allowlist entries (expanding "~" against $HOME).
	home := hiddenHome()
	seenRO := map[string]bool{}
	for _, ro := range p.ReadOnlyPaths {
		if ro == "" {
			continue
		}
		expanded := expandHome(ro, home)
		if expanded == "" || seenRO[expanded] {
			continue
		}
		seenRO[expanded] = true
		out = append(out, "--ro-bind-try", expanded, expanded)
	}

	// Bind only the script file read-only, never its directory: the script
	// usually sits in the host temp dir, and binding that directory would put
	// the whole host /tmp back over the private tmpfs (and, coming after the
	// workspace bind, would make a workspace inside it read-only). It comes
	// before the writable binds so those always win.
	if scriptPath != "" {
		if sp := canonicalPath(scriptPath); sp != "" && !underDir(sp, ws) {
			out = append(out, "--ro-bind-try", sp, sp)
		}
	}

	// Single writable path: the workspace.
	if ws != "" {
		out = append(out, "--bind", ws, ws)
	}
	if t := canonicalPath(p.Tmp); t != "" && t != ws {
		out = append(out, "--bind", t, t)
	}

	// Non-root identity inside the user namespace.
	if p.RunAsUID >= 0 {
		out = append(out, "--uid", fmt.Sprintf("%d", p.RunAsUID))
	}
	if p.RunAsGID >= 0 {
		out = append(out, "--gid", fmt.Sprintf("%d", p.RunAsGID))
	}

	if ws != "" {
		out = append(out, "--chdir", ws)
	}

	// Re-inject the scrubbed environment deterministically.
	for _, k := range sortedKeys(env) {
		out = append(out, "--setenv", k, env[k])
	}

	out = append(out, "--")
	out = append(out, argv...)
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// canonicalPath resolves symlinks so a bind/profile matches the path the kernel
// actually evaluates, falling back to an absolute/clean path when resolution
// fails (e.g. the path does not exist yet).
func canonicalPath(p string) string {
	if p == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return filepath.Clean(p)
}
