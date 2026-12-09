package confine

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/projectdiscovery/gozero/types"
)

// containerSourceDir is where the payload's source file is injected inside the
// container. It lives on the (read-only-at-runtime) rootfs; it only needs to be
// readable/executable at runtime, and it is written before the container starts.
const containerSourceDir = "/gozero-src"

// containerWorkDir is a writable tmpfs the payload runs in, so a read-only
// rootfs never blocks legitimate scratch writes.
const containerWorkDir = "/work"

// dockerConfiner runs each payload in a fresh, hardened, single-shot container.
type dockerConfiner struct {
	policy Policy
	cli    *client.Client
	image  string
}

// newDockerConfiner connects to the daemon and validates the image, failing
// closed (returning ErrConfinementUnavailable) when Docker is not usable — so a
// caller that asked for Docker confinement never runs unconfined.
func newDockerConfiner(p Policy) (*dockerConfiner, error) {
	cli, err := client.New(client.FromEnv)
	if err != nil {
		p.Logger.Debug("confine: docker unavailable", "reason", "client init failed", "error", err)
		return nil, ErrConfinementUnavailable
	}
	pingCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := cli.Ping(pingCtx, client.PingOptions{NegotiateAPIVersion: true}); err != nil {
		_ = cli.Close()
		p.Logger.Debug("confine: docker unavailable", "reason", "daemon ping failed", "error", err)
		return nil, ErrConfinementUnavailable
	}
	return &dockerConfiner{policy: p, cli: cli, image: p.DockerImage}, nil
}

func (c *dockerConfiner) Name() string { return "docker" }

func (c *dockerConfiner) Close() error {
	if c.cli != nil {
		return c.cli.Close()
	}
	return nil
}

func (c *dockerConfiner) Run(ctx context.Context, spec Spec) (*types.Result, error) {
	if len(spec.Command) == 0 {
		return nil, ErrNoCommand
	}

	ctx, cancel := withTimeout(ctx, c.policy.Timeout)
	defer cancel()

	if err := c.ensureImage(ctx); err != nil {
		return nil, err
	}

	scriptName := "script"
	if spec.ScriptPath != "" {
		scriptName = filepath.Base(spec.ScriptPath)
	}
	containerScript := path.Join(containerSourceDir, scriptName)

	cmd := dockerCommand(spec, containerScript)

	env := customEnv(spec.Env)
	env["HOME"] = containerWorkDir
	env["TMPDIR"] = "/tmp"

	user := dockerUser(c.policy)

	wantStdin := spec.Stdin != nil
	cfg := dockerContainerConfig(c.image, cmd, containerWorkDir, envMapToSlice(env), user, wantStdin)
	cfg.Volumes = map[string]struct{}{containerSourceDir: {}}
	hostCfg := dockerHostConfig(c.policy)

	// Inject the source into an anonymous volume at containerSourceDir via
	// CopyToContainer before start, never as shell text and never via a host
	// bind mount (which breaks remote Docker daemons and depends on host umask
	// and ACLs). Because the target is a volume, CopyToContainer works even
	// with ReadonlyRootfs: true, and RemoveVolumes: true cleans it up on exit.
	srcData := spec.ScriptData
	if srcData == nil {
		srcData = []byte{}
	}
	tarArchive, err := singleFileTar(scriptName, srcData, 0o555)
	if err != nil {
		return nil, fmt.Errorf("confine: archive source: %w", err)
	}

	createResp, err := c.cli.ContainerCreate(ctx, client.ContainerCreateOptions{Config: cfg, HostConfig: hostCfg})
	if err != nil {
		return nil, fmt.Errorf("confine: create container: %w", err)
	}
	id := createResp.ID
	defer func() {
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rmCancel()
		_, _ = c.cli.ContainerRemove(rmCtx, id, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
	}()

	if _, err := c.cli.CopyToContainer(ctx, id, client.CopyToContainerOptions{
		DestinationPath: containerSourceDir,
		Content:         tarArchive,
	}); err != nil {
		return nil, fmt.Errorf("confine: copy source into container: %w", err)
	}

	// Attach stdin (only) before start so the payload can read it. stdout/stderr
	// are collected from the logs stream after exit, demultiplexed via stdcopy.
	var attach client.ContainerAttachResult
	if wantStdin {
		attach, err = c.cli.ContainerAttach(ctx, id, client.ContainerAttachOptions{Stream: true, Stdin: true})
		if err != nil {
			return nil, fmt.Errorf("confine: attach stdin: %w", err)
		}
		defer attach.Close()
	}

	// Register the wait BEFORE start using NextExit: WaitConditionNotRunning is
	// satisfied immediately by a freshly created (not-yet-started) container and
	// returns a bogus StatusCode 0, so it must not be used in the wait-then-start
	// ordering. NextExit resolves only when the container next exits.
	waitRes := c.cli.ContainerWait(ctx, id, client.ContainerWaitOptions{Condition: container.WaitConditionNextExit})

	if _, err := c.cli.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
		return nil, fmt.Errorf("confine: start container: %w", err)
	}

	if wantStdin {
		go func() {
			_, _ = io.Copy(attach.Conn, spec.Stdin)
			if cw, ok := attach.Conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
	}

	var status int64
	select {
	case werr := <-waitRes.Error:
		if werr != nil {
			return nil, fmt.Errorf("confine: wait container: %w", werr)
		}
	case wr := <-waitRes.Result:
		status = wr.StatusCode
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	res := &types.Result{Command: strings.Join(cmd, " ")}
	if err := c.collectLogs(ctx, id, res, spec.Debug); err != nil {
		return res, err
	}
	res.SetExitCode(int(status))
	// A non-zero exit is an error, as it is for the native confiners and for
	// unconfined execution.
	if status != 0 {
		return res, fmt.Errorf("confine: confined command failed with exit status %d got: %v", status, res.Stderr.String())
	}
	return res, nil
}

// dockerCommand returns the container argv for spec. With DirectExec the
// source file is executed itself (it is bound 0555 on the read-only mount), so
// its #! line picks the interpreter and only the arguments after ScriptPath
// are kept. Otherwise the host's absolute interpreter path, meaningless inside
// the image, is referenced by base name (e.g. /usr/bin/python3 -> python3) and
// resolved through the container's PATH.
func dockerCommand(spec Spec, containerScript string) []string {
	if spec.DirectExec {
		cmd := []string{containerScript}
		for i, v := range spec.Command {
			if v == spec.ScriptPath {
				cmd = append(cmd, spec.Command[i+1:]...)
				break
			}
		}
		return cmd
	}
	return remapScript(spec.Command, spec.ScriptPath, containerScript, filepath.Base(spec.Command[0]), true)
}

// collectLogs reads the container's multiplexed log stream and demultiplexes it
// into the result's stdout/stderr buffers via stdcopy, capping each stream to
// Policy.MaxOutputBytes so a noisy payload cannot exhaust host memory.
func (c *dockerConfiner) collectLogs(ctx context.Context, id string, res *types.Result, debug bool) error {
	logs, err := c.cli.ContainerLogs(ctx, id, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		return fmt.Errorf("confine: read container logs: %w", err)
	}
	defer func() { _ = logs.Close() }()

	var stdout, stderr io.Writer = &res.Stdout, &res.Stderr
	if debug {
		res.DebugData = &bytes.Buffer{}
		stdout = io.MultiWriter(&res.Stdout, res.DebugData)
		stderr = io.MultiWriter(&res.Stderr, res.DebugData)
	}
	if c.policy.MaxOutputBytes > 0 {
		stdout = &limitedWriter{w: stdout, limit: c.policy.MaxOutputBytes}
		stderr = &limitedWriter{w: stderr, limit: c.policy.MaxOutputBytes}
	}
	if _, err := stdcopy.StdCopy(stdout, stderr, logs); err != nil && err != io.EOF {
		return fmt.Errorf("confine: demux container logs: %w", err)
	}
	return nil
}

// limitedWriter writes up to limit bytes to w and silently discards the rest,
// returning len(p), nil so stdcopy finishes draining without error.
type limitedWriter struct {
	w       io.Writer
	limit   int64
	written int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	rem := l.limit - l.written
	if rem <= 0 {
		return len(p), nil
	}
	chunk := p
	if int64(len(chunk)) > rem {
		chunk = chunk[:rem]
	}
	n, err := l.w.Write(chunk)
	l.written += int64(n)
	if err != nil {
		return n, err
	}
	return len(p), nil
}

// singleFileTar builds an in-memory tar archive containing one regular file
// with the given name, contents and permission bits.
func singleFileTar(name string, data []byte, mode int64) (*bytes.Buffer, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{
		Name: name,
		Mode: mode,
		Size: int64(len(data)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return nil, err
	}
	if _, err := tw.Write(data); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return &buf, nil
}

// ensureImage pulls the image if it is not already present locally, bounded by
// the policy's pull timeout.
func (c *dockerConfiner) ensureImage(ctx context.Context) error {
	if _, err := c.cli.ImageInspect(ctx, c.image); err == nil {
		return nil
	}
	pullCtx, cancel := context.WithTimeout(ctx, c.policy.PullTimeout)
	defer cancel()

	c.policy.Logger.Info("confine: pulling docker image", "image", c.image)
	reader, err := c.cli.ImagePull(pullCtx, c.image, client.ImagePullOptions{})
	if err != nil {
		return fmt.Errorf("confine: pull image %s: %w", c.image, err)
	}
	defer func() { _ = reader.Close() }()
	// Drain the pull progress to completion (pull is async; the stream must be
	// fully consumed for the image to finish downloading).
	if _, err := io.Copy(io.Discard, reader); err != nil {
		return fmt.Errorf("confine: complete image pull %s: %w", c.image, err)
	}
	return nil
}

// dockerUser returns the container user. The default is the unprivileged
// 65534:65534 (nobody), never the image's own user, which is root for most base
// images (alpine, debian, python). DockerUser overrides it verbatim, and an
// explicit RunAsUID/RunAsGID is honoured next.
func dockerUser(p Policy) string {
	if p.DockerUser != "" {
		return p.DockerUser
	}
	if p.RunAsUID >= 0 {
		if p.RunAsGID >= 0 {
			return fmt.Sprintf("%d:%d", p.RunAsUID, p.RunAsGID)
		}
		return fmt.Sprintf("%d", p.RunAsUID)
	}
	return defaultDockerUser
}

// dockerContainerConfig builds the portable container config. Stdin plumbing is
// only enabled when the caller supplies input; user is set only when non-empty.
func dockerContainerConfig(image string, cmd []string, workdir string, env []string, user string, wantStdin bool) *container.Config {
	cfg := &container.Config{
		Image:        image,
		Cmd:          cmd,
		WorkingDir:   workdir,
		Env:          env,
		User:         user,
		AttachStdout: true,
		AttachStderr: true,
	}
	if wantStdin {
		cfg.AttachStdin = true
		cfg.OpenStdin = true
		cfg.StdinOnce = true
	}
	return cfg
}

// dockerHostConfig translates the policy into a hardened, deny-by-default host
// config. This is the core of the Docker escape mitigation:
//
//   - NetworkMode "none": no network unless explicitly allowed (anti-exfil).
//   - CapDrop ALL: strip every Linux capability.
//   - no-new-privileges: setuid/setgid binaries can't raise privileges.
//   - ReadonlyRootfs + tmpfs work/tmp: the payload can't tamper with the image;
//     it only has ephemeral scratch space.
//   - private cgroup/ipc/uts namespaces: no sharing with host or other containers.
//   - pids/memory/cpu limits: contain fork bombs and resource exhaustion.
//   - Privileged is never set.
//
// The capability, privilege and rootfs switches are opt-outs (AllowCapabilities,
// AllowNewPrivileges, WritableRootfs), so a zero-value Policy is hardened.
func dockerHostConfig(p Policy) *container.HostConfig {
	hc := &container.HostConfig{
		AutoRemove:     false, // we remove explicitly so we can still read logs
		ReadonlyRootfs: !p.WritableRootfs,
		CgroupnsMode:   container.CgroupnsModePrivate,
		IpcMode:        container.IPCModePrivate,
		Privileged:     false,
		// mode=1777 (sticky, world-writable) so the non-root uid can still
		// write scratch; nosuid/nodev keep the tmpfs from carrying setuid/device
		// escalation primitives.
		Tmpfs: map[string]string{
			containerWorkDir: "rw,nosuid,nodev,size=64m,mode=1777",
			"/tmp":           "rw,nosuid,nodev,size=64m,mode=1777",
		},
	}

	if !p.AllowNetwork {
		hc.NetworkMode = "none"
	}
	if !p.AllowCapabilities {
		hc.CapDrop = []string{"ALL"}
	}
	if !p.AllowNewPrivileges {
		hc.SecurityOpt = append(hc.SecurityOpt, "no-new-privileges:true")
	}
	if p.PidsLimit > 0 {
		limit := p.PidsLimit
		hc.PidsLimit = &limit
	}
	if p.MemoryBytes > 0 {
		hc.Memory = p.MemoryBytes
	}
	if p.NanoCPUs > 0 {
		hc.NanoCPUs = p.NanoCPUs
	}
	return hc
}
