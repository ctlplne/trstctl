// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/connector/native/filepolicy"
	"trstctl.com/trstctl/internal/crypto/localexec"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/pluginhost"
)

const localCommandOutputLimit = 64 << 10

var localShellExecutables = map[string]struct{}{
	"bash": {}, "cmd": {}, "dash": {}, "fish": {}, "ksh": {},
	"powershell": {}, "pwsh": {}, "sh": {}, "zsh": {},
}

// LocalAction binds the logical command requested by a connector to one exact,
// operator-owned executable and argv. Tenant target JSON can select a named
// action profile, but cannot add a shell, executable, argument, or environment
// variable.
type LocalAction struct {
	LogicalName string
	// LogicalArgs, when non-nil, must exactly match the connector request.
	// A nil slice allows the connector's own fixed implementation to supply
	// arguments; tenant JSON never reaches this field.
	LogicalArgs []string
	Command     string
	Args        []string
	PassArgs    bool
	Timeout     time.Duration
	// Env are variables the program gets besides the fixed minimal set. Host
	// actions otherwise run without the environment of the service.
	Env map[string]string
	// HideOutput keeps what the program wrote out of logs and reports, for a
	// program that prints secrets.
	HideOutput bool
	// IISImportFingerprint is a public SHA-256 identifier for a pinned
	// import script. This is never read from tenant JSON or a command line.
	IISImportFingerprint string
}

// IISBinding grants a host agent one local listener and import directory.
type IISBinding struct {
	Binding    string `json:"binding"`
	ImportDir  string `json:"import_dir"`
	PowerShell string `json:"powershell"`
	Netsh      string `json:"netsh"`
}

// LocalOpsConfig is the trusted boundary for co-resident/shared-volume targets.
// AllowedRoots and Action come from operator startup config, never from a tenant
// deployment target.
// CertificateTrustConfig is the host profile's certificate rule, with the
// pinned roots already read from their file.
type CertificateTrustConfig struct {
	PinnedRootsPEM     []byte
	AllowedDNSNames    []string
	AllowedIPRanges    []string
	AllowedURIPrefixes []string
	// ApprovalTenantID and ApproverKeysPEM, when set, make the host install a
	// certificate only with a receipt showing that tenant's own sign approver
	// approved that exact certificate.
	ApprovalTenantID string
	ApproverKeysPEM  []byte
	// FetchReceipt asks the control plane for the receipt of a certificate.
	// The answer is untrusted; it is verified against ApproverKeysPEM.
	FetchReceipt func(ctx context.Context, leafPEM []byte) ([]byte, error)
}

type LocalOpsConfig struct {
	// Written, when set, is told which files a write put in place.
	Written     func(paths []string)
	IISBindings []IISBinding
	// ServiceReadGroups binds a service and an exact installed path to a read-only group.
	ServiceReadGroups []filepolicy.ReadGroup
	// WindowsLocalAccountsInventory grants read-only local-SAM discovery.
	// It grants no password write, file access, or general process execution.
	WindowsLocalAccountsInventory bool
	// WindowsLocalAccountWrites grants native password-only operations to exact
	// tenant/host/local-SAM tuples. Inventory reads never imply this grant.
	WindowsLocalAccountWrites []LocalAccountWriteGrant
	WindowsDependentWrites    []WindowsDependentWriteGrant
	WindowsDependentProbes    []WindowsDependentProbe
	// WindowsDependentSIDs authorizes only native account-dependent reads.
	// It is loaded from the host operator's profile, never target/job JSON.
	WindowsDependentSIDs []string
	// TLSProbeOpenSSL is an optional absolute executable path from the local
	// host profile. Tenant target/job JSON cannot set process authority.
	TLSProbeOpenSSL string
	AllowedRoots    []string
	// AllowedLinks names links, or folders with links, that are on the way to a
	// delivered file by design, such as a "current" folder that a release moves.
	AllowedLinks []string
	// Folders is where each delivered folder led before. Nil remembers for the
	// life of this value only.
	Folders *FolderMemory
	// Delivered says that this host has delivered to the destination before, so
	// a link that it has been writing through all along stays accepted.
	Delivered bool
	// Notes, when set, takes what the job's report says about a link that
	// AllowedLinks does not name.
	Notes   *LinkNotes
	Actions []LocalAction
	// Containments are operator-owned bindings between one enrolled target,
	// its local TLS listener and an exact stop action. Job payloads cannot add
	// or override these bindings.
	Containments []LocalContainment
	// KubernetesSecretNamespaces lists the namespaces an in-cluster agent may
	// write kubernetes.io/tls Secrets in (the k8s_secret target). Like the roots
	// and actions it comes only from the operator's profile; a target or job
	// payload cannot widen it.
	KubernetesSecretNamespaces []string
	// HostKeyTPM is this host's TPM for the renewal keys a profile requires to
	// be TPM-held (TPM-O1): the device, and the attestation key that proves a
	// key was made in it. Like the roots and actions it comes only from the
	// operator's profile.
	HostKeyTPM *HostKeyTPMConfig
	// CertificateTrust, when set, is this host's own rule for the certificates
	// it installs: the CA roots it pins and the names it accepts. Like the
	// roots and actions it comes only from the operator's profile; a job
	// cannot widen it, so a control plane the host's owner does not run
	// cannot place another party's certificate here.
	CertificateTrust *CertificateTrustConfig
	// KeyCopyProfile is the host profile file that may allow a copy of a new
	// private key to leave this host. It is read again for every copy, so a
	// permission that is taken back counts at once.
	KeyCopyProfile string
}

// LocalAccountWriteGrant carries an already validated host profile tuple to the
// relay job runner. The connector itself cannot grant or perform a password
// write; native validation stays in the host-account worker.
type LocalAccountWriteGrant struct {
	TenantID   string
	AgentID    string
	MachineSID string
	AccountSID string
}

// HostKeyTPMConfig names this host's TPM for host renewal keys (TPM-O1).
type HostKeyTPMConfig struct {
	// Path is the TPM device or a swtpm Unix socket; empty uses the Linux
	// default (/dev/tpmrm0, then /dev/tpm0).
	Path string
	// AttestationKey is the JSON handle file of the TPM attestation key, as
	// trstctl-agent -edge-csr writes one, and AttestationCertChain that key's
	// certificate chain (PEM, leaf first) from the operator's attestation CA.
	AttestationKey       string
	AttestationCertChain string
	// AttestationKeyAuthFile and OwnerAuthFile optionally hold the
	// attestation key's and the owner hierarchy's authorization.
	AttestationKeyAuthFile string
	OwnerAuthFile          string
}

// LocalContainment is the host operator's authority to stop one target after
// the agent has observed the exact compromised certificate on its listener.
type LocalContainment struct {
	TargetID   string
	Address    string
	ServerName string
	Action     string
	// RecoveryAction, when set, names the pinned action that brings the
	// listener back after containment (A210); a recovery check reports its
	// digests, never its path.
	RecoveryAction string
}

// LocalActionInvocation is one command a host connector would ask its sandbox
// to run. ArgsKnown is false only when the arguments depend on the certificate
// selected later for a real deploy (IIS is the current example). The operator's
// action still has to exist and its executable still has to pass NewLocalOps'
// regular-file, non-symlink, no-unpinned-shell checks.
type LocalActionInvocation struct {
	LogicalName string
	LogicalArgs []string
	ArgsKnown   bool
}

// PreflightLocalOps proves that a connector's declared local effects fit inside
// the operator-owned host profile without performing any of those effects.
//
// NewLocalOps validates and canonicalizes every root and executable. This
// function then checks each filesystem prefix declared by the connector against
// those roots and each declared logical command against the profile. It never
// opens a target file for writing and never starts a process; it uses Lstat and
// directory canonicalization only. That makes zero writes a property of this
// code path rather than a convention the caller has to remember.
func PreflightLocalOps(cfg LocalOpsConfig, grant pluginhost.Grant, actions []LocalActionInvocation) error {
	raw, err := NewLocalOps(cfg)
	if err != nil {
		return err
	}
	ops, ok := raw.(*localOps)
	if !ok {
		return errors.New("connector: local preflight boundary is unavailable")
	}

	for _, capability := range []pluginhost.Capability{pluginhost.CapFSRead, pluginhost.CapFSWrite} {
		if !grant.Has(capability) {
			continue
		}
		prefixes := grant.PathPrefixes(capability)
		if len(prefixes) == 0 {
			return fmt.Errorf("connector: local %s capability has no path boundary", capability)
		}
		for _, prefix := range prefixes {
			// Host connectors constrain file effects to a directory. Validate a
			// synthetic child path so allowedPath proves the directory exists,
			// resolves no symlinked parent, and sits under an approved root without
			// opening or creating the child.
			if _, err := ops.allowedPath(filepath.Join(prefix, ".trstctl-preflight")); err != nil {
				return fmt.Errorf("connector: local %s path %q is not authorized: %w", capability, prefix, err)
			}
		}
	}

	if grant.Has(CapExec) && len(actions) == 0 {
		return errors.New("connector: local process capability has no declared command plan")
	}
	if !grant.Has(CapExec) && len(actions) > 0 {
		return errors.New("connector: local command plan exceeds the connector capability grant")
	}
	for _, required := range actions {
		name := strings.TrimSpace(required.LogicalName)
		if name == "" {
			return errors.New("connector: local preflight command has no logical name")
		}
		configured, exists := ops.actions[name]
		if !exists {
			return fmt.Errorf("connector: local action %q is not operator-approved", name)
		}
		if required.ArgsKnown && configured.LogicalArgs != nil &&
			!slices.Equal(configured.LogicalArgs, required.LogicalArgs) {
			return fmt.Errorf("connector: activation %q %q does not match operator profile", name, required.LogicalArgs)
		}
	}
	return nil
}

type localOps struct {
	readGroups   map[string]filepolicy.ReadGroup
	roots        []string
	actions      map[string]LocalAction
	written      func(paths []string)
	allowedLinks []string
	folders      *FolderMemory
	delivered    bool
	notes        *LinkNotes
}

var (
	_ Ops             = (*localOps)(nil)
	_ FileReader      = (*localOps)(nil)
	_ ContextExecutor = (*localOps)(nil)
)

// ContextExecutor is the optional cancellation-aware execution extension. Run
// prefers it over the legacy Ops.Exec method so a wedged reload cannot occupy an
// outbox worker beyond its deadline.
type ContextExecutor interface {
	ExecContext(context.Context, string, []string) error
}

// NewLocalOps returns real filesystem/process operations constrained by an
// operator profile. A replaced file keeps its owner, group and permissions, with
// optional Linux service reads during activation, and a file with a private key
// is never readable for others. Writes are synced and atomically renamed. Symlinked
// parents and paths outside the allowlist fail closed.
// localActionCommandError says why a pinned command was refused. A symbolic
// link is never followed implicitly because it can be repointed later, so the
// message names the program it resolves to for the operator to check and pin.
func localActionCommandError(command string, info os.FileInfo, err error) error {
	if err != nil {
		return fmt.Errorf("connector: local action command %q cannot be read: %w", command, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if target, resolveErr := filepath.EvalSymlinks(command); resolveErr == nil {
			return fmt.Errorf("connector: local action command %q is a symbolic link to %q; check that program and pin its path in the host profile", command, target)
		}
		return fmt.Errorf("connector: local action command %q is a symbolic link; pin the program it points to in the host profile", command)
	}
	return fmt.Errorf("connector: local action command %q is not an executable regular non-symlink file", command)
}

func NewLocalOps(cfg LocalOpsConfig) (Ops, error) {
	if len(cfg.AllowedRoots) == 0 {
		return nil, errors.New("connector: local ops requires at least one allowed root")
	}
	roots := make([]string, 0, len(cfg.AllowedRoots))
	for _, raw := range cfg.AllowedRoots {
		root, err := canonicalExistingDir(raw)
		if err != nil {
			return nil, fmt.Errorf("connector: local allowed root %q: %w", raw, err)
		}
		if !slices.Contains(roots, root) {
			roots = append(roots, root)
		}
	}
	actions := make(map[string]LocalAction, len(cfg.Actions))
	for _, configured := range cfg.Actions {
		copyAction := configured
		copyAction.LogicalName = strings.TrimSpace(copyAction.LogicalName)
		copyAction.Command = filepath.Clean(strings.TrimSpace(copyAction.Command))
		// An explicit [] means this action accepts zero logical arguments.
		// Preserve that distinction from nil, which allows connector-supplied
		// arguments and must never authorize a containment stop command.
		if copyAction.LogicalArgs != nil {
			copyAction.LogicalArgs = append(make([]string, 0, len(copyAction.LogicalArgs)), copyAction.LogicalArgs...)
		}
		copyAction.Args = append([]string(nil), copyAction.Args...)
		if err := ValidateActionEnv(copyAction.LogicalName, copyAction.Env); err != nil {
			return nil, err
		}
		copyAction.Env = maps.Clone(copyAction.Env)
		// On Windows only a drive-letter path is local: a UNC or device path is
		// not (owner decision 2026-11-02, item 2g b).
		if copyAction.LogicalName == "" || copyAction.Command == "" || !localexec.IsAbsolute(copyAction.Command) {
			return nil, errors.New("connector: local action requires a logical name and absolute command")
		}
		base := strings.TrimSuffix(strings.ToLower(filepath.Base(copyAction.Command)), ".exe")
		if fp := copyAction.IISImportFingerprint; fp != "" {
			if _, err := hex.DecodeString(fp); err != nil || len(fp) != 64 || fp != strings.ToLower(fp) || base != "powershell" || copyAction.LogicalName != "powershell" {
				return nil, errors.New("connector: invalid fingerprint or executable for IIS import")
			}
		}
		if _, isShell := localShellExecutables[base]; isShell {
			// IIS exposes PowerShell as its native administrative API. It is safe
			// only when the operator pins both the connector's complete logical
			// argv and a separate complete execution argv. No tenant-derived byte
			// is then forwarded to -Command. General-purpose Unix shells remain
			// forbidden even with fixed argv because they are not needed by a
			// native connector.
			pinnedPowerShell := (base == "powershell" || base == "pwsh") &&
				copyAction.LogicalArgs != nil && len(copyAction.Args) > 0 && !copyAction.PassArgs
			if !pinnedPowerShell {
				return nil, fmt.Errorf("connector: local action command %q is an unpinned shell interpreter", copyAction.Command)
			}
		}
		// Windows reports no execute bits: there a program is a regular .exe,
		// never a .bat, .cmd, .ps1 or .com (owner decision 2026-11-02, item 2g a).
		info, err := os.Lstat(copyAction.Command)
		if err != nil || !localexec.IsProgram(copyAction.Command, info) {
			return nil, localActionCommandError(copyAction.Command, info, err)
		}
		if copyAction.Timeout <= 0 {
			copyAction.Timeout = 15 * time.Second
		}
		if _, exists := actions[copyAction.LogicalName]; exists {
			return nil, fmt.Errorf("connector: duplicate local action %q", copyAction.LogicalName)
		}
		actions[copyAction.LogicalName] = copyAction
	}
	seenContainments := make(map[string]bool, len(cfg.Containments))
	seenListeners := make(map[string]bool, len(cfg.Containments))
	seenStopActions := make(map[string]bool, len(cfg.Containments))
	for _, binding := range cfg.Containments {
		id := strings.TrimSpace(binding.TargetID)
		address := strings.TrimSpace(binding.Address)
		actionName := strings.TrimSpace(binding.Action)
		parsedID, idErr := uuid.Parse(id)
		if idErr != nil || parsedID == uuid.Nil || address == "" || actionName == "" ||
			strings.ContainsAny(address+binding.ServerName+actionName, "\r\n") || seenContainments[parsedID.String()] {
			return nil, errors.New("connector: containment needs a unique target id, listener and action")
		}
		host, port, err := net.SplitHostPort(address)
		portNumber, portErr := strconv.Atoi(port)
		if err != nil || host == "" || portErr != nil || portNumber < 1 || portNumber > 65535 {
			return nil, fmt.Errorf("connector: containment listener %q is not host:port", address)
		}
		listener := net.JoinHostPort(strings.ToLower(host), strconv.Itoa(portNumber))
		if seenListeners[listener] || seenStopActions[actionName] {
			return nil, errors.New("connector: containment listener and stop action must each belong to one exact target")
		}
		action, ok := actions[actionName]
		if !ok || action.PassArgs || action.LogicalArgs == nil || len(action.LogicalArgs) != 0 {
			return nil, fmt.Errorf("connector: containment action %q must be a pinned, argument-free operator action", actionName)
		}
		// A210: the recovery action is the operator's own pinned action that
		// brings this listener back, usually the wrapper the connector calls
		// while deploying; it may take the connector's arguments, but it must
		// exist and must not be the stop action.
		if recovery := strings.TrimSpace(binding.RecoveryAction); recovery != "" {
			if _, ok := actions[recovery]; !ok || recovery == actionName || strings.ContainsAny(recovery, "\r\n") {
				return nil, fmt.Errorf("connector: containment recovery action %q must be one of the profile's actions other than the stop action", recovery)
			}
		}
		seenContainments[parsedID.String()] = true
		seenListeners[listener] = true
		seenStopActions[actionName] = true
	}
	links, err := namedLinks(cfg.AllowedLinks)
	if err != nil {
		return nil, err
	}
	folders := cfg.Folders
	if folders == nil {
		folders = &FolderMemory{led: map[string]string{}}
	}
	ops := &localOps{roots: roots, actions: actions, written: cfg.Written,
		allowedLinks: links, folders: folders, delivered: cfg.Delivered, notes: cfg.Notes}
	if err := ops.bindReadGroups(cfg.ServiceReadGroups); err != nil {
		return nil, err
	}
	return ops, nil
}

func (o *localOps) Send(string, []byte) error {
	return errors.New("connector: local target does not support raw network Send")
}

func (o *localOps) Request(req *http.Request) (*http.Response, error) {
	closeRequestBody(req)
	return nil, errors.New("connector: local target does not support HTTP requests")
}

func (o *localOps) ReadFile(path string) ([]byte, error) {
	clean, err := o.allowedPath(path)
	if err != nil {
		return nil, err
	}
	data, err := o.readConfined(clean)
	return data, atPath(clean, err)
}

// openConfined opens the approved root that holds clean and returns it with
// clean's path relative to it. Every later operation goes through the handle,
// so a directory swapped for a symlink after allowedPath cannot steer it out
// of the root (N0136).
func (o *localOps) openConfined(clean string) (*os.Root, string, error) {
	for _, root := range o.roots {
		rel, err := filepath.Rel(root, clean)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		handle, err := os.OpenRoot(root)
		if err != nil {
			return nil, "", err
		}
		return handle, rel, nil
	}
	return nil, "", refusedPath("connector: local path %q is outside operator-approved roots", clean)
}

// openConfinedFolder opens the folder that holds clean, one step at a time and
// without following a link, and returns it with the file's name in it. clean is
// a name without links, so a link that appears now is one that was just put there.
func (o *localOps) openConfinedFolder(clean string) (*os.Root, string, error) {
	handle, rel, err := o.openConfined(clean)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = handle.Close() }()
	return openFolder(handle, rel)
}

// readConfined reads one regular file through the root handle: the descriptor
// is opened first and checked with fstat, so the file read is the file checked.
func (o *localOps) readConfined(clean string) ([]byte, error) {
	folder, name, err := o.openConfinedFolder(clean)
	if err != nil {
		return nil, err
	}
	defer func() { _ = folder.Close() }()
	f, err := folder.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, refusedPath("connector: local read %q is not a regular non-symlink file", clean)
	}
	return io.ReadAll(f)
}

// ReadLocalFile applies the same operator-owned path allowlist and symlink
// refusal as host connector reads. It is used to seal a live predecessor before
// a host-generated replacement is allowed to change that service.
func ReadLocalFile(config LocalOpsConfig, path string) ([]byte, error) {
	ops, err := NewLocalOps(config)
	if err != nil {
		return nil, err
	}
	return ops.(*localOps).ReadFile(path)
}

func (o *localOps) WriteFile(path string, data []byte) error {
	return o.WriteFiles([]FileWrite{{Path: path, Data: data}})
}

func (o *localOps) WriteFiles(files []FileWrite) error {
	set := make([]FileWrite, len(files))
	for i, file := range files {
		clean, err := o.allowedPath(file.Path)
		if err != nil {
			return err
		}
		if _, reserved := o.readGroups[clean]; reserved {
			return refusedPath("connector: service_read_groups reserves this file for its configured service")
		}
		set[i] = FileWrite{Path: clean, Data: file.Data}
	}
	return o.writeConfined(set)
}

// writeConfined prepares every file beside its place, on disk, before it renames
// the first one. Each is created and renamed relative to a handle of the approved
// root, never by path.
func (o *localOps) writeConfined(files []FileWrite) (err error) {
	type prepared struct {
		handle             *os.Root
		clean, rel, staged string
	}
	var set []*prepared
	defer func() {
		for _, f := range set {
			if f.staged != "" {
				err = errors.Join(err, f.handle.Remove(f.staged))
			}
			_ = f.handle.Close()
		}
	}()
	for _, file := range files {
		handle, rel, err := o.openConfinedFolder(file.Path)
		if err != nil {
			return atPath(file.Path, err)
		}
		f := &prepared{handle: handle, clean: file.Path, rel: rel}
		set = append(set, f)
		access, err := replacementAccess(handle, rel, file.Path, file.Data)
		if err != nil {
			return atPath(file.Path, err)
		}
		if f.staged, err = stageCredential(handle, rel, file.Data, access.Apply); err != nil {
			return atPath(file.Path, err)
		}
	}
	for _, f := range set {
		if err := f.handle.Rename(f.staged, f.rel); err != nil {
			return atPath(f.clean, err)
		}
		f.staged = ""
	}
	for _, f := range set {
		if err := syncLocalDirectory(filepath.Dir(f.clean)); err != nil {
			return atPath(f.clean, err)
		}
	}
	if o.written != nil {
		paths := make([]string, len(set))
		for i, f := range set {
			paths[i] = f.clean
		}
		o.written(paths)
	}
	return nil
}

// stageCredential gives the open file its access before sync. The caller owns it
// only after success and must rename it or remove it.
func stageCredential(handle *os.Root, rel string, data []byte, access func(*os.File) error) (path string, err error) {
	relParent := filepath.Dir(rel)
	tmpRel := filepath.Join(relParent, ".trstctl-credential-"+uuid.NewString())
	tmp, err := handle.OpenFile(tmpRel, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer func() {
		if path == "" {
			_ = tmp.Close()
			err = errors.Join(err, handle.Remove(tmpRel))
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return "", err
	}
	if err := secretfile.SecurePrivateFile(tmp.Name()); err != nil {
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		return "", err
	}
	if err := access(tmp); err != nil {
		return "", ownerRefusal(err)
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return tmpRel, nil
}

// ErrLocalPathRefused marks a path the operator's host profile does not let
// the host touch: outside the approved roots, a symlink, or not a regular
// file. The error text still names the path and the reason.
var ErrLocalPathRefused = errors.New("connector: local path refused by the operator profile")

type refusedPathError struct {
	msg   string
	cause error
}

func (e refusedPathError) Error() string        { return e.msg }
func (e refusedPathError) Is(target error) bool { return target == ErrLocalPathRefused }
func (e refusedPathError) Unwrap() error        { return e.cause }

func refusedPath(format string, args ...any) error {
	return refusedPathError{msg: fmt.Sprintf(format, args...)}
}

// RemoveLocalFile removes one exact regular file inside operator-approved roots
// and fsyncs its parent. expected, when non-empty, prevents a migration rollback
// from deleting a trust object another run replaced at the same path.
func RemoveLocalFile(cfg LocalOpsConfig, path string, expected []byte) error {
	raw, err := NewLocalOps(cfg)
	if err != nil {
		return err
	}
	ops, ok := raw.(*localOps)
	if !ok {
		return errors.New("connector: local removal boundary is unavailable")
	}
	clean, err := ops.allowedPath(path)
	if err != nil {
		return err
	}
	return ops.removeConfined(clean, expected)
}

// ScrubLocalFile destroys one regular file inside operator-approved roots: it
// writes zeros over the bytes where they are, syncs them, and removes the file.
// Nothing is replaced, so it needs no right to give a new file to anybody. A
// file the agent may not write is removed all the same, and the log says so.
func ScrubLocalFile(cfg LocalOpsConfig, path string) error {
	raw, err := NewLocalOps(cfg)
	if err != nil {
		return err
	}
	ops := raw.(*localOps)
	clean, err := ops.allowedPath(path)
	if err != nil {
		return err
	}
	if err := ops.zeroConfined(clean); errors.Is(err, os.ErrPermission) || errors.Is(err, errOtherNames) {
		log.Printf("trstctl-agent: %q is removed without being overwritten first: %v", clean, err)
	} else if err != nil {
		return err
	}
	return ops.removeConfined(clean, nil)
}

func (o *localOps) zeroConfined(clean string) error {
	handle, rel, err := o.openConfined(clean)
	if err != nil {
		return err
	}
	defer func() { _ = handle.Close() }()
	folder, name, err := openFolder(handle, rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = folder.Close() }()
	return overwriteWithZeros(folder, name)
}

// removeConfined removes clean through the root handle after checking, on the
// opened descriptor, that it is a regular file holding the expected bytes.
func (o *localOps) removeConfined(clean string, expected []byte) error {
	handle, rel, err := o.openConfinedFolder(clean)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = handle.Close() }()
	f, err := handle.Open(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return refusedPath("connector: local remove %q is not a regular non-symlink file", clean)
	}
	if len(expected) > 0 {
		current, readErr := io.ReadAll(f)
		if readErr != nil {
			_ = f.Close()
			return readErr
		}
		if !bytes.Equal(current, expected) {
			_ = f.Close()
			return fmt.Errorf("connector: local remove %q no longer matches the expected bytes", clean)
		}
	}
	_ = f.Close()
	if err := handle.Remove(rel); err != nil {
		return err
	}
	return syncLocalDirectory(filepath.Dir(clean))
}

func (o *localOps) Exec(name string, args []string) error {
	return o.ExecContext(context.Background(), name, args)
}

func (o *localOps) ExecContext(parent context.Context, name string, args []string) error {
	action, ok := o.actions[name]
	if !ok {
		return fmt.Errorf("connector: local action %q is not operator-approved", name)
	}
	if action.LogicalArgs != nil && !slices.Equal(args, action.LogicalArgs) {
		return fmt.Errorf("connector: activation %q %q does not match operator profile", name, args)
	}
	if err := heldSignIn(action); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, action.Timeout)
	defer cancel()
	commandArgs := append([]string(nil), action.Args...)
	if action.PassArgs {
		commandArgs = append(commandArgs, args...)
	}
	cmd := exec.CommandContext(ctx, action.Command, commandArgs...) // #nosec G204 -- operator-configured local-ops action command; running it is the feature (CWE-78)
	iisImport := action.IISImportFingerprint != ""
	env, err := localActionEnvironment(iisImport)
	if err != nil {
		return err
	}
	if iisImport {
		cmd.Stdin = strings.NewReader(action.IISImportFingerprint + "\n")
	}
	cmd.Env = withActionEnv(env, action.Env)
	var output limitedBuffer
	defer output.Destroy()
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("connector: activation deadline exceeded: %w", ctx.Err())
		}
		failure := &activationFailure{cause: err, hint: activationHint(output.Bytes()), signIn: signInRefusals.Match(output.Bytes())}
		// The IIS import runs with a certificate password; only its phase is kept.
		if !action.HideOutput && !iisImport {
			failure.output = withoutOwnSecrets(output.String(), action)
		}
		recordSignIn(action, failure.signIn)
		if iisImport {
			return iisImportFailure(failure, output.Bytes())
		}
		return failure
	}
	recordSignIn(action, false)
	return nil
}

func (o *localOps) allowedPath(raw string) (string, error) {
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("connector: local path %q is not absolute", raw)
	}
	clean := filepath.Clean(raw)
	parent, err := canonicalExistingDir(filepath.Dir(clean))
	if err != nil {
		return "", atPath(filepath.Dir(clean), err)
	}
	clean = filepath.Join(parent, filepath.Base(clean))
	for _, root := range o.roots {
		relative, err := filepath.Rel(root, clean)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			if err := o.checkLinks(filepath.Dir(filepath.Clean(raw)), parent); err != nil {
				return "", err
			}
			if info, statErr := os.Lstat(clean); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
				return "", refusedPath("connector: local path %q is a symlink", clean)
			}
			return clean, nil
		}
	}
	return "", refusedPath("connector: local path %q is outside operator-approved roots: allowed_roots in the host profile lists %s", clean, strings.Join(o.roots, ", "))
}

// namedLinks reads allowed_links: each is written as the machine names the
// folder that holds it.
func namedLinks(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, name := range raw {
		clean := filepath.Clean(strings.TrimSpace(name))
		if !filepath.IsAbs(clean) || filepath.Dir(clean) == clean {
			return nil, fmt.Errorf("connector: allowed_links %q must be an absolute path below the root folder", name)
		}
		if parent, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
			clean = filepath.Join(parent, filepath.Base(clean))
		}
		out = append(out, clean)
	}
	return out, nil
}

func canonicalExistingDir(raw string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(raw))
	if clean == "" || !filepath.IsAbs(clean) {
		return "", errors.New("path is not absolute")
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("path is not a directory")
	}
	return filepath.Clean(resolved), nil
}

// limitedBuffer keeps the last localCommandOutputLimit bytes a program wrote:
// what it says about a failure comes at the end.
type limitedBuffer struct {
	bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	written := len(p)
	if len(p) > localCommandOutputLimit {
		p = p[len(p)-localCommandOutputLimit:]
	}
	if over := b.Len() + len(p) - localCommandOutputLimit; over > 0 {
		kept := b.Bytes()
		n := copy(kept, kept[over:])
		secret.Wipe(kept[n:])
		b.Truncate(n)
	}
	if _, err := b.Buffer.Write(p); err != nil {
		return 0, err
	}
	return written, nil
}

func (b *limitedBuffer) Destroy() {
	secret.Wipe(b.Bytes())
	b.Reset()
}

var _ io.Writer = (*limitedBuffer)(nil)

// WindowsDependentWriteGrant authorizes only this exact native object and probe.
// It is distinct from the read-only SID inventory allowlist.
type WindowsDependentWriteGrant struct {
	AccountSID string `json:"account_sid"`
	Family     string `json:"family"`
	Name       string `json:"name"`
	ProbeID    string `json:"probe_id"`
}
type WindowsDependentProbe struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}
