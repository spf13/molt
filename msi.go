package molt

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const defaultMSIWaitTimeout = 60 * time.Second

// MSIApplier installs a verified Windows per-user WiX MSI update via a detached
// helper outside the install directory so GUI and companion CLI processes can
// exit cleanly without triggering ERROR_SUCCESS_REBOOT_REQUIRED (3010) locks.
type MSIApplier struct {
	// ExpectedThumbprint pins the Authenticode signer certificate SHA-1 (40 hex)
	// or SHA-256 (64 hex) thumbprint. Case-insensitive; spaces and colons are ignored.
	ExpectedThumbprint string

	// ExpectedPublisher pins the Authenticode signer certificate Subject (when
	// containing "=") or Common Name (CN).
	ExpectedPublisher string

	// InsecureSkipAuthenticode disables Authenticode verification.
	// Intended ONLY for tests; never enable in production.
	InsecureSkipAuthenticode bool

	// LockPath is an optional cross-process lock file shared between the GUI app
	// and companion CLI so concurrent updates cannot race.
	LockPath string

	// BusyCheck is an optional hook invoked before staging or launching the
	// detached installer so active GUI work blocks the update cleanly with ErrBusy.
	BusyCheck func(ctx context.Context) error

	// WaitPIDs lists process IDs the detached helper waits to exit before
	// invoking msiexec.exe.
	WaitPIDs []int

	// IncludeCurrentPID appends os.Getpid() to WaitPIDs so the invoking CLI or
	// GUI process inside the install directory exits before msiexec runs.
	IncludeCurrentPID bool

	// WaitTimeout bounds how long the detached helper waits for WaitPIDs to exit.
	// Defaults to 60s.
	WaitTimeout time.Duration

	// RelaunchExe is an optional absolute path to an executable relaunched after
	// msiexec.exe completes successfully.
	RelaunchExe string

	// StatusPath is an optional path outside the helper temp directory where the
	// detached helper records its outcome (e.g. "exit=0" or "timeout pid=1234")
	// before cleaning up its temp files.
	StatusPath string

	// TempDir overrides os.TempDir() for staging the MSI copy and helper script.
	TempDir string

	// Test seams (unexported; nil uses platform defaults).
	verifyRunner func(ctx context.Context, name string, args ...string) ([]byte, error)
	detachRunner func(ctx context.Context, dir, name string, args ...string) error
	pidFn        func() int
}

func (a *MSIApplier) expectsRawArtifact() bool { return true }

func (a *MSIApplier) matchAsset(assets []Asset, goos, goarch, binaryName string, _ Target) (Asset, error) {
	goos = strings.ToLower(strings.TrimSpace(goos))
	goarch = strings.ToLower(strings.TrimSpace(goarch))
	binLower := strings.ToLower(strings.TrimSpace(binaryName))

	var best Asset
	bestScore := -1
	for _, cand := range assets {
		if cand.Kind == AssetKindChecksum || cand.Kind == AssetKindSig || cand.Kind == AssetKindKeys {
			continue
		}
		lower := strings.ToLower(cand.Name)
		if !strings.HasSuffix(lower, ".msi") {
			continue
		}
		c := cand
		tokens := tokenizeAssetName(strings.TrimSuffix(lower, ".msi"))
		if c.OS == "" {
			c.OS = detectOSFromTokens(tokens)
		}
		if c.Arch == "" {
			c.Arch = detectArchFromTokens(tokens)
		}
		if c.OS != "" && c.OS != goos {
			continue
		}
		score := 0
		switch c.Arch {
		case goarch:
			score += 100
		case "universal", "":
			score += 50
		default:
			continue
		}
		if binLower != "" && strings.Contains(lower, binLower) {
			score += 10
		}
		if score > bestScore {
			bestScore = score
			best = c
		}
	}
	if bestScore < 0 {
		return Asset{}, fmt.Errorf("%w: no matching .msi asset for os=%s arch=%s", ErrNoMatchingAsset, goos, goarch)
	}
	return best, nil
}

func (a *MSIApplier) isSupported() bool {
	return defaultMSISupported() || a.verifyRunner != nil || a.detachRunner != nil
}

func (a *MSIApplier) runVerify(ctx context.Context, name string, args ...string) ([]byte, error) {
	if a.verifyRunner != nil {
		return a.verifyRunner(ctx, name, args...)
	}
	if !defaultMSISupported() {
		return nil, ErrUnsupportedPlatform
	}
	return defaultMSIVerifyRunner(ctx, name, args...)
}

func (a *MSIApplier) runDetach(ctx context.Context, dir, name string, args ...string) error {
	if a.detachRunner != nil {
		return a.detachRunner(ctx, dir, name, args...)
	}
	if !defaultMSISupported() {
		return ErrUnsupportedPlatform
	}
	return defaultMSIDetachRunner(ctx, dir, name, args...)
}

func (a *MSIApplier) pid() int {
	if a.pidFn != nil {
		return a.pidFn()
	}
	return os.Getpid()
}

func (a *MSIApplier) tempDir() string {
	if d := strings.TrimSpace(a.TempDir); d != "" {
		return d
	}
	return os.TempDir()
}

// CanApply verifies platform support, fail-closed Authenticode configuration,
// RelaunchExe path safety, and temp directory writability before download.
func (a *MSIApplier) CanApply(ctx context.Context, _ Target) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.isSupported() {
		return ErrUnsupportedPlatform
	}
	if err := a.validateAuthConfig(); err != nil {
		return err
	}
	if re := strings.TrimSpace(a.RelaunchExe); re != "" {
		if err := validateSafeExecutablePath(re); err != nil {
			return fmt.Errorf("invalid RelaunchExe: %w", err)
		}
	}
	if sp := strings.TrimSpace(a.StatusPath); sp != "" {
		if err := validateSafePath(sp); err != nil {
			return fmt.Errorf("invalid StatusPath: %w", err)
		}
	}
	tempDir := a.tempDir()
	if err := checkDirWritable(tempDir); err != nil {
		return fmt.Errorf("%w: temp dir %s: %v", ErrNotWritable, tempDir, err)
	}
	return nil
}

// Apply verifies the staged MSI's Authenticode signature fail-closed, copies it
// into a private temp directory outside the install dir, and spawns a detached
// helper to wait for WaitPIDs, run msiexec.exe silently, relaunch RelaunchExe,
// and clean up its temporary artifacts.
func (a *MSIApplier) Apply(ctx context.Context, staged StagedUpdate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.isSupported() {
		return ErrUnsupportedPlatform
	}
	if err := a.validateAuthConfig(); err != nil {
		return err
	}

	srcMSI := strings.TrimSpace(staged.FilePath)
	if err := validateSafeMSIPath(srcMSI); err != nil {
		return err
	}
	info, err := os.Stat(srcMSI)
	if err != nil {
		return fmt.Errorf("%w: staged MSI %s: %v", ErrTargetNotFound, srcMSI, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: staged MSI %s is not a regular file", ErrUnsafeArchivePath, srcMSI)
	}

	relaunchExe := strings.TrimSpace(a.RelaunchExe)
	if relaunchExe != "" {
		if err := validateSafeExecutablePath(relaunchExe); err != nil {
			return fmt.Errorf("invalid RelaunchExe: %w", err)
		}
	}
	statusPath := strings.TrimSpace(a.StatusPath)
	if statusPath != "" {
		if err := validateSafePath(statusPath); err != nil {
			return fmt.Errorf("invalid StatusPath: %w", err)
		}
	}

	if lockPath := strings.TrimSpace(a.LockPath); lockPath != "" && !hasHeldLock(ctx, lockPath) {
		unlock, err := Lock(lockPath)
		if err != nil {
			return err
		}
		defer func() { _ = unlock() }()
	}

	if a.BusyCheck != nil {
		if err := a.BusyCheck(ctx); err != nil {
			return wrapBusyError(err)
		}
	}

	// Copy the MSI into a private helper directory under tempDir so it survives
	// Updater's staging cleanup and so Authenticode verification checks the exact
	// file msiexec.exe will execute (eliminating TOCTOU).
	baseTemp := a.tempDir()
	helperDir, err := os.MkdirTemp(baseTemp, "molt-msi-*")
	if err != nil {
		return fmt.Errorf("creating MSI helper temp dir: %w", err)
	}
	cleanupHelper := true
	defer func() {
		if cleanupHelper {
			_ = os.RemoveAll(helperDir)
		}
	}()

	msiName := sanitizeBaseName(srcMSI)
	if msiName == "" || !strings.HasSuffix(strings.ToLower(msiName), ".msi") {
		msiName = "update.msi"
	}
	stagedMSI := filepath.Join(helperDir, msiName)
	if err := validateSafeMSIPath(stagedMSI); err != nil {
		return fmt.Errorf("staged MSI path: %w", err)
	}
	if err := validateSafePath(helperDir); err != nil {
		return fmt.Errorf("helper directory path: %w", err)
	}

	if err := copyRegularFile(srcMSI, stagedMSI, 0o600); err != nil {
		return fmt.Errorf("staging MSI for detached install: %w", err)
	}

	if !a.InsecureSkipAuthenticode {
		if err := a.verifyAuthenticode(ctx, stagedMSI); err != nil {
			return err
		}
	}

	pids := a.collectWaitPIDs()
	waitTimeout := a.WaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = defaultMSIWaitTimeout
	}

	script, err := buildMSIHelperScript(helperDir, stagedMSI, pids, waitTimeout, relaunchExe, statusPath)
	if err != nil {
		return err
	}
	scriptPath := filepath.Join(helperDir, "apply-msi.ps1")
	if err := validateSafePath(scriptPath); err != nil {
		return fmt.Errorf("helper script path: %w", err)
	}
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		return fmt.Errorf("writing MSI helper script: %w", err)
	}

	// Launch detached helper with working directory set to baseTemp (outside both
	// the install directory and helperDir so helperDir can be deleted in finally).
	if err := a.runDetach(ctx, baseTemp, "powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-WindowStyle", "Hidden",
		"-ExecutionPolicy", "Bypass",
		"-File", scriptPath,
	); err != nil {
		return fmt.Errorf("launching detached MSI helper: %w", err)
	}

	cleanupHelper = false
	return nil
}

func (a *MSIApplier) validateAuthConfig() error {
	if a.InsecureSkipAuthenticode {
		return nil
	}
	tp := strings.TrimSpace(a.ExpectedThumbprint)
	pub := strings.TrimSpace(a.ExpectedPublisher)
	if tp == "" && pub == "" {
		return fmt.Errorf("%w: ExpectedThumbprint or ExpectedPublisher is required", ErrAuthenticodeInvalid)
	}
	if tp != "" {
		if _, err := normalizeThumbprint(tp); err != nil {
			return err
		}
	}
	return nil
}

type authenticodeResult struct {
	Status           string `json:"Status"`
	StatusMessage    string `json:"StatusMessage"`
	Thumbprint       string `json:"Thumbprint"`
	ThumbprintSHA256 string `json:"ThumbprintSHA256"`
	Subject          string `json:"Subject"`
}

func (a *MSIApplier) verifyAuthenticode(ctx context.Context, msiPath string) error {
	if err := validateSafeMSIPath(msiPath); err != nil {
		return fmt.Errorf("%w: %v", ErrAuthenticodeInvalid, err)
	}

	// msiPath is strictly validated (no control chars or shell metacharacters) and
	// single-quoted with doubled apostrophes for PowerShell literal safety.
	psCmd := fmt.Sprintf(
		"$sig = Get-AuthenticodeSignature -LiteralPath %s; "+
			"$cert = $sig.SignerCertificate; "+
			"$sha256 = ''; "+
			"if ($null -ne $cert) { try { $sha256 = [string]$cert.GetCertHashString('SHA256') } catch { $sha256 = '' } }; "+
			"[PSCustomObject]@{Status=[string]$sig.Status;StatusMessage=[string]$sig.StatusMessage;Thumbprint=if($null -ne $cert){[string]$cert.Thumbprint}else{''};ThumbprintSHA256=$sha256;Subject=if($null -ne $cert){[string]$cert.Subject}else{''}} | ConvertTo-Json -Compress",
		psSingleQuote(msiPath),
	)

	out, err := a.runVerify(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psCmd)
	if err != nil {
		return fmt.Errorf("%w: powershell verification failed: %v (%s)", ErrAuthenticodeInvalid, err, strings.TrimSpace(string(out)))
	}

	var res authenticodeResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &res); err != nil {
		return fmt.Errorf("%w: parsing Authenticode output: %v", ErrAuthenticodeInvalid, err)
	}

	if !strings.EqualFold(strings.TrimSpace(res.Status), "Valid") {
		return fmt.Errorf("%w: signature status %q (%s)", ErrAuthenticodeInvalid, res.Status, strings.TrimSpace(res.StatusMessage))
	}

	if tp := strings.TrimSpace(a.ExpectedThumbprint); tp != "" {
		wantHex, err := normalizeThumbprint(tp)
		if err != nil {
			return err
		}
		var gotRaw string
		switch len(wantHex) {
		case 40:
			gotRaw = res.Thumbprint
		case 64:
			gotRaw = res.ThumbprintSHA256
		}
		gotHex, err := normalizeThumbprint(gotRaw)
		if err != nil || len(gotHex) != len(wantHex) || subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
			return fmt.Errorf("%w: certificate thumbprint mismatch", ErrAuthenticodeInvalid)
		}
	}

	if pub := strings.TrimSpace(a.ExpectedPublisher); pub != "" {
		if !matchAuthenticodePublisher(res.Subject, pub) {
			return fmt.Errorf("%w: certificate publisher %q does not match expected %q", ErrAuthenticodeInvalid, res.Subject, pub)
		}
	}

	return nil
}

func (a *MSIApplier) collectWaitPIDs() []int {
	seen := make(map[int]bool, len(a.WaitPIDs)+1)
	var out []int
	for _, p := range a.WaitPIDs {
		if p > 0 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if a.IncludeCurrentPID {
		cur := a.pid()
		if cur > 0 && !seen[cur] {
			seen[cur] = true
			out = append(out, cur)
		}
	}
	return out
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func buildMSIHelperScript(helperDir, msiPath string, waitPIDs []int, waitTimeout time.Duration, relaunchExe, statusPath string) (string, error) {
	if err := validateSafePath(helperDir); err != nil {
		return "", fmt.Errorf("invalid helperDir: %w", err)
	}
	if err := validateSafeMSIPath(msiPath); err != nil {
		return "", fmt.Errorf("invalid msiPath: %w", err)
	}
	if relaunchExe != "" {
		if err := validateSafeExecutablePath(relaunchExe); err != nil {
			return "", fmt.Errorf("invalid relaunchExe: %w", err)
		}
	}
	if statusPath != "" {
		if err := validateSafePath(statusPath); err != nil {
			return "", fmt.Errorf("invalid statusPath: %w", err)
		}
	}

	waitSecs := int(waitTimeout.Seconds())
	if waitSecs < 1 {
		waitSecs = 1
	}

	pidElems := make([]string, 0, len(waitPIDs))
	for _, p := range waitPIDs {
		if p > 0 {
			pidElems = append(pidElems, strconv.Itoa(p))
		}
	}

	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\r\n")
	fmt.Fprintf(&b, "$helperDir = %s\r\n", psSingleQuote(helperDir))
	fmt.Fprintf(&b, "$msiPath = %s\r\n", psSingleQuote(msiPath))
	fmt.Fprintf(&b, "$waitPids = @(%s)\r\n", strings.Join(pidElems, ", "))
	fmt.Fprintf(&b, "$waitSeconds = %d\r\n", waitSecs)
	if statusPath != "" {
		fmt.Fprintf(&b, "$statusPath = %s\r\n", psSingleQuote(statusPath))
	}
	b.WriteString("try {\r\n")
	if len(pidElems) > 0 {
		b.WriteString("    foreach ($targetPid in $waitPids) {\r\n")
		b.WriteString("        $pidDeadline = [DateTime]::UtcNow.AddSeconds($waitSeconds)\r\n")
		b.WriteString("        while ([DateTime]::UtcNow -lt $pidDeadline) {\r\n")
		b.WriteString("            $p = Get-Process -Id $targetPid -ErrorAction SilentlyContinue\r\n")
		b.WriteString("            if ($null -eq $p) { break }\r\n")
		b.WriteString("            Start-Sleep -Milliseconds 250\r\n")
		b.WriteString("        }\r\n")
		b.WriteString("        if ($null -ne (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {\r\n")
		if statusPath != "" {
			b.WriteString("            Set-Content -LiteralPath $statusPath -Value (\"timeout pid=$targetPid\") -Encoding UTF8 -ErrorAction SilentlyContinue\r\n")
		}
		b.WriteString("            exit 1\r\n")
		b.WriteString("        }\r\n")
		b.WriteString("    }\r\n")
	}
	b.WriteString("    $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', ('\"' + $msiPath + '\"'), '/qn', '/norestart') -Wait -NoNewWindow -PassThru\r\n")
	if statusPath != "" {
		b.WriteString("    Set-Content -LiteralPath $statusPath -Value (\"exit=\" + $proc.ExitCode) -Encoding UTF8 -ErrorAction SilentlyContinue\r\n")
	}
	if relaunchExe != "" {
		b.WriteString("    if ($proc.ExitCode -eq 0 -or $proc.ExitCode -eq 3010) {\r\n")
		fmt.Fprintf(&b, "        Start-Process -FilePath %s\r\n", psSingleQuote(relaunchExe))
		b.WriteString("    }\r\n")
	}
	b.WriteString("} finally {\r\n")
	b.WriteString("    Remove-Item -LiteralPath $helperDir -Recurse -Force -ErrorAction SilentlyContinue\r\n")
	b.WriteString("}\r\n")
	return b.String(), nil
}

func normalizeThumbprint(raw string) (string, error) {
	cleaned := strings.NewReplacer(" ", "", ":", "", "\t", "").Replace(strings.TrimSpace(raw))
	cleaned = strings.ToUpper(cleaned)
	if len(cleaned) != 40 && len(cleaned) != 64 {
		return "", fmt.Errorf("%w: thumbprint must be 40 (SHA-1) or 64 (SHA-256) hex characters", ErrAuthenticodeInvalid)
	}
	if _, err := hex.DecodeString(cleaned); err != nil {
		return "", fmt.Errorf("%w: thumbprint is not valid hex", ErrAuthenticodeInvalid)
	}
	return cleaned, nil
}

func matchAuthenticodePublisher(subject, expected string) bool {
	subject = strings.TrimSpace(subject)
	expected = strings.TrimSpace(expected)
	if subject == "" || expected == "" {
		return false
	}
	if strings.Contains(expected, "=") {
		return strings.EqualFold(subject, expected)
	}
	cn, ok := extractDNCommonName(subject)
	return ok && strings.EqualFold(cn, expected)
}

// extractDNCommonName extracts the CN attribute value from an X.500 Subject DN
// (e.g. `CN=Acme Corp, O=Acme Corp, C=US` or `CN="Acme, Inc.", C=US`).
func extractDNCommonName(dn string) (string, bool) {
	var parts []string
	var cur strings.Builder
	inQuote := false
	escaped := false

	for i := 0; i < len(dn); i++ {
		c := dn[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if c == ',' && !inQuote {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}

	for _, part := range parts {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(kv[0]), "CN") {
			val := strings.TrimSpace(kv[1])
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = strings.ReplaceAll(val[1:len(val)-1], `""`, `"`)
			}
			return val, true
		}
	}
	return "", false
}

func validateSafePath(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafeArchivePath)
	}
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
		return fmt.Errorf("%w: UNC path not permitted: %q", ErrUnsafeArchivePath, p)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("%w: control character in path %q", ErrUnsafeArchivePath, p)
		}
		switch c {
		case '"', '`', '$', ';', '|', '&', '<', '>', '%', '*', '?', '{', '}':
			return fmt.Errorf("%w: unsafe character %q in path %q", ErrUnsafeArchivePath, c, p)
		case ':':
			// Allow ':' only as a Windows drive-letter prefix (e.g. C:\...).
			isDrive := i == 1 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
				len(p) >= 3 && (p[2] == '\\' || p[2] == '/')
			if !isDrive {
				return fmt.Errorf("%w: colon not permitted in path %q", ErrUnsafeArchivePath, p)
			}
		}
	}
	norm := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path traversal in %q", ErrUnsafeArchivePath, p)
		}
	}
	return nil
}

func isAbsoluteCrossPlatform(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	return len(p) >= 3 &&
		((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
		p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func validateSafeMSIPath(p string) error {
	if err := validateSafePath(p); err != nil {
		return err
	}
	if !strings.HasSuffix(strings.ToLower(p), ".msi") {
		return fmt.Errorf("%w: path %q must end with .msi", ErrUnsafeArchivePath, p)
	}
	return nil
}

func validateSafeExecutablePath(p string) error {
	if err := validateSafePath(p); err != nil {
		return err
	}
	if !isAbsoluteCrossPlatform(p) {
		return fmt.Errorf("%w: executable path %q must be absolute", ErrUnsafeArchivePath, p)
	}
	return nil
}

func copyRegularFile(srcPath, dstPath string, mode os.FileMode) error {
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	copyErr := copyToFile(dst, srcPath)
	closeErr := dst.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return closeErr
	}
	return nil
}
