// Package cobracmd provides a drop-in Cobra "update" subcommand and
// non-blocking update notice helper powered by github.com/spf13/molt.
package cobracmd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/molt"
)

// Config configures the Cobra update command and Notice helper.
type Config struct {
	// Molt is the underlying molt.Updater configuration.
	Molt molt.Config

	// Quiet suppresses non-error notice output.
	Quiet bool
	// JSON suppresses notice output when the caller is emitting JSON.
	JSON bool

	// Stdin optionally overrides confirmation prompt input (defaults to cmd.InOrStdin()).
	Stdin io.Reader
	// IsInteractive optionally overrides TTY detection for interactive confirmation prompts.
	IsInteractive func() bool
}

// New constructs a drop-in *cobra.Command ("update") with --preview, --check,
// --json, --yes, --version, and --force flags.
func New(cfg Config) *cobra.Command {
	var (
		previewFlag bool
		checkFlag   bool
		jsonFlag    bool
		yesFlag     bool
		versionFlag string
		forceFlag   bool
	)

	cmd := &cobra.Command{
		Use:          "update",
		Short:        "Update to the latest release",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			mcfg := cfg.Molt
			if strings.TrimSpace(versionFlag) != "" {
				mcfg.TargetVersion = strings.TrimSpace(versionFlag)
			}
			// --force ONLY permits overriding a go-install warning; it NEVER bypasses
			// package-database managers or Ed25519 signature verification.
			if forceFlag {
				mcfg.AllowGoInstallOverride = true
			}

			updater, err := molt.New(mcfg)
			if err != nil {
				return err
			}

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			switch {
			case checkFlag:
				return runCheck(ctx, cmd, updater, jsonFlag)
			case previewFlag:
				return runPreview(ctx, cmd, updater, jsonFlag)
			default:
				return runApply(ctx, cmd, updater, cfg, mcfg, jsonFlag, yesFlag)
			}
		},
	}

	cmd.Flags().BoolVarP(&previewFlag, "preview", "n", false, "show what would change without modifying disk")
	cmd.Flags().BoolVar(&checkFlag, "check", false, "check if an update is available without installing")
	cmd.Flags().BoolVar(&jsonFlag, "json", false, "emit machine-readable JSON output")
	cmd.Flags().BoolVarP(&yesFlag, "yes", "y", false, "skip confirmation prompt")
	cmd.Flags().StringVar(&versionFlag, "version", "", "install a specific target version")
	cmd.Flags().BoolVar(&forceFlag, "force", false, "override go install warning (never bypasses package managers or signature checks)")

	cmd.MarkFlagsMutuallyExclusive("preview", "check")

	return cmd
}

func runCheck(ctx context.Context, cmd *cobra.Command, u *molt.Updater, asJSON bool) error {
	res, err := u.Check(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), res)
	}
	out := cmd.OutOrStdout()
	switch {
	case res.UpdateAvailable:
		_, _ = fmt.Fprintf(out, "Update available: %s -> %s\n", formatVer(res.Current), formatVer(res.Latest))
	case res.Downgrade:
		_, _ = fmt.Fprintf(out, "Target version %s is older than current %s\n", formatVer(res.Latest), formatVer(res.Current))
	default:
		_, _ = fmt.Fprintf(out, "Already up to date (%s)\n", formatVer(res.Current))
	}
	if res.Manager.IsManaged() {
		_, _ = fmt.Fprintf(out, "Managed by %s (%s)\n", res.Manager.Name, res.Manager.UpgradeHint)
	}
	return nil
}

func runPreview(ctx context.Context, cmd *cobra.Command, u *molt.Updater, asJSON bool) error {
	plan, err := u.Plan(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), plan)
	}
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Preview: %s -> %s\n", formatVer(plan.Current), formatVer(plan.Target))
	if plan.Asset != nil {
		_, _ = fmt.Fprintf(out, "Asset:   %s\n", plan.Asset.Name)
	} else {
		_, _ = fmt.Fprintln(out, "Asset:   none matched")
	}
	if plan.Manager.IsManaged() {
		_, _ = fmt.Fprintf(out, "Manager: %s (%s)\n", plan.Manager.Name, plan.Manager.UpgradeHint)
	} else {
		_, _ = fmt.Fprintln(out, "Manager: unmanaged (self-updatable)")
	}
	if plan.SignatureRequired {
		_, _ = fmt.Fprintln(out, "Verify:  Ed25519 signature + SHA-256 required")
	} else {
		_, _ = fmt.Fprintln(out, "Verify:  signature verification disabled")
	}
	if !plan.CanApply && plan.BlockedReason != "" {
		_, _ = fmt.Fprintf(out, "Status:  blocked (%s)\n", plan.BlockedReason)
	} else if plan.CanApply {
		_, _ = fmt.Fprintln(out, "Status:  ready to apply (no changes written)")
	}
	return nil
}

func runApply(ctx context.Context, cmd *cobra.Command, u *molt.Updater, cfg Config, mcfg molt.Config, asJSON, yes bool) error {
	plan, err := u.Plan(ctx)
	if err != nil {
		return err
	}

	if plan.Manager.IsManaged() && (plan.Manager.Kind != molt.ManagerGoInstall || !mcfg.AllowGoInstallOverride) {
		return &molt.ManagedInstallError{Manager: plan.Manager}
	}

	if !plan.UpdateAvailable && !mcfg.AllowDowngrade {
		if plan.Downgrade {
			return fmt.Errorf("%w: target %s < current %s", molt.ErrDowngrade, plan.Target, plan.Current)
		}
		if asJSON {
			return writeJSON(cmd.OutOrStdout(), plan)
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Already up to date (%s)\n", formatVer(plan.Current))
		return nil
	}

	if !yes {
		interactive := false
		if cfg.IsInteractive != nil {
			interactive = cfg.IsInteractive()
		} else {
			interactive = molt.IsTerminal(os.Stdin) && molt.IsTerminal(os.Stderr)
		}
		if !interactive {
			return fmt.Errorf("confirmation required in non-interactive mode; re-run with --yes")
		}
		in := cfg.Stdin
		if in == nil {
			in = cmd.InOrStdin()
		}
		assetName := ""
		if plan.Asset != nil {
			assetName = " (" + plan.Asset.Name + ")"
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Update %s -> %s%s? [y/N]: ", formatVer(plan.Current), formatVer(plan.Target), assetName)
		line, readErr := bufio.NewReader(in).ReadString('\n')
		if readErr != nil && len(line) == 0 {
			return fmt.Errorf("reading confirmation: %w", readErr)
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			if !asJSON {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Update canceled.")
			}
			return nil
		}
	}

	applied, err := u.Apply(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), applied)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Updated %s -> %s (sha256=%s, verified=%t)\n",
		formatVer(applied.PreviousVersion), formatVer(applied.NewVersion), applied.SHA256, applied.SignatureVerified)
	return nil
}

// Notice prints a single muted update line to errOut when a cached update is available.
// It is automatically suppressed (zero network calls, zero output) when Quiet or JSON
// is set, when errOut is not a terminal, in CI, under NO_UPDATE_CHECK, or on dev builds.
func Notice(errOut io.Writer, cfg Config) {
	if errOut == nil || cfg.Quiet || cfg.JSON {
		return
	}

	isTTY := false
	if cfg.Molt.IsTerminal != nil {
		isTTY = cfg.Molt.IsTerminal()
	} else {
		isTTY = molt.IsTerminal(errOut)
	}
	getenv := cfg.Molt.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	if molt.ShouldSkipCheck(cfg.Molt.AppName, cfg.Molt.CurrentVersion, isTTY, getenv) {
		return
	}

	mcfg := cfg.Molt
	mcfg.IsTerminal = func() bool { return isTTY }
	updater, err := molt.New(mcfg)
	if err != nil {
		return
	}

	res, err := updater.CheckCached(context.Background())
	if err != nil || res == nil || !res.UpdateAvailable || res.Latest.IsZero() {
		return
	}

	app := strings.TrimSpace(mcfg.AppName)
	if app == "" {
		app = "app"
	}
	_, _ = fmt.Fprintf(errOut, "Update available: %s -> %s (run \"%s update\")\n",
		formatVer(res.Current), formatVer(res.Latest), app)
}

func formatVer(v molt.Version) string {
	if v.IsZero() {
		return "unknown"
	}
	return v.String()
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
