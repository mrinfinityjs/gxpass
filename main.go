package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"gxpass/internal/crypto"
	"gxpass/internal/gui"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/storage"
)

func main() {
	// Parse command line flags
	tpmFlag := flag.Bool("tpm", false, "Enable TPM support (experimental) - encrypts memory with TPM master key")
	tpmDevice := flag.String("tpm-device", "/dev/tpm0", "TPM device path (default: /dev/tpm0)")
	flag.Parse()

	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "PANIC: %v\n", r)
			os.Exit(1)
		}
		// Clean up TPM on exit
		if *tpmFlag {
			crypto.CloseTPM()
		}
	}()

	fmt.Fprintf(os.Stderr, "Starting GXPass...\n")

	myApp := app.NewWithID("com.gxpass.app")
	fmt.Fprintf(os.Stderr, "App created\n")

	// Get debug log early to log TPM status
	debugLog := gui.GetDebugLog()

	// Initialize TPM if requested
	if *tpmFlag {
		debugLog.Add("Initializing TPM support (experimental)...")
		fmt.Fprintf(os.Stderr, "Initializing TPM support (experimental)...\n")
		if err := crypto.InitTPM(*tpmDevice); err != nil {
			debugLog.Add(fmt.Sprintf("TPM initialization FAILED: %v", err))
			debugLog.Add("Continuing without TPM support - memory will not be TPM-encrypted")
			fmt.Fprintf(os.Stderr, "Warning: Failed to initialize TPM: %v\n", err)
			fmt.Fprintf(os.Stderr, "Continuing without TPM support...\n")
		} else {
			debugLog.Add("TPM initialized successfully - memory encryption and signing enabled")
			debugLog.Add(fmt.Sprintf("TPM device: %s", *tpmDevice))
			debugLog.Add("All memory writes will be encrypted with TPM master key and signed")
			fmt.Fprintf(os.Stderr, "TPM initialized successfully - memory encryption enabled\n")
		}
	} else {
		debugLog.Add("TPM support not enabled (use --tpm flag to enable)")
	}

	// Log TPM status
	if crypto.IsTPMEnabled() {
		debugLog.Add("TPM Status: ENABLED - Memory encryption and signing active")
	} else {
		debugLog.Add("TPM Status: DISABLED - Standard memory locking only")
	}

	meta := myApp.Metadata()
	meta.Name = "GXPass"
	meta.Version = "1.0.0"

	// Set application icon
	if err := setAppIcon(myApp); err != nil {
		// Icon loading failed, but continue without it
		fmt.Fprintf(os.Stderr, "Warning: Could not load icon: %v\n", err)
	}

	fmt.Fprintf(os.Stderr, "Creating main window...\n")
	mw := gui.NewMainWindow(myApp)
	fmt.Fprintf(os.Stderr, "Main window created, calling ShowAndRun...\n")

	mw.ShowAndRun()
	fmt.Fprintf(os.Stderr, "ShowAndRun returned\n")
}

func setAppIcon(myApp fyne.App) error {
	// Get the executable directory to find assets/app.png
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exeDir := filepath.Dir(exePath)
	iconPath := filepath.Join(exeDir, "assets", "app.png")

	// Check if file exists, if not try current working directory
	if _, err := os.Stat(iconPath); os.IsNotExist(err) {
		iconPath = filepath.Join("assets", "app.png")
		if _, err := os.Stat(iconPath); os.IsNotExist(err) {
			return err
		}
	}

	// Create a URI for the icon file
	iconURI := storage.NewFileURI(iconPath)

	// Read the resource
	iconResource, err := storage.LoadResourceFromURI(iconURI)
	if err != nil {
		return err
	}

	// Set the icon
	myApp.SetIcon(iconResource)

	return nil
}
