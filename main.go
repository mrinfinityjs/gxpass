package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/storage"
	"gxpass/internal/crypto"
	"gxpass/internal/gui"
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
	
	// Initialize TPM if requested
	if *tpmFlag {
		fmt.Fprintf(os.Stderr, "Initializing TPM support (experimental)...\n")
		if err := crypto.InitTPM(*tpmDevice); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Failed to initialize TPM: %v\n", err)
			fmt.Fprintf(os.Stderr, "Continuing without TPM support...\n")
		} else {
			fmt.Fprintf(os.Stderr, "TPM initialized successfully - memory encryption enabled\n")
		}
	}
	
	myApp := app.NewWithID("com.gxpass.app")
	fmt.Fprintf(os.Stderr, "App created\n")
	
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
