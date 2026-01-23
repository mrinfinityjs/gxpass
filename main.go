package main

import (
	"fmt"
	"os"
	"path/filepath"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/storage"
	"gxpass/internal/gui"
)

func main() {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "PANIC: %v\n", r)
			os.Exit(1)
		}
	}()

	fmt.Fprintf(os.Stderr, "Starting GXPass...\n")
	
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
