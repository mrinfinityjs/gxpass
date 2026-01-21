package main

import (
	"os"
	"path/filepath"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/storage"
	"gxpass/internal/gui"
)

func main() {
	myApp := app.NewWithID("com.gxpass.app")
	meta := myApp.Metadata()
	meta.Name = "GXPass"
	meta.Version = "1.0.0"

	// Set application icon
	if err := setAppIcon(myApp); err != nil {
		// Icon loading failed, but continue without it
		_ = err
	}

	gui.NewMainWindow(myApp).ShowAndRun()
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
