package gui

import (
	"fmt"
	"os"
	"path/filepath"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	fynestorage "fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"
	"gxpass/internal/crypto"
	"gxpass/internal/storage"
)

// MainTab represents the main password management tab
type MainTab struct {
	window           fyne.Window
	loadedKeyLabel   *widget.Label
	fileList         *widget.List
	files            []string
	selectedIndex    int
	loadPassBtn      *widget.Button
	storePassBtn     *widget.Button
	generateKeyBtn   *widget.Button
	loadedKeyPath     string
	loadedKeyPassword string
	loadedKeyFullPath string // Store full path for verification
}

// NewMainTab creates a new main tab
func NewMainTab(window fyne.Window) fyne.CanvasObject {
	mt := &MainTab{
		window: window,
	}
	return mt.buildUI()
}

func (mt *MainTab) buildUI() fyne.CanvasObject {
	fmt.Fprintf(os.Stderr, "MainTab.buildUI: Starting...\n")
	// Loaded key label
	mt.loadedKeyLabel = widget.NewLabel("No key loaded")
	fmt.Fprintf(os.Stderr, "MainTab.buildUI: Created label\n")
	
	// File list
	mt.fileList = widget.NewList(
		func() int {
			return len(mt.files)
		},
		func() fyne.CanvasObject {
			return widget.NewLabel("template")
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			obj.(*widget.Label).SetText(mt.files[id])
		},
	)
	mt.fileList.OnSelected = func(id widget.ListItemID) {
		mt.selectedIndex = int(id)
	}
	mt.selectedIndex = -1
	
	// Buttons
	mt.loadPassBtn = widget.NewButton("Load Pass", func() {
		mt.loadPassword()
	})
	
	mt.storePassBtn = widget.NewButton("Store Pass", func() {
		mt.storePassword()
	})
	
	mt.generateKeyBtn = widget.NewButton("Generate Key", func() {
		mt.generateKey()
	})
	
	buttonContainer := container.NewHBox(mt.loadPassBtn, mt.storePassBtn, mt.generateKeyBtn)
	
	// Refresh button
	refreshBtn := widget.NewButton("Refresh", func() {
		mt.refreshFileList()
	})
	
	// Key refresh button
	keyRefreshBtn := widget.NewButton("🔄", func() {
		mt.promptForKeyOnLaunch()
	})
	
	// Layout
	topContainer := container.NewVBox(
		container.NewBorder(nil, nil, widget.NewLabel("Loaded Key:"), keyRefreshBtn, mt.loadedKeyLabel),
		refreshBtn,
	)
	
	content := container.NewBorder(
		topContainer,
		buttonContainer,
		nil,
		nil,
		mt.fileList,
	)
	
	// Initial refresh
	mt.refreshFileList()
	
	// Note: Prompt for key will be done after window is shown (in main_window.go)
	
	return content
}

// IsKeyLoaded returns true if a key is currently loaded
func (mt *MainTab) IsKeyLoaded() bool {
	return mt.loadedKeyPath != "" && mt.loadedKeyPassword != ""
}

// promptForKeyOnLaunch prompts user to load a key file on application launch
func (mt *MainTab) promptForKeyOnLaunch() {
	// Ensure directories exist
	if err := storage.EnsureDirectories(); err != nil {
		dialog.ShowError(err, mt.window)
		return
	}
	
	// Get keys directory
	keysDir, err := storage.GetKeysDir()
	if err != nil {
		dialog.ShowError(err, mt.window)
		return
	}
	
	// Convert keys directory to ListableURI
	keysURI := fynestorage.NewFileURI(keysDir)
	listableURI, err := fynestorage.ListerForURI(keysURI)
	if err != nil {
		// If we can't get a listable URI, just use the regular URI
		listableURI = nil
	}
	
	// Create file dialog with keys directory as starting location
	fileDialog := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			return
		}
		if reader == nil {
			return
		}
		defer reader.Close()
		
		keyFilePath := reader.URI().Path()
		
		// Get relative path for storage
		keysDir, _ := storage.GetKeysDir()
		relPath, err := filepath.Rel(keysDir, keyFilePath)
		if err != nil {
			relPath = filepath.Base(keyFilePath)
		}
		
		// Now prompt for password with retry
		showKeyPasswordDialog(mt.window, keyFilePath, func(password string) {
			mt.loadedKeyPath = relPath
			mt.loadedKeyPassword = password
			mt.loadedKeyFullPath = keyFilePath
			mt.loadedKeyLabel.SetText(filepath.Base(keyFilePath))
		}, func() {
			// On failure, allow user to select different key
			mt.promptForKeyOnLaunch()
		})
	}, mt.window)
	
	// Set the starting location to keys directory if we have a listable URI
	if listableURI != nil {
		fileDialog.SetLocation(listableURI)
	}
	fileDialog.Show()
}

// showKeyPasswordDialog shows a dialog to get only the key password with retry on failure
func showKeyPasswordDialog(window fyne.Window, keyFilePath string, callback func(password string), onFailure func()) {
	var tryPassword func()
	
	tryPassword = func() {
		passwordLabel := widget.NewLabel("Key Password:")
		passwordEntry := widget.NewPasswordEntry()
		passwordEntry.SetPlaceHolder("Enter key password...")
		
		// Error label (initially hidden)
		errorLabel := widget.NewLabel("")
		errorLabel.Hide()
		
		form := container.NewVBox(
			passwordLabel,
			passwordEntry,
			errorLabel,
		)
		
		var dialogWindow fyne.Window
		
		okBtn := widget.NewButton("OK", func() {
			password := passwordEntry.Text
			if password == "" {
				errorLabel.SetText("Please enter the key password")
				errorLabel.Show()
				return
			}
			
			// Verify password by trying to decrypt the key file
			keyFileName := filepath.Base(keyFilePath)
			_, err := storage.LoadPrivateKey(keyFileName, []byte(password))
			if err != nil {
				// Password incorrect - show error in the same dialog
				errorLabel.SetText("Incorrect password, please try again")
				errorLabel.Show()
				passwordEntry.SetText("") // Clear password field
				return
			}
			
			// Password correct
			dialogWindow.Close()
			callback(password)
		})
		
		cancelBtn := widget.NewButton("Cancel", func() {
			dialogWindow.Close()
			if onFailure != nil {
				onFailure()
			}
		})
		
		buttonContainer := container.NewHBox(okBtn, cancelBtn)
		content := container.NewVBox(form, buttonContainer)
		
		// Create a custom window for this dialog
		dialogWindow = fyne.CurrentApp().NewWindow("Enter Key Password")
		dialogWindow.Resize(fyne.NewSize(450, 200))
		dialogWindow.CenterOnScreen()
		dialogWindow.SetContent(container.NewPadded(content))
		dialogWindow.Show()
	}
	
	tryPassword()
}

// showKeyFilePasswordDialog shows a dialog to get key file and password
func showKeyFilePasswordDialog(window fyne.Window, callback func(keyFile, password string)) {
	// Ensure directories exist
	if err := storage.EnsureDirectories(); err != nil {
		dialog.ShowError(err, window)
		return
	}
	
	// Get keys directory
	keysDir, err := storage.GetKeysDir()
	if err != nil {
		dialog.ShowError(err, window)
		return
	}
	
	// Convert keys directory to ListableURI
	keysURI := fynestorage.NewFileURI(keysDir)
	listableURI, err := fynestorage.ListerForURI(keysURI)
	if err != nil {
		listableURI = nil
	}
	
	keyFileEntry := widget.NewEntry()
	keyFileEntry.SetPlaceHolder("Enter key file path...")
	
	browseBtn := widget.NewButton("Browse", func() {
		// Create file dialog with keys directory as starting location
		fileDialog := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil || reader == nil {
				return
			}
			defer reader.Close()
			keyFileEntry.SetText(reader.URI().Path())
		}, window)
		if listableURI != nil {
			fileDialog.SetLocation(listableURI)
		}
		fileDialog.Show()
	})
	
	keyPasswordLabel := widget.NewLabel("Key Password:")
	keyPasswordEntry := widget.NewPasswordEntry()
	keyPasswordEntry.SetPlaceHolder("Enter key password...")
	
	// Create proper layout with labels above entries
	keyFileLabel := widget.NewLabel("Key File:")
	keyFileContainer := container.NewVBox(
		keyFileLabel,
		container.NewBorder(nil, nil, nil, browseBtn, keyFileEntry),
	)
	
	keyPasswordContainer := container.NewVBox(
		keyPasswordLabel,
		keyPasswordEntry,
	)
	
	// Create custom window for better layout control
	dialogWindow := fyne.CurrentApp().NewWindow("Select Private Key")
	dialogWindow.Resize(fyne.NewSize(550, 250))
	dialogWindow.CenterOnScreen()
	
	okBtn := widget.NewButton("OK", func() {
		keyFile := keyFileEntry.Text
		password := keyPasswordEntry.Text
		if keyFile == "" || password == "" {
			dialog.ShowInformation("Error", "Please provide both key file and password", window)
			return
		}
		callback(keyFile, password)
		dialogWindow.Close()
	})
	
	cancelBtn := widget.NewButton("Cancel", func() {
		dialogWindow.Close()
	})
	
	buttonContainer := container.NewHBox(okBtn, cancelBtn)
	content := container.NewVBox(
		container.NewPadded(keyFileContainer),
		container.NewPadded(widget.NewSeparator()),
		container.NewPadded(keyPasswordContainer),
		buttonContainer,
	)
	
	dialogWindow.SetContent(content)
	dialogWindow.Show()
}

func (mt *MainTab) refreshFileList() {
	// If no key is loaded, don't show any files
	if mt.loadedKeyPassword == "" {
		mt.files = []string{}
		mt.fileList.Refresh()
		return
	}
	
	files, err := storage.ListPasswordFiles()
	if err != nil {
		dialog.ShowError(err, mt.window)
		return
	}
	
	// Filter out files that can't be decrypted with the current key
	validFiles := []string{}
	for _, filename := range files {
		_, err := storage.LoadPassword(filename, []byte(mt.loadedKeyPassword))
		if err != nil {
			// Skip files that can't be decrypted
			continue
		}
		validFiles = append(validFiles, filename)
	}
	
	mt.files = validFiles
	mt.fileList.Refresh()
}

func (mt *MainTab) loadPassword() {
	if mt.selectedIndex < 0 || mt.selectedIndex >= len(mt.files) {
		dialog.ShowInformation("Error", "Please select a file from the list", mt.window)
		return
	}
	
	filename := mt.files[mt.selectedIndex]
	
	// Check if key is already loaded
	if mt.loadedKeyPath != "" && mt.loadedKeyPassword != "" {
		// Use loaded key with retry on failure
		var tryLoad func()
		tryLoad = func() {
			entry, err := storage.LoadPassword(filename, []byte(mt.loadedKeyPassword))
			if err != nil {
				// Decryption failed - password might be wrong, re-prompt
				dialog.ShowError(fmt.Errorf("failed to load password: %w", err), mt.window)
			// Re-prompt for password
			keyFilePath := mt.loadedKeyFullPath
			if keyFilePath == "" {
				keysDir, _ := storage.GetKeysDir()
				keyFilePath = filepath.Join(keysDir, mt.loadedKeyPath)
			}
			showKeyPasswordDialog(mt.window, keyFilePath, func(password string) {
				mt.loadedKeyPassword = password
				// Try loading again
				tryLoad()
			}, nil)
				return
			}
			showPasswordDisplay(mt.window, entry.Name, entry.Password)
		}
		tryLoad()
		return
	}
	
	// Prompt for key file and password
	showKeyFilePasswordDialog(mt.window, func(keyFile, keyPassword string) {
		// Update loaded key
		keysDir, _ := storage.GetKeysDir()
		relPath, err := filepath.Rel(keysDir, keyFile)
		if err != nil {
			relPath = filepath.Base(keyFile)
		}
		mt.loadedKeyPath = relPath
		mt.loadedKeyPassword = keyPassword
		mt.loadedKeyFullPath = keyFile
		mt.loadedKeyLabel.SetText(filepath.Base(keyFile))
		
		// Load and decrypt with retry
		var tryLoad func()
		tryLoad = func() {
			entry, err := storage.LoadPassword(filename, []byte(keyPassword))
			if err != nil {
				// Decryption failed - password might be wrong, re-prompt
				dialog.ShowError(fmt.Errorf("failed to load password: %w", err), mt.window)
				showKeyPasswordDialog(mt.window, keyFile, func(newPassword string) {
					mt.loadedKeyPassword = newPassword
					keyPassword = newPassword
					tryLoad()
				}, nil)
				return
			}
			showPasswordDisplay(mt.window, entry.Name, entry.Password)
		}
		tryLoad()
	})
}

func (mt *MainTab) storePassword() {
	showStorePasswordWindow(mt.window, func(name, password string) {
		// Check if key is already loaded
		if mt.loadedKeyPath != "" && mt.loadedKeyPassword != "" {
			// Use loaded key
			if err := storage.StorePassword(name, password, []byte(mt.loadedKeyPassword)); err != nil {
				dialog.ShowError(fmt.Errorf("failed to store password: %w", err), mt.window)
				return
			}
			dialog.ShowInformation("Success", "Password stored successfully", mt.window)
			mt.refreshFileList()
			return
		}
		
		// Prompt for key file and password
		showKeyFilePasswordDialog(mt.window, func(keyFile, keyPassword string) {
			// Update loaded key
			mt.loadedKeyPath = keyFile
			mt.loadedKeyPassword = keyPassword
			mt.loadedKeyLabel.SetText(filepath.Base(keyFile))
			
			// Store password
			if err := storage.StorePassword(name, password, []byte(keyPassword)); err != nil {
				dialog.ShowError(fmt.Errorf("failed to store password: %w", err), mt.window)
				return
			}
			
			dialog.ShowInformation("Success", "Password stored successfully", mt.window)
			mt.refreshFileList()
		})
	})
}

func (mt *MainTab) generateKey() {
	showGenerateKeyWindow(mt.window, func(name, password string) {
		// Generate ed25519 key
		privateKey, _, err := crypto.GenerateEd25519Key()
		if err != nil {
			dialog.ShowError(fmt.Errorf("failed to generate key: %w", err), mt.window)
			return
		}
		
		// Encrypt and store
		encryptedKey, err := crypto.EncryptPrivateKey(privateKey, []byte(password))
		if err != nil {
			dialog.ShowError(fmt.Errorf("failed to encrypt key: %w", err), mt.window)
			return
		}
		
		// Store the encrypted key
		if err := storage.StorePrivateKey(name, encryptedKey, []byte(password)); err != nil {
			dialog.ShowError(fmt.Errorf("failed to store key: %w", err), mt.window)
			return
		}
		
		// Update loaded key label
		keysDir, _ := storage.GetKeysDir()
		keyFile := filepath.Join(keysDir, storage.SanitizeFilename(name)+".gxp")
		mt.loadedKeyLabel.SetText(filepath.Base(keyFile))
		
		dialog.ShowInformation("Success", "Private key generated and stored successfully", mt.window)
	})
}

// showGenerateKeyWindow shows a window to generate a new key
func showGenerateKeyWindow(parent fyne.Window, onGenerate func(name, password string)) {
	window := fyne.CurrentApp().NewWindow("Generate Private Key")
	window.Resize(fyne.NewSize(400, 250))
	window.CenterOnScreen()
	
	nameEntry := widget.NewEntry()
	nameEntry.SetPlaceHolder("Enter key name...")
	
	passwordEntry := widget.NewPasswordEntry()
	passwordEntry.SetPlaceHolder("Enter password to encrypt key...")
	
	confirmPasswordEntry := widget.NewPasswordEntry()
	confirmPasswordEntry.SetPlaceHolder("Confirm password...")
	
	generateBtn := widget.NewButton("Generate", func() {
		name := nameEntry.Text
		password := passwordEntry.Text
		confirmPassword := confirmPasswordEntry.Text
		
		if name == "" {
			dialog.ShowInformation("Error", "Please enter a key name", window)
			return
		}
		
		if password == "" {
			dialog.ShowInformation("Error", "Please enter a password", window)
			return
		}
		
		if password != confirmPassword {
			dialog.ShowInformation("Error", "Passwords do not match", window)
			return
		}
		
		onGenerate(name, password)
		window.Close()
	})
	
	cancelBtn := widget.NewButton("Cancel", func() {
		window.Close()
	})
	
	form := container.NewVBox(
		widget.NewForm(
			widget.NewFormItem("Key Name", nameEntry),
			widget.NewFormItem("Password", passwordEntry),
			widget.NewFormItem("Confirm Password", confirmPasswordEntry),
		),
		container.NewHBox(generateBtn, cancelBtn),
	)
	
	window.SetContent(form)
	window.Show()
}
