package gui

import (
	"bytes"
	"image/png"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	fynestorage "fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"gxpass/internal/storage"
)

// TwoFATab represents the 2FA management tab
type TwoFATab struct {
	window            fyne.Window
	loadedKeyLabel    *widget.Label
	twoFAList         *widget.List
	entries           []*TwoFAEntryDisplay
	selectedIndex     int
	add2FABtn         *widget.Button
	generateQRBtn     *widget.Button
	loadedKeyPath     string
	loadedKeyPassword string
	loadedKeyFullPath string
	updateTimer       *time.Timer
}

// TwoFAEntryDisplay represents a 2FA entry in the UI
type TwoFAEntryDisplay struct {
	Name         string
	Issuer       string
	Code         string
	TimeLeft     int  // Seconds remaining in current period
	Secret       string // Stored for code generation
	Filename     string
	lastTimeStep int64 // Track when code was last generated
}

// NewTwoFATab creates a new 2FA tab
func NewTwoFATab(window fyne.Window) fyne.CanvasObject {
	tft := &TwoFATab{
		window: window,
	}
	return tft.buildUI()
}

func (tft *TwoFATab) buildUI() fyne.CanvasObject {
	// Loaded key label
	tft.loadedKeyLabel = widget.NewLabel("No key loaded")
	
	// 2FA list
	tft.twoFAList = widget.NewList(
		func() int {
			return len(tft.entries)
		},
		func() fyne.CanvasObject {
			// Create template with name, issuer, code, and time left
			nameLabel := widget.NewLabel("Name")
			nameLabel.TextStyle = fyne.TextStyle{Bold: true}
			issuerLabel := widget.NewLabel("Issuer")
			codeLabel := widget.NewLabel("000000")
			codeLabel.TextStyle = fyne.TextStyle{Bold: true, Monospace: true}
			timeLabel := widget.NewLabel("30s")
			
			return container.NewVBox(
				container.NewHBox(nameLabel, widget.NewLabel(" - "), issuerLabel),
				container.NewHBox(codeLabel, widget.NewLabel(" ("), timeLabel, widget.NewLabel(")")),
			)
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id >= widget.ListItemID(len(tft.entries)) {
				return
			}
			entry := tft.entries[id]
			box := obj.(*fyne.Container)
			
			// Update name and issuer
			nameBox := box.Objects[0].(*fyne.Container)
			nameLabel := nameBox.Objects[0].(*widget.Label)
			issuerLabel := nameBox.Objects[2].(*widget.Label)
			nameLabel.SetText(entry.Name)
			if entry.Issuer != "" {
				issuerLabel.SetText(entry.Issuer)
			} else {
				issuerLabel.SetText("")
			}
			
			// Update code and time
			codeBox := box.Objects[1].(*fyne.Container)
			codeLabel := codeBox.Objects[0].(*widget.Label)
			timeLabel := codeBox.Objects[2].(*widget.Label)
			codeLabel.SetText(entry.Code)
			timeLabel.SetText(fmt.Sprintf("%ds", entry.TimeLeft))
		},
	)
	tft.twoFAList.OnSelected = func(id widget.ListItemID) {
		tft.selectedIndex = int(id)
		tft.updateButtons()
	}
	tft.selectedIndex = -1
	
	// Buttons
	tft.add2FABtn = widget.NewButton("+ Add 2FA", func() {
		tft.add2FA()
	})
	
	// Generate QR Code button (shown when entry is selected)
	tft.generateQRBtn = widget.NewButton("Generate QR Code", func() {
		tft.generateQRCode()
	})
	tft.generateQRBtn.Hide()
	
	// Key refresh button
	keyRefreshBtn := widget.NewButton("🔄", func() {
		tft.promptForKeyOnLaunch()
	})
	
	// Refresh button
	refreshBtn := widget.NewButton("Refresh", func() {
		tft.refresh2FAList()
	})
	
	// Layout
	topContainer := container.NewVBox(
		container.NewBorder(nil, nil, widget.NewLabel("Loaded Key:"), keyRefreshBtn, tft.loadedKeyLabel),
		refreshBtn,
	)
	
	buttonContainer := container.NewHBox(tft.add2FABtn, tft.generateQRBtn)
	
	content := container.NewBorder(
		topContainer,
		buttonContainer,
		nil,
		nil,
		tft.twoFAList,
	)
	
	// Initial refresh (will be empty if no key loaded)
	tft.refresh2FAList()
	
	// Don't prompt on launch - only prompt when tab is selected
	// This will be handled by checkAndPromptForKey()
	
	// Start update timer
	tft.startUpdateTimer()
	
	return content
}

// startUpdateTimer starts a timer to update countdown every second
// Note: TOTP codes only change every 30 seconds, but the countdown updates every second
func (tft *TwoFATab) startUpdateTimer() {
	if tft.updateTimer != nil {
		tft.updateTimer.Stop()
	}
	
	tft.updateTimer = time.NewTimer(1 * time.Second)
	go func() {
		for range tft.updateTimer.C {
			tft.updateCodes() // Updates countdown every second, regenerates code only when time step changes
			tft.updateTimer.Reset(1 * time.Second)
		}
	}()
}

// updateCodes updates all 2FA codes and time remaining
// Codes only change every 30 seconds (TOTP period), but countdown updates every second
func (tft *TwoFATab) updateCodes() {
	if tft.loadedKeyPassword == "" {
		return
	}
	
	// Calculate current time step (TOTP period is 30 seconds)
	now := time.Now().Unix()
	period := int64(30)
	timeStep := now / period
	nextStep := (timeStep + 1) * period
	timeLeft := int(nextStep - now)
	
	// Update each entry
	for _, entry := range tft.entries {
		// Only regenerate code if time step changed (new 30-second period started)
		// This ensures the code stays the same for the full 30 seconds
		currentTimeStep := now / period
		if entry.lastTimeStep != currentTimeStep || entry.Code == "" || entry.Code == "ERROR" {
			code, err := totp.GenerateCode(entry.Secret, time.Now())
			if err != nil {
				entry.Code = "ERROR"
				entry.TimeLeft = 0
				entry.lastTimeStep = 0
				continue
			}
			entry.Code = code
			entry.lastTimeStep = currentTimeStep
		}
		
		// Always update the time remaining countdown (this updates every second)
		// The code itself stays the same for the entire 30-second period
		entry.TimeLeft = timeLeft
	}
	
	// Refresh the list display
	tft.twoFAList.Refresh()
}

// refresh2FAList refreshes the list of 2FA entries
func (tft *TwoFATab) refresh2FAList() {
	if tft.loadedKeyPassword == "" {
		tft.entries = []*TwoFAEntryDisplay{}
		tft.twoFAList.Refresh()
		return
	}
	
	files, err := storage.List2FAFiles()
	if err != nil {
		dialog.ShowError(err, tft.window)
		return
	}
	
	tft.entries = []*TwoFAEntryDisplay{}
	for _, filename := range files {
		entry, err := storage.Load2FA(filename, []byte(tft.loadedKeyPassword))
		if err != nil {
			// Skip entries that can't be decrypted
			continue
		}
		
		// Generate initial code
		code, err := totp.GenerateCode(entry.Secret, time.Now())
		if err != nil {
			continue
		}
		
		// Calculate time remaining
		now := time.Now().Unix()
		period := int64(30)
		timeStep := now / period
		nextStep := (timeStep + 1) * period
		timeLeft := int(nextStep - now)
		
		tft.entries = append(tft.entries, &TwoFAEntryDisplay{
			Name:         entry.Name,
			Issuer:       entry.Issuer,
			Code:         code,
			TimeLeft:     timeLeft,
			Secret:       entry.Secret,
			Filename:     filename,
			lastTimeStep: timeStep,
		})
	}
	
	tft.twoFAList.Refresh()
}

// promptForKeyOnLaunch prompts user to load a key file on application launch
func (tft *TwoFATab) promptForKeyOnLaunch() {
	// Ensure directories exist
	if err := storage.EnsureDirectories(); err != nil {
		dialog.ShowError(err, tft.window)
		return
	}
	
	// Get keys directory
	keysDir, err := storage.GetKeysDir()
	if err != nil {
		dialog.ShowError(err, tft.window)
		return
	}
	
	// Convert keys directory to ListableURI
	keysURI := fynestorage.NewFileURI(keysDir)
	listableURI, err := fynestorage.ListerForURI(keysURI)
	if err != nil {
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
		showKeyPasswordDialog(tft.window, keyFilePath, func(password string) {
			tft.loadedKeyPath = relPath
			tft.loadedKeyPassword = password
			tft.loadedKeyFullPath = keyFilePath
			tft.loadedKeyLabel.SetText(filepath.Base(keyFilePath))
			tft.refresh2FAList()
		}, func() {
			// On failure, allow user to select different key
			tft.promptForKeyOnLaunch()
		})
	}, tft.window)
	
	// Set the starting location to keys directory if we have a listable URI
	if listableURI != nil {
		fileDialog.SetLocation(listableURI)
	}
	fileDialog.Show()
}

// checkAndPromptForKey checks if key is loaded and prompts if not
func (tft *TwoFATab) checkAndPromptForKey() {
	if tft.loadedKeyPath == "" || tft.loadedKeyPassword == "" {
		tft.promptForKeyOnLaunch()
	}
}

// updateButtons updates button visibility based on selection
func (tft *TwoFATab) updateButtons() {
	if tft.selectedIndex >= 0 && tft.selectedIndex < len(tft.entries) {
		tft.generateQRBtn.Show()
	} else {
		tft.generateQRBtn.Hide()
	}
}

// generateQRCode generates and displays a QR code for the selected 2FA entry
func (tft *TwoFATab) generateQRCode() {
	if tft.selectedIndex < 0 || tft.selectedIndex >= len(tft.entries) {
		dialog.ShowInformation("Error", "Please select a 2FA entry", tft.window)
		return
	}
	
	entry := tft.entries[tft.selectedIndex]
	
	// Create TOTP key
	key, err := otp.NewKeyFromURL(fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s", 
		entry.Name, entry.Secret, entry.Issuer))
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to create TOTP key: %w", err), tft.window)
		return
	}
	
	// Generate QR code image
	qrCode, err := key.Image(256, 256)
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to generate QR code: %w", err), tft.window)
		return
	}
	
	// Convert image to bytes for Fyne
	var buf bytes.Buffer
	err = png.Encode(&buf, qrCode)
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to encode QR code: %w", err), tft.window)
		return
	}
	
	// Create Fyne resource from image bytes
	qrResource := fyne.NewStaticResource("qr.png", buf.Bytes())
	
	// Create dialog to show QR code
	showQRCodeDialog(tft.window, entry.Name, qrResource)
}

// showQRCodeDialog displays a QR code in a dialog
func showQRCodeDialog(window fyne.Window, name string, qrResource fyne.Resource) {
	qrImage := canvas.NewImageFromResource(qrResource)
	qrImage.FillMode = canvas.ImageFillContain
	qrImage.SetMinSize(fyne.NewSize(256, 256))
	
	nameLabel := widget.NewLabel(fmt.Sprintf("Scan this QR code to add '%s' to your authenticator app", name))
	nameLabel.Wrapping = fyne.TextWrapWord
	
	content := container.NewVBox(
		nameLabel,
		container.NewCenter(qrImage),
	)
	
	var dialogWindow fyne.Window
	closeBtn := widget.NewButton("Close", func() {
		dialogWindow.Close()
	})
	
	buttonContainer := container.NewHBox(closeBtn)
	fullContent := container.NewVBox(
		container.NewPadded(content),
		buttonContainer,
	)
	
	dialogWindow = fyne.CurrentApp().NewWindow("QR Code - " + name)
	dialogWindow.Resize(fyne.NewSize(350, 400))
	dialogWindow.CenterOnScreen()
	dialogWindow.SetContent(fullContent)
	dialogWindow.Show()
}

// add2FA adds a new 2FA entry
func (tft *TwoFATab) add2FA() {
	// Check if key is loaded, prompt if not
	tft.checkAndPromptForKey()
	if tft.loadedKeyPath == "" || tft.loadedKeyPassword == "" {
		return // User cancelled key loading
	}
	
	showAdd2FADialog(tft.window, func(name, secret, issuer string) {
		// Store 2FA entry
		if err := storage.Store2FA(name, secret, issuer, []byte(tft.loadedKeyPassword)); err != nil {
			dialog.ShowError(fmt.Errorf("failed to store 2FA: %w", err), tft.window)
			return
		}
		dialog.ShowInformation("Success", "2FA entry stored successfully", tft.window)
		tft.refresh2FAList()
	})
}

// showAdd2FADialog shows a dialog to add a new 2FA entry
func showAdd2FADialog(window fyne.Window, callback func(name, secret, issuer string)) {
	nameLabel := widget.NewLabel("Name:")
	nameEntry := widget.NewEntry()
	nameEntry.SetPlaceHolder("Enter name (e.g., Gmail, GitHub)...")
	
	secretLabel := widget.NewLabel("Secret Key:")
	secretEntry := widget.NewEntry()
	secretEntry.SetPlaceHolder("Enter Base32 secret key...")
	
	issuerLabel := widget.NewLabel("Issuer (optional):")
	issuerEntry := widget.NewEntry()
	issuerEntry.SetPlaceHolder("Enter issuer (e.g., Google, GitHub)...")
	
	form := container.NewVBox(
		nameLabel,
		nameEntry,
		secretLabel,
		secretEntry,
		issuerLabel,
		issuerEntry,
	)
	
	var dialogWindow fyne.Window
	
	okBtn := widget.NewButton("OK", func() {
		name := nameEntry.Text
		secret := secretEntry.Text
		issuer := issuerEntry.Text
		
		if name == "" || secret == "" {
			dialog.ShowInformation("Error", "Please enter name and secret key", window)
			return
		}
		
		// Validate secret key (should be Base32)
		// Remove spaces and convert to uppercase
		secret = strings.ReplaceAll(secret, " ", "")
		secret = strings.ReplaceAll(secret, "-", "")
		secret = strings.ToUpper(secret)
		
		// Try to validate it's a valid TOTP secret
		_, err := otp.NewKeyFromURL(fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s", name, secret, issuer))
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid secret key: %w", err), window)
			return
		}
		
		dialogWindow.Close()
		callback(name, secret, issuer)
	})
	
	cancelBtn := widget.NewButton("Cancel", func() {
		dialogWindow.Close()
	})
	
	buttonContainer := container.NewHBox(okBtn, cancelBtn)
	content := container.NewVBox(
		container.NewPadded(form),
		buttonContainer,
	)
	
	dialogWindow = fyne.CurrentApp().NewWindow("Add 2FA")
	dialogWindow.Resize(fyne.NewSize(500, 250))
	dialogWindow.CenterOnScreen()
	dialogWindow.SetContent(content)
	dialogWindow.Show()
}
