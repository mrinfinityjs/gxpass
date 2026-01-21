package gui

import (
	"crypto/sha256"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
	"gxpass/internal/clipboard"
	"time"
)

// passwordDisplayWindow manages the password display window
type passwordDisplayWindow struct {
	window        fyne.Window
	name          string
	password      string
	passwordHash  []byte
	showPassword  bool
	passwordEntry fyne.CanvasObject
}

// showPasswordDisplay shows a window displaying a password with copy and show/hide features
func showPasswordDisplay(parent fyne.Window, name, password string) {
	// Calculate password hash (for clipboard verification)
	passwordHash := sha256.Sum256([]byte(password))
	
	pdw := &passwordDisplayWindow{
		window:       fyne.CurrentApp().NewWindow("Password Details"),
		name:         name,
		password:     password,
		passwordHash: passwordHash[:],
		showPassword: false,
	}
	
	pdw.window.Resize(fyne.NewSize(600, 350))
	pdw.window.CenterOnScreen()
	pdw.buildUI()
	pdw.window.Show()
	
	// Clear password from memory when window closes
	pdw.window.SetOnClosed(func() {
		// Clear password string (Go's GC will handle it, but we make it explicit)
		pdw.password = ""
	})
}

func (pdw *passwordDisplayWindow) buildUI() {
	// Name display
	nameLabel := widget.NewLabel("Name:")
	nameValue := widget.NewLabel(pdw.name)
	nameContainer := container.NewVBox(nameLabel, nameValue)
	
	// Password display (hidden by default)
	// Use RichText for bold "Pass" label
	passLabel := widget.NewRichTextFromMarkdown("**Pass**")
	if pdw.passwordEntry == nil {
		// First time, create password entry
		pwdEntry := widget.NewPasswordEntry()
		pwdEntry.SetText(pdw.password)
		pwdEntry.Disable()
		pdw.passwordEntry = pwdEntry
	} else {
		// Update existing entry
		if pdw.showPassword {
			newEntry := widget.NewEntry()
			newEntry.SetText(pdw.password)
			newEntry.Disable()
			pdw.passwordEntry = newEntry
		} else {
			newEntry := widget.NewPasswordEntry()
			newEntry.SetText(pdw.password)
			newEntry.Disable()
			pdw.passwordEntry = newEntry
		}
	}
	
	// Clipboard notice
	clipboardNotice := widget.NewLabel("Note: Clipboard will be cleared in 30 seconds after copying")
	clipboardNotice.Wrapping = fyne.TextWrapWord
	
	// Show/hide toggle button
	eyeBtnText := "👁 Show"
	if pdw.showPassword {
		eyeBtnText = "👁 Hide"
	}
	eyeBtn := widget.NewButton(eyeBtnText, func() {
		pdw.togglePasswordVisibility()
		pdw.buildUI() // Rebuild UI
	})
	
	// Copy button
	copyBtn := widget.NewButton("📋 Copy Password", func() {
		clipboard.CopyWithAutoErase(pdw.window, pdw.password, pdw.passwordHash, 30*time.Second)
	})
	
	// Close button
	closeBtn := widget.NewButton("Close", func() {
		pdw.password = "" // Clear password
		pdw.window.Close()
	})
	
	// Password entry with eye button on the right
	passwordEntryContainer := container.NewBorder(nil, nil, nil, eyeBtn, pdw.passwordEntry)
	
	passwordContainer := container.NewVBox(
		passLabel,
		passwordEntryContainer,
		clipboardNotice,
	)
	
	content := container.NewVBox(
		nameContainer,
		container.NewPadded(passwordContainer),
		container.NewHBox(copyBtn, closeBtn),
	)
	
	pdw.window.SetContent(content)
}

func (pdw *passwordDisplayWindow) togglePasswordVisibility() {
	pdw.showPassword = !pdw.showPassword
	
	if pdw.showPassword {
		// Switch to visible entry
		newEntry := widget.NewEntry()
		newEntry.SetText(pdw.password)
		newEntry.Disable()
		pdw.passwordEntry = newEntry
	} else {
		// Switch to password entry
		newEntry := widget.NewPasswordEntry()
		newEntry.SetText(pdw.password)
		newEntry.Disable()
		pdw.passwordEntry = newEntry
	}
}
