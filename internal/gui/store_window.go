package gui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// showStorePasswordWindow shows a window to store a new password
func showStorePasswordWindow(parent fyne.Window, onSave func(name, password string)) {
	window := fyne.CurrentApp().NewWindow("Store Password")
	window.Resize(fyne.NewSize(500, 250))
	window.CenterOnScreen()
	
	nameEntry := widget.NewEntry()
	nameEntry.SetPlaceHolder("Enter name...")
	
	passwordEntry := widget.NewPasswordEntry()
	passwordEntry.SetPlaceHolder("Enter password...")
	
	saveBtn := widget.NewButton("Save", func() {
		name := nameEntry.Text
		password := passwordEntry.Text
		
		if name == "" || password == "" {
			return
		}
		
		onSave(name, password)
		window.Close()
	})
	
	cancelBtn := widget.NewButton("Cancel", func() {
		window.Close()
	})
	
	// Create proper layout with labels above entries
	nameLabel := widget.NewLabel("Name:")
	passLabel := widget.NewRichTextFromMarkdown("**Pass**")
	
	form := container.NewVBox(
		nameLabel,
		nameEntry,
		container.NewPadded(widget.NewSeparator()),
		passLabel,
		passwordEntry,
		container.NewPadded(widget.NewSeparator()),
		container.NewHBox(saveBtn, cancelBtn),
	)
	
	window.SetContent(form)
	window.Show()
}
