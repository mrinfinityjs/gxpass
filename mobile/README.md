# Mobile Build Instructions

GXPass can be compiled for iOS and Android using Fyne's mobile support.

## Prerequisites

### For iOS:
- macOS (required for iOS builds)
- Xcode installed
- iOS development certificate and provisioning profile
- `fyne` command-line tool: `go install fyne.io/fyne/v2/cmd/fyne@latest`

### For Android:
- Android SDK installed
- Android NDK installed
- Java Development Kit (JDK)
- `fyne` command-line tool: `go install fyne.io/fyne/v2/cmd/fyne@latest`
- Set `ANDROID_HOME` environment variable to your Android SDK path

## Building

### iOS Build
See `ios/README.md` for detailed iOS build instructions.

### Android Build
See `android/README.md` for detailed Android build instructions.

## Platform-Specific Considerations

### Mobile UI Adaptations
- Touch-friendly interface (larger buttons, touch targets)
- Mobile keyboard handling
- Screen size variations
- Orientation support

### Features That May Need Adaptation
- WireGuard: May need mobile-specific VPN APIs
- File transfers: Mobile file system access differs
- 2FA sync: Should work well on mobile
- P2P networking: May need mobile network permissions

## Testing

Test on physical devices when possible, as emulators may not support all features (especially VPN functionality).
