# GXPass - Encrypted Password Manager with WireGuard VPN

GXPass is a secure, cross-platform password manager built in Go with a modern GUI. It features encrypted storage, 2FA code generation, file encryption, integrated WireGuard VPN management, peer-to-peer file transfer, and 2FA synchronization capabilities.

![GXPass Screenshot](assets/screenshot.png)

## Features

### 🔐 Password Management
- Encrypted password storage using XChaCha20-Poly1305 (quantum-resistant encryption)
- Secure key management with Ed25519 keys
- Automatic clipboard clearing with SHA256 hash verification
- Password visibility toggle
- Load and store encrypted passwords with simple GUI controls

### 📁 File Encryption
- Encrypt and decrypt files and directories
- Automatic ZIP compression before encryption
- Secure file deletion with zero-overwrite
- Decrypted files stored in `~/.gxpass/files/decrypted/`
- Support for multiple files and entire directory structures

### 🔑 Two-Factor Authentication (2FA)
- TOTP code generation (Google Authenticator compatible)
- Secure storage of 2FA secrets
- QR code generation for easy setup
- Automatic code updates every 30 seconds
- Time-based countdown display

### 🌐 WireGuard VPN Management
- Integrated WireGuard VPN tunnel management
- Automatic connection to all configured VPNs
- In-memory WireGuard devices using netstack
- Peer discovery via libp2p DHT
- Signed message protocol for secure peer communication
- Real-time peer statistics with latency measurement
- Public key infrastructure based on loaded private keys
- Automatic connection verification
- Periodic ping (every 160 seconds) to measure peer latency

### 📤 Peer-to-Peer File Transfer
- Send files and directories to peers over WireGuard tunnels
- Transfer passwords and 2FA entries securely
- Automatic file decryption before sending (sender-side)
- Secure storage on receiver side in `~/.gxpass/p2p/<sender_key>/`
- Progress tracking with bandwidth and latency information
- Transfer history tracking
- Accept/Decline dialog with sender details (latency, public key, WireGuard IP)
- Directory transfers automatically zipped and extracted
- Security: Files can only be written to designated P2P directories

### 🔄 2FA Synchronization
- Sync all 2FA entries or select specific ones
- Real-time 2FA code updates for synced entries
- Synced 2FA display with sender key, name, and code
- Copy-to-clipboard for synced 2FA codes
- Auto-unsync after 3 consecutive sync failures
- Non-persistent syncs (resets on app restart)
- Debug logging for sync events and auto-unsync notifications

### 🔒 Backup and Restore
- Encrypted backup of entire `~/.gxpass/` directory
- Full compression with ZIP
- Backup restoration functionality
- Date-stamped backup files

## Security Features

### Encryption
- **Algorithm**: XChaCha20-Poly1305 (quantum-resistant)
- **Key Derivation**: Argon2id
- **Key Size**: 256-bit keys derived from user passwords
- **Backward Compatibility**: Supports decryption of AES-GCM encrypted data

### Key Management
- **Key Type**: Ed25519 for signing and encryption
- **Storage**: Encrypted private keys stored in `~/.gxpass/keys/`
- **File Permissions**: 0600 for files, 0700 for directories
- **Password Protection**: All keys require a password for decryption

### Memory Security
- Passwords cleared from memory after use
- Only SHA256 hashes stored for clipboard verification
- Secure memory handling throughout the application
- **Memory locking (mlock)**: Sensitive data (keys, passwords) locked in RAM to prevent swapping to disk
- Memory locking prevents sensitive data from being written to swap files
- Note: mlock may require elevated privileges on some systems
- **TPM Support (Experimental)**: Use `--tpm` flag to enable TPM-based memory encryption and signing
  - All memory writes are encrypted with TPM master key and signed
  - Memory reads verify signatures before decryption
  - Requires TPM hardware (`/dev/tpm0` or specify with `--tpm-device`)
  - Experimental feature - use with caution
- **Mobile TEE Support (Coming Soon)**: iOS and Android TEE (Trusted Execution Environment) support planned
  - **iOS**: Secure Enclave integration for key storage and encryption
  - **Android**: StrongBox (Titan M2) support for non-exportable keys
  - Keys generated in hardware security modules cannot be extracted even from memory dumps
  - See "Future Mobile Security Features" section below for implementation details

### WireGuard Security
- Signed messages using Ed25519 signatures
- Public key exchange during peer discovery
- Message verification on all received communications
- Identity based on loaded key file names

## Installation

### Prerequisites
- Go 1.21 or later
- Fyne GUI toolkit dependencies (automatically handled by Go modules)

### Build from Source

```bash
git clone <repository-url>
cd gxpass
go build -o gxpass .
```

### Build for Mobile

GXPass can be compiled for iOS and Android using Fyne's mobile support.

#### Prerequisites

**For iOS:**
- macOS (required - iOS builds only work on macOS)
- Xcode installed
- Apple Developer Account (for device testing and App Store)
- Fyne CLI: `go install fyne.io/fyne/v2/cmd/fyne@latest`

**For Android:**
- Android SDK and NDK installed
- Java Development Kit (JDK) 11 or later
- Set `ANDROID_HOME` environment variable
- Fyne CLI: `go install fyne.io/fyne/v2/cmd/fyne@latest`

#### iOS Build

```bash
cd mobile/ios
./build.sh          # Debug build for simulator
./build.sh release  # Release build for device/App Store
```

For detailed iOS build instructions, see [mobile/ios/README.md](mobile/ios/README.md).

#### Android Build

```bash
cd mobile/android
./build.sh          # Debug APK
./build.sh release  # Signed release APK
```

For detailed Android build instructions, see [mobile/android/README.md](mobile/android/README.md).

**Note:** Some features (like WireGuard VPN) may require platform-specific adaptations for mobile. See the mobile README files for platform-specific considerations.

**Mobile TEE Support:** iOS and Android TEE (Trusted Execution Environment) support is planned for future releases. This will enable hardware-backed key storage and encryption on mobile devices.

### Run

```bash
./gxpass
```

### Run with TPM Support (Experimental)

```bash
./gxpass --tpm
```

Or specify a custom TPM device:

```bash
./gxpass --tpm --tpm-device=/dev/tpmrm0
```

**Note:** TPM support is experimental. When enabled:
- A master key is generated/loaded from TPM
- All memory writes are encrypted with the TPM master key and signed
- Memory reads verify signatures before decryption
- Requires TPM hardware and appropriate permissions

## Directory Structure

```
~/.gxpass/
├── keys/              # Encrypted Ed25519 private keys
├── passwords/         # Encrypted password entries (.gxp files)
├── files/             # Encrypted files and directories
│   └── decrypted/     # Decrypted files (temporary)
├── 2fa/               # Encrypted 2FA entries (.gxp files)
├── wireguard/         # Encrypted WireGuard configs (.gxp files)
├── p2p/               # P2P file transfers
│   └── <sender_key>.gxp/  # Files received from each sender
│       ├── <files>         # Individual files
│       ├── <directories>/  # Directory transfers
│       └── synced_2fa/     # Synced 2FA entries (.json files)
└── gxpass_backup_*.zip.gxp  # Encrypted backups
```

## Usage

### Initial Setup

1. **Generate a Key**:
   - Go to the "Pass" tab
   - Click "Generate Key"
   - Enter a key name and password
   - Save the key (you'll need the password to unlock it)

2. **Load Your Key**:
   - The app will prompt you to load a key on launch
   - Select your key file from `~/.gxpass/keys/`
   - Enter the key password

### Password Management

1. **Store a Password**:
   - Click "Store Pass" on the Pass tab
   - Enter a name and password
   - Click "Save"

2. **Load a Password**:
   - Select a password entry from the list
   - Click "Load Pass"
   - The password will be displayed with options to:
     - View/hide the password
     - Copy to clipboard (auto-clears after 30 seconds)

### File Encryption

1. **Encrypt Files/Directories**:
   - Go to the "Files" tab
   - Click "+ File" or "+ Dir"
   - Select files/directory to encrypt
   - Enter a name for the encrypted entry
   - Click "Save"

2. **Decrypt Files**:
   - Select an encrypted file from the left list
   - Click "Decrypt"
   - Files will be extracted to `~/.gxpass/files/decrypted/`
   - Click "Show" to open the decrypted location

3. **Secure Delete**:
   - Select a decrypted file/directory from the right list
   - Click "Secure Delete"
   - The file will be overwritten with zeros before deletion

### Two-Factor Authentication

1. **Add 2FA Entry**:
   - Go to the "2FA" tab
   - Click "Add 2FA"
   - Enter:
     - Name (e.g., "GitHub")
     - Secret (Base32 encoded secret key)
     - Issuer (optional, e.g., "GitHub")
   - Click "Save"

2. **Generate QR Code**:
   - Select a 2FA entry
   - Click "Generate QR Code"
   - Scan with your authenticator app

3. **View Codes**:
   - TOTP codes are automatically generated and updated
   - Codes refresh every 30 seconds
   - Countdown timer shows time until next code

### WireGuard VPN Management

1. **Add WireGuard Config**:
   - Go to the "WireGuard" tab
   - Enter a name in the "Name" field
   - Paste your WireGuard configuration in the editor
   - Click "Save"
   - The config will be encrypted and automatically connected

2. **Auto-Connection**:
   - All valid WireGuard configs automatically connect on load
   - Connections are verified after establishment
   - Peer discovery starts automatically for each connected device

3. **Peer Discovery**:
   - Peers are automatically discovered via libp2p DHT
   - Public keys are exchanged during discovery
   - Peer statistics are displayed in real-time

4. **Send Signed Messages**:
   - Messages between peers are automatically signed
   - Signature verification ensures message authenticity
   - Public keys are stored for each discovered peer

5. **Manual Connection Control**:
   - Use "Connect" / "Disconnect" buttons to manually control connections
   - Button state reflects actual connection status

6. **Peer-to-Peer File Transfer**:
   - Select a peer from the peer list
   - Use transfer buttons to send:
     - **📄 File**: Send any file (automatically decrypted if encrypted)
     - **📁 Directory**: Send entire directories (automatically zipped)
     - **🔑 Pass**: Send password entries
     - **🔐 2FA**: Send 2FA entries
   - Receiver gets Accept/Decline dialog with sender details
   - Files stored in `~/.gxpass/p2p/<sender_key>/`
   - Progress shown in debug log with bandwidth and latency

7. **2FA Synchronization**:
   - **Sync All My 2FAs**: Sync all 2FA entries with a peer
   - **Sync Selected 2FAs**: Select specific 2FA entries to sync
   - Synced 2FAs displayed in the middle column below the config editor
   - Real-time code updates (every 30 seconds)
   - Auto-unsync after 3 consecutive sync failures
   - Sync state shown in button text ("Sync All My 2FAs" ↔ "Unsync All My 2FAs")
   - Notification on tab open if synced 2FAs are active

### Backup and Restore

1. **Create Backup**:
   - Go to the "Manage" tab
   - Click "Backup GXPass"
   - Enter a backup password
   - Backup will be created in `~/.gxpass/`

2. **Restore Backup**:
   - Go to the "Manage" tab
   - Click "Load GXPass Backup"
   - Select your backup file
   - Enter the backup password
   - All data will be restored

## Technical Details

### Encryption Implementation

- **XChaCha20-Poly1305**: Quantum-resistant authenticated encryption
- **Argon2id**: Password-based key derivation with configurable parameters
- **Salt/Nonce**: Unique values generated for each encryption operation

### WireGuard Integration

- **wireguard-go**: Pure Go implementation of WireGuard
- **netstack**: In-memory network stack for user-space tunnels
- **libp2p**: Peer-to-peer networking library for discovery and file transfer
- **DHT**: Distributed hash table for peer discovery
- **Ed25519**: Cryptographic signatures for message authentication
- **Protocols**: Custom libp2p protocols for file transfer (`/gxpass/filetransfer/1.0.0`) and 2FA sync (`/gxpass/2fasync/1.0.0`)

### P2P File Transfer

- **Stream-based**: Uses libp2p streams over WireGuard tunnels
- **Progress Tracking**: Real-time bandwidth and latency reporting
- **Security**: Path traversal protection, files only writable to designated directories
- **Auto-decryption**: Encrypted files decrypted on sender side before transmission
- **Directory Support**: Automatic ZIP compression and extraction

### 2FA Synchronization

- **Selective Sync**: Choose specific 2FA entries or sync all
- **Failure Tracking**: Per-entry failure counting
- **Auto-unsync**: Automatic removal after 3 consecutive failures
- **Non-persistent**: Sync state in-memory only, resets on restart
- **Real-time Updates**: Synced codes update every 30 seconds

### Dependencies

Key dependencies include:
- `fyne.io/fyne/v2` - Cross-platform GUI toolkit
- `golang.org/x/crypto` - Cryptographic functions (XChaCha20-Poly1305, Argon2id)
- `golang.zx2c4.com/wireguard` - WireGuard implementation
- `github.com/libp2p/go-libp2p` - Peer-to-peer networking
- `github.com/pquerna/otp` - TOTP implementation for 2FA

## Troubleshooting

### Key Loading Issues
- Ensure the key file exists in `~/.gxpass/keys/`
- Verify the password is correct
- Check file permissions (should be 0600)

### Decryption Failures
- Verify the correct key is loaded
- Ensure the key password is correct
- Some older files may use AES-GCM (backward compatibility supported)

### WireGuard Connection Issues
- Verify WireGuard config format is correct
- Check that private key is properly loaded
- Ensure network connectivity for peer discovery

### P2P File Transfer Issues
- Ensure both peers are connected to the same WireGuard network
- Check that peer is selected before attempting transfer
- Verify file permissions on receiver side
- Check debug log for transfer progress and errors

### 2FA Sync Issues
- Syncs are non-persistent and reset on app restart
- Auto-unsync occurs after 3 consecutive failures (logged in debug)
- Ensure peer accepts sync request
- Check debug log for sync status and failures

### Clipboard Not Clearing
- Clipboard auto-clear requires the window to remain open
- SHA256 hash verification ensures only the copied password is cleared

## Development

### Project Structure

```
gxpass/
├── main.go                 # Application entry point
├── internal/
│   ├── crypto/             # Encryption and signing functions
│   │   ├── encryption.go   # XChaCha20-Poly1305 encryption
│   │   ├── keys.go         # Ed25519 key management
│   │   └── signing.go      # Message signing and verification
│   ├── storage/            # File system operations
│   │   ├── files.go        # File/directory operations
│   │   └── secure_delete.go # Secure file deletion
│   ├── gui/                # GUI components
│   │   ├── main_window.go  # Main window setup
│   │   ├── main_tab.go     # Password management tab
│   │   ├── files_tab.go    # File encryption tab
│   │   ├── twofa_tab.go    # 2FA management tab
│   │   ├── wireguard_tab.go # WireGuard VPN tab with P2P features
│   │   ├── manage_tab.go   # Backup/restore tab
│   │   ├── debug_log.go    # Debug log across all tabs
│   │   └── ...
│   ├── wireguard/          # WireGuard device management
│   │   ├── device.go       # Device manager and peer discovery
│   │   └── filetransfer.go # P2P file transfer and 2FA sync protocols
│   └── clipboard/          # Clipboard operations
│       └── clipboard.go    # Secure clipboard with auto-erase
├── assets/
│   └── app.png             # Application icon
└── README.md
```

### Building

```bash
go build -o gxpass .
```

### Running Tests

```bash
go test ./...
```

## Future Mobile Security Features

### iOS TEE Support (Coming Soon)
- **Secure Enclave**: Integration with iOS Secure Enclave for hardware-backed key storage
- Non-exportable keys stored in dedicated security processor
- Keys never leave the Secure Enclave, even during encryption/decryption operations

### Android TEE Support (Coming Soon)
- **StrongBox (Titan M2)**: Hardware-backed key storage using Android's StrongBox KeyStore
- **Security Stack**:
  - **Trusty (TEE)**: Trusted Execution Environment on Tensor G4 chip
  - **Titan M2™**: Separate, certified security chip (StrongBox) - physically isolated from main processor
  - **Tensor Security Core**: Additional protection layer coordinating between TEE and Titan chip
- **Implementation Strategy**:
  - Use Android KeyStore API with `setIsStrongBoxBacked(true)` flag
  - Keys generated inside Titan M2 can never leave the chip
  - Even RAM dumps will only show "Key Alias" (pointer), not the actual key
  - Hardware-enforced rate limiting and integrity checks
  - Verified Boot state enforcement (similar to PCR sealing on desktop)
- **Integration Path**:
  - Android wrapper (Kotlin/Java) for KeyStore interaction
  - Go integration via gomobile or CGO
  - StrongBox flag ensures keys are stored in Titan M2 hardware

**Benefits:**
- Memory-dump-proof: Private keys never exist in RAM
- Hardware-enforced security: Rate limiting and tamper resistance
- Verified Boot integration: Keys only accessible in secure device state

## Security Considerations

1. **Key Storage**: Private keys are encrypted with user passwords. Keep backups of keys in a secure location.

2. **Password Strength**: Use strong, unique passwords for your key encryption.

3. **File Permissions**: The application sets strict permissions (0600/0700) on sensitive files.

4. **Memory Safety**: Passwords are cleared from memory after use, but exercise caution when running on systems with memory dumps enabled.

5. **WireGuard Security**: WireGuard configs are encrypted at rest. Messages are signed but not encrypted over the WireGuard tunnel itself.

6. **P2P File Transfer Security**: 
   - Files are decrypted on sender side before transmission
   - Receiver stores files in isolated directories per sender
   - Path traversal protection prevents writing outside designated directories
   - Transfer requests include sender authentication details

7. **2FA Sync Security**:
   - Syncs are non-persistent (in-memory only)
   - Auto-unsync after failures prevents persistent broken syncs
   - Synced 2FA secrets stored unencrypted (already decrypted from sender)
   - Sync state resets on app restart

8. **Backup Security**: Backups are encrypted with a separate password. Store backup passwords securely.

9. **Mobile Security (Future)**: When TEE support is implemented, mobile keys will be stored in hardware security modules (Secure Enclave on iOS, Titan M2 on Android), making them resistant to memory dumps and software attacks.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

Copyright (c) 2026 Shane Britt <shane.britt@vp.net>

## Contributing

Fork or put in a PR, you may contact me directly. Much <3 for all cypher punks, thank you for making powerful encryption possible, system security fun, and internet information security fun as well. If you don't wish to contribute, show a cypher punk's projects some love later on. Enjoy!

## Acknowledgments

- WireGuard project for the excellent VPN implementation
- Fyne team for the cross-platform GUI toolkit
- libp2p team for peer-to-peer networking capabilities
