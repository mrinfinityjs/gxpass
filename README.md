# GXPass - Encrypted Password Manager with WireGuard VPN

GXPass is a secure, cross-platform password manager built in Go with a modern GUI. It features encrypted storage, 2FA code generation, file encryption, and integrated WireGuard VPN management with peer-to-peer networking capabilities.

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
- Real-time peer statistics
- Public key infrastructure based on loaded private keys
- Automatic connection verification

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

### Run

```bash
./gxpass
```

## Directory Structure

```
~/.gxpass/
├── keys/              # Encrypted Ed25519 private keys
├── passwords/         # Encrypted password entries (.gxp files)
├── files/             # Encrypted files and directories
│   └── decrypted/     # Decrypted files (temporary)
├── 2fa/               # Encrypted 2FA entries (.gxp files)
├── wireguard/         # Encrypted WireGuard configs (.gxp files)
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
- **libp2p**: Peer-to-peer networking library for discovery
- **DHT**: Distributed hash table for peer discovery
- **Ed25519**: Cryptographic signatures for message authentication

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
│   │   ├── wireguard_tab.go # WireGuard VPN tab
│   │   ├── manage_tab.go   # Backup/restore tab
│   │   └── ...
│   ├── wireguard/          # WireGuard device management
│   │   └── device.go       # Device manager and peer discovery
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

## Security Considerations

1. **Key Storage**: Private keys are encrypted with user passwords. Keep backups of keys in a secure location.

2. **Password Strength**: Use strong, unique passwords for your key encryption.

3. **File Permissions**: The application sets strict permissions (0600/0700) on sensitive files.

4. **Memory Safety**: Passwords are cleared from memory after use, but exercise caution when running on systems with memory dumps enabled.

5. **WireGuard Security**: WireGuard configs are encrypted at rest. Messages are signed but not encrypted over the WireGuard tunnel itself.

6. **Backup Security**: Backups are encrypted with a separate password. Store backup passwords securely.

## License

[Add your license here]

## Contributing

[Add contribution guidelines here]

## Acknowledgments

- WireGuard project for the excellent VPN implementation
- Fyne team for the cross-platform GUI toolkit
- libp2p team for peer-to-peer networking capabilities
