#!/bin/bash
# iOS Build Script for GXPass

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}GXPass iOS Build Script${NC}"
echo "================================"

# Check if running on macOS
if [[ "$OSTYPE" != "darwin"* ]]; then
    echo -e "${RED}Error: iOS builds can only be done on macOS${NC}"
    exit 1
fi

# Check if fyne is installed
if ! command -v fyne &> /dev/null; then
    echo -e "${YELLOW}Warning: fyne command not found. Installing...${NC}"
    go install fyne.io/fyne/v2/cmd/fyne@latest
fi

# Get the project root directory
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$PROJECT_ROOT"

echo "Project root: $PROJECT_ROOT"

# Check if assets exist
if [ ! -f "assets/app.png" ]; then
    echo -e "${RED}Error: assets/app.png not found${NC}"
    exit 1
fi

# Build type
BUILD_TYPE=${1:-debug}
APP_ID="com.gxpass.app"
APP_NAME="GXPass"

echo -e "${GREEN}Building for iOS (${BUILD_TYPE})...${NC}"

if [ "$BUILD_TYPE" == "release" ]; then
    fyne package -os ios -appID "$APP_ID" -name "$APP_NAME" -release
    echo -e "${GREEN}Release build complete!${NC}"
    echo "Open the .app bundle in Xcode to sign and distribute."
else
    fyne package -os ios -appID "$APP_ID" -name "$APP_NAME"
    echo -e "${GREEN}Debug build complete!${NC}"
    echo "You can now run this in the iOS Simulator or install on a device via Xcode."
fi

echo -e "${GREEN}Build finished!${NC}"
