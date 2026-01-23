#!/bin/bash
# Android Build Script for GXPass

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}GXPass Android Build Script${NC}"
echo "=================================="

# Check if ANDROID_HOME is set
if [ -z "$ANDROID_HOME" ]; then
    echo -e "${YELLOW}Warning: ANDROID_HOME not set. Trying common locations...${NC}"
    if [ -d "$HOME/Android/Sdk" ]; then
        export ANDROID_HOME="$HOME/Android/Sdk"
        echo "Found Android SDK at: $ANDROID_HOME"
    else
        echo -e "${RED}Error: ANDROID_HOME not set and SDK not found${NC}"
        echo "Please set ANDROID_HOME to your Android SDK path"
        exit 1
    fi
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
echo "ANDROID_HOME: $ANDROID_HOME"

# Check if assets exist
if [ ! -f "assets/app.png" ]; then
    echo -e "${RED}Error: assets/app.png not found${NC}"
    exit 1
fi

# Build type
BUILD_TYPE=${1:-debug}
APP_ID="com.gxpass.app"
APP_NAME="GXPass"

echo -e "${GREEN}Building for Android (${BUILD_TYPE})...${NC}"

if [ "$BUILD_TYPE" == "release" ]; then
    if [ ! -f "mobile/android/gxpass-release.keystore" ]; then
        echo -e "${YELLOW}Keystore not found. Generating new keystore...${NC}"
        echo "You will be prompted for keystore information."
        keytool -genkey -v -keystore mobile/android/gxpass-release.keystore \
            -alias gxpass -keyalg RSA -keysize 2048 -validity 10000
    fi
    
    fyne package -os android -appID "$APP_ID" -name "$APP_NAME" -release
    echo -e "${GREEN}Release APK built!${NC}"
else
    fyne package -os android -appID "$APP_ID" -name "$APP_NAME"
    echo -e "${GREEN}Debug APK built!${NC}"
fi

# Find the generated APK
APK_FILE=$(find . -name "*.apk" -type f -newer "$0" | head -1)
if [ -n "$APK_FILE" ]; then
    echo -e "${GREEN}APK location: $APK_FILE${NC}"
    echo "Install on device with: adb install $APK_FILE"
fi

echo -e "${GREEN}Build finished!${NC}"
