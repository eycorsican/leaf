#!/usr/bin/env sh
#
# Builds leaf-plugins/go-bundle, the in-tree Go plugins linked into one library
# for applications that cannot load a plugin from a file.
#
#   scripts/build-go-bundle.sh host      c-archive for this machine, for tests
#   scripts/build-go-bundle.sh shared    c-shared for this machine, for tests
#   scripts/build-go-bundle.sh ios       device and simulator, and an xcframework
#   scripts/build-go-bundle.sh android   arm64-v8a, armeabi-v7a and x86_64
#
# Each writes libleafgo.a (or the shared library) under target/go-bundle/<what>/,
# with leafgo_bundle.h beside it. Android gets libleafgo.so rather than an
# archive: Go has no c-archive for Android. The app ships it in its native
# libraries (jniLibs), which the system installs where the app cannot write,
# and libleaf.so loads it as a dependency. GO_BUNDLE_TAGS leaves plugins out, e.g.
# GO_BUNDLE_TAGS=no_trojan,no_tls. android needs NDK_HOME (or
# ANDROID_NDK_HOME); ios needs Xcode.
#
# Run from the root of the workspace.

set -eu

what=${1:-}
tags=leafabi_bundle${GO_BUNDLE_TAGS:+,$GO_BUNDLE_TAGS}
src=leaf-plugins/go-bundle
out=target/go-bundle
header=$src/include/leafgo_bundle.h

ios_min=13.0
android_api=21

# Go's symbol table and DWARF are left out: panics still name their functions,
# from the runtime's own tables, and the library is a third smaller.
ldflags="-s -w"

build() { # <output> <buildmode> [env...]
	output=$1
	mode=$2
	shift 2
	mkdir -p "$(dirname "$output")"
	env CGO_ENABLED=1 "$@" go build -C "$src" -trimpath -buildmode="$mode" \
		-tags "$tags" -ldflags "$ldflags" -o "$PWD/$output" .
	# go writes a header of its own exports beside the library; the bundle's
	# interface is leafgo_bundle.h.
	rm -f "${output%.*}.h"
	cp "$header" "$(dirname "$output")/"
}

case "$what" in
host)
	build "$out/host/libleafgo.a" c-archive
	;;
shared)
	case "$(uname -s)" in
	Darwin) ext=dylib ;;
	MINGW* | MSYS* | CYGWIN* | Windows_NT) ext=dll ;;
	*) ext=so ;;
	esac
	build "$out/shared/libleafgo.$ext" c-shared
	;;
ios)
	sdk() { xcrun --sdk "$1" --show-sdk-path; }
	clang=$(xcrun --sdk iphoneos -f clang)
	build "$out/ios/iphoneos/libleafgo.a" c-archive GOOS=ios GOARCH=arm64 \
		CC="$clang -isysroot $(sdk iphoneos) -target arm64-apple-ios$ios_min"
	build "$out/ios/sim-arm64/libleafgo.a" c-archive GOOS=ios GOARCH=arm64 \
		CC="$clang -isysroot $(sdk iphonesimulator) -target arm64-apple-ios$ios_min-simulator"
	build "$out/ios/sim-x86_64/libleafgo.a" c-archive GOOS=ios GOARCH=amd64 \
		CC="$clang -isysroot $(sdk iphonesimulator) -target x86_64-apple-ios$ios_min-simulator"
	mkdir -p "$out/ios/iphonesimulator"
	lipo -create "$out/ios/sim-arm64/libleafgo.a" "$out/ios/sim-x86_64/libleafgo.a" \
		-output "$out/ios/iphonesimulator/libleafgo.a"
	mkdir -p "$out/ios/include"
	cp "$header" "$out/ios/include/"
	rm -rf "$out/ios/libleafgo.xcframework"
	xcodebuild -create-xcframework \
		-library "$out/ios/iphoneos/libleafgo.a" -headers "$out/ios/include" \
		-library "$out/ios/iphonesimulator/libleafgo.a" -headers "$out/ios/include" \
		-output "$out/ios/libleafgo.xcframework"
	;;
android)
	ndk=${NDK_HOME:-${ANDROID_NDK_HOME:-}}
	if [ -z "$ndk" ] || [ ! -d "$ndk" ]; then
		echo "set NDK_HOME (or ANDROID_NDK_HOME) to the Android NDK" >&2
		exit 1
	fi
	host_os=$(uname -s | tr '[:upper:]' '[:lower:]')
	bin=$ndk/toolchains/llvm/prebuilt/$host_os-x86_64/bin
	[ -d "$bin" ] || bin=$ndk/toolchains/llvm/prebuilt/$host_os-$(uname -m)/bin
	# Linked for 16 KB pages, which Android 15+ devices may use. The soname is
	# the file name, so that libleaf.so finds it in the app's native library
	# directory by that name.
	ldflags="$ldflags -extldflags=-Wl,-soname,libleafgo.so,-z,max-page-size=16384"
	build "$out/android/arm64-v8a/libleafgo.so" c-shared GOOS=android GOARCH=arm64 \
		CC="$bin/aarch64-linux-android$android_api-clang"
	build "$out/android/armeabi-v7a/libleafgo.so" c-shared GOOS=android GOARCH=arm GOARM=7 \
		CC="$bin/armv7a-linux-androideabi$android_api-clang"
	build "$out/android/x86_64/libleafgo.so" c-shared GOOS=android GOARCH=amd64 \
		CC="$bin/x86_64-linux-android$android_api-clang"
	;;
*)
	sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
	;;
esac
