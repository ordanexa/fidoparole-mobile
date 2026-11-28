# Android USB Permission Manager

Experimental v0.1.0 — standalone DEX command-line utility for the authorized ADB shell on your own Android device. No root, APK installation, persistent service, USB data I/O or PIN handling. Uses internal Android Binder interfaces; availability depends on the device firmware.

## Requirements

- ADB shell (UID 2000), with android.permission.MANAGE_USB granted.
- Android owner profile (user 0).
- Exactly one connected USB device matching the requested VID:PID for write operations.
- Java 17, Android SDK platform 36 and build-tools 36.0.0 for compilation only.

## Install on Android with a local ADB shell

Extract the build artifact. Save usb-permission-helper.dex in Download. Run:

```sh
cp /sdcard/Download/usb-permission-helper.dex /data/local/tmp/usb-permission-manager.dex && chmod 400 /data/local/tmp/usb-permission-manager.dex
```

Create a shell function (repeat after reconnecting ADB):

```sh
usbpm() { CLASSPATH=/data/local/tmp/usb-permission-manager.dex app_process /system/bin com.ordanexa.tools.UsbPermissionHelper "$@"; }
```

## Commands

```sh
usbpm help
usbpm devices
usbpm list
pm list packages --user 0 -3
usbpm grant 349e:0024 com.example.app
usbpm deny 349e:0024 com.example.app
usbpm block-launch 349e:0024 com.example.app
usbpm unblock-launch 349e:0024 com.example.app
```

Replace com.example.app with the actual installed package. Always verify the target. Use only trusted apps and USB devices; persistent grants bypass future USB permission prompts for the matching device filter and UID. Android uses the full connected device filter, not merely the VID/PID typed by the user. Identical tokens may match the same filter. Shared UIDs share permissions.

| Command | Effect |
| --- | --- |
| devices | List connected USB devices |
| list | Raw Android USB service dump, read-only; may contain unrelated device details |
| grant | Persistently grant USB access to the app UID |
| deny | Persistently deny USB access to the app UID (not reset to ask) |
| block-launch | Add the app to the USB handler preference denied list for this device |
| unblock-launch | Remove that preference exclusion |

Launch preferences and USB access permissions are separate. Blocking a handler does not necessarily stop independently implemented app detection, or override an existing default association. This tool does not change the default association. Reconnect the device and verify behavior; use list to inspect the actual system state. Do not assume a successful setter call proves the behavior.

## Verification

The predecessor v2 successfully created a persistent TOKEN2 grant on a Samsung Android 16 tablet; readback showed is_granted=true. The generalized v0.1.0 commands and launch exclusion require device testing. No claim of universal Android compatibility.

## Build

The GitHub Actions workflow compiles the Java source with javac and converts it to DEX using D8, then emits source, DEX, SOURCE_COMMIT and SHA256SUMS.

## Android source references

- https://android.googlesource.com/platform/frameworks/base/+/refs/heads/android16-qpr2-release/core/java/android/hardware/usb/IUsbManager.aidl
- https://android.googlesource.com/platform/frameworks/base/+/master/services/usb/java/com/android/server/usb/UsbProfileGroupSettingsManager.java

This utility is independent of FidoParole. It is currently hosted in a public development branch pending a dedicated repository.
