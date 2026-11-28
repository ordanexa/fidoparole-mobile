package com.ordanexa.tools;

import android.hardware.usb.UsbDevice;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Process;
import android.os.UserHandle;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

/** Shell-only USB Permission Manager; no device I/O or PIN access. */
public final class UsbPermissionHelper {

    private static Object service(String name, String iface) throws Exception {
        Class<?> sm = Class.forName("android.os.ServiceManager");
        IBinder binder = (IBinder) sm.getMethod("getService", String.class).invoke(null, name);
        if (binder == null) throw new IllegalStateException("Service unavailable: " + name);
        return Class.forName(iface + "$Stub").getMethod("asInterface", IBinder.class)
                .invoke(null, binder);
    }

    private static int uid(Object pm, String pkg) throws Exception {
        Class<?> type = Class.forName("android.content.pm.IPackageManager");
        int uid;
        try {
            uid = (Integer) type.getMethod("getPackageUid", String.class, long.class, int.class)
                    .invoke(pm, pkg, 0L, 0);
        } catch (NoSuchMethodException e) {
            uid = (Integer) type.getMethod("getPackageUid", String.class, int.class, int.class)
                    .invoke(pm, pkg, 0, 0);
        }
        if (uid < 10000 || uid >= 100000)
            throw new IllegalStateException("Expected installed owner-profile app: " + pkg + " (uid " + uid + ")");
        return uid;
    }

    private static void usage() {
        System.out.println("USB Permission Manager v0.1.0");
        System.out.println("list | devices");
        System.out.println("grant | deny | block-launch | unblock-launch VID:PID PACKAGE");
        System.out.println("VID:PID = exactly four hexadecimal digits each, e.g. 349e:0024.");
        System.out.println("Owner profile (user 0) only. No root. Explicit device and package required.");
        System.out.println("deny is a persistent denial, not reset to prompt. block-launch only affects Android's USB handler resolution.");
    }

    private static void dump() throws Exception {
        java.lang.Process p = new ProcessBuilder("/system/bin/dumpsys", "usb").inheritIO().start();
        if (p.waitFor() != 0) throw new IllegalStateException("dumpsys usb failed");
    }

    public static void main(String[] args) {
        try {
            if (args.length == 0 || (args.length == 1 && args[0].equals("help"))) { usage(); return; }
            if (Process.myUid() != 2000) throw new SecurityException("Requires authorized ADB shell (UID 2000).");
            String action = args[0];
            if (action.equals("list") && args.length == 1) { dump(); return; }
            boolean devicesOnly = action.equals("devices") && args.length == 1;
            boolean permission = action.equals("grant") || action.equals("deny");
            boolean launch = action.equals("block-launch") || action.equals("unblock-launch");
            if (!devicesOnly && (!(permission || launch) || args.length != 3
                    || !args[1].matches("[0-9a-fA-F]{4}:[0-9a-fA-F]{4}")
                    || !args[2].matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+"))) {
                usage(); System.exit(2);
            }
            String iface = "android.hardware.usb.IUsbManager";
            Class<?> api = Class.forName(iface);
            Object usb = service("usb", iface);
            Bundle devices = new Bundle();
            api.getMethod("getDeviceList", Bundle.class).invoke(usb, devices);
            List<UsbDevice> matches = new ArrayList<>();
            int vid = devicesOnly ? -1 : Integer.parseInt(args[1].substring(0,4),16);
            int pid = devicesOnly ? -1 : Integer.parseInt(args[1].substring(5),16);
            for (String key : devices.keySet()) {
                Object v = devices.get(key);
                if (v instanceof UsbDevice) {
                    UsbDevice d = (UsbDevice) v;
                    if (devicesOnly) {
                        System.out.printf("%04x:%04x  %s  %s  %s%n", d.getVendorId(), d.getProductId(),
                                d.getManufacturerName(), d.getProductName(), d.getDeviceName());
                    } else if (d.getVendorId() == vid && d.getProductId() == pid) matches.add(d);
                }
            }
            if (devicesOnly) return;
            if (matches.size() != 1)
                throw new IllegalStateException("Connect exactly one matching USB device; found " + matches.size());
            UsbDevice device = matches.get(0);
            String pkg = args[2];
            int target = uid(service("package", "android.content.pm.IPackageManager"), pkg);
            UserHandle user = UserHandle.getUserHandleForUid(target);
            System.out.printf("USB Permission Manager v0.1.0: %s %04x:%04x %s uid=%d user=0%n",
                    action, vid, pid, pkg, target);
            if (permission) {
                Method set = api.getMethod("setDevicePersistentPermission", UsbDevice.class,
                        int.class, UserHandle.class, boolean.class);
                set.invoke(usb, device, target, user, action.equals("grant"));
            } else {
                String method = action.equals("block-launch")
                        ? "addDevicePackagesToPreferenceDenied" : "removeDevicePackagesFromPreferenceDenied";
                api.getMethod(method, UsbDevice.class, String[].class, UserHandle.class)
                        .invoke(usb, device, new String[]{pkg}, user);
            }
            System.out.println("System setter returned without exception. Use list to read back; reconnect and test.");
        } catch (Throwable e) {
            Throwable cause = e instanceof InvocationTargetException && e.getCause() != null ? e.getCause() : e;
            System.err.println("ERROR: " + cause);
            System.exit(1);
        }
    }
}
