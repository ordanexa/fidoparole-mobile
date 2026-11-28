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

/**
 * Owner-authorized, shell-only USB permission diagnostic for the two Ordanexa
 * Android forks and TOKEN2 349e:0024. No token I/O, no app launch, no default
 * handler changes, no PIN access. Uses the existing Android system permission.
 * Android internal Binder interfaces are not a stable public SDK.
 */
public final class UsbPermissionHelper {
    private static final int VID = 0x349e, PID = 0x0024;
    private static final String FIDO = "com.ordanexa.fidoparole.mobile";
    private static final String KEEPASS = "com.kunzisoft.keepass.fido2";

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
        System.out.println("Usage: status | grant-fidoparole | grant-keepass | deny-fidoparole | deny-keepass");
        System.out.println("deny sets a persistent denial, NOT the original ask-every-time state.");
        System.out.println("Only TOKEN2 349e:0024 and the two exact package names in user 0 are supported.");
    }

    public static void main(String[] args) {
        try {
            if (args.length != 1) { usage(); System.exit(2); }
            String action = args[0];
            if (!action.equals("status") && !action.equals("grant-fidoparole")
                    && !action.equals("grant-keepass") && !action.equals("deny-fidoparole")
                    && !action.equals("deny-keepass")) { usage(); System.exit(2); }
            if (Process.myUid() != 2000) throw new SecurityException("Requires the authorized ADB shell (UID 2000).");

            String iface = "android.hardware.usb.IUsbManager";
            Class<?> api = Class.forName(iface);
            Object usb = service("usb", iface);
            Bundle devices = new Bundle();
            api.getMethod("getDeviceList", Bundle.class).invoke(usb, devices);
            List<UsbDevice> matches = new ArrayList<>();
            for (String key : devices.keySet()) {
                Object v = devices.get(key);
                if (v instanceof UsbDevice) {
                    UsbDevice d = (UsbDevice) v;
                    if (d.getVendorId() == VID && d.getProductId() == PID) matches.add(d);
                }
            }
            if (matches.size() != 1)
                throw new IllegalStateException("Connect exactly one TOKEN2 349e:0024; found " + matches.size());
            UsbDevice device = matches.get(0);
            Object pm = service("package", "android.content.pm.IPackageManager");
            int fido = uid(pm, FIDO), keepass = uid(pm, KEEPASS);
            if (fido == keepass) throw new IllegalStateException("Unexpected shared UID.");
            Method has = api.getMethod("hasDevicePermissionWithIdentity", UsbDevice.class,
                    String.class, int.class, int.class);
            Method set = api.getMethod("setDevicePersistentPermission", UsbDevice.class,
                    int.class, UserHandle.class, boolean.class);

            System.out.println("TOKEN2 349e:0024; user 0; shell UID 2000");
            System.out.println("Before: " + FIDO + " uid=" + fido + " access=" + has.invoke(usb, device, FIDO, -1, fido));
            System.out.println("Before: " + KEEPASS + " uid=" + keepass + " access=" + has.invoke(usb, device, KEEPASS, -1, keepass));
            if (!action.equals("status")) {
                boolean grant = action.startsWith("grant-");
                boolean targetFido = action.endsWith("fidoparole");
                int target = targetFido ? fido : keepass;
                String pkg = targetFido ? FIDO : KEEPASS;
                set.invoke(usb, device, target, UserHandle.getUserHandleForUid(target), grant);
                boolean actual = (Boolean) has.invoke(usb, device, pkg, -1, target);
                System.out.println("Persistent state requested: " + pkg + " grant=" + grant);
                System.out.println("Effective access now: " + actual);
                if (actual != grant) throw new IllegalStateException("Effective access does not match requested state.");
            }
            System.out.println("After: " + FIDO + " uid=" + fido + " access=" + has.invoke(usb, device, FIDO, -1, fido));
            System.out.println("After: " + KEEPASS + " uid=" + keepass + " access=" + has.invoke(usb, device, KEEPASS, -1, keepass));
            System.out.println("OK. Reconnect to verify persistence; status itself does not modify anything.");
            System.exit(0);
        } catch (Throwable e) {
            Throwable cause = e instanceof InvocationTargetException && e.getCause() != null ? e.getCause() : e;
            System.err.println("ERROR: " + cause);
            System.exit(1);
        }
    }
}
