/*
 * NK DeviceID Changer (iOS) — per-app identity spoofing.
 * Config (sandbox-readable, cached): /var/jb/etc/nkidfv.plist
 *   Enabled = <bool>
 *   Bundles = { "<bundle.id>" = {
 *       IDFV   = "<uuid>"|"random";
 *       IDFA   = "<uuid>"|"random";
 *       Serial = "<serial>";        // MobileGestalt SerialNumber
 *       IMEI   = "<15 digits>";     // + IMEI2
 *       WifiMAC= "aa:bb:cc:dd:ee:ff";
 *       BTMAC  = "aa:bb:cc:dd:ee:ff";
 *       Model  = "iPhone9,3";       // ProductType (risky; opt-in)
 *       UDID   = "<40 hex>";
 *       DeviceName = "<name>";
 *       MG     = { "<RawMGKey>" = "<value>" };  // advanced
 *       Wipe   = <bool>;            // clear Keychain on launch
 *   } }
 * Hooks run only inside apps listed in the MobileSubstrate filter (per-app).
 */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <string.h>
#import "fishhook.h"

static NSString * const kConfigPath = @"/var/jb/etc/nkidfv.plist";

static NSDictionary *NKRoot(void) {
    static NSDictionary *cache = nil;
    static NSTimeInterval lastCheck = 0;
    static NSTimeInterval cachedMtime = -1;
    static dispatch_semaphore_t lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = dispatch_semaphore_create(1); });

    dispatch_semaphore_wait(lock, DISPATCH_TIME_FOREVER);
    NSTimeInterval now = CFAbsoluteTimeGetCurrent();
    if (cachedMtime < 0 || (now - lastCheck) > 2.0) {
        lastCheck = now;
        NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:kConfigPath error:nil];
        NSTimeInterval mt = attrs ? [[attrs fileModificationDate] timeIntervalSince1970] : 0;
        if (cache == nil || mt != cachedMtime) {
            NSDictionary *r = [NSDictionary dictionaryWithContentsOfFile:kConfigPath];
            cache = ([r isKindOfClass:[NSDictionary class]] && [r[@"Enabled"] boolValue]) ? r : nil;
            cachedMtime = mt;
        }
    }
    NSDictionary *result = cache;
    dispatch_semaphore_signal(lock);
    return result;
}

static NSString *NKBundle(void) { return [[NSBundle mainBundle] bundleIdentifier] ?: @""; }
static BOOL NKIsExcluded(void) {
    NSString *b = NKBundle();
    if (b.length == 0) return YES;
    /* Only SpringBoard is always left alone — spoofing the system UI would break
       the home screen and gains nothing. All other apps (incl. Apple) are allowed. */
    if ([b isEqualToString:@"com.apple.springboard"]) return YES;
    return NO;
}
static NSDictionary *NKEntry(void) {
    if (NKIsExcluded()) return nil;
    NSDictionary *r = NKRoot(); if (!r) return nil;
    NSDictionary *b = r[@"Bundles"];
    if ([b isKindOfClass:[NSDictionary class]]) {
        NSDictionary *e = b[NKBundle()];
        if ([e isKindOfClass:[NSDictionary class]]) return e;   // per-app override
    }
    NSDictionary *def = r[@"Default"];                           // device-wide identity
    return [def isKindOfClass:[NSDictionary class]] ? def : nil;
}
static NSString *NKStr(NSString *k) {
    NSString *v = NKEntry()[k];
    return ([v isKindOfClass:[NSString class]] && v.length) ? v : nil;
}
static NSUUID *NKUUIDField(NSString *k) {
    NSString *v = NKStr(k); if (!v) return nil;
    if ([v caseInsensitiveCompare:@"random"] == NSOrderedSame) return [NSUUID UUID];
    return [[NSUUID alloc] initWithUUIDString:v];
}

/* ---- IDFV ---- */
%hook UIDevice
- (NSUUID *)identifierForVendor { NSUUID *f = NKUUIDField(@"IDFV"); return f ?: %orig; }
%end

/* ---- NSUserDefaults — spoof device-id-looking keys (when entry sets SpoofDefaults) ---- */
static BOOL NKKeyLooksLikeDeviceID(NSString *key) {
    if (![key isKindOfClass:[NSString class]]) return NO;
    NSString *k = [key lowercaseString];
    NSArray *needles = @[ @"deviceid", @"device_id", @"udid", @"uuid", @"deviceuuid",
                          @"device_uuid", @"deviceidentifier", @"installid", @"install_id",
                          @"installationid", @"vendorid", @"idfv", @"idfa", @"fingerprint" ];
    for (NSString *n in needles) if ([k containsString:n]) return YES;
    return NO;
}
static NSString *NKDefaultsFake(void) {
    NSString *u = NKStr(@"UDID"); if (u) return u;
    NSUUID *v = NKUUIDField(@"IDFV"); if (v) return [v UUIDString];
    return nil;
}
%hook NSUserDefaults
- (id)objectForKey:(NSString *)key {
    if ([NKEntry()[@"SpoofDefaults"] boolValue] && NKKeyLooksLikeDeviceID(key)) {
        id o = %orig;
        if ([o isKindOfClass:[NSString class]]) { NSString *f = NKDefaultsFake(); if (f) return f; }
    }
    return %orig;
}
- (NSString *)stringForKey:(NSString *)key {
    if ([NKEntry()[@"SpoofDefaults"] boolValue] && NKKeyLooksLikeDeviceID(key)) {
        NSString *f = NKDefaultsFake(); if (f) return f;
    }
    return %orig;
}
%end

/* ---- Hooks on lazily-loaded framework classes (IDFA, DeviceCheck) ---- */
static void nk_hook_method(Class c, SEL sel, IMP imp, IMP *orig) {
    if (!c) return;
    Method m = class_getInstanceMethod(c, sel); if (!m) return;
    if (orig) *orig = method_getImplementation(m);
    method_setImplementation(m, imp);
}

static NSUUID *(*orig_advertisingIdentifier)(id, SEL);
static NSUUID *nk_advertisingIdentifier(id self, SEL _cmd) {
    NSUUID *f = NKUUIDField(@"IDFA");
    return f ? f : (orig_advertisingIdentifier ? orig_advertisingIdentifier(self, _cmd) : nil);
}

/* DeviceCheck / App Attest — block (client-side) when the entry sets BlockDC */
static BOOL NKBlockDC(void) { return [NKEntry()[@"BlockDC"] boolValue]; }
static BOOL (*orig_dc_isSupported)(id, SEL);
static BOOL nk_dc_isSupported(id self, SEL _cmd) {
    if (NKBlockDC()) return NO;
    return orig_dc_isSupported ? orig_dc_isSupported(self, _cmd) : NO;
}
static void (*orig_dc_genToken)(id, SEL, id);
static void nk_dc_genToken(id self, SEL _cmd, id handler) {
    if (NKBlockDC()) {
        void (^h)(NSData *, NSError *) = handler;
        if (h) h(nil, [NSError errorWithDomain:@"com.apple.devicecheck.error" code:-1 userInfo:nil]);
        return;
    }
    if (orig_dc_genToken) orig_dc_genToken(self, _cmd, handler);
}
static BOOL (*orig_aa_isSupported)(id, SEL);
static BOOL nk_aa_isSupported(id self, SEL _cmd) {
    if (NKBlockDC()) return NO;
    return orig_aa_isSupported ? orig_aa_isSupported(self, _cmd) : NO;
}

static void nk_install_objc_hooks(void) {
    if (!orig_advertisingIdentifier) nk_hook_method(objc_getClass("ASIdentifierManager"), @selector(advertisingIdentifier), (IMP)nk_advertisingIdentifier, (IMP *)&orig_advertisingIdentifier);
    if (!orig_dc_isSupported)        nk_hook_method(objc_getClass("DCDevice"), @selector(isSupported), (IMP)nk_dc_isSupported, (IMP *)&orig_dc_isSupported);
    if (!orig_dc_genToken)           nk_hook_method(objc_getClass("DCDevice"), @selector(generateTokenWithCompletionHandler:), (IMP)nk_dc_genToken, (IMP *)&orig_dc_genToken);
    if (!orig_aa_isSupported)        nk_hook_method(objc_getClass("DCAppAttestService"), @selector(isSupported), (IMP)nk_aa_isSupported, (IMP *)&orig_aa_isSupported);
}
static void nk_image_added(const struct mach_header *mh, intptr_t slide) { nk_install_objc_hooks(); }

/* ---- Hardware identifiers via MobileGestalt ---- */
static NSString *NKMGValueForKey(NSString *mgKey) {
    NSDictionary *e = NKEntry(); if (!e) return nil;
    NSDictionary *mg = e[@"MG"];
    if ([mg isKindOfClass:[NSDictionary class]]) {
        NSString *v = mg[mgKey];
        if ([v isKindOfClass:[NSString class]] && v.length) return v;
    }
    static NSDictionary *alias = nil;
    if (!alias) alias = @{ @"SerialNumber":@"Serial",
                           @"InternationalMobileEquipmentIdentity":@"IMEI",
                           @"InternationalMobileEquipmentIdentity2":@"IMEI2",
                           @"MobileEquipmentIdentifier":@"MEID",
                           @"WifiAddress":@"WifiMAC",
                           @"EthernetMacAddress":@"WifiMAC",
                           @"BluetoothAddress":@"BTMAC",
                           @"ProductType":@"Model",
                           @"UniqueDeviceID":@"UDID",
                           @"DeviceName":@"DeviceName",
                           @"UserAssignedDeviceName":@"DeviceName" };
    NSString *field = alias[mgKey];
    if (field) return NKStr(field);
    return nil;
}
static CFTypeRef (*orig_MGCopyAnswer)(CFStringRef);
static CFTypeRef nk_MGCopyAnswer(CFStringRef property) {
    if (property) {
        NSString *fake = NKMGValueForKey((__bridge NSString *)property);
        if (fake) return (CFTypeRef)CFBridgingRetain([fake copy]);
    }
    return orig_MGCopyAnswer(property);
}

/* ---- IOKit (serial / platform UUID) ---- */
static NSString *NKIOKitValue(NSString *key) {
    NSDictionary *e = NKEntry(); if (!e) return nil;
    NSDictionary *d = e[@"IOKit"];
    if ([d isKindOfClass:[NSDictionary class]]) {
        NSString *v = d[key]; if ([v isKindOfClass:[NSString class]] && v.length) return v;
    }
    if ([key isEqualToString:@"IOPlatformSerialNumber"]) return NKStr(@"Serial");
    if ([key isEqualToString:@"IOPlatformUUID"])         return NKStr(@"IOUUID");
    return nil;
}
typedef unsigned int nk_io_entry_t;  /* mach_port_t */
static CFTypeRef (*orig_IORegCreate)(nk_io_entry_t, CFStringRef, CFAllocatorRef, uint32_t);
static CFTypeRef nk_IORegCreate(nk_io_entry_t e, CFStringRef key, CFAllocatorRef a, uint32_t o) {
    if (key) { NSString *f = NKIOKitValue((__bridge NSString *)key); if (f) return (CFTypeRef)CFBridgingRetain([f copy]); }
    return orig_IORegCreate(e, key, a, o);
}
static CFTypeRef (*orig_IORegSearch)(nk_io_entry_t, const char *, CFStringRef, CFAllocatorRef, uint32_t);
static CFTypeRef nk_IORegSearch(nk_io_entry_t e, const char *plane, CFStringRef key, CFAllocatorRef a, uint32_t o) {
    if (key) { NSString *f = NKIOKitValue((__bridge NSString *)key); if (f) return (CFTypeRef)CFBridgingRetain([f copy]); }
    return orig_IORegSearch(e, plane, key, a, o);
}

/* ---- sysctl (hw.machine / hw.model) ---- */
static NSString *NKSysctlValue(const char *name) {
    NSDictionary *e = NKEntry(); if (!e) return nil;
    NSDictionary *d = e[@"SYSCTL"];
    if ([d isKindOfClass:[NSDictionary class]]) {
        NSString *v = d[[NSString stringWithUTF8String:name]];
        if ([v isKindOfClass:[NSString class]] && v.length) return v;
    }
    if (strcmp(name, "hw.machine") == 0) return NKStr(@"Model");
    if (strcmp(name, "hw.model") == 0)   return NKStr(@"HwModel");
    return nil;
}
static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int nk_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int ret = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (ret == 0 && name && oldp && oldlenp && strncmp(name, "hw.", 3) == 0) {
        NSString *f = NKSysctlValue(name);
        if (f) {
            const char *s = [f UTF8String];
            size_t need = strlen(s) + 1;
            if (*oldlenp >= need) { memcpy(oldp, s, need); *oldlenp = need; }
        }
    }
    return ret;
}

/* ---- Hide the tweak: mask jailbreak/tweak dylib names from image-list scans ---- */
static const char *(*orig_dyld_get_image_name)(uint32_t);
static const char *nk_dyld_get_image_name(uint32_t idx) {
    const char *n = orig_dyld_get_image_name(idx);
    if (n && (strstr(n, "NKDeviceIDChanger") || strstr(n, "TweakInject") ||
              strstr(n, "MobileSubstrate") || strstr(n, "ellekit") ||
              strstr(n, "/var/jb/") || strstr(n, "/Library/Caches/"))) {
        return "/usr/lib/libSystem.B.dylib";   /* benign decoy */
    }
    return n;
}

%ctor {
    @autoreleasepool {
        if (NKIsExcluded()) return;   /* global filter injects everywhere; skip only SpringBoard */

        /* IDFA + DeviceCheck (ObjC, installed when their frameworks load) */
        _dyld_register_func_for_add_image(&nk_image_added);
        nk_install_objc_hooks();

        /* C functions via fishhook (symbol rebinding, NO breakpoints — avoids the
           brk + mach-exception-handler path that crashes apps with SentryCrash). */
        orig_MGCopyAnswer        = (CFTypeRef (*)(CFStringRef))dlsym(RTLD_DEFAULT, "MGCopyAnswer");
        orig_sysctlbyname        = (int (*)(const char *, void *, size_t *, void *, size_t))dlsym(RTLD_DEFAULT, "sysctlbyname");
        orig_IORegCreate         = (CFTypeRef (*)(nk_io_entry_t, CFStringRef, CFAllocatorRef, uint32_t))dlsym(RTLD_DEFAULT, "IORegistryEntryCreateCFProperty");
        orig_IORegSearch         = (CFTypeRef (*)(nk_io_entry_t, const char *, CFStringRef, CFAllocatorRef, uint32_t))dlsym(RTLD_DEFAULT, "IORegistryEntrySearchCFProperty");
        orig_dyld_get_image_name = (const char *(*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
        struct rebinding rebs[5]; int n = 0;
        if (orig_MGCopyAnswer)        rebs[n++] = (struct rebinding){ "MGCopyAnswer", (void *)nk_MGCopyAnswer, (void **)&orig_MGCopyAnswer };
        if (orig_sysctlbyname)        rebs[n++] = (struct rebinding){ "sysctlbyname", (void *)nk_sysctlbyname, (void **)&orig_sysctlbyname };
        if (orig_IORegCreate)         rebs[n++] = (struct rebinding){ "IORegistryEntryCreateCFProperty", (void *)nk_IORegCreate, (void **)&orig_IORegCreate };
        if (orig_IORegSearch)         rebs[n++] = (struct rebinding){ "IORegistryEntrySearchCFProperty", (void *)nk_IORegSearch, (void **)&orig_IORegSearch };
        if (orig_dyld_get_image_name) rebs[n++] = (struct rebinding){ "_dyld_get_image_name", (void *)nk_dyld_get_image_name, (void **)&orig_dyld_get_image_name };
        if (n) rebind_symbols(rebs, n);

        /* Keychain wipe */
        NSDictionary *e = NKEntry();
        if (e && [e[@"Wipe"] boolValue]) {
            NSArray *classes = @[ (__bridge id)kSecClassGenericPassword,
                                  (__bridge id)kSecClassInternetPassword,
                                  (__bridge id)kSecClassCertificate,
                                  (__bridge id)kSecClassKey,
                                  (__bridge id)kSecClassIdentity ];
            for (id c in classes) {
                SecItemDelete((__bridge CFDictionaryRef)@{ (__bridge id)kSecClass: c });
            }
            NSLog(@"[NKDeviceIDChangerIOS] wiped keychain for %@", NKBundle());
        }
    }
}
