/*
 * NK DeviceID Changer (iOS) — per-app identity spoofing.
 * Config (sandbox-readable, cached): /var/jb/etc/nkidfv.plist
 *   Enabled = <bool>
 *   Bundles = { "<bundle.id>" = {
 *       IDFV = "<uuid>"|"random";
 *       IDFA = "<uuid>"|"random";
 *       Wipe = <bool>;
 *   } }
 * Hooks run only inside apps listed in the MobileSubstrate filter (per-app).
 */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <substrate.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>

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
static NSDictionary *NKEntry(void) {
    NSDictionary *r = NKRoot(); if (!r) return nil;
    NSDictionary *b = r[@"Bundles"]; if (![b isKindOfClass:[NSDictionary class]]) return nil;
    NSDictionary *e = b[NKBundle()]; return [e isKindOfClass:[NSDictionary class]] ? e : nil;
}
static NSUUID *NKUUIDField(NSString *k) {
    NSString *v = NKEntry()[k];
    if (![v isKindOfClass:[NSString class]] || v.length == 0) return nil;
    if ([v caseInsensitiveCompare:@"random"] == NSOrderedSame) return [NSUUID UUID];
    return [[NSUUID alloc] initWithUUIDString:v];
}

/* IDFV — ordinary logos hook (UIKit is always present) */
%hook UIDevice
- (NSUUID *)identifierForVendor {
    NSUUID *f = NKUUIDField(@"IDFV");
    return f ?: %orig;
}
%end

/* IDFA — manual hook so it installs reliably even though ASIdentifierManager
   lives in the lazily-loaded AdSupport framework. */
static NSUUID *(*orig_advertisingIdentifier)(id, SEL);
static NSUUID *nk_advertisingIdentifier(id self, SEL _cmd) {
    NSUUID *f = NKUUIDField(@"IDFA");
    if (f) return f;
    return orig_advertisingIdentifier(self, _cmd);
}
static void nk_install_idfa_hook(void) {
    if (orig_advertisingIdentifier) return;             // already hooked
    Class c = objc_getClass("ASIdentifierManager");     // present once AdSupport is loaded
    if (!c) return;
    Method m = class_getInstanceMethod(c, @selector(advertisingIdentifier));
    if (!m) return;
    orig_advertisingIdentifier = (NSUUID *(*)(id, SEL))method_getImplementation(m);
    method_setImplementation(m, (IMP)nk_advertisingIdentifier);
}
static void nk_image_added(const struct mach_header *mh, intptr_t slide) {
    nk_install_idfa_hook();
}

%ctor {
    @autoreleasepool {
        // Install the IDFA hook whenever AdSupport is (or becomes) loaded.
        _dyld_register_func_for_add_image(&nk_image_added);
        nk_install_idfa_hook();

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
