/*
 * NK DeviceID Changer (iOS) — per-app identity spoofing.
 * Config (sandbox-readable): /var/jb/etc/nkidfv.plist
 *   Enabled = <bool>
 *   Bundles = { "<bundle.id>" = {
 *       IDFV = "<uuid>"|"random";
 *       IDFA = "<uuid>"|"random";
 *       Wipe = <bool>;   // clear this app's Keychain on launch
 *   } }
 * Hooks run only inside apps listed in the MobileSubstrate filter (per-app).
 * The config is cached (re-read at most every 2s) so hot identifier calls
 * don't hammer the filesystem.
 */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CoreFoundation/CoreFoundation.h>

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

%hook UIDevice
- (NSUUID *)identifierForVendor {
    NSUUID *f = NKUUIDField(@"IDFV");
    return f ?: %orig;
}
%end

%hook ASIdentifierManager
- (NSUUID *)advertisingIdentifier {
    NSUUID *f = NKUUIDField(@"IDFA");
    return f ?: %orig;
}
%end

%ctor {
    @autoreleasepool {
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
