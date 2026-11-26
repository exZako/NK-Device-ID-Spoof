/*
 * NK DeviceID Changer (iOS) — per-app identity spoofing.
 * Config (sandbox-readable): /var/jb/etc/nkidfv.plist
 *   Enabled = <bool>
 *   Bundles = { "<bundle.id>" = {
 *       IDFV = "<uuid>"|"random";    // identifierForVendor
 *       IDFA = "<uuid>"|"random";    // advertisingIdentifier
 *       Wipe = <bool>;               // clear this app's Keychain on launch
 *   } }
 * Hooks run only inside apps listed in the MobileSubstrate filter, so the
 * effect is scoped per-app (not system-wide).
 */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>

static NSString * const kConfigPath = @"/var/jb/etc/nkidfv.plist";

static NSDictionary *NKRoot(void) {
    NSDictionary *r = [NSDictionary dictionaryWithContentsOfFile:kConfigPath];
    if (![r isKindOfClass:[NSDictionary class]]) return nil;
    if (![r[@"Enabled"] boolValue]) return nil;
    return r;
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
    if (f) { NSLog(@"[NKDeviceIDChangerIOS] IDFV spoofed=%@", f); return f; }
    return %orig;
}
%end

%hook ASIdentifierManager
- (NSUUID *)advertisingIdentifier {
    NSUUID *f = NKUUIDField(@"IDFA");
    if (f) { NSLog(@"[NKDeviceIDChangerIOS] IDFA spoofed=%@", f); return f; }
    return %orig;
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
