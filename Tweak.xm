/*
 * NK DeviceID Changer (iOS) — patched config loading.
 *
 * Original read its config from the CFPreferences domain
 * "com.nileshkale.deviceidchangerios". That does NOT work when the hook
 * runs inside a sandboxed App Store app: cfprefsd returns nothing for a
 * foreign preference domain, so the spoof never activated (verified with
 * Frida: PREF_Enabled=NIL). Sandboxed apps CAN, however, read files under
 * /var/jb. So config now lives in a plain plist there:
 *
 *   /var/jb/etc/nkidfv.plist
 *   {
 *     Enabled = <true/false>;
 *     Bundles = { "<bundle.id>" = { IDFV = "<uuid>" | "random"; }; };
 *   }
 */

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

static NSString * const kConfigPath = @"/var/jb/etc/nkidfv.plist";

static NSDictionary *NKLoadBundles(void) {
    NSDictionary *root = [NSDictionary dictionaryWithContentsOfFile:kConfigPath];
    if (![root isKindOfClass:[NSDictionary class]]) return nil;
    if (![root[@"Enabled"] boolValue]) return nil;
    NSDictionary *bundles = root[@"Bundles"];
    if (![bundles isKindOfClass:[NSDictionary class]]) return nil;
    return bundles;
}

static NSUUID *NKFakeIDFVForCurrentBundle(void) {
    NSString *bundleID = [[NSBundle mainBundle] bundleIdentifier];
    if (bundleID.length == 0) return nil;

    NSDictionary *bundles = NKLoadBundles();
    if (!bundles) return nil;

    NSDictionary *entry = bundles[bundleID];
    if (![entry isKindOfClass:[NSDictionary class]]) return nil;

    NSString *value = entry[@"IDFV"];
    if (![value isKindOfClass:[NSString class]] || value.length == 0) return nil;

    if ([value caseInsensitiveCompare:@"random"] == NSOrderedSame) {
        return [NSUUID UUID];
    }
    return [[NSUUID alloc] initWithUUIDString:value]; // nil if malformed -> real value
}

%hook UIDevice

- (NSUUID *)identifierForVendor {
    NSUUID *fake = NKFakeIDFVForCurrentBundle();
    if (fake) {
        NSUUID *real = %orig;
        NSLog(@"[NKDeviceIDChangerIOS] identifierForVendor real=%@ spoofed=%@", real, fake);
        return fake;
    }
    return %orig;
}

%end
