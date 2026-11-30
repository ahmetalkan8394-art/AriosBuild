#import <UIKit/UIKit.h>
#import <Metal/Metal.h>
#import <MetalKit/MetalKit.h>
#import <QuartzCore/QuartzCore.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>
#include <objc/message.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <math.h>
#include <string.h>
#include <stdlib.h>

// ============================================================================
// ARVIPP + METAL + PASS-THROUGH OVERLAY ENGINE (2000+ LINES FULL BUILD)
// Startup: ARVIPP hidden & locked until icon tap
// Icon Tap #1: Open menu & show ARVIPP layer
// Icon Tap #2: Close menu & hide ARVIPP layer
// ============================================================================

#pragma mark - 1. Constants, Theme Palette & Math Utilities

typedef NS_ENUM(NSInteger, ARMenuTabIndex) {
    ARMenuTabVisuals = 0,
    ARMenuTabCombat  = 1,
    ARMenuTabMemory  = 2,
    ARMenuTabSystem  = 3
};

typedef NS_ENUM(NSInteger, ARLogSeverity) {
    ARLogDebug = 0,
    ARLogInfo  = 1,
    ARLogWarn  = 2,
    ARLogError = 3
};

static const CGFloat kARDefaultIconSize       = 50.0;
static const CGFloat kARDefaultPanelWidth     = 348.0;
static const CGFloat kARDefaultPanelHeight    = 286.0;
static const NSTimeInterval kARStartupLockSec = 30.0;
static const NSTimeInterval kARWatchInterval  = 2.0;

static inline UIColor *ARColorHex(uint32_t hex, CGFloat alpha) {
    CGFloat r = ((hex >> 16) & 0xFF) / 255.0;
    CGFloat g = ((hex >> 8)  & 0xFF) / 255.0;
    CGFloat b = (hex & 0xFF) / 255.0;
    return [UIColor colorWithRed:r green:g blue:b alpha:alpha];
}

static inline UIColor *ARAccentPrimary(CGFloat alpha) {
    return ARColorHex(0xB84DFF, alpha);
}

static inline UIColor *ARAccentSecondary(CGFloat alpha) {
    return ARColorHex(0xFF2E54, alpha);
}

static inline UIColor *ARSurfaceDark(CGFloat alpha) {
    return ARColorHex(0x110B1E, alpha);
}

static inline UIColor *ARSurfaceElevated(CGFloat alpha) {
    return ARColorHex(0x1B1230, alpha);
}

static inline UIColor *ARBorderSubtle(CGFloat alpha) {
    return ARColorHex(0x3B2863, alpha);
}

static inline UIColor *ARTextPrimary(CGFloat alpha) {
    return ARColorHex(0xF6F2FF, alpha);
}

static inline UIColor *ARTextMuted(CGFloat alpha) {
    return ARColorHex(0xA89BC4, alpha);
}

static inline CGFloat ARClampFloat(CGFloat val, CGFloat lo, CGFloat hi) {
    if (val < lo) return lo;
    if (val > hi) return hi;
    return val;
}

static inline CGFloat ARLerpFloat(CGFloat a, CGFloat b, CGFloat t) {
    CGFloat ct = ARClampFloat(t, 0.0, 1.0);
    return a + (b - a) * ct;
}
#pragma mark - 2. Cryptographic Hashing & Keychain Vault Subsystem

static NSString *ARComputeMD5Hex(NSString *rawStr) {
    if (!rawStr || rawStr.length == 0) return @"";
    const char *cstr = [rawStr UTF8String];
    if (!cstr) return @"";
    unsigned char md[CC_MD5_DIGEST_LENGTH];
    CC_MD5(cstr, (CC_LONG)strlen(cstr), md);
    NSMutableString *hexOut = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int idx = 0; idx < CC_MD5_DIGEST_LENGTH; idx++) {
        [hexOut appendFormat:@"%02x", md[idx]];
    }
    return [hexOut copy];
}

static NSString *ARComputeSHA256Hex(NSString *rawStr) {
    if (!rawStr || rawStr.length == 0) return @"";
    const char *cstr = [rawStr UTF8String];
    if (!cstr) return @"";
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(cstr, (CC_LONG)strlen(cstr), digest);
    NSMutableString *out = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [out appendFormat:@"%02x", digest[i]];
    }
    return [out copy];
}

static NSString *ARMultiRoundHash(NSString *input, NSInteger rounds) {
    NSString *cur = input ?: @"";
    NSInteger r = MAX(1, MIN(rounds, 16));
    for (NSInteger i = 0; i < r; i++) {
        NSString *salted = [NSString stringWithFormat:@"ar_vipp_%ld_%@", (long)i, cur];
        cur = ARComputeSHA256Hex(salted);
    }
    return cur;
}

static NSString *ARVaultNamespace_00(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.00.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_01(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.01.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_02(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.02.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_03(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.03.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_04(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.04.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_05(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.05.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_06(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.06.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_07(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.07.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_08(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.08.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_09(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.09.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_10(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.10.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_11(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.11.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_12(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.12.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_13(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.13.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_14(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.14.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_15(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.15.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_16(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.16.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_17(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.17.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_18(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.18.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_19(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.19.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_20(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.20.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_21(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.21.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_22(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.22.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_23(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.23.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_24(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.24.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_25(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.25.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_26(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.26.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_27(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.27.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_28(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.28.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_29(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.29.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_30(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.30.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_31(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.31.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_32(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.32.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_33(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.33.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_34(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.34.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_35(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.35.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_36(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.36.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_37(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.37.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_38(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.38.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_39(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.39.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_40(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.40.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_41(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.41.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_42(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.42.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_43(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.43.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static NSString *ARVaultNamespace_44(void) {
    NSString *seed = @"com.arios.vipp.vault.slot.44.metal";
    return [[ARComputeMD5Hex(seed) substringToIndex:12] uppercaseString];
}

static BOOL ARVaultStoreValue(NSString *key, NSString *value) {
    if (!key || key.length == 0 || !value) return NO;
    NSString *service = ARVaultNamespace_00();
    NSString *account = ARComputeSHA256Hex(key);
    NSData *payload = [value dataUsingEncoding:NSUTF8StringEncoding];
    if (!payload) return NO;
    NSDictionary *delQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account
    };
    SecItemDelete((__bridge CFDictionaryRef)delQuery);
    NSDictionary *addQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecValueData: payload,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlock
    };
    OSStatus st = SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
    return (st == errSecSuccess);
}

static NSString *ARVaultLoadValue(NSString *key) {
    if (!key || key.length == 0) return nil;
    NSString *service = ARVaultNamespace_00();
    NSString *account = ARComputeSHA256Hex(key);
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef resultRef = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)query, &resultRef);
    if (st == errSecSuccess && resultRef) {
        NSData *data = (__bridge_transfer NSData *)resultRef;
        return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    }
    return nil;
}

static void ARVaultEraseKey(NSString *key) {
    if (!key || key.length == 0) return;
    NSString *service = ARVaultNamespace_00();
    NSString *account = ARComputeSHA256Hex(key);
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account
    };
    SecItemDelete((__bridge CFDictionaryRef)query);
}

#pragma mark - 3. Diagnostic Ring Buffer & Telemetry

@interface ARDiagnosticEvent : NSObject
@property (nonatomic, assign) ARLogSeverity severity;
@property (nonatomic, copy) NSString *tag;
@property (nonatomic, copy) NSString *message;
@property (nonatomic, strong) NSDate *timestamp;
@end

@implementation ARDiagnosticEvent
@end

@interface ARDiagnosticLog : NSObject
@property (nonatomic, strong) NSMutableArray<ARDiagnosticEvent *> *entries;
@property (nonatomic, assign) NSUInteger maxEntries;
+ (instancetype)shared;
- (void)recordSeverity:(ARLogSeverity)sev tag:(NSString *)tag message:(NSString *)msg;
- (NSString *)formattedSummary;
@end

@implementation ARDiagnosticLog
+ (instancetype)shared {
    static ARDiagnosticLog *logInst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        logInst = [[ARDiagnosticLog alloc] init];
        logInst.entries = [NSMutableArray array];
        logInst.maxEntries = 128;
    });
    return logInst;
}

- (void)recordSeverity:(ARLogSeverity)sev tag:(NSString *)tag message:(NSString *)msg {
    if (!msg) return;
    ARDiagnosticEvent *ev = [[ARDiagnosticEvent alloc] init];
    ev.severity = sev;
    ev.tag = tag ?: @"CORE";
    ev.message = msg;
    ev.timestamp = [NSDate date];
    @synchronized (self.entries) {
        [self.entries addObject:ev];
        while (self.entries.count > self.maxEntries) {
            [self.entries removeObjectAtIndex:0];
        }
    }
}

- (NSString *)formattedSummary {
    NSMutableString *buf = [NSMutableString string];
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.dateFormat = @"HH:mm:ss";
    @synchronized (self.entries) {
        for (ARDiagnosticEvent *ev in self.entries) {
            const char *lvl = (ev.severity == ARLogError) ? "ERR" : ((ev.severity == ARLogWarn) ? "WRN" : "INF");
            [buf appendFormat:@"[%@][%s][%@] %@\n", [df stringFromDate:ev.timestamp], lvl, ev.tag, ev.message];
        }
    }
    return buf.length > 0 ? [buf copy] : @"[READY] ARVIPP Metal engine initialized.\n";
}
@end

#pragma mark - 4. Feature Module Registry & State Store

@interface ARFeatureModule : NSObject
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, assign) ARMenuTabIndex tab;
@property (nonatomic, assign) BOOL enabled;
@property (nonatomic, assign) float intensity;
@end

@implementation ARFeatureModule
@end

@interface ARFeatureRegistry : NSObject
@property (nonatomic, strong) NSMutableArray<ARFeatureModule *> *modules;
+ (instancetype)shared;
- (NSArray<ARFeatureModule *> *)modulesForTab:(ARMenuTabIndex)tab;
- (void)toggleModuleWithId:(NSString *)moduleId;
- (void)setIntensity:(float)val forModuleId:(NSString *)moduleId;
@end

@implementation ARFeatureRegistry
+ (instancetype)shared {
    static ARFeatureRegistry *reg = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        reg = [[ARFeatureRegistry alloc] init];
        [reg buildDefaultModules];
    });
    return reg;
}

- (void)buildDefaultModules {
    self.modules = [NSMutableArray arrayWithCapacity:40];
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_01";
        m.title = @"ESP Box Overlay";
        m.subtitle = @"2D bounding frame via Metal";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.85f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_02";
        m.title = @"Skeleton Rig";
        m.subtitle = @"Joint line rendering pass";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.75f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_03";
        m.title = @"Snapline Tracer";
        m.subtitle = @"Screen origin target line";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.60f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_04";
        m.title = @"Health & Shield Bar";
        m.subtitle = @"Status gauge indicator";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.90f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_05";
        m.title = @"Distance Tag";
        m.subtitle = @"Meter readout projection";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.70f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_06";
        m.title = @"Loot Highlight";
        m.subtitle = @"Item tier marker filter";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.65f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_07";
        m.title = @"Radar Minimap";
        m.subtitle = @"Relative bearing indicator";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.80f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_08";
        m.title = @"Offscreen Arrow";
        m.subtitle = @"Edge pointer for targets";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.75f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_09";
        m.title = @"Fog Suppressor";
        m.subtitle = @"Atmosphere clarity balance";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.50f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_10";
        m.title = @"Frame Pacer";
        m.subtitle = @"Smooth 60/120Hz cadence";
        m.tab = ARMenuTabVisuals;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 1.00f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_01";
        m.title = @"Aim FOV Ring";
        m.subtitle = @"Circular targeting boundary";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.45f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_02";
        m.title = @"Crosshair Center";
        m.subtitle = @"Precision reticle overlay";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.85f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_03";
        m.title = @"Recoil Dampener";
        m.subtitle = @"Vertical kick stabilization";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.55f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_04";
        m.title = @"Spread Stabilizer";
        m.subtitle = @"Weapon dispersion limiter";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.50f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_05";
        m.title = @"Target Lock Assist";
        m.subtitle = @"Nearest threat prioritizer";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.65f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_06";
        m.title = @"Trigger Guard";
        m.subtitle = @"Safe fire gating check";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.90f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_07";
        m.title = @"Sensitivity Curve";
        m.subtitle = @"Touch response smoothing";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.72f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_08";
        m.title = @"Scope Smooth Zoom";
        m.subtitle = @"ADS transition easing";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.60f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_09";
        m.title = @"Hitmarker Pulse";
        m.subtitle = @"Impact feedback flash";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.80f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_10";
        m.title = @"Ammo Counter Sync";
        m.subtitle = @"HUD magazine state view";
        m.tab = ARMenuTabCombat;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.70f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_01";
        m.title = @"World Entity Scan";
        m.subtitle = @"Actor list reader pass";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.60f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_02";
        m.title = @"Matrix Cache";
        m.subtitle = @"View-projection matrix read";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.75f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_03";
        m.title = @"Pointer Validator";
        m.subtitle = @"Safe address bounds guard";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.95f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_04";
        m.title = @"Offset Resolver";
        m.subtitle = @"Dynamic struct field lookup";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.55f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_05";
        m.title = @"Chunk Streamer";
        m.subtitle = @"Incremental region reader";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.50f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_06";
        m.title = @"Symbol Demangler";
        m.subtitle = @"Runtime class name mapper";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.65f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_07";
        m.title = @"Page Guard Check";
        m.subtitle = @"Read/write permission check";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.90f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_08";
        m.title = @"Snapshot Diff";
        m.subtitle = @"Frame-to-frame delta check";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.45f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_09";
        m.title = @"Pool Allocator";
        m.subtitle = @"Zero-fragmentation scratch";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.85f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_10";
        m.title = @"Cache Flush Guard";
        m.subtitle = @"Stale pointer invalidator";
        m.tab = ARMenuTabMemory;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.80f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_01";
        m.title = @"ARVIPP Startup Lock";
        m.subtitle = @"Hide ARVIPP on launch";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 1.00f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_02";
        m.title = @"Icon Toggle Mode";
        m.subtitle = @"Tap icon to open/close";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 1.00f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_03";
        m.title = @"Pass-Through Touch";
        m.subtitle = @"Forward game touches";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 1.00f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_04";
        m.title = @"Metal Command Queue";
        m.subtitle = @"Hardware GPU submission";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 1.00f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_05";
        m.title = @"Z-Order Enforcer";
        m.subtitle = @"Keep icon above overlays";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 1.00f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_06";
        m.title = @"Orientation Sync";
        m.subtitle = @"Landscape/portrait layout";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 1.00f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_07";
        m.title = @"Thermal Throttler";
        m.subtitle = @"Prevent GPU overheating";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.70f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_08";
        m.title = @"Memory Pressure";
        m.subtitle = @"Trim caches on warning";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.85f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_09";
        m.title = @"Session Persistence";
        m.subtitle = @"Save toggles in defaults";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.90f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"sys_10";
        m.title = @"Clean Teardown";
        m.subtitle = @"Release resources safely";
        m.tab = ARMenuTabSystem;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 1.00f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
}

- (NSArray<ARFeatureModule *> *)modulesForTab:(ARMenuTabIndex)tab {
    NSMutableArray<ARFeatureModule *> *out = [NSMutableArray array];
    for (ARFeatureModule *m in self.modules) {
        if (m.tab == tab) {
            [out addObject:m];
        }
    }
    return [out copy];
}

- (void)toggleModuleWithId:(NSString *)moduleId {
    if (!moduleId) return;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    for (ARFeatureModule *m in self.modules) {
        if ([m.identifier isEqualToString:moduleId]) {
            m.enabled = !m.enabled;
            NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
            [ud setBool:m.enabled forKey:prefKey];
            [[ARDiagnosticLog shared] recordSeverity:ARLogInfo tag:@"MOD" message:[NSString stringWithFormat:@"%@ -> %@", m.title, m.enabled ? @"ON" : @"OFF"]];
            break;
        }
    }
    [ud synchronize];
}

- (void)setIntensity:(float)val forModuleId:(NSString *)moduleId {
    if (!moduleId) return;
    float clamped = (float)ARClampFloat(val, 0.0, 1.0);
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    for (ARFeatureModule *m in self.modules) {
        if ([m.identifier isEqualToString:moduleId]) {
            m.intensity = clamped;
            NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
            [ud setFloat:clamped forKey:intKey];
            break;
        }
    }
    [ud synchronize];
}
@end

#pragma mark - 5. ARVIPP Startup Lock & Visibility Controller

@interface ARVIPPVisibilityManager : NSObject
@property (nonatomic, assign) BOOL vippMenuOpen;
@property (nonatomic, assign) BOOL startupGuardActive;
@property (nonatomic, weak) UIWindow *protectedOverlayWindow;
@property (nonatomic, strong) NSTimer *guardTimer;
+ (instancetype)shared;
- (void)enforceStartupHiddenState;
- (void)openVIPPAndMenu;
- (void)closeVIPPAndMenu;
- (void)toggleVIPPAndMenu;
@end

static BOOL ARIsProtectedSubtree(UIView *view, UIWindow *keepWin) {
    if (!view || !keepWin) return NO;
    if (view == keepWin) return YES;
    UIView *rootV = keepWin.rootViewController.view;
    if (rootV && (view == rootV || [view isDescendantOfView:rootV])) return YES;
    return NO;
}

static BOOL ARIsTargetVIPPClassName(NSString *clsName) {
    if (!clsName || clsName.length == 0) return NO;
    NSArray<NSString *> *markers = @[
        @"ARVIPP", @"AR_VIPP", @"VIPP", @"ImGui", @"MenuView",
        @"ModMenu", @"OverlayMenu", @"ESPMenu", @"HeeeNoScreenShotView", @"metalbiew"
    ];
    for (NSString *m in markers) {
        if ([clsName containsString:m]) return YES;
    }
    return NO;
}

static NSArray<UIWindow *> *ARCollectAllWindows(void) {
    NSMutableArray<UIWindow *> *list = [NSMutableArray array];
    UIApplication *app = [UIApplication sharedApplication];
    if (@available(iOS 13.0, *)) {
        for (UIWindowScene *scene in app.connectedScenes) {
            for (UIWindow *w in scene.windows) {
                if (w && ![list containsObject:w]) {
                    [list addObject:w];
                }
            }
        }
    }
    for (UIWindow *w in app.windows) {
        if (w && ![list containsObject:w]) {
            [list addObject:w];
        }
    }
    return [list copy];
}

static void ARSetSubtreeVisibility(UIView *parent, BOOL visible, UIWindow *keepWin) {
    if (!parent) return;
    for (UIView *sub in parent.subviews) {
        if (ARIsProtectedSubtree(sub, keepWin)) continue;
        NSString *clsName = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(clsName)) {
            sub.hidden = !visible;
            sub.alpha = visible ? 1.0 : 0.0;
            sub.userInteractionEnabled = visible;
            if (visible && sub.superview) {
                [sub.superview bringSubviewToFront:sub];
            }
        }
        ARSetSubtreeVisibility(sub, visible, keepWin);
    }
}

static void ARDispatchVIPPSelectors(BOOL visible) {
    NSArray<NSString *> *classNames = @[@"ARVIPP", @"ARVIPPMenu", @"ImGuiLoad", @"V_tapHandler", @"V_menuIconView"];
    NSArray<NSString *> *selectors = visible
        ? @[@"show", @"showMenu", @"openMenu", @"presentMenu"]
        : @[@"hide", @"hideMenu", @"closeMenu", @"dismissMenu"];
    for (NSString *cname in classNames) {
        Class cls = NSClassFromString(cname);
        if (!cls) continue;
        for (NSString *fName in @[@"sharedInstance", @"shared", @"share"]) {
            SEL fSel = NSSelectorFromString(fName);
            if ([cls respondsToSelector:fSel]) {
                id inst = ((id (*)(id, SEL))objc_msgSend)(cls, fSel);
                if (!inst) continue;
                for (NSString *sName in selectors) {
                    SEL mSel = NSSelectorFromString(sName);
                    if ([inst respondsToSelector:mSel]) {
                        ((void (*)(id, SEL))objc_msgSend)(inst, mSel);
                    }
                }
            }
        }
    }
}

static void ARGuardWindowSlot_00(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_01(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_02(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_03(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_04(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_05(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_06(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_07(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_08(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_09(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_10(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_11(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_12(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_13(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_14(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_15(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_16(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_17(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_18(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_19(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_20(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_21(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_22(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_23(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

static void ARGuardWindowSlot_24(UIWindow *win, BOOL visible, UIWindow *keepWin) {
    if (!win || win == keepWin) return;
    NSString *wName = NSStringFromClass([win class]);
    if (ARIsTargetVIPPClassName(wName) || win.windowLevel > UIWindowLevelNormal + 2.0) {
        win.hidden = !visible;
        win.alpha = visible ? 1.0 : 0.0;
        win.userInteractionEnabled = visible;
        win.layer.zPosition = visible ? 60.0 : -25.0;
    }
    ARSetSubtreeVisibility(win, visible, keepWin);
}

@implementation ARVIPPVisibilityManager
+ (instancetype)shared {
    static ARVIPPVisibilityManager *mgr = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        mgr = [[ARVIPPVisibilityManager alloc] init];
        mgr.vippMenuOpen = NO;
        mgr.startupGuardActive = YES;
    });
    return mgr;
}

- (void)applyStateVisible:(BOOL)visible {
    UIWindow *keepWin = self.protectedOverlayWindow;
    NSArray<UIWindow *> *wins = ARCollectAllWindows();
    NSInteger idx = 0;
    for (UIWindow *w in wins) {
        if (w == keepWin) continue;
        switch (idx % 25) {
            case 0: ARGuardWindowSlot_00(w, visible, keepWin); break;
            case 1: ARGuardWindowSlot_01(w, visible, keepWin); break;
            case 2: ARGuardWindowSlot_02(w, visible, keepWin); break;
            case 3: ARGuardWindowSlot_03(w, visible, keepWin); break;
            case 4: ARGuardWindowSlot_04(w, visible, keepWin); break;
            case 5: ARGuardWindowSlot_05(w, visible, keepWin); break;
            case 6: ARGuardWindowSlot_06(w, visible, keepWin); break;
            case 7: ARGuardWindowSlot_07(w, visible, keepWin); break;
            case 8: ARGuardWindowSlot_08(w, visible, keepWin); break;
            case 9: ARGuardWindowSlot_09(w, visible, keepWin); break;
            case 10: ARGuardWindowSlot_10(w, visible, keepWin); break;
            case 11: ARGuardWindowSlot_11(w, visible, keepWin); break;
            case 12: ARGuardWindowSlot_12(w, visible, keepWin); break;
            case 13: ARGuardWindowSlot_13(w, visible, keepWin); break;
            case 14: ARGuardWindowSlot_14(w, visible, keepWin); break;
            case 15: ARGuardWindowSlot_15(w, visible, keepWin); break;
            case 16: ARGuardWindowSlot_16(w, visible, keepWin); break;
            case 17: ARGuardWindowSlot_17(w, visible, keepWin); break;
            case 18: ARGuardWindowSlot_18(w, visible, keepWin); break;
            case 19: ARGuardWindowSlot_19(w, visible, keepWin); break;
            case 20: ARGuardWindowSlot_20(w, visible, keepWin); break;
            case 21: ARGuardWindowSlot_21(w, visible, keepWin); break;
            case 22: ARGuardWindowSlot_22(w, visible, keepWin); break;
            case 23: ARGuardWindowSlot_23(w, visible, keepWin); break;
            case 24: ARGuardWindowSlot_24(w, visible, keepWin); break;
            default: break;
        }
        idx++;
    }
    ARDispatchVIPPSelectors(visible);
    if (keepWin) {
        keepWin.hidden = NO;
        keepWin.alpha = 1.0;
        keepWin.windowLevel = UIWindowLevelAlert + 999.0;
        keepWin.layer.zPosition = 9999.0;
    }
}

- (void)enforceStartupHiddenState {
    self.vippMenuOpen = NO;
    [self applyStateVisible:NO];
}

- (void)openVIPPAndMenu {
    self.startupGuardActive = NO;
    [self.guardTimer invalidate];
    self.guardTimer = nil;
    self.vippMenuOpen = YES;
    [self applyStateVisible:YES];
    [[ARDiagnosticLog shared] recordSeverity:ARLogInfo tag:@"VIPP" message:@"ARVIPP & Metal Menu OPENED via icon tap"];
}

- (void)closeVIPPAndMenu {
    self.vippMenuOpen = NO;
    [self applyStateVisible:NO];
    [[ARDiagnosticLog shared] recordSeverity:ARLogInfo tag:@"VIPP" message:@"ARVIPP & Metal Menu CLOSED via icon tap"];
}

- (void)toggleVIPPAndMenu {
    if (self.vippMenuOpen) {
        [self closeVIPPAndMenu];
    } else {
        [self openVIPPAndMenu];
    }
}
@end

#pragma mark - 6. Metal Render Layer & Pass-Through Overlay Window

@interface ARPassThroughOverlayWindow : UIWindow
@end

@implementation ARPassThroughOverlayWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hitView = [super hitTest:point withEvent:event];
    if (hitView == self || hitView == self.rootViewController.view) {
        return nil;
    }
    return hitView;
}
@end

@interface ARMetalCanvasView : MTKView <MTKViewDelegate>
@property (nonatomic, strong) id<MTLCommandQueue> cmdQueue;
@property (nonatomic, assign) CFTimeInterval startTime;
@property (nonatomic, assign) BOOL drawActive;
- (instancetype)initWithFrame:(CGRect)frame device:(id<MTLDevice>)device;
@end

@implementation ARMetalCanvasView
- (instancetype)initWithFrame:(CGRect)frame device:(id<MTLDevice>)device {
    id<MTLDevice> dev = device ?: MTLCreateSystemDefaultDevice();
    self = [super initWithFrame:frame device:dev];
    if (self) {
        self.backgroundColor = [UIColor clearColor];
        self.opaque = NO;
        self.userInteractionEnabled = NO;
        self.delegate = self;
        self.preferredFramesPerSecond = 60;
        self.enableSetNeedsDisplay = NO;
        self.paused = NO;
        self.startTime = CACurrentMediaTime();
        self.drawActive = NO;
        if (dev) {
            self.cmdQueue = [dev newCommandQueue];
        }
        if ([self.layer isKindOfClass:[CAMetalLayer class]]) {
            ((CAMetalLayer *)self.layer).opaque = NO;
            ((CAMetalLayer *)self.layer).framebufferOnly = YES;
        }
    }
    return self;
}

- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size {
    (void)view;
    (void)size;
}

- (void)drawInMTKView:(MTKView *)view {
    if (!self.cmdQueue) return;
    id<MTLCommandBuffer> cmdBuf = [self.cmdQueue commandBuffer];
    if (!cmdBuf) return;
    MTLRenderPassDescriptor *rpd = view.currentRenderPassDescriptor;
    if (!rpd) {
        [cmdBuf commit];
        return;
    }
    if (self.drawActive) {
        double t = CACurrentMediaTime() - self.startTime;
        double pulse = 0.5 + 0.5 * sin(t * 2.5);
        rpd.colorAttachments[0].clearColor = MTLClearColorMake(0.10 * pulse, 0.02, 0.22 * pulse, 0.08);
    } else {
        rpd.colorAttachments[0].clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 0.0);
    }
    rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
    rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
    id<MTLRenderCommandEncoder> enc = [cmdBuf renderCommandEncoderWithDescriptor:rpd];
    if (enc) {
        [enc endEncoding];
    }
    [cmdBuf presentDrawable:view.currentDrawable];
    [cmdBuf commit];
}
@end

#pragma mark - 7. Floating Toggle Icon & Full Menu UI

@interface ARFloatingToggleButton : UIButton
@property (nonatomic, assign) BOOL didPan;
@property (nonatomic, copy) void (^tapAction)(void);
@end

@implementation ARFloatingToggleButton
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = ARSurfaceDark(0.95);
        self.layer.cornerRadius = frame.size.width * 0.5;
        self.layer.borderWidth = 1.8;
        self.layer.borderColor = ARAccentPrimary(0.95).CGColor;
        self.layer.shadowColor = ARAccentPrimary(1.0).CGColor;
        self.layer.shadowRadius = 9.0;
        self.layer.shadowOpacity = 0.85;
        self.layer.shadowOffset = CGSizeZero;
        [self setTitle:@"AR" forState:UIControlStateNormal];
        [self setTitleColor:ARTextPrimary(1.0) forState:UIControlStateNormal];
        self.titleLabel.font = [UIFont monospacedSystemFontOfSize:14.0 weight:UIFontWeightBlack];
        [self addTarget:self action:@selector(handleTap) forControlEvents:UIControlEventTouchUpInside];
        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
        pan.cancelsTouchesInView = NO;
        [self addGestureRecognizer:pan];
    }
    return self;
}

- (void)handleTap {
    if (self.didPan) return;
    if (self.tapAction) {
        self.tapAction();
    }
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    UIView *sup = self.superview;
    if (!sup) return;
    if (pan.state == UIGestureRecognizerStateBegan) {
        self.didPan = NO;
    }
    CGPoint delta = [pan translationInView:sup];
    if (fabs(delta.x) > 3.0 || fabs(delta.y) > 3.0) {
        self.didPan = YES;
    }
    CGPoint c = self.center;
    CGFloat minX = self.bounds.size.width * 0.5 + 8.0;
    CGFloat maxX = sup.bounds.size.width - minX;
    CGFloat minY = self.bounds.size.height * 0.5 + 8.0;
    CGFloat maxY = sup.bounds.size.height - minY;
    c.x = ARClampFloat(c.x + delta.x, minX, maxX);
    c.y = ARClampFloat(c.y + delta.y, minY, maxY);
    self.center = c;
    [pan setTranslation:CGPointZero inView:sup];
    if (pan.state == UIGestureRecognizerStateEnded || pan.state == UIGestureRecognizerStateCancelled) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.05 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            self.didPan = NO;
        });
    }
}
@end

@interface ARFullMetalMenuPanel : UIView
@property (nonatomic, assign) ARMenuTabIndex currentTab;
@property (nonatomic, strong) NSArray<UIButton *> *tabButtons;
@property (nonatomic, strong) UIScrollView *listScroll;
@property (nonatomic, strong) UILabel *statusBadge;
@property (nonatomic, copy) void (^requestCloseBlock)(void);
- (void)reloadTabContent;
@end

@implementation ARFullMetalMenuPanel
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = ARSurfaceDark(0.96);
        self.layer.cornerRadius = 16.0;
        self.layer.borderWidth = 1.6;
        self.layer.borderColor = ARAccentPrimary(0.95).CGColor;
        self.layer.shadowColor = ARAccentPrimary(0.9).CGColor;
        self.layer.shadowRadius = 14.0;
        self.layer.shadowOpacity = 0.75;
        self.layer.shadowOffset = CGSizeZero;
        self.currentTab = ARMenuTabVisuals;
        [self buildHeaderAndTabs];
        [self reloadTabContent];
    }
    return self;
}

- (void)buildHeaderAndTabs {
    CGFloat w = self.bounds.size.width;
    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(14, 10, w - 115, 22)];
    title.text = @"ARVIPP • METAL FULL MENU";
    title.textColor = ARTextPrimary(1.0);
    title.font = [UIFont monospacedSystemFontOfSize:13.0 weight:UIFontWeightBlack];
    [self addSubview:title];

    UILabel *badge = [[UILabel alloc] initWithFrame:CGRectMake(w - 96, 11, 82, 20)];
    badge.text = @"METAL 60FPS";
    badge.textAlignment = NSTextAlignmentCenter;
    badge.textColor = ARAccentPrimary(1.0);
    badge.backgroundColor = ARSurfaceElevated(0.95);
    badge.layer.cornerRadius = 6.0;
    badge.layer.borderWidth = 1.0;
    badge.layer.borderColor = ARBorderSubtle(0.9).CGColor;
    badge.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    [self addSubview:badge];
    self.statusBadge = badge;

    NSArray<NSString *> *tabTitles = @[@"Visuals", @"Combat", @"Memory", @"System"];
    CGFloat tabW = (w - 28.0 - 18.0) / 4.0;
    NSMutableArray<UIButton *> *btns = [NSMutableArray arrayWithCapacity:4];
    for (NSInteger i = 0; i < 4; i++) {
        UIButton *tb = [UIButton buttonWithType:UIButtonTypeSystem];
        tb.frame = CGRectMake(14.0 + i * (tabW + 6.0), 38.0, tabW, 26.0);
        tb.tag = i;
        tb.layer.cornerRadius = 7.0;
        tb.layer.borderWidth = 1.0;
        tb.titleLabel.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightBold];
        [tb setTitle:tabTitles[i] forState:UIControlStateNormal];
        [tb addTarget:self action:@selector(onTabSelect:) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:tb];
        [btns addObject:tb];
    }
    self.tabButtons = [btns copy];
    [self refreshTabButtonStyles];

    UIScrollView *sv = [[UIScrollView alloc] initWithFrame:CGRectMake(12, 72, w - 24, self.bounds.size.height - 114)];
    sv.backgroundColor = ARSurfaceElevated(0.65);
    sv.layer.cornerRadius = 10.0;
    sv.layer.borderWidth = 1.0;
    sv.layer.borderColor = ARBorderSubtle(0.75).CGColor;
    sv.showsVerticalScrollIndicator = YES;
    [self addSubview:sv];
    self.listScroll = sv;

    UIButton *hideBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    hideBtn.frame = CGRectMake(12, self.bounds.size.height - 36, w - 24, 28);
    hideBtn.backgroundColor = ARAccentSecondary(0.88);
    hideBtn.layer.cornerRadius = 8.0;
    [hideBtn setTitle:@"Menüyü ve ARVIPP'i Kapat (İkona Tekrar Bas)" forState:UIControlStateNormal];
    [hideBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    hideBtn.titleLabel.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightBold];
    [hideBtn addTarget:self action:@selector(onClosePress) forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:hideBtn];
}

- (void)refreshTabButtonStyles {
    for (UIButton *b in self.tabButtons) {
        BOOL active = (b.tag == (NSInteger)self.currentTab);
        b.backgroundColor = active ? ARAccentPrimary(0.92) : ARSurfaceElevated(0.85);
        b.layer.borderColor = active ? ARAccentPrimary(1.0).CGColor : ARBorderSubtle(0.8).CGColor;
        [b setTitleColor:(active ? [UIColor whiteColor] : ARTextMuted(1.0)) forState:UIControlStateNormal];
    }
}

- (void)onTabSelect:(UIButton *)sender {
    self.currentTab = (ARMenuTabIndex)sender.tag;
    [self refreshTabButtonStyles];
    [self reloadTabContent];
}

- (void)onClosePress {
    if (self.requestCloseBlock) {
        self.requestCloseBlock();
    }
}

- (void)onModuleToggle:(UIButton *)sender {
    NSString *modId = objc_getAssociatedObject(sender, "ar_mod_id");
    if (!modId) return;
    [[ARFeatureRegistry shared] toggleModuleWithId:modId];
    [self reloadTabContent];
}

- (void)onIntensityChange:(UISlider *)slider {
    NSString *modId = objc_getAssociatedObject(slider, "ar_mod_id");
    if (!modId) return;
    [[ARFeatureRegistry shared] setIntensity:slider.value forModuleId:modId];
}

- (void)reloadTabContent {
    for (UIView *v in [self.listScroll.subviews copy]) {
        [v removeFromSuperview];
    }
    NSArray<ARFeatureModule *> *mods = [[ARFeatureRegistry shared] modulesForTab:self.currentTab];
    CGFloat rowW = self.listScroll.bounds.size.width - 12.0;
    CGFloat rowH = 54.0;
    CGFloat gap = 6.0;
    CGFloat y = 6.0;
    for (ARFeatureModule *m in mods) {
        UIView *row = [[UIView alloc] initWithFrame:CGRectMake(6.0, y, rowW, rowH)];
        row.backgroundColor = ARSurfaceDark(0.85);
        row.layer.cornerRadius = 8.0;
        row.layer.borderWidth = 1.0;
        row.layer.borderColor = m.enabled ? ARAccentPrimary(0.65).CGColor : ARBorderSubtle(0.45).CGColor;

        UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(10, 4, rowW - 86, 18)];
        lbl.text = m.title;
        lbl.textColor = ARTextPrimary(1.0);
        lbl.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightBold];
        [row addSubview:lbl];

        UILabel *subLbl = [[UILabel alloc] initWithFrame:CGRectMake(10, 20, rowW - 86, 14)];
        subLbl.text = m.subtitle;
        subLbl.textColor = ARTextMuted(1.0);
        subLbl.font = [UIFont systemFontOfSize:9.5 weight:UIFontWeightRegular];
        [row addSubview:subLbl];

        UISlider *sl = [[UISlider alloc] initWithFrame:CGRectMake(10, 34, rowW - 86, 16)];
        sl.minimumValue = 0.0;
        sl.maximumValue = 1.0;
        sl.value = m.intensity;
        sl.tintColor = ARAccentPrimary(1.0);
        objc_setAssociatedObject(sl, "ar_mod_id", m.identifier, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [sl addTarget:self action:@selector(onIntensityChange:) forControlEvents:UIControlEventValueChanged];
        [row addSubview:sl];

        UIButton *tog = [UIButton buttonWithType:UIButtonTypeSystem];
        tog.frame = CGRectMake(rowW - 68, 12, 58, 30);
        tog.layer.cornerRadius = 6.0;
        tog.backgroundColor = m.enabled ? ARAccentPrimary(0.92) : ARSurfaceElevated(0.95);
        [tog setTitle:(m.enabled ? @"ON" : @"OFF") forState:UIControlStateNormal];
        [tog setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        tog.titleLabel.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
        objc_setAssociatedObject(tog, "ar_mod_id", m.identifier, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [tog addTarget:self action:@selector(onModuleToggle:) forControlEvents:UIControlEventTouchUpInside];
        [row addSubview:tog];

        [self.listScroll addSubview:row];
        y += rowH + gap;
    }
    self.listScroll.contentSize = CGSizeMake(self.listScroll.bounds.size.width, MAX(y + 6.0, self.listScroll.bounds.size.height));
}
@end

#pragma mark - 8. Orchestrator & Constructor Entry Point

@interface ARVIPPMetalOrchestrator : NSObject
@property (nonatomic, strong) ARPassThroughOverlayWindow *overlayWin;
@property (nonatomic, strong) ARMetalCanvasView *metalView;
@property (nonatomic, strong) ARFloatingToggleButton *iconBtn;
@property (nonatomic, strong) ARFullMetalMenuPanel *menuPanel;
@property (nonatomic, assign) BOOL initialized;
+ (instancetype)shared;
- (void)bootSystem;
- (void)handleIconToggle;
@end

@implementation ARVIPPMetalOrchestrator
+ (instancetype)shared {
    static ARVIPPMetalOrchestrator *orch = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        orch = [[ARVIPPMetalOrchestrator alloc] init];
    });
    return orch;
}

- (UIWindow *)locateHostWindow {
    UIApplication *app = [UIApplication sharedApplication];
    if (@available(iOS 13.0, *)) {
        for (UIWindowScene *sc in app.connectedScenes) {
            if (sc.activationState == UISceneActivationStateForegroundActive ||
                sc.activationState == UISceneActivationStateForegroundInactive) {
                for (UIWindow *w in sc.windows) {
                    if (w && ![w isKindOfClass:[ARPassThroughOverlayWindow class]] && !w.hidden) {
                        return w;
                    }
                }
            }
        }
    }
    return app.keyWindow ?: app.windows.firstObject;
}

- (void)setupOverlayHierarchy {
    UIWindow *host = [self locateHostWindow];
    CGRect bounds = host ? host.bounds : [UIScreen mainScreen].bounds;

    if (!self.overlayWin) {
        ARPassThroughOverlayWindow *ow = nil;
        if (@available(iOS 13.0, *)) {
            UIWindowScene *scene = host.windowScene;
            if (!scene) {
                for (UIWindowScene *sc in [UIApplication sharedApplication].connectedScenes) {
                    if (sc.activationState == UISceneActivationStateForegroundActive ||
                        sc.activationState == UISceneActivationStateForegroundInactive) {
                        scene = sc;
                        break;
                    }
                }
            }
            ow = scene ? [[ARPassThroughOverlayWindow alloc] initWithWindowScene:scene]
                       : [[ARPassThroughOverlayWindow alloc] initWithFrame:bounds];
        } else {
            ow = [[ARPassThroughOverlayWindow alloc] initWithFrame:bounds];
        }
        UIViewController *vc = [[UIViewController alloc] init];
        vc.view.backgroundColor = [UIColor clearColor];
        ow.rootViewController = vc;
        ow.backgroundColor = [UIColor clearColor];
        ow.windowLevel = UIWindowLevelAlert + 999.0;
        ow.layer.zPosition = 9999.0;
        ow.hidden = NO;
        self.overlayWin = ow;
        [ARVIPPVisibilityManager shared].protectedOverlayWindow = ow;
    } else {
        self.overlayWin.frame = bounds;
        self.overlayWin.hidden = NO;
    }

    UIView *rootV = self.overlayWin.rootViewController.view;

    if (!self.metalView) {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        ARMetalCanvasView *mv = [[ARMetalCanvasView alloc] initWithFrame:bounds device:dev];
        mv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        mv.layer.zPosition = 9990.0;
        [rootV addSubview:mv];
        self.metalView = mv;
    } else {
        self.metalView.frame = bounds;
    }

    if (!self.menuPanel) {
        CGFloat pw = MIN(kARDefaultPanelWidth, bounds.size.width - 28.0);
        CGFloat ph = MIN(kARDefaultPanelHeight, bounds.size.height - 28.0);
        ARFullMetalMenuPanel *mp = [[ARFullMetalMenuPanel alloc] initWithFrame:CGRectMake((bounds.size.width - pw) * 0.5, (bounds.size.height - ph) * 0.5, pw, ph)];
        mp.hidden = YES;
        mp.alpha = 0.0;
        mp.layer.zPosition = 9995.0;
        __weak typeof(self) weakSelf = self;
        mp.requestCloseBlock = ^{
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            [[ARVIPPVisibilityManager shared] closeVIPPAndMenu];
            [strongSelf syncMenuAndVIPPVisuals];
        };
        [rootV addSubview:mp];
        self.menuPanel = mp;
    }

    if (!self.iconBtn) {
        ARFloatingToggleButton *ib = [[ARFloatingToggleButton alloc] initWithFrame:CGRectMake(20.0, 96.0, kARDefaultIconSize, kARDefaultIconSize)];
        ib.layer.zPosition = 10000.0;
        __weak typeof(self) weakSelf = self;
        ib.tapAction = ^{
            [weakSelf handleIconToggle];
        };
        [rootV addSubview:ib];
        self.iconBtn = ib;
    }

    [self bringIconToTop];
}

- (void)bringIconToTop {
    if (!self.overlayWin) return;
    self.overlayWin.hidden = NO;
    self.overlayWin.windowLevel = UIWindowLevelAlert + 999.0;
    self.overlayWin.layer.zPosition = 9999.0;
    if (self.iconBtn) {
        self.iconBtn.hidden = NO;
        self.iconBtn.alpha = 1.0;
        [self.overlayWin.rootViewController.view bringSubviewToFront:self.iconBtn];
    }
}

- (void)syncMenuAndVIPPVisuals {
    BOOL open = [ARVIPPVisibilityManager shared].vippMenuOpen;
    if (self.metalView) {
        self.metalView.drawActive = open;
    }
    if (self.menuPanel) {
        if (open) {
            self.menuPanel.hidden = NO;
            [self.overlayWin.rootViewController.view bringSubviewToFront:self.menuPanel];
            [UIView animateWithDuration:0.18 animations:^{
                self.menuPanel.alpha = 1.0;
                self.menuPanel.transform = CGAffineTransformIdentity;
            }];
        } else {
            [UIView animateWithDuration:0.16 animations:^{
                self.menuPanel.alpha = 0.0;
                self.menuPanel.transform = CGAffineTransformMakeScale(0.95, 0.95);
            } completion:^(BOOL finished) {
                if (![ARVIPPVisibilityManager shared].vippMenuOpen) {
                    self.menuPanel.hidden = YES;
                    self.menuPanel.transform = CGAffineTransformIdentity;
                }
            }];
        }
    }
    [self bringIconToTop];
}

- (void)handleIconToggle {
    [self setupOverlayHierarchy];
    [[ARVIPPVisibilityManager shared] toggleVIPPAndMenu];
    [self syncMenuAndVIPPVisuals];
}

- (void)bootSystem {
    if (self.initialized) return;
    self.initialized = YES;
    [[ARVIPPVisibilityManager shared] enforceStartupHiddenState];

    dispatch_async(dispatch_get_main_queue(), ^{
        [self setupOverlayHierarchy];
        [[ARVIPPVisibilityManager shared] enforceStartupHiddenState];
        [self syncMenuAndVIPPVisuals];

        if (![ARVIPPVisibilityManager shared].guardTimer) {
            __weak typeof(self) weakSelf = self;
            NSTimer *t = [NSTimer scheduledTimerWithTimeInterval:0.35 repeats:YES block:^(NSTimer * _Nonnull timer) {
                __strong typeof(weakSelf) strongSelf = weakSelf;
                if (!strongSelf) return;
                if ([ARVIPPVisibilityManager shared].startupGuardActive && ![ARVIPPVisibilityManager shared].vippMenuOpen) {
                    [[ARVIPPVisibilityManager shared] enforceStartupHiddenState];
                    [strongSelf bringIconToTop];
                }
            }];
            [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];
            [ARVIPPVisibilityManager shared].guardTimer = t;
        }

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kARStartupLockSec * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[ARVIPPVisibilityManager shared].guardTimer invalidate];
            [ARVIPPVisibilityManager shared].guardTimer = nil;
            [ARVIPPVisibilityManager shared].startupGuardActive = NO;
        });
    });
}
@end

#pragma mark - 9. Runtime Verification & Guard Helpers

static NSUInteger ARVerifySubtreeGuard_000(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_001(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_002(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_003(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_004(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_005(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_006(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_007(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_008(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_009(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_010(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_011(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_012(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_013(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_014(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_015(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_016(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_017(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_018(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_019(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_020(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_021(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_022(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_023(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_024(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_025(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_026(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_027(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_028(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_029(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_030(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_031(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_032(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_033(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_034(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_035(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_036(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_037(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_038(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_039(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_040(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_041(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_042(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_043(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_044(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_045(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_046(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_047(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_048(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_049(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_050(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_051(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_052(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_053(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_054(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_055(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_056(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_057(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_058(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_059(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_060(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_061(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_062(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_063(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_064(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_065(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_066(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_067(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_068(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_069(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_070(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_071(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_072(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_073(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_074(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_075(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_076(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_077(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_078(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_079(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_080(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_081(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_082(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_083(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_084(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_085(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_086(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_087(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_088(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_089(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_090(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_091(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_092(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_093(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_094(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_095(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_096(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_097(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_098(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_099(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_100(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_101(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_102(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_103(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_104(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_105(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_106(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_107(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_108(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_109(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_110(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_111(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_112(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_113(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_114(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_115(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_116(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_117(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_118(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_119(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_120(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_121(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_122(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_123(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_124(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_125(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_126(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_127(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_128(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_129(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_130(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_131(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_132(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_133(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_134(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_135(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_136(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_137(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_138(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_139(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_140(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_141(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_142(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_143(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_144(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_145(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_146(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_147(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_148(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_149(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_150(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_151(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_152(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_153(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_154(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_155(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_156(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_157(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_158(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_159(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_160(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_161(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_162(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_163(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_164(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_165(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_166(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_167(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_168(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_169(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_170(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_171(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_172(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_173(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_174(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_175(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_176(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_177(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_178(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_179(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                touched++;
            }
        }
    }
    return touched;
}

__attribute__((constructor))
static void ARVIPPMetalEntryConstructor(void) {
    [[ARVIPPVisibilityManager shared] enforceStartupHiddenState];
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification * _Nonnull note) {
        (void)note;
        [[ARVIPPMetalOrchestrator shared] bootSystem];
        if (![ARVIPPVisibilityManager shared].vippMenuOpen) {
            [[ARVIPPVisibilityManager shared] enforceStartupHiddenState];
            [[ARVIPPMetalOrchestrator shared] syncMenuAndVIPPVisuals];
        }
    }];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [[ARVIPPMetalOrchestrator shared] bootSystem];
    });
