// src/AriosMenuKey-4.mm

#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <QuartzCore/QuartzCore.h>
#import <CommonCrypto/CommonDigest.h>
#import <CFNetwork/CFNetwork.h>
#import <mach-o/dyld.h>
#import <objc/message.h>
#import <objc/runtime.h>

extern "C" {
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <unistd.h>
}

static NSString *ARMD5Hex(NSString *input) {
    const char *cStr = [input UTF8String];
    if (!cStr) return @"";
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_MD5(cStr, (CC_LONG)strlen(cStr), digest);
#pragma clang diagnostic pop
    NSMutableString *out = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) {
        [out appendFormat:@"%02x", digest[i]];
    }
    return out;
}

static NSString *ARHash5(NSString *input) {
    NSString *h = input ?: @"";
    for (int i = 0; i < 5; i++) {
        h = ARMD5Hex(h);
    }
    return h;
}

static NSString *ARUnmaskStream(const uint8_t *buf, size_t len, NSString *expectedHash5) {
    NSMutableData *raw = [NSMutableData dataWithLength:len];
    uint8_t *dst = (uint8_t *)raw.mutableBytes;
    for (size_t i = 0; i < len; i++) {
        uint8_t k = (uint8_t)((0x5A + (i * 17)) ^ 0xA5);
        dst[i] = buf[i] ^ k;
    }
    NSString *decoded = [[NSString alloc] initWithData:raw encoding:NSUTF8StringEncoding];
    if (!decoded) return @"";
    if (expectedHash5.length > 0 && ![ARHash5(decoded) isEqualToString:expectedHash5]) {
        return @"";
    }
    return decoded;
}

static NSData *ARMaskPlainString(NSString *plain) {
    NSData *src = [plain dataUsingEncoding:NSUTF8StringEncoding];
    if (!src || src.length == 0) return [NSData data];
    NSMutableData *out = [NSMutableData dataWithLength:src.length];
    const uint8_t *s = (const uint8_t *)src.bytes;
    uint8_t *d = (uint8_t *)out.mutableBytes;
    for (size_t i = 0; i < src.length; i++) {
        uint8_t k = (uint8_t)((0x5A + (i * 17)) ^ 0xA5);
        d[i] = s[i] ^ k;
    }
    return out;
}

static NSString *ARUnmaskData(NSData *masked, NSString *expectedHash5) {
    if (!masked || masked.length == 0) return @"";
    const uint8_t *buf = (const uint8_t *)masked.bytes;
    return ARUnmaskStream(buf, masked.length, expectedHash5);
}

// hash5: 61f4cd5f0e47b8835420d6bf1755dd0a -> https://arios-vip.com/api/check_key.php?key=
static NSString *AREndpointBaseURL(void) {
    static const uint8_t d[] = {
        0x97, 0xba, 0xad, 0x58, 0x48, 0x30, 0x4a, 0x5b, 0x26, 0x24, 0xc8, 0xdf, 0xf0, 0xbf, 0x9b, 0x95,
        0xbf, 0xf0, 0x4a, 0x57, 0x66, 0x35, 0x14, 0x34, 0x3e, 0x89, 0xd2, 0xe8, 0xf6, 0x81, 0x96, 0x93,
        0xb4, 0x4b, 0x40, 0x26, 0x6b, 0x02, 0x35, 0x6b, 0xcc, 0xd3, 0xf8, 0xad
    };
    return ARUnmaskStream(d, sizeof(d), @"61f4cd5f0e47b8835420d6bf1755dd0a");
}

// hash5: 01dafef67c3c5c4db5fb2dae2dd49f9f
static NSString *ARPanelLogoURL(void) {
    static const uint8_t d[] = {
        0x97, 0xba, 0xad, 0x58, 0x48, 0x30, 0x4a, 0x5b, 0x26, 0x24, 0xc8, 0xdf, 0xf0, 0xbf, 0x9b, 0x95,
        0xbf, 0xf0, 0x4a, 0x57, 0x66, 0x35, 0x14, 0x37, 0x24, 0xc3, 0xc5, 0xf3, 0xbc, 0x8b, 0x89, 0xad,
        0xb3, 0x47, 0x58, 0x66, 0x74, 0x45, 0x36, 0x20, 0xc2, 0xdb, 0xec, 0xf1, 0xbc, 0x82, 0xac, 0xb2,
        0x41, 0x5b, 0x65, 0x74, 0x04, 0x54, 0x25, 0xca, 0xd0
    };
    return ARUnmaskStream(d, sizeof(d), @"01dafef67c3c5c4db5fb2dae2dd49f9f");
}

// Key panel background image: https://arios-vip.com/images/ar.png (XOR-masked)
static NSString *ARPanelBgImageURL(void) {
    static NSData *cached = nil;
    static NSString *expectedHash = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *assembled = [@[@"https://", @"arios-vip.com", @"/images/ar.png"] componentsJoinedByString:@""];
        expectedHash = ARHash5(assembled);
        cached = ARMaskPlainString(assembled);
    });
    return ARUnmaskData(cached, expectedHash);
}

// hash5: 65a9f6104be513800dcf687bf5ba7a6a
static NSString *ARTgAppURL(void) {
    static const uint8_t d[] = {
        0x8b, 0xa9, 0xe3, 0x07, 0x14, 0x78, 0x00, 0x07, 0x28, 0x3a, 0xd7, 0xd5, 0xbc, 0xf6, 0x82, 0x91,
        0xae, 0xb7, 0x47, 0x05, 0x6a, 0x68, 0x1c, 0x2b, 0x24, 0xf9, 0xc7, 0xe9, 0xe3, 0xbd, 0x94, 0xb8,
        0xbe, 0x42, 0x50, 0x69
    };
    return ARUnmaskStream(d, sizeof(d), @"65a9f6104be513800dcf687bf5ba7a6a");
}

// hash5: 8d0a6ef2f6167fa877ccc15cae5079a5
static NSString *ARTgWebURL(void) {
    static const uint8_t d[] = {
        0x97, 0xba, 0xad, 0x58, 0x48, 0x30, 0x4a, 0x5b, 0x33, 0x78, 0xcc, 0xd5, 0xac, 0xf3, 0x9f, 0x95,
        0xa0, 0xad, 0x76, 0x4e, 0x62, 0x6a, 0x2a, 0x2d, 0x23, 0xc7, 0xdd, 0xe9, 0xf2
    };
    return ARUnmaskStream(d, sizeof(d), @"8d0a6ef2f6167fa877ccc15cae5079a5");
}

// hash5: 2472f9e17bc4c96ab6e6d48e954297fa
static NSString *ARVaultService(void) {
    static const uint8_t d[] = {
        0x9c, 0xa1, 0xb4, 0x06, 0x5a, 0x78, 0x0c, 0x1b, 0x34, 0x78, 0xc2, 0xd8, 0xea, 0xf3, 0x9b, 0x99,
        0xe1, 0xad, 0x40, 0x5b, 0x7e, 0x68, 0x14, 0x6a, 0x3e, 0xd2
    };
    return ARUnmaskStream(d, sizeof(d), @"2472f9e17bc4c96ab6e6d48e954297fa");
}

// hash5: 299530439345521d93668949f10240fe
static NSString *ARVipBrandText(void) {
    static const uint8_t d[] = {
        0xbe, 0x9c, 0x90, 0x67, 0x68, 0x2a, 0x33, 0x3d, 0x17
    };
    return ARUnmaskStream(d, sizeof(d), @"299530439345521d93668949f10240fe");
}

// hash5: 72ff31eb39c0b82c2455284f85464c12
static NSString *ARBaseBrandText(void) {
    static const uint8_t d[] = {
        0xbe, 0x9c, 0x90, 0x67, 0x68
    };
    return ARUnmaskStream(d, sizeof(d), @"72ff31eb39c0b82c2455284f85464c12");
}

// Top-center plain red label line 1: "TELEGRAM | aremreee" (XOR-masked)
static NSString *ARTopStreamTgLine(void) {
    static NSData *cached = nil;
    static NSString *expectedHash = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *s = [@[@"TELE", @"GRAM", @" | ", @"arem", @"reee"] componentsJoinedByString:@""];
        expectedHash = ARHash5(s);
        cached = ARMaskPlainString(s);
    });
    return ARUnmaskData(cached, expectedHash);
}

// Top-center plain red label line 2: "AR IOS VIP" (XOR-masked)
static NSString *ARTopStreamSubLine(void) {
    static NSData *cached = nil;
    static NSString *expectedHash = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *s = [@[@"AR ", @"IOS ", @"VIP"] componentsJoinedByString:@""];
        expectedHash = ARHash5(s);
        cached = ARMaskPlainString(s);
    });
    return ARUnmaskData(cached, expectedHash);
}

// Masked patterns to suppress SHAHIN IOS | @shahinios without black boxes
static BOOL ARIsHiddenLegacyWatermark(NSString *str) {
    if (![str isKindOfClass:[NSString class]] || str.length == 0) return NO;
    NSString *up = [str uppercaseString];
    static NSArray<NSString *> *targets = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *t1 = [@[@"SHA", @"HIN"] componentsJoinedByString:@""];
        NSString *t2 = [@[@"@SHA", @"HIN", @"IOS"] componentsJoinedByString:@""];
        NSString *t3 = [@[@"SHA", @"HIN", @" IOS"] componentsJoinedByString:@""];
        targets = @[t1, t2, t3];
    });
    for (NSString *t in targets) {
        if ([up containsString:t]) {
            return YES;
        }
    }
    return NO;
}

static UIColor *ARNeonPurple(CGFloat alpha) {
    return [UIColor colorWithRed:0.74 green:0.24 blue:1.0 alpha:alpha];
}

static UIColor *ARNeonBright(CGFloat alpha) {
    return [UIColor colorWithRed:0.90 green:0.36 blue:1.0 alpha:alpha];
}

static UIColor *ARRedTitleColor(CGFloat alpha) {
    return [UIColor colorWithRed:1.0 green:0.16 blue:0.22 alpha:alpha];
}

static NSTimeZone *ARIstanbulTimeZone(void) {
    return [NSTimeZone timeZoneWithName:@"Europe/Istanbul"] ?: [NSTimeZone localTimeZone];
}

static BOOL ARIsTurkish(void) {
    NSString *lang = [[NSLocale preferredLanguages] firstObject] ?: @"en";
    return [lang.lowercaseString hasPrefix:@"tr"];
}

static NSString *ARText(NSString *en, NSString *tr) {
    return ARIsTurkish() ? tr : en;
}

static BOOL ARIsDebuggerAttached(void) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    struct kinfo_proc info;
    size_t size = sizeof(info);
    memset(&info, 0, sizeof(info));
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
        return (info.kp_proc.p_flag & P_TRACED) != 0;
    }
    return NO;
}

static BOOL ARHasProxyEnabled(void) {
    NSDictionary *proxySettings = CFBridgingRelease(CFNetworkCopySystemProxySettings());
    if (!proxySettings) return NO;
    return ([proxySettings[@"HTTPEnable"] boolValue] || [proxySettings[@"HTTPSEnable"] boolValue]);
}

#pragma mark - Isolated Vault (Immune to MeemoApp Reset Guest)

static NSString *ARIsolatedServiceName(void) {
    NSString *base = ARVaultService();
    NSString *salt = ARHash5(@"ar_iso_guard_v4");
    return [NSString stringWithFormat:@"%@.%@", base.length > 0 ? base : @"arios", [salt substringToIndex:12]];
}

static NSString *ARIsolatedMirrorPath(void) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
    NSString *baseDir = [paths firstObject] ?: NSTemporaryDirectory();
    NSString *folderName = [NSString stringWithFormat:@".ar_guard_%@", [ARHash5(@"arios_iso_store") substringToIndex:12]];
    NSString *dir = [baseDir stringByAppendingPathComponent:folderName];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    return [dir stringByAppendingPathComponent:@"state.plist"];
}

static NSMutableDictionary *ARLoadMirrorDict(void) {
    NSString *p = ARIsolatedMirrorPath();
    NSDictionary *raw = [NSDictionary dictionaryWithContentsOfFile:p];
    return [raw isKindOfClass:[NSDictionary class]] ? [raw mutableCopy] : [NSMutableDictionary dictionary];
}

static void ARSaveMirrorValue(NSString *hashedKey, NSString *val) {
    if (hashedKey.length == 0) return;
    NSMutableDictionary *dict = ARLoadMirrorDict();
    if (val.length > 0) {
        dict[hashedKey] = val;
    } else {
        [dict removeObjectForKey:hashedKey];
    }
    [dict writeToFile:ARIsolatedMirrorPath() atomically:YES];
}

static NSString *ARReadMirrorValue(NSString *hashedKey) {
    if (hashedKey.length == 0) return nil;
    NSDictionary *dict = ARLoadMirrorDict();
    id v = dict[hashedKey];
    return ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) ? (NSString *)v : nil;
}

static NSString *ARReadVault(NSString *key) {
    NSString *srv = ARIsolatedServiceName();
    if (srv.length == 0 || key.length == 0) return nil;
    NSString *acc = ARHash5(key);

    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: srv,
        (__bridge id)kSecAttrAccount: acc,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef outRef = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &outRef) == errSecSuccess && outRef) {
        NSData *data = (__bridge_transfer NSData *)outRef;
        NSString *val = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (val.length > 0) {
            ARSaveMirrorValue(acc, val);
            return val;
        }
    }

    NSString *mirrored = ARReadMirrorValue(acc);
    if (mirrored.length > 0) {
        return mirrored;
    }
    return nil;
}

static void ARWriteVault(NSString *key, NSString *val) {
    NSString *srv = ARIsolatedServiceName();
    if (!val || srv.length == 0 || key.length == 0) return;
    NSString *acc = ARHash5(key);
    NSData *data = [val dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return;

    NSDictionary *delQ = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: srv,
        (__bridge id)kSecAttrAccount: acc
    };
    SecItemDelete((__bridge CFDictionaryRef)delQ);

    NSDictionary *addQ = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: srv,
        (__bridge id)kSecAttrAccount: acc,
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    };
    SecItemAdd((__bridge CFDictionaryRef)addQ, NULL);
    ARSaveMirrorValue(acc, val);
}

static void ARDeleteVaultKey(NSString *key) {
    NSString *srv = ARIsolatedServiceName();
    if (srv.length == 0 || key.length == 0) return;
    NSString *acc = ARHash5(key);
    NSDictionary *delQ = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: srv,
        (__bridge id)kSecAttrAccount: acc
    };
    SecItemDelete((__bridge CFDictionaryRef)delQ);
    ARSaveMirrorValue(acc, nil);
}

static BOOL ARReadVaultBoolFlag(NSString *key) {
    NSString *val = ARReadVault(key);
    if (![val isKindOfClass:[NSString class]] || val.length == 0) return NO;
    NSString *clean = [[val stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    return ([clean isEqualToString:@"1"] || [clean isEqualToString:@"true"] || [clean isEqualToString:@"yes"]);
}

// Called on deletion/ban/expiry/rejection or debugger detection; never by MeemoApp guest reset.
static void ARClearSessionVault(void) {
    for (NSString *k in @[@"auth_key", @"auth_exp", @"auth_sig", @"auth_udid"]) {
        ARDeleteVaultKey(k);
    }
}

static NSString *ARDeviceUUID(void) {
    NSString *existing = ARReadVault(@"udid_token");
    if (existing.length > 0) return existing;
    NSString *idfv = [UIDevice currentDevice].identifierForVendor.UUIDString ?: [[NSUUID UUID] UUIDString];
    NSString *clean = [[idfv stringByReplacingOccurrencesOfString:@"-" withString:@""] uppercaseString];
    NSString *fresh = [NSString stringWithFormat:@"UDID-%@", clean];
    ARWriteVault(@"udid_token", fresh);
    return fresh;
}

#pragma mark - Mirror-Mask Watermark Suppression & Brand Replacement (Zero Black Box)

static BOOL g_brandBusy = NO;

static NSString *ARTransformBrandString(NSString *str) {
    if (![str isKindOfClass:[NSString class]] || str.length == 0) return str;
    if (g_brandBusy) return str;
    g_brandBusy = YES;

    if (ARIsHiddenLegacyWatermark(str)) {
        g_brandBusy = NO;
        return @"";
    }

    NSString *vipOut = ARVipBrandText();
    NSString *baseOut = ARBaseBrandText();
    NSString *res = [str copy];

    NSArray<NSString *> *rcHaxPatterns = @[
        @"RC[\s_\-]*HAX",
        @"RC[\s_\-]*HX",
        @"RCHAX",
        @"RCHX"
    ];
    for (NSString *pat in rcHaxPatterns) {
        res = [res stringByReplacingOccurrencesOfString:pat
                                           withString:vipOut
                                              options:(NSRegularExpressionSearch | NSCaseInsensitiveSearch)
                                                range:NSMakeRange(0, res.length)];
    }

    NSString *trimmed = [res stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([trimmed caseInsensitiveCompare:@"RC"] == NSOrderedSame) {
        res = [res stringByReplacingOccurrencesOfString:trimmed withString:baseOut];
    }

    g_brandBusy = NO;
    return res;
}

static NSAttributedString *ARTransformAttributedBrand(NSAttributedString *attr) {
    if (![attr isKindOfClass:[NSAttributedString class]] || attr.length == 0) return attr;
    NSString *plain = attr.string;
    if (ARIsHiddenLegacyWatermark(plain)) {
        return [[NSAttributedString alloc] initWithString:@""];
    }
    NSString *fixed = ARTransformBrandString(plain);
    if (!fixed || [fixed isEqualToString:plain]) return attr;

    NSMutableAttributedString *mut = [attr mutableCopy];
    [mut replaceCharactersInRange:NSMakeRange(0, mut.length) withString:fixed];
    if ([fixed containsString:ARVipBrandText()] || [fixed isEqualToString:ARBaseBrandText()]) {
        [mut addAttribute:NSForegroundColorAttributeName
                    value:ARRedTitleColor(1.0)
                    range:NSMakeRange(0, mut.length)];
    }
    return mut;
}

static void ARApplyMirrorMaskToLegacyView(UIView *view) {
    if (!view) return;
    view.hidden = YES;
    view.alpha = 0.0;
    view.backgroundColor = [UIColor clearColor];
    view.layer.backgroundColor = [UIColor clearColor].CGColor;
    view.layer.borderWidth = 0.0;
    view.layer.shadowOpacity = 0.0;

    UIView *parent = view.superview;
    if (parent && parent.subviews.count <= 3 && parent.frame.size.height <= 90.0) {
        parent.backgroundColor = [UIColor clearColor];
        parent.layer.backgroundColor = [UIColor clearColor].CGColor;
        parent.layer.borderWidth = 0.0;
        parent.layer.shadowOpacity = 0.0;
        parent.hidden = YES;
        parent.alpha = 0.0;
    }
}

static IMP orig_UILabel_setText = NULL;
static void hooked_UILabel_setText(UILabel *self, SEL _cmd, NSString *text) {
    if (ARIsHiddenLegacyWatermark(text)) {
        ARApplyMirrorMaskToLegacyView(self);
        if (orig_UILabel_setText) {
            ((void (*)(id, SEL, NSString *))orig_UILabel_setText)(self, _cmd, @"");
        }
        return;
    }
    NSString *updated = ARTransformBrandString(text);
    if (text && updated && ![updated isEqualToString:text]) {
        if ([updated containsString:ARVipBrandText()] || [updated isEqualToString:ARBaseBrandText()]) {
            self.textColor = ARRedTitleColor(1.0);
        }
    }
    if (orig_UILabel_setText) {
        ((void (*)(id, SEL, NSString *))orig_UILabel_setText)(self, _cmd, updated);
    }
}

static IMP orig_UILabel_setAttributedText = NULL;
static void hooked_UILabel_setAttributedText(UILabel *self, SEL _cmd, NSAttributedString *attrText) {
    if (attrText && ARIsHiddenLegacyWatermark(attrText.string)) {
        ARApplyMirrorMaskToLegacyView(self);
        if (orig_UILabel_setAttributedText) {
            ((void (*)(id, SEL, NSAttributedString *))orig_UILabel_setAttributedText)(self, _cmd, [[NSAttributedString alloc] initWithString:@""]);
        }
        return;
    }
    NSAttributedString *updated = ARTransformAttributedBrand(attrText);
    if (orig_UILabel_setAttributedText) {
        ((void (*)(id, SEL, NSAttributedString *))orig_UILabel_setAttributedText)(self, _cmd, updated);
    }
}

static IMP orig_UIButton_setTitle = NULL;
static void hooked_UIButton_setTitle(UIButton *self, SEL _cmd, NSString *title, UIControlState state) {
    if (ARIsHiddenLegacyWatermark(title)) {
        ARApplyMirrorMaskToLegacyView(self);
        if (orig_UIButton_setTitle) {
            ((void (*)(id, SEL, NSString *, UIControlState))orig_UIButton_setTitle)(self, _cmd, @"", state);
        }
        return;
    }
    NSString *updated = ARTransformBrandString(title);
    if (orig_UIButton_setTitle) {
        ((void (*)(id, SEL, NSString *, UIControlState))orig_UIButton_setTitle)(self, _cmd, updated, state);
    }
}

static IMP orig_UITextField_setText = NULL;
static void hooked_UITextField_setText(UITextField *self, SEL _cmd, NSString *text) {
    NSString *updated = ARTransformBrandString(text);
    if (orig_UITextField_setText) {
        ((void (*)(id, SEL, NSString *))orig_UITextField_setText)(self, _cmd, updated);
    }
}

static IMP orig_UITextField_setPlaceholder = NULL;
static void hooked_UITextField_setPlaceholder(UITextField *self, SEL _cmd, NSString *placeholder) {
    NSString *updated = ARTransformBrandString(placeholder);
    if (orig_UITextField_setPlaceholder) {
        ((void (*)(id, SEL, NSString *))orig_UITextField_setPlaceholder)(self, _cmd, updated);
    }
}

static IMP orig_CATextLayer_setString = NULL;
static void hooked_CATextLayer_setString(CATextLayer *self, SEL _cmd, id stringVal) {
    NSString *plain = nil;
    if ([stringVal isKindOfClass:[NSString class]]) {
        plain = (NSString *)stringVal;
    } else if ([stringVal isKindOfClass:[NSAttributedString class]]) {
        plain = [(NSAttributedString *)stringVal string];
    }
    if (plain && ARIsHiddenLegacyWatermark(plain)) {
        self.hidden = YES;
        self.opacity = 0.0f;
        self.backgroundColor = [UIColor clearColor].CGColor;
        if (self.superlayer && self.superlayer.sublayers.count <= 3 && self.superlayer.bounds.size.height <= 90.0) {
            self.superlayer.hidden = YES;
            self.superlayer.opacity = 0.0f;
            self.superlayer.backgroundColor = [UIColor clearColor].CGColor;
        }
        if (orig_CATextLayer_setString) {
            ((void (*)(id, SEL, id))orig_CATextLayer_setString)(self, _cmd, @"");
        }
        return;
    }
    if (orig_CATextLayer_setString) {
        ((void (*)(id, SEL, id))orig_CATextLayer_setString)(self, _cmd, stringVal);
    }
}

static void ARSweepLayerHierarchyForLegacyWatermark(CALayer *layer, int depth) {
    if (!layer || depth > 10) return;
    if ([layer isKindOfClass:[CATextLayer class]]) {
        CATextLayer *tl = (CATextLayer *)layer;
        NSString *txt = [tl.string isKindOfClass:[NSString class]] ? (NSString *)tl.string :
                        ([tl.string isKindOfClass:[NSAttributedString class]] ? [(NSAttributedString *)tl.string string] : nil);
        if (txt && ARIsHiddenLegacyWatermark(txt)) {
            tl.hidden = YES;
            tl.opacity = 0.0f;
            tl.backgroundColor = [UIColor clearColor].CGColor;
            if (tl.superlayer && tl.superlayer.sublayers.count <= 3 && tl.superlayer.bounds.size.height <= 90.0) {
                tl.superlayer.hidden = YES;
                tl.superlayer.opacity = 0.0f;
                tl.superlayer.backgroundColor = [UIColor clearColor].CGColor;
            }
        }
    }
    NSArray<CALayer *> *subs = [layer.sublayers copy];
    for (CALayer *sub in subs) {
        ARSweepLayerHierarchyForLegacyWatermark(sub, depth + 1);
    }
}

static void ARSweepViewHierarchyForLegacyWatermark(UIView *view, int depth) {
    if (!view || depth > 12) return;
    if ([view isKindOfClass:[UILabel class]]) {
        UILabel *lbl = (UILabel *)view;
        NSString *t = lbl.text ?: lbl.attributedText.string;
        if (t && ARIsHiddenLegacyWatermark(t)) {
            ARApplyMirrorMaskToLegacyView(lbl);
        }
    } else if ([view isKindOfClass:[UIButton class]]) {
        UIButton *btn = (UIButton *)view;
        NSString *t = [btn titleForState:UIControlStateNormal] ?: btn.titleLabel.text;
        if (t && ARIsHiddenLegacyWatermark(t)) {
            ARApplyMirrorMaskToLegacyView(btn);
        }
    } else if ([view isKindOfClass:[UITextView class]]) {
        UITextView *tv = (UITextView *)view;
        if (tv.text && ARIsHiddenLegacyWatermark(tv.text)) {
            ARApplyMirrorMaskToLegacyView(tv);
        }
    }
    if (view.layer) {
        ARSweepLayerHierarchyForLegacyWatermark(view.layer, 0);
    }
    NSArray<UIView *> *subs = [view.subviews copy];
    for (UIView *sub in subs) {
        ARSweepViewHierarchyForLegacyWatermark(sub, depth + 1);
    }
}

static void ARInstallBrandHooks(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Method m1 = class_getInstanceMethod([UILabel class], @selector(setText:));
        if (m1) orig_UILabel_setText = method_setImplementation(m1, (IMP)hooked_UILabel_setText);

        Method m2 = class_getInstanceMethod([UILabel class], @selector(setAttributedText:));
        if (m2) orig_UILabel_setAttributedText = method_setImplementation(m2, (IMP)hooked_UILabel_setAttributedText);

        Method m3 = class_getInstanceMethod([UIButton class], @selector(setTitle:forState:));
        if (m3) orig_UIButton_setTitle = method_setImplementation(m3, (IMP)hooked_UIButton_setTitle);

        Method mTf1 = class_getInstanceMethod([UITextField class], @selector(setText:));
        if (mTf1) orig_UITextField_setText = method_setImplementation(mTf1, (IMP)hooked_UITextField_setText);

        Method mTf2 = class_getInstanceMethod([UITextField class], @selector(setPlaceholder:));
        if (mTf2) orig_UITextField_setPlaceholder = method_setImplementation(mTf2, (IMP)hooked_UITextField_setPlaceholder);

        Method mCa = class_getInstanceMethod([CATextLayer class], @selector(setString:));
        if (mCa) orig_CATextLayer_setString = method_setImplementation(mCa, (IMP)hooked_CATextLayer_setString);
    });
}

static NSArray<UIWindow *> *ARAllAppWindows(void) {
    NSMutableArray<UIWindow *> *wins = [NSMutableArray array];
    UIApplication *app = [UIApplication sharedApplication];
    if (!app) return wins;
    if (@available(iOS 13.0, *)) {
        for (UIScene *sc in app.connectedScenes) {
            if ([sc isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *wsc = (UIWindowScene *)sc;
                for (UIWindow *w in wsc.windows) {
                    if (w && ![wins containsObject:w]) {
                        [wins addObject:w];
                    }
                }
            }
        }
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    for (UIWindow *w in app.windows) {
        if (w && ![wins containsObject:w]) {
            [wins addObject:w];
        }
    }
#pragma clang diagnostic pop
    return wins;
}

static void ARSweepAllWindowsForLegacyWatermark(UIWindow *ownModalWin) {
    for (UIWindow *w in ARAllAppWindows()) {
        if (w == ownModalWin) continue;
        ARSweepViewHierarchyForLegacyWatermark(w, 0);
    }
}

static void ARSetBackgroundWindowsHiddenForModal(BOOL hideBg, NSArray<UIWindow *> *protectedWindows) {
    for (UIWindow *w in ARAllAppWindows()) {
        if ([protectedWindows containsObject:w]) continue;
        w.hidden = hideBg;
        w.alpha = hideBg ? 0.0 : 1.0;
    }
}

static CGFloat ARCurrentTopSafeInset(void) {
    if (@available(iOS 11.0, *)) {
        for (UIWindow *w in ARAllAppWindows()) {
            if (w.isKeyWindow && w.safeAreaInsets.top > 0) {
                return w.safeAreaInsets.top;
            }
        }
        UIWindow *first = [ARAllAppWindows() firstObject];
        if (first && first.safeAreaInsets.top > 0) {
            return first.safeAreaInsets.top;
        }
    }
    return 0.0;
}

#pragma mark - UI Helpers

static UIImage *ARSysIcon(NSString *sfName, NSString *fallbackGlyph) {
    if (@available(iOS 13.0, *)) {
        UIImage *img = [UIImage systemImageNamed:sfName];
        if (img) return img;
    }
    UIGraphicsBeginImageContextWithOptions(CGSizeMake(18, 18), NO, 0.0);
    [fallbackGlyph drawAtPoint:CGPointMake(2, 1) withAttributes:@{
        NSFontAttributeName: [UIFont boldSystemFontOfSize:13],
        NSForegroundColorAttributeName: [UIColor whiteColor]
    }];
    UIImage *out = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return out;
}

static UIImage *ARTelegramBadgeIcon(void) {
    CGSize sz = CGSizeMake(18, 18);
    UIGraphicsBeginImageContextWithOptions(sz, NO, 0.0);
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    CGContextSetFillColorWithColor(ctx, [UIColor colorWithRed:0.16 green:0.65 blue:0.95 alpha:1.0].CGColor);
    CGContextFillEllipseInRect(ctx, CGRectMake(0, 0, sz.width, sz.height));

    UIBezierPath *plane = [UIBezierPath bezierPath];
    [plane moveToPoint:CGPointMake(4.0, 9.2)];
    [plane addLineToPoint:CGPointMake(14.0, 5.0)];
    [plane addLineToPoint:CGPointMake(11.6, 14.0)];
    [plane addLineToPoint:CGPointMake(8.6, 10.8)];
    [plane addLineToPoint:CGPointMake(12.2, 7.0)];
    [plane addLineToPoint:CGPointMake(7.2, 10.4)];
    [plane closePath];
    [[UIColor whiteColor] setFill];
    [plane fill];

    UIImage *img = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return img;
}

static CGFloat ARScreenScaleFactor(CGRect bounds) {
    BOOL isPad = ([UIDevice currentDevice].userInterfaceIdiom == UIUserInterfaceIdiomPad);
    CGFloat minSide = MIN(bounds.size.width, bounds.size.height);
    if (isPad) {
        return MIN(1.75, MAX(1.42, minSide / 580.0));
    }
    return MIN(1.16, MAX(0.96, minSide / 380.0));
}

static CGRect ARAuthCardFrameForBounds(CGRect b) {
    BOOL isPad = ([UIDevice currentDevice].userInterfaceIdiom == UIUserInterfaceIdiomPad);
    BOOL isLandscape = b.size.width > b.size.height;
    CGFloat scale = ARScreenScaleFactor(b);

    CGFloat baseW;
    CGFloat baseH;
    if (isPad) {
        baseW = isLandscape ? 460.0 : 410.0;
        baseH = 382.0;
    } else {
        baseW = isLandscape ? 404.0 : 362.0;
        baseH = 352.0;
    }

    CGFloat w = MIN(baseW * scale, MAX(240.0, b.size.width - 24.0));
    CGFloat h = MIN(baseH * scale, MAX(220.0, b.size.height - 24.0));
    return CGRectMake((b.size.width - w) * 0.5, (b.size.height - h) * 0.5, w, h);
}

static CGRect ARTopStreamLabelFrameForBounds(CGRect b) {
    CGFloat scale = ARScreenScaleFactor(b);
    BOOL isPad = ([UIDevice currentDevice].userInterfaceIdiom == UIUserInterfaceIdiomPad);
    CGFloat w = MIN(isPad ? 300.0 * scale : 240.0 * scale, b.size.width - 24.0);
    CGFloat h = (isPad ? 42.0 : 34.0) * scale;
    CGFloat safeTop = MAX(8.0 * scale, ARCurrentTopSafeInset() + 2.0);
    return CGRectMake((b.size.width - w) * 0.5, safeTop, w, h);
}

@interface ARKeyModalWindow : UIWindow
@property (nonatomic, assign) BOOL passTouchesThrough;
@end

@implementation ARKeyModalWindow
- (BOOL)pointInside:(CGPoint)point withEvent:(UIEvent *)event {
    if (_passTouchesThrough) {
        return NO;
    }
    return [super pointInside:point withEvent:event];
}
@end

@interface AriosMenuKeyManager : NSObject <UITextFieldDelegate>
@property (nonatomic, strong) ARKeyModalWindow *modalWin;
@property (nonatomic, strong) UIView *blackScreenBg;
@property (nonatomic, strong) UIView *authCard;
@property (nonatomic, strong) UIImageView *cardBgImageView;
@property (nonatomic, strong) UIView *cardBgDimView;
@property (nonatomic, strong) UIImageView *logoView;
@property (nonatomic, strong) UILabel *logoFallbackLbl;
@property (nonatomic, strong) UITextField *keyInput;
@property (nonatomic, strong) UIButton *eyeBtn;
@property (nonatomic, strong) UIButton *rememberBtn;
@property (nonatomic, strong) UILabel *statusLbl;
@property (nonatomic, strong) UILabel *metaInfoLbl;
@property (nonatomic, strong) UILabel *expiryLbl;
@property (nonatomic, strong) UIView *topStreamTextGroup;
@property (nonatomic, strong) UILabel *topStreamPrimaryLbl;
@property (nonatomic, strong) UILabel *topStreamSubLbl;
@property (nonatomic, strong) UIImage *cachedBgImage;
@property (nonatomic, strong) NSTimer *watchTimer;
@property (nonatomic, strong) NSTimer *liveTimer;
@property (nonatomic, strong) NSDate *expiresAt;
@property (nonatomic, copy) NSString *welcomeText;
@property (nonatomic, assign) BOOL started;
@property (nonatomic, assign) BOOL authorized;
@property (nonatomic, assign) BOOL isUnlimitedExpiry;
@property (nonatomic, assign) NSInteger tickCounter;
- (void)showAuthModal;
- (void)showActiveOverlays;
- (void)layoutTopStreamBanner;
- (void)ensureTopStreamBanner;
@end

@implementation AriosMenuKeyManager

+ (instancetype)shared {
    static AriosMenuKeyManager *sharedInst;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sharedInst = [[AriosMenuKeyManager alloc] init];
    });
    return sharedInst;
}

- (NSArray<UIWindow *> *)protectedWindows {
    NSMutableArray<UIWindow *> *arr = [NSMutableArray array];
    if (_modalWin) [arr addObject:_modalWin];
    return arr;
}

- (void)syncModalTouchPassThrough {
    if (!_modalWin) return;
    BOOL hasActiveAuthCard = (_authCard != nil && !_authCard.hidden && _authCard.alpha > 0.01 && !_authorized);
    _modalWin.passTouchesThrough = !hasActiveAuthCard;
    _modalWin.userInteractionEnabled = hasActiveAuthCard;
    if (_modalWin.rootViewController && _modalWin.rootViewController.view) {
        _modalWin.rootViewController.view.userInteractionEnabled = hasActiveAuthCard;
        _modalWin.rootViewController.view.backgroundColor = hasActiveAuthCard ? [UIColor blackColor] : [UIColor clearColor];
        _modalWin.rootViewController.view.opaque = hasActiveAuthCard;
    }
    _modalWin.backgroundColor = hasActiveAuthCard ? [UIColor blackColor] : [UIColor clearColor];
    _modalWin.opaque = hasActiveAuthCard;
}

- (ARKeyModalWindow *)modalWindow {
    if (_modalWin) {
        _modalWin.windowLevel = UIWindowLevelAlert + 500;
        _modalWin.hidden = NO;
        [self syncModalTouchPassThrough];
        return _modalWin;
    }

    ARKeyModalWindow *w = nil;
    if (@available(iOS 13.0, *)) {
        for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
            if ([sc isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *wsc = (UIWindowScene *)sc;
                if (wsc.activationState == UISceneActivationStateForegroundActive ||
                    wsc.activationState == UISceneActivationStateForegroundInactive) {
                    w = [[ARKeyModalWindow alloc] initWithWindowScene:wsc];
                    break;
                }
            }
        }
    }
    if (!w) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        w = [[ARKeyModalWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
#pragma clang diagnostic pop
    }
    w.windowLevel = UIWindowLevelAlert + 500;
    w.backgroundColor = [UIColor blackColor];
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = [UIColor blackColor];
    w.rootViewController = vc;
    w.hidden = NO;
    _modalWin = w;
    [self syncModalTouchPassThrough];
    return _modalWin;
}

- (BOOL)hasShownWelcomeOnce {
    NSString *v = ARReadVault(@"welcomed_once");
    if (!v) return NO;
    return [[v stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:@"1"];
}

- (void)markWelcomeShownOnce {
    ARWriteVault(@"welcomed_once", @"1");
}

- (void)startAfterLaunch {
    if (_started) return;
    _started = YES;
    _authorized = NO;
    _welcomeText = ARText(@"Welcome", @"Hoşgeldiniz");

    ARInstallBrandHooks();
    ARInstallMeemoIntegrationHooks();

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(handleOrientationChange)
                                                 name:UIDeviceOrientationDidChangeNotification
                                               object:nil];

    [self evaluateSavedAuthOrShowModal];
}

- (void)evaluateSavedAuthOrShowModal {
    NSString *savedKey  = ARReadVault(@"auth_key");
    NSString *savedExp  = ARReadVault(@"auth_exp");
    NSString *savedUdid = ARReadVault(@"auth_udid");
    NSString *curUdid   = ARDeviceUUID();
    NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;
    BOOL unlimited = ARReadVaultBoolFlag(@"auth_unlimited");

    if (savedKey.length > 0 && [savedUdid isEqualToString:curUdid] && (unlimited || expTs > [[NSDate date] timeIntervalSince1970])) {
        self->_isUnlimitedExpiry = unlimited;
        self->_expiresAt = unlimited ? nil : [NSDate dateWithTimeIntervalSince1970:expTs];
        [self activateSessionWithWelcome:self->_welcomeText isFirstTimeAuth:NO];
        [self verifyKey:savedKey silent:YES];
    } else {
        self->_authorized = NO;
        [self showAuthModal];
    }
}

- (void)handleOrientationChange {
    __weak __typeof__(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        __strong __typeof__(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;

        CGRect b = [strongSelf modalWindow].bounds;
        CGFloat scale = ARScreenScaleFactor(b);
        if (strongSelf->_blackScreenBg) {
            strongSelf->_blackScreenBg.frame = b;
        }
        if (strongSelf->_authCard) {
            strongSelf->_authCard.frame = ARAuthCardFrameForBounds(b);
            if (strongSelf->_cardBgImageView) {
                strongSelf->_cardBgImageView.frame = strongSelf->_authCard.bounds;
            }
            if (strongSelf->_cardBgDimView) {
                strongSelf->_cardBgDimView.frame = strongSelf->_authCard.bounds;
            }
        }
        if (strongSelf->_topStreamTextGroup) {
            strongSelf->_topStreamTextGroup.frame = ARTopStreamLabelFrameForBounds(b);
            [strongSelf layoutTopStreamBanner];
        }
        if (strongSelf->_authorized && strongSelf->_expiryLbl) {
            CGFloat lblW = 350.0 * scale;
            CGFloat lblH = 18.0 * scale;
            strongSelf->_expiryLbl.frame = CGRectMake(14.0, b.size.height - lblH - 10.0, lblW, lblH);
        }
    });
}

- (void)activateSessionWithWelcome:(NSString *)msg isFirstTimeAuth:(BOOL)firstTimeAuth {
    _authorized = YES;

    [_authCard removeFromSuperview];
    _authCard = nil;
    _cardBgImageView = nil;
    _cardBgDimView = nil;
    [_blackScreenBg removeFromSuperview];
    _blackScreenBg = nil;

    ARSetBackgroundWindowsHiddenForModal(NO, [self protectedWindows]);
    [self syncModalTouchPassThrough];
    ARSweepAllWindowsForLegacyWatermark(_modalWin);

    [self showActiveOverlays];

    if (firstTimeAuth && ![self hasShownWelcomeOnce]) {
        [self markWelcomeShownOnce];
        [self showWelcomePopup:msg];
    }

    [self startWatchdog];
    [[NSNotificationCenter defaultCenter] postNotificationName:@"AriosKeyAuthorizedNotification" object:nil];
}

- (void)removeActiveOverlays {
    [_watchTimer invalidate];
    _watchTimer = nil;
    [_liveTimer invalidate];
    _liveTimer = nil;
    [_expiryLbl removeFromSuperview];
    _expiryLbl = nil;
}

- (void)forceKickToKeyModalWithReason:(NSString *)reason color:(UIColor *)color {
    ARClearSessionVault();
    ARDeleteVaultKey(@"auth_unlimited");
    [self removeActiveOverlays];
    _authorized = NO;
    _expiresAt = nil;
    _isUnlimitedExpiry = NO;
    [self showAuthModal];
    if (reason.length > 0) {
        [self setStatusMessage:reason color:color];
    }
}

- (void)showWelcomePopup:(NSString *)msg {
    if (!_authorized) return;
    UIWindow *win = [self modalWindow];
    CGRect b = win.bounds;
    CGFloat scale = ARScreenScaleFactor(b);

    NSString *cleanMsg = (msg.length > 0) ? msg : ARText(@"Welcome", @"Hoşgeldiniz");
    CGFloat w = MIN(270.0 * scale, b.size.width - 48.0);
    CGFloat h = 34.0 * scale;
    CGFloat topY = CGRectGetMaxY(ARTopStreamLabelFrameForBounds(b)) + (6.0 * scale);

    UIView *popup = [[UIView alloc] initWithFrame:CGRectMake((b.size.width - w) * 0.5, topY, w, h)];
    popup.userInteractionEnabled = NO;
    popup.backgroundColor = [UIColor colorWithRed:0.09 green:0.05 blue:0.17 alpha:0.95];
    popup.layer.cornerRadius = 10.0;
    popup.layer.borderWidth = 1.2;
    popup.layer.borderColor = ARRedTitleColor(0.90).CGColor;
    popup.alpha = 0.0;
    popup.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleBottomMargin;

    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(10.0, 0.0, w - 20.0, h)];
    lbl.text = cleanMsg;
    lbl.textAlignment = NSTextAlignmentCenter;
    lbl.textColor = [UIColor colorWithRed:0.96 green:0.90 blue:1.0 alpha:0.98];
    lbl.font = [UIFont systemFontOfSize:12.0 * scale weight:UIFontWeightSemibold];
    lbl.adjustsFontSizeToFitWidth = YES;
    lbl.minimumScaleFactor = 0.78;
    [popup addSubview:lbl];

    [win.rootViewController.view addSubview:popup];

    [UIView animateWithDuration:0.20 animations:^{
        popup.alpha = 1.0;
    }];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [UIView animateWithDuration:0.25 animations:^{
            popup.alpha = 0.0;
        } completion:^(BOOL finished) {
            (void)finished;
            [popup removeFromSuperview];
        }];
    });
}

- (void)applyLoadedCardBackgroundImage:(UIImage *)img {
    if (!img) return;
    _cachedBgImage = img;
    if (_cardBgImageView) {
        _cardBgImageView.image = img;
        _cardBgImageView.hidden = NO;
    }
}

- (void)fetchPanelBackgroundAndLogo {
    if (_cachedBgImage) {
        [self applyLoadedCardBackgroundImage:_cachedBgImage];
    } else {
        NSString *bgStr = ARPanelBgImageURL();
        NSURL *bgUrl = bgStr.length > 0 ? [NSURL URLWithString:bgStr] : nil;
        if (bgUrl) {
            NSURLRequest *bgReq = [NSURLRequest requestWithURL:bgUrl cachePolicy:NSURLRequestReturnCacheDataElseLoad timeoutInterval:12.0];
            __weak __typeof__(self) weakSelf = self;
            [[[NSURLSession sharedSession] dataTaskWithRequest:bgReq completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
                (void)resp;
                if (!data || err) return;
                UIImage *img = [UIImage imageWithData:data];
                if (!img) return;
                dispatch_async(dispatch_get_main_queue(), ^{
                    __strong __typeof__(weakSelf) strongSelf = weakSelf;
                    if (!strongSelf) return;
                    [strongSelf applyLoadedCardBackgroundImage:img];
                });
            }] resume];
        }
    }

    NSURL *url = [NSURL URLWithString:ARPanelLogoURL()];
    if (!url) return;
    NSURLRequest *req = [NSURLRequest requestWithURL:url cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:10.0];
    __weak __typeof__(self) weakSelf = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        (void)resp;
        if (!data || err) return;
        UIImage *img = [UIImage imageWithData:data];
        if (!img) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong __typeof__(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            if (strongSelf.logoView) {
                strongSelf.logoView.image = img;
                strongSelf.logoFallbackLbl.hidden = YES;
            }
        });
    }] resume];
}

- (void)enforceRememberMeChecked {
    ARWriteVault(@"remember_me_checked", @"1");
    if (_rememberBtn) {
        _rememberBtn.selected = YES;
        [_rememberBtn setTitle:ARText(@"☑ Remember Me", @"☑ Beni Hatırla") forState:UIControlStateNormal];
        [_rememberBtn setTitle:ARText(@"☑ Remember Me", @"☑ Beni Hatırla") forState:UIControlStateSelected];
    }
    if (_keyInput.text.length > 0) {
        ARWriteVault(@"remembered_key_input", _keyInput.text);
    }
}

- (void)showAuthModal {
    _authorized = NO;

    if (_authCard) {
        _authCard.hidden = NO;
        _authCard.alpha = 1.0;
        [self syncModalTouchPassThrough];
        [self ensureTopStreamBanner];
        return;
    }
    [self removeActiveOverlays];

    UIWindow *win = [self modalWindow];
    win.hidden = NO;
    ARSetBackgroundWindowsHiddenForModal(YES, [self protectedWindows]);
    [self syncModalTouchPassThrough];

    CGRect b = win.bounds;
    CGFloat scale = ARScreenScaleFactor(b);

    if (!_blackScreenBg) {
        UIView *blackBg = [[UIView alloc] initWithFrame:b];
        blackBg.backgroundColor = [UIColor blackColor];
        blackBg.alpha = 1.0;
        blackBg.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        [win.rootViewController.view addSubview:blackBg];
        _blackScreenBg = blackBg;
    } else {
        _blackScreenBg.frame = b;
        _blackScreenBg.backgroundColor = [UIColor blackColor];
        _blackScreenBg.alpha = 1.0;
        [win.rootViewController.view bringSubviewToFront:_blackScreenBg];
    }

    CGRect cardRect = ARAuthCardFrameForBounds(b);
    CGFloat w = cardRect.size.width;
    CGFloat h = cardRect.size.height;

    UIView *card = [[UIView alloc] initWithFrame:cardRect];
    card.backgroundColor = [UIColor colorWithRed:0.07 green:0.04 blue:0.14 alpha:0.96];
    card.layer.cornerRadius = 16.0;
    card.clipsToBounds = YES;
    card.layer.borderWidth = 1.6;
    card.layer.borderColor = ARRedTitleColor(0.95).CGColor;
    card.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin |
                           UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;

    UIImageView *cardBg = [[UIImageView alloc] initWithFrame:card.bounds];
    cardBg.contentMode = UIViewContentModeScaleAspectFill;
    cardBg.clipsToBounds = YES;
    cardBg.hidden = YES;
    cardBg.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [card addSubview:cardBg];
    _cardBgImageView = cardBg;

    UIView *cardDim = [[UIView alloc] initWithFrame:card.bounds];
    cardDim.backgroundColor = [UIColor colorWithRed:0.06 green:0.03 blue:0.12 alpha:0.74];
    cardDim.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [card addSubview:cardDim];
    _cardBgDimView = cardDim;

    UIView *topNeonBar = [[UIView alloc] initWithFrame:CGRectMake(20, 0, w - 40, 3.0)];
    topNeonBar.backgroundColor = ARRedTitleColor(1.0);
    topNeonBar.layer.cornerRadius = 1.5;
    [card addSubview:topNeonBar];

    CGFloat logoSz = 44.0 * scale;
    UIView *logoWrap = [[UIView alloc] initWithFrame:CGRectMake((w - logoSz) * 0.5, 12 * scale, logoSz, logoSz)];
    logoWrap.layer.cornerRadius = logoSz * 0.5;
    logoWrap.layer.borderWidth = 1.4;
    logoWrap.layer.borderColor = ARRedTitleColor(0.95).CGColor;
    logoWrap.backgroundColor = [UIColor colorWithRed:0.16 green:0.05 blue:0.10 alpha:0.95];

    UIImageView *lImg = [[UIImageView alloc] initWithFrame:CGRectMake(2, 2, logoSz - 4, logoSz - 4)];
    lImg.layer.cornerRadius = (logoSz - 4) * 0.5;
    lImg.clipsToBounds = YES;
    lImg.contentMode = UIViewContentModeScaleAspectFill;
    [logoWrap addSubview:lImg];
    _logoView = lImg;

    UILabel *lFb = [[UILabel alloc] initWithFrame:logoWrap.bounds];
    lFb.text = ARBaseBrandText();
    lFb.textAlignment = NSTextAlignmentCenter;
    lFb.textColor = ARRedTitleColor(1.0);
    lFb.font = [UIFont monospacedSystemFontOfSize:13.5 * scale weight:UIFontWeightBlack];
    [logoWrap addSubview:lFb];
    _logoFallbackLbl = lFb;

    [card addSubview:logoWrap];
    [self fetchPanelBackgroundAndLogo];

    CGFloat yCursor = (12 * scale) + logoSz + (6 * scale);
    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(16, yCursor, w - 32, 22 * scale)];
    title.text = ARVipBrandText();
    title.textColor = ARRedTitleColor(1.0);
    title.font = [UIFont monospacedSystemFontOfSize:17.0 * scale weight:UIFontWeightBlack];
    title.textAlignment = NSTextAlignmentCenter;
    [card addSubview:title];

    yCursor += 22 * scale;
    UILabel *sub = [[UILabel alloc] initWithFrame:CGRectMake(16, yCursor, w - 32, 16 * scale)];
    sub.text = ARText(@"Enter license key", @"Lisans anahtarını girin");
    sub.textColor = [UIColor colorWithRed:0.84 green:0.76 blue:0.95 alpha:0.95];
    sub.font = [UIFont systemFontOfSize:11.2 * scale weight:UIFontWeightMedium];
    sub.textAlignment = NSTextAlignmentCenter;
    [card addSubview:sub];

    yCursor += 22 * scale;
    CGFloat inputH = 40 * scale;
    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectMake(18, yCursor, w - 36, inputH)];
    tf.placeholder = ARText(@"Key...", @"Key girin...");
    tf.textColor = [UIColor colorWithWhite:0.97 alpha:1.0];
    tf.attributedPlaceholder = [[NSAttributedString alloc] initWithString:tf.placeholder
                                                               attributes:@{NSForegroundColorAttributeName: [UIColor colorWithRed:0.62 green:0.54 blue:0.78 alpha:0.8]}];
    tf.backgroundColor = [UIColor colorWithRed:0.13 green:0.08 blue:0.24 alpha:0.95];
    tf.layer.cornerRadius = 9.0;
    tf.layer.borderWidth = 1.1;
    tf.layer.borderColor = ARNeonPurple(0.7).CGColor;
    tf.font = [UIFont monospacedSystemFontOfSize:12.2 * scale weight:UIFontWeightMedium];
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.secureTextEntry = YES;
    tf.returnKeyType = UIReturnKeyDone;
    tf.delegate = self;

    NSString *remKey = ARReadVault(@"remembered_key_input") ?: ARReadVault(@"auth_key");
    if (remKey.length > 0) {
        tf.text = remKey;
    }

    UIView *rightBox = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 66, inputH)];

    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    pasteBtn.frame = CGRectMake(2, (inputH - 30) * 0.5, 30, 30);
    pasteBtn.tintColor = ARNeonBright(0.98);
    [pasteBtn setImage:ARSysIcon(@"doc.on.clipboard", @"📋") forState:UIControlStateNormal];
    [pasteBtn addTarget:self action:@selector(pasteKey) forControlEvents:UIControlEventTouchUpInside];
    [rightBox addSubview:pasteBtn];

    UIButton *eyeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    eyeBtn.frame = CGRectMake(34, (inputH - 30) * 0.5, 30, 30);
    eyeBtn.tintColor = [UIColor colorWithRed:0.82 green:0.62 blue:1.0 alpha:0.95];
    [eyeBtn setImage:ARSysIcon(@"eye", @"👁") forState:UIControlStateNormal];
    [eyeBtn addTarget:self action:@selector(toggleKeyVisibility) forControlEvents:UIControlEventTouchUpInside];
    [rightBox addSubview:eyeBtn];
    _eyeBtn = eyeBtn;

    tf.rightView = rightBox;
    tf.rightViewMode = UITextFieldViewModeAlways;

    tf.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 12, inputH)];
    tf.leftViewMode = UITextFieldViewModeAlways;

    [card addSubview:tf];
    _keyInput = tf;

    yCursor += inputH + (4 * scale);
    CGFloat remH = 18 * scale;
    UIButton *remBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    remBtn.frame = CGRectMake(18, yCursor, MIN(160.0 * scale, w - 36), remH);
    remBtn.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
    [remBtn setTitleColor:ARNeonBright(0.98) forState:UIControlStateNormal];
    [remBtn setTitleColor:ARNeonBright(0.98) forState:UIControlStateSelected];
    remBtn.titleLabel.font = [UIFont systemFontOfSize:10.0 * scale weight:UIFontWeightSemibold];
    [remBtn addTarget:self action:@selector(enforceRememberMeChecked) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:remBtn];
    _rememberBtn = remBtn;
    [self enforceRememberMeChecked];

    yCursor += remH + (8 * scale);
    UIButton *loginBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    loginBtn.frame = CGRectMake(18, yCursor, w - 36, 38 * scale);
    loginBtn.backgroundColor = [UIColor colorWithRed:0.54 green:0.18 blue:0.90 alpha:0.94];
    loginBtn.layer.cornerRadius = 9.0;
    loginBtn.layer.borderWidth = 1.2;
    loginBtn.layer.borderColor = ARNeonBright(0.95).CGColor;
    [loginBtn setTitle:ARText(@"Login", @"Giriş Yap") forState:UIControlStateNormal];
    [loginBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    loginBtn.titleLabel.font = [UIFont systemFontOfSize:13.2 * scale weight:UIFontWeightBold];
    [loginBtn addTarget:self action:@selector(onLoginTap) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:loginBtn];

    yCursor += (38 * scale) + (12.0 * scale);
    CGFloat tgW = MIN(176.0 * scale, w - 56.0);
    UIButton *tgBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    tgBtn.frame = CGRectMake((w - tgW) * 0.5, yCursor, tgW, 30 * scale);
    tgBtn.backgroundColor = [UIColor colorWithRed:0.12 green:0.07 blue:0.22 alpha:0.92];
    tgBtn.layer.cornerRadius = 8.0;
    tgBtn.layer.borderWidth = 1.0;
    tgBtn.layer.borderColor = ARNeonPurple(0.75).CGColor;
    [tgBtn setImage:[ARTelegramBadgeIcon() imageWithRenderingMode:UIImageRenderingModeAlwaysOriginal] forState:UIControlStateNormal];
    [tgBtn setTitle:@" Telegram" forState:UIControlStateNormal];
    [tgBtn setTitleColor:[UIColor colorWithRed:0.90 green:0.80 blue:1.0 alpha:0.96] forState:UIControlStateNormal];
    tgBtn.titleLabel.font = [UIFont systemFontOfSize:11.5 * scale weight:UIFontWeightSemibold];
    [tgBtn addTarget:self action:@selector(openSupport) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:tgBtn];

    yCursor += 32 * scale;
    UILabel *st = [[UILabel alloc] initWithFrame:CGRectMake(14, yCursor, w - 28, 18.0 * scale)];
    st.text = @"";
    st.numberOfLines = 2;
    st.textAlignment = NSTextAlignmentCenter;
    st.font = [UIFont systemFontOfSize:10.8 * scale weight:UIFontWeightSemibold];
    st.textColor = [UIColor clearColor];
    [card addSubview:st];
    _statusLbl = st;

    yCursor += 18.0 * scale;
    UILabel *meta = [[UILabel alloc] initWithFrame:CGRectMake(14, yCursor, w - 28, MAX(14.0, h - yCursor - 4))];
    meta.text = @"";
    meta.numberOfLines = 1;
    meta.textAlignment = NSTextAlignmentCenter;
    meta.font = [UIFont monospacedSystemFontOfSize:9.5 * scale weight:UIFontWeightMedium];
    meta.textColor = [UIColor colorWithRed:0.78 green:0.70 blue:0.95 alpha:0.90];
    meta.adjustsFontSizeToFitWidth = YES;
    meta.minimumScaleFactor = 0.72;
    [card addSubview:meta];
    _metaInfoLbl = meta;

    card.alpha = 1.0;
    [win.rootViewController.view addSubview:card];
    _authCard = card;

    [self ensureTopStreamBanner];
}

- (void)layoutTopStreamBanner {
    if (!_topStreamTextGroup) return;
    CGRect bf = _topStreamTextGroup.bounds;
    CGFloat halfH = bf.size.height * 0.5;
    if (_topStreamPrimaryLbl) {
        _topStreamPrimaryLbl.frame = CGRectMake(0.0, 0.0, bf.size.width, halfH);
    }
    if (_topStreamSubLbl) {
        _topStreamSubLbl.frame = CGRectMake(0.0, halfH, bf.size.width, halfH);
    }
}

// Boxless, borderless, transparent top-center text only (no black box)
- (void)ensureTopStreamBanner {
    UIWindow *win = [self modalWindow];
    win.hidden = NO;
    CGRect b = win.bounds;
    CGFloat scale = ARScreenScaleFactor(b);
    CGRect frame = ARTopStreamLabelFrameForBounds(b);

    if (!_topStreamTextGroup) {
        UIView *group = [[UIView alloc] initWithFrame:frame];
        group.userInteractionEnabled = NO;
        group.backgroundColor = [UIColor clearColor];
        group.opaque = NO;
        group.layer.backgroundColor = [UIColor clearColor].CGColor;
        group.layer.borderWidth = 0.0;
        group.layer.shadowOpacity = 0.0;
        group.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleBottomMargin;

        UIColor *redInk = [UIColor colorWithRed:1.0 green:0.08 blue:0.12 alpha:1.0];

        UILabel *line1 = [[UILabel alloc] initWithFrame:CGRectZero];
        line1.userInteractionEnabled = NO;
        line1.backgroundColor = [UIColor clearColor];
        line1.opaque = NO;
        line1.text = ARTopStreamTgLine();
        line1.textAlignment = NSTextAlignmentCenter;
        line1.textColor = redInk;
        line1.font = [UIFont monospacedSystemFontOfSize:11.5 * scale weight:UIFontWeightBlack];
        line1.adjustsFontSizeToFitWidth = YES;
        line1.minimumScaleFactor = 0.72;
        [group addSubview:line1];
        _topStreamPrimaryLbl = line1;

        UILabel *line2 = [[UILabel alloc] initWithFrame:CGRectZero];
        line2.userInteractionEnabled = NO;
        line2.backgroundColor = [UIColor clearColor];
        line2.opaque = NO;
        line2.text = ARTopStreamSubLine();
        line2.textAlignment = NSTextAlignmentCenter;
        line2.textColor = redInk;
        line2.font = [UIFont monospacedSystemFontOfSize:10.5 * scale weight:UIFontWeightBlack];
        line2.adjustsFontSizeToFitWidth = YES;
        line2.minimumScaleFactor = 0.75;
        [group addSubview:line2];
        _topStreamSubLbl = line2;

        [win.rootViewController.view addSubview:group];
        _topStreamTextGroup = group;
    } else {
        _topStreamTextGroup.frame = frame;
        _topStreamTextGroup.backgroundColor = [UIColor clearColor];
        _topStreamTextGroup.opaque = NO;
        _topStreamTextGroup.layer.backgroundColor = [UIColor clearColor].CGColor;
        _topStreamTextGroup.userInteractionEnabled = NO;
        if (_topStreamPrimaryLbl && _topStreamPrimaryLbl.text.length == 0) {
            _topStreamPrimaryLbl.text = ARTopStreamTgLine();
        }
        if (_topStreamSubLbl && _topStreamSubLbl.text.length == 0) {
            _topStreamSubLbl.text = ARTopStreamSubLine();
        }
        [win.rootViewController.view bringSubviewToFront:_topStreamTextGroup];
    }

    [self layoutTopStreamBanner];
}

- (void)setStatusMessage:(NSString *)msg color:(UIColor *)color {
    if (!_statusLbl) return;
    _statusLbl.textColor = color ?: [UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0];
    _statusLbl.text = msg ?: @"";
}

- (void)setMetaInfoMessage:(NSString *)msg {
    if (!_metaInfoLbl) return;
    _metaInfoLbl.text = msg ?: @"";
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    [self onLoginTap];
    return YES;
}

- (void)textFieldDidEndEditing:(UITextField *)textField {
    (void)textField;
    [self enforceRememberMeChecked];
}

- (void)toggleKeyVisibility {
    if (!_keyInput) return;
    NSString *current = _keyInput.text ?: @"";
    BOOL nextHidden = !_keyInput.isSecureTextEntry;
    _keyInput.secureTextEntry = nextHidden;
    _keyInput.text = current;
    if (_eyeBtn) {
        [_eyeBtn setImage:ARSysIcon(nextHidden ? @"eye" : @"eye.slash", nextHidden ? @"👁" : @"🙈") forState:UIControlStateNormal];
    }
}

- (void)openSupport {
    NSURL *appUrl = [NSURL URLWithString:ARTgAppURL()];
    NSURL *webUrl = [NSURL URLWithString:ARTgWebURL()];
    UIApplication *app = [UIApplication sharedApplication];
    if (appUrl && [app canOpenURL:appUrl]) {
        [app openURL:appUrl options:@{} completionHandler:nil];
    } else if (webUrl) {
        [app openURL:webUrl options:@{} completionHandler:nil];
    }
}

- (void)pasteKey {
    NSString *clip = [UIPasteboard generalPasteboard].string ?: @"";
    _keyInput.text = [clip stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    [self enforceRememberMeChecked];
}

- (void)onLoginTap {
    [_keyInput resignFirstResponder];
    [self enforceRememberMeChecked];
    NSString *rawKey = [_keyInput.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (rawKey.length == 0) {
        [self setStatusMessage:ARText(@"Key Not Active", @"Key Girilmedi")
                         color:[UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0]];
        return;
    }
    [self verifyKey:rawKey silent:NO];
}

- (void)verifyKey:(NSString *)key silent:(BOOL)silent {
    [self enforceRememberMeChecked];
    if (ARHasProxyEnabled()) {
        if (!silent) {
            [self setStatusMessage:ARText(@"Connection Blocked", @"Bağlantı Engellendi")
                             color:[UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0]];
        }
        return;
    }

    if (!silent) {
        [self setStatusMessage:ARText(@"Checking key...", @"Key doğrulanıyor...")
                         color:[UIColor colorWithRed:0.86 green:0.75 blue:1.0 alpha:0.95]];
        [self setMetaInfoMessage:@""];
    }

    NSString *base = AREndpointBaseURL();
    if (base.length == 0) return;

    NSString *udid = ARDeviceUUID();
    NSString *encKey  = [key stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: key;
    NSString *encUdid = [udid stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: udid;
    NSString *fullURL = [NSString stringWithFormat:@"%@%@&udid=%@&device_id=%@&format=json", base, encKey, encUdid, encUdid];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:fullURL]];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 10.0;
    req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];

    NSDictionary *body = @{
        @"key": key,
        @"device_id": udid,
        @"udid": udid,
        @"format": @"json",
        @"platform": @"iOS"
    };
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    __weak __typeof__(self) weakSelf = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        (void)resp;
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong __typeof__(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;

            if (err || !data) {
                NSString *savedKey  = ARReadVault(@"auth_key");
                NSString *savedExp  = ARReadVault(@"auth_exp");
                NSString *savedUdid = ARReadVault(@"auth_udid");
                NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;
                BOOL unlimited = ARReadVaultBoolFlag(@"auth_unlimited");
                if ([savedKey isEqualToString:key] && [savedUdid isEqualToString:udid] && (unlimited || expTs > [[NSDate date] timeIntervalSince1970])) {
                    strongSelf->_isUnlimitedExpiry = unlimited;
                    strongSelf->_expiresAt = unlimited ? nil : [NSDate dateWithTimeIntervalSince1970:expTs];
                    if (!silent) {
                        [strongSelf activateSessionWithWelcome:strongSelf->_welcomeText isFirstTimeAuth:NO];
                    }
                    return;
                }
                if (!silent) {
                    [strongSelf setStatusMessage:ARText(@"Server connection failed", @"Sunucuya bağlanılamadı")
                                           color:[UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0]];
                }
                return;
            }

            NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if (![json isKindOfClass:[NSDictionary class]]) {
                if (!silent) {
                    [strongSelf setStatusMessage:ARText(@"Invalid server response", @"Geçersiz sunucu yanıtı")
                                           color:[UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0]];
                }
                return;
            }

            BOOL valid     = [json[@"valid"] respondsToSelector:@selector(boolValue)] ? [json[@"valid"] boolValue] : NO;
            id rawCode     = json[@"code"];
            id rawStatus   = json[@"status"];
            id msgTr       = json[@"message_tr"];
            id msgEn       = json[@"message_en"];
            id rawProd     = json[@"product_name"];
            id rawPeriod   = json[@"period_label"];
            id rawDevLimit = json[@"device_limit"];
            id rawDevAct   = json[@"active_devices"];
            id rawBan      = json[@"ban_reason"];
            id rawExpStr   = json[@"expires_at"];

            NSString *code      = [rawCode isKindOfClass:[NSString class]] ? [((NSString *)rawCode) lowercaseString] : @"";
            NSString *status    = [rawStatus isKindOfClass:[NSString class]] ? (NSString *)rawStatus : @"";
            NSString *statusLow = [status lowercaseString];
            NSString *srvMsgTr  = ([msgTr isKindOfClass:[NSString class]] && [((NSString *)msgTr) length] > 0) ? (NSString *)msgTr : @"";
            NSString *srvMsgEn  = ([msgEn isKindOfClass:[NSString class]] && [((NSString *)msgEn) length] > 0) ? (NSString *)msgEn : @"";
            NSString *prodName  = ([rawProd isKindOfClass:[NSString class]] && [((NSString *)rawProd) length] > 0) ? (NSString *)rawProd : @"";
            NSString *periodLbl = ([rawPeriod isKindOfClass:[NSString class]] && [((NSString *)rawPeriod) length] > 0) ? (NSString *)rawPeriod : @"";
            NSString *banReason = ([rawBan isKindOfClass:[NSString class]] && [((NSString *)rawBan) length] > 0) ? (NSString *)rawBan : @"";
            NSString *expStr    = ([rawExpStr isKindOfClass:[NSString class]]) ? [(NSString *)rawExpStr stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : @"";

            NSString *devLimStr = [rawDevLimit respondsToSelector:@selector(description)] ? [rawDevLimit description] : @"-";
            NSString *devActStr = [rawDevAct respondsToSelector:@selector(description)] ? [rawDevAct description] : @"0";

            NSString *serverDisplayMsg = ARIsTurkish()
                ? (srvMsgTr.length > 0 ? srvMsgTr : srvMsgEn)
                : (srvMsgEn.length > 0 ? srvMsgEn : srvMsgTr);

            NSMutableArray<NSString *> *metaParts = [NSMutableArray array];
            if (prodName.length > 0) [metaParts addObject:prodName];
            if (periodLbl.length > 0) [metaParts addObject:periodLbl];
            if (![devLimStr isEqualToString:@"-"]) {
                [metaParts addObject:[NSString stringWithFormat:@"%@/%@", devActStr, devLimStr]];
            }
            NSString *metaSummary = [metaParts componentsJoinedByString:@" • "];
            [strongSelf setMetaInfoMessage:metaSummary];

            if (valid && [code isEqualToString:@"ok"]) {
                BOOL isUnlimited = ([expStr.lowercaseString isEqualToString:@"sınırsız"] ||
                                    [expStr.lowercaseString isEqualToString:@"unlimited"]);

                NSTimeInterval expTs = [json[@"expires_ts"] respondsToSelector:@selector(doubleValue)] ? [json[@"expires_ts"] doubleValue] : 0;
                if (!isUnlimited && expTs <= 0 && [json[@"expires_at"] respondsToSelector:@selector(doubleValue)]) {
                    expTs = [json[@"expires_at"] doubleValue];
                }
                if (!isUnlimited && expTs <= 0 && expStr.length > 0) {
                    NSDateFormatter *df = [[NSDateFormatter alloc] init];
                    df.dateFormat = @"yyyy-MM-dd HH:mm:ss";
                    df.timeZone = ARIstanbulTimeZone();
                    NSDate *d = [df dateFromString:expStr];
                    if (d) expTs = [d timeIntervalSince1970];
                }
                if (!isUnlimited && expTs <= 0) {
                    isUnlimited = YES;
                }

                NSString *cleanWelcome = ARText(@"Welcome", @"Hoşgeldiniz");
                if (serverDisplayMsg.length > 0) {
                    cleanWelcome = serverDisplayMsg;
                }
                if (prodName.length > 0 && ![cleanWelcome containsString:prodName]) {
                    cleanWelcome = [NSString stringWithFormat:@"%@ • %@", cleanWelcome, prodName];
                }

                strongSelf->_welcomeText = cleanWelcome;
                strongSelf->_isUnlimitedExpiry = isUnlimited;
                strongSelf->_expiresAt = isUnlimited ? nil : [NSDate dateWithTimeIntervalSince1970:expTs];

                ARWriteVault(@"auth_key", key);
                ARWriteVault(@"remembered_key_input", key);
                ARWriteVault(@"auth_udid", udid);
                ARWriteVault(@"auth_unlimited", isUnlimited ? @"1" : @"0");
                ARWriteVault(@"auth_exp", isUnlimited ? @"0" : [NSString stringWithFormat:@"%.0f", expTs]);
                if ([json[@"signature"] isKindOfClass:[NSString class]]) {
                    ARWriteVault(@"auth_sig", (NSString *)json[@"signature"]);
                }

                if (silent) {
                    [strongSelf syncModalTouchPassThrough];
                    [strongSelf ensureTopStreamBanner];
                    [strongSelf refreshExpiryText];
                    return;
                }

                [strongSelf setStatusMessage:cleanWelcome color:[UIColor colorWithRed:0.35 green:0.88 blue:0.62 alpha:1.0]];

                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.20 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    __strong __typeof__(weakSelf) innerSelf = weakSelf;
                    if (!innerSelf) return;
                    [innerSelf activateSessionWithWelcome:cleanWelcome isFirstTimeAuth:YES];
                });
            } else {
                NSString *fallbackMsg = ARText(@"Key Not Active", @"Key Aktif Değil");
                UIColor *msgColor = [UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0];

                if ([code isEqualToString:@"not_found"] || [statusLow containsString:@"silinmiş"] || [statusLow containsString:@"bulunamadı"]) {
                    fallbackMsg = ARText(@"Key Deleted or Not Found", @"Key Silinmiş veya Bulunamadı");
                } else if ([code isEqualToString:@"inactive"] || [statusLow containsString:@"silindi"] || [statusLow containsString:@"iptal"]) {
                    fallbackMsg = status.length > 0
                        ? [NSString stringWithFormat:@"Key Aktif Değil (%@)", status]
                        : ARText(@"Key Inactive / Cancelled", @"Key İptal Edildi / Silindi");
                } else if ([code isEqualToString:@"banned"] || [statusLow containsString:@"ban"]) {
                    fallbackMsg = banReason.length > 0
                        ? [NSString stringWithFormat:@"Key Banlandı — %@", banReason]
                        : ARText(@"Key Banned", @"Key Banlandı");
                } else if ([code isEqualToString:@"expired"] || [statusLow containsString:@"süresi"]) {
                    fallbackMsg = ARText(@"Key Expired", @"Key Süresi Dolmuş");
                    msgColor = [UIColor colorWithRed:0.96 green:0.68 blue:0.28 alpha:1.0];
                } else if ([code isEqualToString:@"device_limit_reached"]) {
                    fallbackMsg = [NSString stringWithFormat:@"Cihaz Limiti Doldu (%@/%@)", devActStr, devLimStr];
                } else if ([code isEqualToString:@"maintenance"]) {
                    fallbackMsg = ARText(@"System Maintenance", @"Sistem Bakımda");
                    msgColor = [UIColor colorWithRed:0.96 green:0.68 blue:0.28 alpha:1.0];
                } else if ([code isEqualToString:@"rate_limited"]) {
                    fallbackMsg = ARText(@"Too Many Requests", @"Çok Fazla İstek");
                } else if ([code isEqualToString:@"empty_key"]) {
                    fallbackMsg = ARText(@"Key Not Active", @"Key Girilmedi");
                }

                NSString *finalMsg = serverDisplayMsg.length > 0 ? serverDisplayMsg : fallbackMsg;

                if (strongSelf->_authorized || silent) {
                    [strongSelf forceKickToKeyModalWithReason:finalMsg color:msgColor];
                    [strongSelf setMetaInfoMessage:metaSummary];
                    return;
                }

                ARClearSessionVault();
                ARDeleteVaultKey(@"auth_unlimited");
                [strongSelf setStatusMessage:finalMsg color:msgColor];
            }
        });
    }] resume];
}

- (void)showActiveOverlays {
    if (!_authorized) return;
    UIWindow *win = [self modalWindow];
    win.hidden = NO;
    [self syncModalTouchPassThrough];

    CGRect b = win.bounds;
    CGFloat scale = ARScreenScaleFactor(b);

    [self ensureTopStreamBanner];

    CGFloat lblW = 350.0 * scale;
    CGFloat lblH = 18.0 * scale;
    CGFloat lblY = b.size.height - lblH - 10.0;

    if (!_expiryLbl) {
        UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(14.0, lblY, lblW, lblH)];
        lbl.userInteractionEnabled = NO;
        lbl.backgroundColor = [UIColor clearColor];
        lbl.font = [UIFont monospacedDigitSystemFontOfSize:10.5 * scale weight:UIFontWeightSemibold];
        lbl.textColor = [UIColor colorWithRed:0.92 green:0.86 blue:1.0 alpha:0.95];
        lbl.adjustsFontSizeToFitWidth = YES;
        lbl.minimumScaleFactor = 0.75;
        lbl.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleRightMargin;
        [win.rootViewController.view addSubview:lbl];
        _expiryLbl = lbl;
    }

    [self refreshExpiryText];
    [self startLiveClock];
}

- (void)startLiveClock {
    [_liveTimer invalidate];
    _liveTimer = [NSTimer scheduledTimerWithTimeInterval:0.50
                                               target:self
                                             selector:@selector(refreshExpiryTick)
                                             userInfo:nil
                                              repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:_liveTimer forMode:NSRunLoopCommonModes];
}

- (void)refreshExpiryTick {
    [self refreshExpiryText];
    if (_authorized && _topStreamTextGroup) {
        if (_topStreamTextGroup.superview != [self modalWindow].rootViewController.view) {
            _topStreamTextGroup = nil;
            [self ensureTopStreamBanner];
        } else {
            [[self modalWindow].rootViewController.view bringSubviewToFront:_topStreamTextGroup];
        }
    }
}

- (void)refreshExpiryText {
    if (!_expiryLbl || !_authorized) return;
    if (_isUnlimitedExpiry) {
        _expiryLbl.text = ARText(@"Key Expiration Date: Unlimited", @"Key Expiration Date: Sınırsız");
        return;
    }
    if (!_expiresAt) {
        _expiryLbl.text = @"Key Expiration Date: -";
        return;
    }

    NSTimeInterval rem = [_expiresAt timeIntervalSinceNow];
    if (rem <= 0) {
        _expiryLbl.text = @"Key Expiration Date: 00.00.0000 00:00:00";
        return;
    }

    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.dateFormat = @"dd.MM.yyyy HH:mm:ss";
    fmt.timeZone = ARIstanbulTimeZone();
    NSString *dtStr = [fmt stringFromDate:_expiresAt];

    _expiryLbl.text = [NSString stringWithFormat:@"Key Expiration Date: %@", dtStr];
}

- (void)startWatchdog {
    [_watchTimer invalidate];
    _tickCounter = 0;
    // Live 2.0s watchdog + periodic server re-check every 6.0s so deleted/banned/expired keys kick immediately
    _watchTimer = [NSTimer scheduledTimerWithTimeInterval:2.0
                                                 target:self
                                               selector:@selector(onWatchTick)
                                               userInfo:nil
                                                repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:_watchTimer forMode:NSRunLoopCommonModes];
}

- (void)onWatchTick {
    _tickCounter++;
    if (ARIsDebuggerAttached()) {
        [self forceKickToKeyModalWithReason:ARText(@"Security Alert", @"Güvenlik Uyarısı")
                                      color:[UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0]];
        return;
    }
    if (!_isUnlimitedExpiry && _expiresAt && [[NSDate date] compare:_expiresAt] != NSOrderedAscending) {
        [self forceKickToKeyModalWithReason:ARText(@"Key Expired", @"Key Süresi Dolmuş")
                                      color:[UIColor colorWithRed:0.96 green:0.68 blue:0.28 alpha:1.0]];
        return;
    }
    if (_authorized) {
        [self syncModalTouchPassThrough];
        [self ensureTopStreamBanner];
        ARSweepAllWindowsForLegacyWatermark(_modalWin);
    }
    // Re-verify against check_key.php every 6 seconds (3 ticks * 2s)
    if (_tickCounter % 3 == 0) {
        NSString *savedKey = ARReadVault(@"auth_key");
        if (savedKey.length > 0) {
            [self verifyKey:savedKey silent:YES];
        } else if (_authorized) {
            [self forceKickToKeyModalWithReason:ARText(@"Key Not Active", @"Key Aktif Değil")
                                          color:[UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0]];
        }
    }
}

- (void)dealloc {
    [_watchTimer invalidate];
    [_liveTimer invalidate];
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

@end

static void ARScheduleLaunchInit(void) {
    static BOOL scheduledOnce = NO;
    if (scheduledOnce) return;
    scheduledOnce = YES;

    dispatch_async(dispatch_get_main_queue(), ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[AriosMenuKeyManager shared] startAfterLaunch];
        });
    });
}

__attribute__((constructor))
static void AriosEntry(void) {
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification * _Nonnull note) {
        (void)note;
        ARScheduleLaunchInit();
    }];
    ARScheduleLaunchInit();
}


#pragma mark - MeemoApp Reset Guest & Anogs / Bypass Integration

// Video analizinden (0x00E79740 - 0x00E798B0) tespit edilen IMGUI/MeemoApp Reset Guest & Guest Token anahtarları:
// sid_guid, anonymous, sid.sessionuuid, openid, guest_kunks, ique_kliks, nksession, device_id,
// id.uuid, Warning!, Reset Guest, Preferences.plist, Engine/Saved, AnonymousId, LinkSessionUUID, kUniquesUUID, id.com

static BOOL ARDetectAnogsOrBypassModule(void) {
    uint32_t imgCount = _dyld_image_count();
    for (uint32_t i = 0; i < imgCount; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *low = [NSString stringWithUTF8String:name].lowercaseString;
        if ([low containsString:@"anogs"] || [low containsString:@"bypass"] || [low containsString:@"meemo"]) {
            return YES;
        }
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *dirs = @[
        [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] ?: @"",
        [NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES) firstObject] ?: @"",
        [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES) firstObject] ?: @""
    ];
    for (NSString *dir in dirs) {
        if (dir.length == 0) continue;
        NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:dir error:nil];
        for (NSString *item in items) {
            NSString *low = item.lowercaseString;
            if ([low containsString:@"anogs"] || [low containsString:@"bypass"]) {
                return YES;
            }
        }
    }
    return NO;
}

static NSString *ARFreshGuestUUIDString(void) {
    NSString *u = [[NSUUID UUID] UUIDString];
    return [u lowercaseString];
}

static NSString *ARFreshGuestHexToken32(void) {
    NSString *u = [[[NSUUID UUID] UUIDString] stringByReplacingOccurrencesOfString:@"-" withString:@""];
    return [u lowercaseString];
}

// Reset Guest tetiklendiğinde sadece oyunun guest/anonymous kimliklerini tazeler; Arios izole kasasına DOKUNMAZ
static void ARPerformFullGuestReset(void) {
    NSString *newGuestUUID   = ARFreshGuestUUIDString();
    NSString *newDeviceUUID  = ARFreshGuestUUIDString();
    NSString *newSessionUUID = ARFreshGuestUUIDString();
    NSString *newAnonId      = ARFreshGuestHexToken32();
    NSString *newOpenId      = ARFreshGuestHexToken32();
    NSString *newUniqueId    = ARFreshGuestHexToken32();

    // 1) NSUserDefaults üzerindeki guest / session / device anahtarlarını yenile
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSDictionary<NSString *, id> *allDefaults = [ud dictionaryRepresentation];
    NSArray<NSString *> *guestTokens = @[
        @"sid_guid", @"anonymous", @"sessionuuid", @"openid", @"guest",
        @"nksession", @"device_id", @"id.uuid", @"anonymousid",
        @"linksessionuuid", @"kuniquesuuid", @"kunks", @"kliks"
    ];
    for (NSString *k in allDefaults.allKeys) {
        NSString *low = k.lowercaseString;
        // Arios kasasına veya ayarına ait anahtarları koru
        if ([low containsString:@"arios"] || [low containsString:@"ar_guard"] || [low containsString:@"ar_iso"]) {
            continue;
        }
        for (NSString *tok in guestTokens) {
            if ([low containsString:tok]) {
                [ud setObject:newGuestUUID forKey:k];
                break;
            }
        }
    }
    [ud setObject:newGuestUUID   forKey:@"sid_guid"];
    [ud setObject:newAnonId      forKey:@"AnonymousId"];
    [ud setObject:newSessionUUID forKey:@"LinkSessionUUID"];
    [ud setObject:newUniqueId    forKey:@"kUniquesUUID"];
    [ud setObject:newDeviceUUID  forKey:@"device_id"];
    [ud setObject:newOpenId      forKey:@"openid"];
    [ud synchronize];

    // 2) Oyun / IMGUI Guest Plist ve önbellek dosyalarını temizle & yeni kimlik yaz (Library/Preferences & Documents/Engine/Saved)
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *libDir = [NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES) firstObject] ?: @"";
    NSString *docDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] ?: @"";

    // Library/Preferences içinde Arios olmayan guest/anonymous plist dosyalarını güncelle
    NSString *prefsDir = [libDir stringByAppendingPathComponent:@"Preferences"];
    NSArray<NSString *> *prefFiles = [fm contentsOfDirectoryAtPath:prefsDir error:nil];
    for (NSString *file in prefFiles) {
        if (![file.pathExtension.lowercaseString isEqualToString:@"plist"]) continue;
        NSString *fullPath = [prefsDir stringByAppendingPathComponent:file];
        NSMutableDictionary *plistDict = [NSMutableDictionary dictionaryWithContentsOfFile:fullPath];
        if (!plistDict) continue;
        BOOL modified = NO;
        for (NSString *pk in [plistDict.allKeys copy]) {
            NSString *low = pk.lowercaseString;
            if ([low containsString:@"arios"] || [low containsString:@"ar_guard"]) continue;
            for (NSString *tok in guestTokens) {
                if ([low containsString:tok]) {
                    plistDict[pk] = newGuestUUID;
                    modified = YES;
                    break;
                }
            }
        }
        if (modified) {
            [plistDict writeToFile:fullPath atomically:YES];
        }
    }

    // Documents/Engine/Saved altındaki geçici guest/anonymous izlerini temizle (Arios dosyalarına dokunmadan)
    NSString *engineSaved = [[docDir stringByAppendingPathComponent:@"Engine"] stringByAppendingPathComponent:@"Saved"];
    NSArray<NSString *> *savedSubpaths = [fm subpathsOfDirectoryAtPath:engineSaved error:nil];
    for (NSString *rel in savedSubpaths) {
        NSString *low = rel.lowercaseString;
        if ([low containsString:@"guest"] || [low containsString:@"anonymous"] || [low containsString:@"session"] || [low containsString:@"openid"]) {
            NSString *targetPath = [engineSaved stringByAppendingPathComponent:rel];
            [fm removeItemAtPath:targetPath error:nil];
        }
    }

    // 3) Keychain üzerinde SADECE oyunun guest/anonymous kayıtlarını temizle (ARIsolatedServiceName hariç!)
    NSString *protectedAriosService = ARIsolatedServiceName();
    NSArray *secClasses = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword
    ];
    for (id secClass in secClasses) {
        NSDictionary *q = @{
            (__bridge id)kSecClass: secClass,
            (__bridge id)kSecReturnAttributes: @YES,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll
        };
        CFTypeRef resRef = NULL;
        if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &resRef) == errSecSuccess && resRef) {
            NSArray *items = (__bridge_transfer NSArray *)resRef;
            for (NSDictionary *item in items) {
                NSString *srv = [item[(__bridge id)kSecAttrService] description] ?: @"";
                NSString *acc = [item[(__bridge id)kSecAttrAccount] description] ?: @"";
                if (protectedAriosService.length > 0 && [srv isEqualToString:protectedAriosService]) {
                    continue; // Arios lisans kasasını kesinlikle koru
                }
                NSString *comb = [[NSString stringWithFormat:@"%@ %@", srv, acc] lowercaseString];
                if ([comb containsString:@"guest"] || [comb containsString:@"anonymous"] ||
                    [comb containsString:@"openid"] || [comb containsString:@"sid_guid"] ||
                    [comb containsString:@"session"] || [comb containsString:@"device_id"]) {
                    NSMutableDictionary *delQ = [NSMutableDictionary dictionary];
                    delQ[(__bridge id)kSecClass] = secClass;
                    if (item[(__bridge id)kSecAttrService]) delQ[(__bridge id)kSecAttrService] = item[(__bridge id)kSecAttrService];
                    if (item[(__bridge id)kSecAttrAccount]) delQ[(__bridge id)kSecAttrAccount] = item[(__bridge id)kSecAttrAccount];
                    SecItemDelete((__bridge CFDictionaryRef)delQ);
                }
            }
        }
    }

    // 4) Arios üst banner ve touch pass-through durumunu tazele
    [[AriosMenuKeyManager shared] syncModalTouchPassThrough];
    [[AriosMenuKeyManager shared] ensureTopStreamBanner];
}

// MeemoApp menüsünde "Bypass Inactive" yazısını anogs/bypass yüklüyken "Bypass Active" olarak düzeltir
static NSString *ARPatchBypassStatusText(NSString *text) {
    if (![text isKindOfClass:[NSString class]] || text.length == 0) return text;
    if ([text rangeOfString:@"Bypass" options:NSCaseInsensitiveSearch].location != NSNotFound &&
        [text rangeOfString:@"Inactive" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        if (ARDetectAnogsOrBypassModule()) {
            NSRegularExpression *rx = [NSRegularExpression regularExpressionWithPattern:@"Inactive"
                                                                               options:NSRegularExpressionCaseInsensitive
                                                                                 error:nil];
            return [rx stringByReplacingMatchesInString:text
                                                options:0
                                                  range:NSMakeRange(0, text.length)
                                           withTemplate:@"Active"];
        }
    }
    return text;
}

static void ARSweepViewForBypassAndResetHook(UIView *view, int depth) {
    if (!view || depth > 12) return;
    if ([view isKindOfClass:[UILabel class]]) {
        UILabel *lbl = (UILabel *)view;
        NSString *t = lbl.text;
        if (t.length > 0) {
            NSString *patched = ARPatchBypassStatusText(t);
            if (![patched isEqualToString:t]) {
                lbl.text = patched;
                lbl.textColor = [UIColor colorWithRed:0.25 green:0.95 blue:0.55 alpha:1.0];
            }
        }
    } else if ([view isKindOfClass:[UIButton class]]) {
        UIButton *btn = (UIButton *)view;
        NSString *t = [btn titleForState:UIControlStateNormal] ?: btn.titleLabel.text;
        if (t.length > 0) {
            NSString *patched = ARPatchBypassStatusText(t);
            if (![patched isEqualToString:t]) {
                [btn setTitle:patched forState:UIControlStateNormal];
            }
        }
    }
    for (UIView *sub in [view.subviews copy]) {
        ARSweepViewForBypassAndResetHook(sub, depth + 1);
    }
}

static IMP orig_AR_UIControl_sendAction = NULL;
static void hooked_AR_UIControl_sendAction(UIControl *self, SEL _cmd, SEL action, id target, UIEvent *event) {
    NSString *selStr = action ? NSStringFromSelector(action) : @"";
    NSString *labelStr = @"";
    if ([self isKindOfClass:[UIButton class]]) {
        UIButton *b = (UIButton *)self;
        labelStr = [b titleForState:UIControlStateNormal] ?: b.titleLabel.text ?: @"";
    }
    if ([labelStr rangeOfString:@"Reset Guest" options:NSCaseInsensitiveSearch].location != NSNotFound ||
        [selStr rangeOfString:@"resetGuest" options:NSCaseInsensitiveSearch].location != NSNotFound ||
        [selStr rangeOfString:@"reset_guest" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        ARPerformFullGuestReset();
    }
    if (orig_AR_UIControl_sendAction) {
        ((void (*)(id, SEL, SEL, id, UIEvent *))orig_AR_UIControl_sendAction)(self, _cmd, action, target, event);
    }
}

static IMP orig_AR_NSUserDefaults_setObject = NULL;
static void hooked_AR_NSUserDefaults_setObject(NSUserDefaults *self, SEL _cmd, id value, NSString *defaultName) {
    if (orig_AR_NSUserDefaults_setObject) {
        ((void (*)(id, SEL, id, NSString *))orig_AR_NSUserDefaults_setObject)(self, _cmd, value, defaultName);
    }
    if ([defaultName isKindOfClass:[NSString class]]) {
        NSString *low = defaultName.lowercaseString;
        if ([low containsString:@"resetguest"] || [low containsString:@"reset_guest"]) {
            ARPerformFullGuestReset();
        }
    }
}

// ImGui / OpenGL / Metal tabanlı MeemoApp menüsü için dokunma ve durum takipçisi
static NSTimer *g_meemoSyncTimer = nil;
static void ARStartMeemoMenuSyncLoop(void) {
    if (g_meemoSyncTimer) return;
    g_meemoSyncTimer = [NSTimer scheduledTimerWithTimeInterval:1.5
                                                       repeats:YES
                                                         block:^(NSTimer * _Nonnull timer) {
        (void)timer;
        for (UIWindow *w in ARAllAppWindows()) {
            ARSweepViewForBypassAndResetHook(w, 0);
        }
    }];
    [[NSRunLoop mainRunLoop] addTimer:g_meemoSyncTimer forMode:NSRunLoopCommonModes];
}

static void ARInstallMeemoIntegrationHooks(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Method mCtrl = class_getInstanceMethod([UIControl class], @selector(sendAction:to:forEvent:));
        if (mCtrl) {
            orig_AR_UIControl_sendAction = method_setImplementation(mCtrl, (IMP)hooked_AR_UIControl_sendAction);
        }

        Method mUD = class_getInstanceMethod([NSUserDefaults class], @selector(setObject:forKey:));
        if (mUD) {
            orig_AR_NSUserDefaults_setObject = method_setImplementation(mUD, (IMP)hooked_AR_NSUserDefaults_setObject);
        }

        // Mevcut UILabel setText: hook'unu koruyarak üstüne Bypass Active/Inactive düzeltmesini sar
        Method mLbl = class_getInstanceMethod([UILabel class], @selector(setText:));
        if (mLbl) {
            IMP currentLblImp = method_getImplementation(mLbl);
            method_setImplementation(mLbl, imp_implementationWithBlock(^(UILabel *lbl, NSString *txt) {
                NSString *patched = ARPatchBypassStatusText(txt);
                if (txt && patched && ![patched isEqualToString:txt]) {
                    lbl.textColor = [UIColor colorWithRed:0.25 green:0.95 blue:0.55 alpha:1.0];
                }
                ((void (*)(id, SEL, NSString *))currentLblImp)(lbl, @selector(setText:), patched);
            }));
        }

        // Mevcut UIButton setTitle:forState: hook'unu koruyarak üstüne Bypass Active/Inactive düzeltmesini sar
        Method mBtn = class_getInstanceMethod([UIButton class], @selector(setTitle:forState:));
        if (mBtn) {
            IMP currentBtnImp = method_getImplementation(mBtn);
            method_setImplementation(mBtn, imp_implementationWithBlock(^(UIButton *btn, NSString *title, UIControlState state) {
                NSString *patched = ARPatchBypassStatusText(title);
                ((void (*)(id, SEL, NSString *, UIControlState))currentBtnImp)(btn, @selector(setTitle:forState:), patched, state);
            }));
        }

        // Harici dylib/menü tetiklemeleri için bildirim dinleyicisi
        [[NSNotificationCenter defaultCenter] addObserverForName:@"MeemoResetGuestNotification"
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(NSNotification * _Nonnull note) {
            (void)note;
            ARPerformFullGuestReset();
        }];

        ARStartMeemoMenuSyncLoop();
    });
}
