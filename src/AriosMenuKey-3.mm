// src/AriosMenuKey-3.mm

#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <QuartzCore/QuartzCore.h>
#import <CommonCrypto/CommonDigest.h>
#import <AVFoundation/AVFoundation.h>
#import <CFNetwork/CFNetwork.h>
#import <MediaPlayer/MediaPlayer.h>
#import <mach-o/dyld.h>
#import <objc/message.h>
#import <objc/runtime.h>

extern "C" {
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <unistd.h>
}

#pragma mark - Hash5 & Stream Masking

static NSString *ARMD5Hex(NSString *input) {
    const char *cStr = [input UTF8String];
    if (!cStr) return @"";
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(cStr, (CC_LONG)strlen(cStr), digest);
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

// Not: Kendi URL'lerini gizlemek istediginde:
// 1) Her byte'i (uint8_t)((0x5A + (i * 17)) ^ 0xA5) ile XOR'la
// 2) Plain URL'in ARHash5(url) degerini expectedHash5 olarak ver
static NSString *ARUnmaskStream(const uint8_t *buf, size_t len, NSString *expectedHash5) {
    if (!buf || len == 0) return @"";
    NSMutableData *raw = [NSMutableData dataWithLength:len];
    uint8_t *dst = (uint8_t *)raw.mutableBytes;
    for (size_t i = 0; i < len; i++) {
        uint8_t k = (uint8_t)((0x5A + (i * 17)) ^ 0xA5);
        dst[i] = buf[i] ^ k;
    }
    NSString *decoded = [[NSString alloc] initWithData:raw encoding:NSUTF8StringEncoding];
    if (!decoded) return @"";
    if (expectedHash5.length > 0 && ![[ARHash5(decoded) lowercaseString] isEqualToString:[expectedHash5 lowercaseString]]) {
        return @"";
    }
    return decoded;
}

// Gizli API Endpoint (kendi URL'ni maskeleyip hash5'ini yazabilirsin)
static NSString *AREndpointBaseURL(void) {
    static const uint8_t d[] = {
        0x97, 0xba, 0xad, 0x58, 0x48, 0x30, 0x4a, 0x5b, 0x26, 0x24, 0xc8, 0xdf, 0xf0, 0xbf, 0x9b, 0x95,
        0xbf, 0xf0, 0x4a, 0x57, 0x66, 0x35, 0x14, 0x34, 0x3e, 0x89, 0xd2, 0xe8, 0xf6, 0x81, 0x96, 0x93,
        0xb4, 0x4b, 0x40, 0x26, 0x6b, 0x02, 0x35, 0x6b, 0xcc, 0xd3, 0xf8, 0xad
    };
    return ARUnmaskStream(d, sizeof(d), @"61f4cd5f0e47b8835420d6bf1755dd0a");
}

// Gizli ar.png URL'si (maskeli stream + hash5)
static NSString *ARIconURL(void) {
    static const uint8_t d[] = {
        0x97, 0xba, 0xad, 0x58, 0x48, 0x30, 0x4a, 0x5b, 0x26, 0x24, 0xc8, 0xdf, 0xf0, 0xbf, 0x9b, 0x95,
        0xbf, 0xf0, 0x4a, 0x57, 0x66, 0x35, 0x14, 0x37, 0x24, 0xc3, 0xc5, 0xf3, 0xbc, 0x8b, 0x89, 0xad,
        0xb3, 0x47, 0x58, 0x66, 0x74, 0x45, 0x2c, 0x37, 0xc8, 0xd8, 0xe0, 0xcf, 0x8e, 0x97, 0xa3, 0xa9,
        0x01, 0x4e, 0x67, 0x7f
    };
    return ARUnmaskStream(d, sizeof(d), @"fc86796616a34b7eefff625b7408e193");
}

// Gizli Panel Logo URL'si (maskeli stream + hash5)
static NSString *ARPanelLogoURL(void) {
    static const uint8_t d[] = {
        0x97, 0xba, 0xad, 0x58, 0x48, 0x30, 0x4a, 0x5b, 0x26, 0x24, 0xc8, 0xdf, 0xf0, 0xbf, 0x9b, 0x95,
        0xbf, 0xf0, 0x4a, 0x57, 0x66, 0x35, 0x14, 0x37, 0x24, 0xc3, 0xc5, 0xf3, 0xbc, 0x8b, 0x89, 0xad,
        0xb3, 0x47, 0x58, 0x66, 0x74, 0x45, 0x36, 0x20, 0xc2, 0xdb, 0xec, 0xf1, 0xbc, 0x82, 0xac, 0xb2,
        0x41, 0x5b, 0x65, 0x74, 0x04, 0x54, 0x25, 0xca, 0xd0
    };
    return ARUnmaskStream(d, sizeof(d), @"01dafef67c3c5c4db5fb2dae2dd49f9f");
}

static NSString *ARTgAppURL(void) {
    static const uint8_t d[] = {
        0x8b, 0xa9, 0xe3, 0x07, 0x14, 0x78, 0x00, 0x07, 0x28, 0x3a, 0xd7, 0xd5, 0xbc, 0xf6, 0x82, 0x91,
        0xae, 0xb7, 0x47, 0x05, 0x6a, 0x68, 0x1c, 0x2b, 0x24, 0xf9, 0xc7, 0xe9, 0xe3, 0xbd, 0x94, 0xb8,
        0xbe, 0x42, 0x50, 0x69
    };
    return ARUnmaskStream(d, sizeof(d), @"65a9f6104be513800dcf687bf5ba7a6a");
}

static NSString *ARTgWebURL(void) {
    static const uint8_t d[] = {
        0x97, 0xba, 0xad, 0x58, 0x48, 0x30, 0x4a, 0x5b, 0x33, 0x78, 0xcc, 0xd5, 0xac, 0xf3, 0x9f, 0x95,
        0xa0, 0xad, 0x76, 0x4e, 0x62, 0x6a, 0x2a, 0x2d, 0x23, 0xc7, 0xdd, 0xe9, 0xf2
    };
    return ARUnmaskStream(d, sizeof(d), @"8d0a6ef2f6167fa877ccc15cae5079a5");
}

static NSString *ARVaultService(void) {
    static const uint8_t d[] = {
        0x9c, 0xa1, 0xb4, 0x06, 0x5a, 0x78, 0x0c, 0x1b, 0x34, 0x78, 0xc2, 0xd8, 0xea, 0xf3, 0x9b, 0x99,
        0xe1, 0xad, 0x40, 0x5b, 0x7e, 0x68, 0x14, 0x6a, 0x3e, 0xd2
    };
    return ARUnmaskStream(d, sizeof(d), @"2472f9e17bc4c96ab6e6d48e954297fa");
}

// İstenen ana menü başlığı: AR VIP FULL
static NSString *ARMenuFullTitleText(void) {
    return @"AR VIP FULL";
}

// Marka dönüşümleri için hedef metinler
static NSString *ARVipBrandText(void) {
    return @"AR VIP FULL";
}

static NSString *ARBaseBrandText(void) {
    return @"AR";
}

#pragma mark - Palette & System Helpers

static UIColor *ARNeonPurple(CGFloat alpha) {
    return [UIColor colorWithRed:0.72 green:0.22 blue:1.0 alpha:alpha];
}

static UIColor *ARNeonBright(CGFloat alpha) {
    return [UIColor colorWithRed:0.88 green:0.35 blue:1.0 alpha:alpha];
}

static UIColor *ARRedTitleColor(CGFloat alpha) {
    return [UIColor colorWithRed:1.0 green:0.16 blue:0.24 alpha:alpha];
}

static UIColor *ARCardSurfaceColor(CGFloat alpha) {
    return [UIColor colorWithRed:0.06 green:0.04 blue:0.12 alpha:alpha];
}

static UIColor *ARInputSurfaceColor(CGFloat alpha) {
    return [UIColor colorWithRed:0.11 green:0.07 blue:0.20 alpha:alpha];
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

static NSString *ARReadVault(NSString *key) {
    NSString *srv = ARVaultService();
    if (srv.length == 0) return nil;
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: srv,
        (__bridge id)kSecAttrAccount: ARHash5(key),
        (__bridge id)kSecReturnData: @YES
    };
    CFTypeRef outRef = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &outRef) == errSecSuccess && outRef) {
        NSData *data = (__bridge_transfer NSData *)outRef;
        NSString *val = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (val.length > 0) return val;
    }
    return nil;
}

static void ARWriteVault(NSString *key, NSString *val) {
    NSString *srv = ARVaultService();
    if (!val || srv.length == 0) return;
    NSString *acc = ARHash5(key);
    NSData *data = [val dataUsingEncoding:NSUTF8StringEncoding];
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
}

static void ARDeleteVaultKey(NSString *key) {
    NSString *srv = ARVaultService();
    if (srv.length == 0 || key.length == 0) return;
    NSDictionary *delQ = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: srv,
        (__bridge id)kSecAttrAccount: ARHash5(key)
    };
    SecItemDelete((__bridge CFDictionaryRef)delQ);
}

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

#pragma mark - Targeted Brand Replacement (D3M / RC HAX -> AR VIP FULL)

static BOOL g_brandBusy = NO;

static NSString *ARTransformBrandString(NSString *str) {
    if (![str isKindOfClass:[NSString class]] || str.length == 0) return str;
    if (g_brandBusy) return str;
    g_brandBusy = YES;

    NSString *vipOut = ARVipBrandText();
    NSString *baseOut = ARBaseBrandText();
    NSString *res = [str copy];

    NSArray<NSString *> *patterns = @[
        @"D3M[\\s_\\-]*VIP[\\s_\\-]*FULL",
        @"D3M[\\s_\\-]*HAX",
        @"D3M[\\s_\\-]*HX",
        @"RC[\\s_\\-]*HAX",
        @"RC[\\s_\\-]*HX",
        @"RCHAX",
        @"RCHX",
        @"\\bD3M\\b"
    ];
    for (NSString *pat in patterns) {
        res = [res stringByReplacingOccurrencesOfString:pat
                                           withString:([pat isEqualToString:@"\\bD3M\\b"] ? baseOut : vipOut)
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
    NSString *fixed = ARTransformBrandString(plain);
    if (!fixed || [fixed isEqualToString:plain]) return attr;

    NSMutableAttributedString *mut = [attr mutableCopy];
    [mut replaceCharactersInRange:NSMakeRange(0, mut.length) withString:fixed];
    if ([fixed containsString:ARBaseBrandText()]) {
        [mut addAttribute:NSForegroundColorAttributeName
                    value:ARRedTitleColor(1.0)
                    range:NSMakeRange(0, mut.length)];
    }
    return mut;
}

static IMP orig_UILabel_setText = NULL;
static void hooked_UILabel_setText(UILabel *self, SEL _cmd, NSString *text) {
    NSString *updated = ARTransformBrandString(text);
    if (text && updated && ![updated isEqualToString:text]) {
        if ([updated containsString:ARBaseBrandText()]) {
            self.textColor = ARRedTitleColor(1.0);
            self.layer.shadowColor = ARRedTitleColor(0.95).CGColor;
            self.layer.shadowRadius = 6.0;
            self.layer.shadowOpacity = 0.90;
            self.layer.shadowOffset = CGSizeZero;
        }
    }
    if (orig_UILabel_setText) {
        ((void (*)(id, SEL, NSString *))orig_UILabel_setText)(self, _cmd, updated);
    }
}

static IMP orig_UILabel_setAttributedText = NULL;
static void hooked_UILabel_setAttributedText(UILabel *self, SEL _cmd, NSAttributedString *attrText) {
    NSAttributedString *updated = ARTransformAttributedBrand(attrText);
    if (orig_UILabel_setAttributedText) {
        ((void (*)(id, SEL, NSAttributedString *))orig_UILabel_setAttributedText)(self, _cmd, updated);
    }
}

static IMP orig_UIButton_setTitle = NULL;
static void hooked_UIButton_setTitle(UIButton *self, SEL _cmd, NSString *title, UIControlState state) {
    NSString *updated = ARTransformBrandString(title);
    if (orig_UIButton_setTitle) {
        ((void (*)(id, SEL, NSString *, UIControlState))orig_UIButton_setTitle)(self, _cmd, updated, state);
    }
}

static IMP orig_UIButton_setAttributedTitle = NULL;
static void hooked_UIButton_setAttributedTitle(UIButton *self, SEL _cmd, NSAttributedString *title, UIControlState state) {
    NSAttributedString *updated = ARTransformAttributedBrand(title);
    if (orig_UIButton_setAttributedTitle) {
        ((void (*)(id, SEL, NSAttributedString *, UIControlState))orig_UIButton_setAttributedTitle)(self, _cmd, updated, state);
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
static void hooked_CATextLayer_setString(CATextLayer *self, SEL _cmd, id str) {
    if ([str isKindOfClass:[NSString class]]) {
        NSString *updated = ARTransformBrandString((NSString *)str);
        if (![updated isEqualToString:(NSString *)str]) {
            self.foregroundColor = ARRedTitleColor(1.0).CGColor;
            if (orig_CATextLayer_setString) {
                ((void (*)(id, SEL, id))orig_CATextLayer_setString)(self, _cmd, updated);
            }
            return;
        }
    } else if ([str isKindOfClass:[NSAttributedString class]]) {
        NSAttributedString *updatedAttr = ARTransformAttributedBrand((NSAttributedString *)str);
        if (orig_CATextLayer_setString) {
            ((void (*)(id, SEL, id))orig_CATextLayer_setString)(self, _cmd, updatedAttr);
        }
        return;
    }
    if (orig_CATextLayer_setString) {
        ((void (*)(id, SEL, id))orig_CATextLayer_setString)(self, _cmd, str);
    }
}

static IMP orig_NSString_drawAtPoint = NULL;
static CGSize hooked_NSString_drawAtPoint(NSString *self, SEL _cmd, CGPoint point, NSDictionary<NSAttributedStringKey, id> *attrs) {
    NSString *updated = ARTransformBrandString(self) ?: self;
    if (orig_NSString_drawAtPoint) {
        return ((CGSize (*)(id, SEL, CGPoint, NSDictionary *))orig_NSString_drawAtPoint)(updated, _cmd, point, attrs);
    }
    return CGSizeZero;
}

static IMP orig_NSString_drawInRect = NULL;
static CGSize hooked_NSString_drawInRect(NSString *self, SEL _cmd, CGRect rect, NSDictionary<NSAttributedStringKey, id> *attrs) {
    NSString *updated = ARTransformBrandString(self) ?: self;
    if (orig_NSString_drawInRect) {
        return ((CGSize (*)(id, SEL, CGRect, NSDictionary *))orig_NSString_drawInRect)(updated, _cmd, rect, attrs);
    }
    return CGSizeZero;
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

        Method m3a = class_getInstanceMethod([UIButton class], @selector(setAttributedTitle:forState:));
        if (m3a) orig_UIButton_setAttributedTitle = method_setImplementation(m3a, (IMP)hooked_UIButton_setAttributedTitle);

        Method mTf1 = class_getInstanceMethod([UITextField class], @selector(setText:));
        if (mTf1) orig_UITextField_setText = method_setImplementation(mTf1, (IMP)hooked_UITextField_setText);

        Method mTf2 = class_getInstanceMethod([UITextField class], @selector(setPlaceholder:));
        if (mTf2) orig_UITextField_setPlaceholder = method_setImplementation(mTf2, (IMP)hooked_UITextField_setPlaceholder);

        Method m4 = class_getInstanceMethod([CATextLayer class], @selector(setString:));
        if (m4) orig_CATextLayer_setString = method_setImplementation(m4, (IMP)hooked_CATextLayer_setString);

        Method mDrawPt = class_getInstanceMethod([NSString class], @selector(drawAtPoint:withAttributes:));
        if (mDrawPt) orig_NSString_drawAtPoint = method_setImplementation(mDrawPt, (IMP)hooked_NSString_drawAtPoint);

        Method mDrawRect = class_getInstanceMethod([NSString class], @selector(drawInRect:withAttributes:));
        if (mDrawRect) orig_NSString_drawInRect = method_setImplementation(mDrawRect, (IMP)hooked_NSString_drawInRect);
    });
}

static void ARPatchMeemoFrameworkStringsIfPresent(void) {
    static BOOL scannedOnce = NO;
    if (scannedOnce) return;

    uint32_t imgCount = _dyld_image_count();
    for (uint32_t i = 0; i < imgCount; i++) {
        const char *imgName = _dyld_get_image_name(i);
        if (!imgName) continue;
        NSString *path = [NSString stringWithUTF8String:imgName];
        if (![path containsString:@"MeemoApp.framework/MeemoApp"]) continue;

        scannedOnce = YES;
        const struct mach_header *hdr = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (!hdr || slide == 0) return;

        NSArray<NSString *> *knownClasses = @[@"ImGuiLoad", @"V_tapHandler", @"V_menuIconView", @"MenuManager", @"ModMenu", @"ImGuiMenu", @"RCHaxMenu", @"RCHXMenu", @"ARVIPPMenu"];
        for (NSString *clsName in knownClasses) {
            Class cls = NSClassFromString(clsName);
            if (!cls) continue;
            unsigned int propCount = 0;
            objc_property_t *props = class_copyPropertyList(cls, &propCount);
            if (props) {
                free(props);
            }
        }
        break;
    }
}

static void ARScanAndReplaceBrandInLayer(CALayer *layer) {
    if (!layer) return;
    if ([layer isKindOfClass:[CATextLayer class]]) {
        CATextLayer *tl = (CATextLayer *)layer;
        if ([tl.string isKindOfClass:[NSString class]]) {
            NSString *fixed = ARTransformBrandString((NSString *)tl.string);
            if (![fixed isEqualToString:(NSString *)tl.string]) {
                tl.string = fixed;
                tl.foregroundColor = ARRedTitleColor(1.0).CGColor;
            }
        } else if ([tl.string isKindOfClass:[NSAttributedString class]]) {
            NSAttributedString *fixedAttr = ARTransformAttributedBrand((NSAttributedString *)tl.string);
            if (![fixedAttr.string isEqualToString:((NSAttributedString *)tl.string).string]) {
                tl.string = fixedAttr;
            }
        }
    }
    for (CALayer *sub in layer.sublayers) {
        ARScanAndReplaceBrandInLayer(sub);
    }
}

static void ARScanAndReplaceBrandInView(UIView *view, NSArray<UIWindow *> *protectedWindows) {
    if (!view) return;
    for (UIWindow *pw in protectedWindows) {
        if (view == pw || [view isDescendantOfView:pw]) return;
    }

    if ([view isKindOfClass:[UILabel class]]) {
        UILabel *lbl = (UILabel *)view;
        if (lbl.attributedText.string.length > 0) {
            NSAttributedString *fixedAttr = ARTransformAttributedBrand(lbl.attributedText);
            if (![fixedAttr.string isEqualToString:lbl.attributedText.string]) {
                lbl.attributedText = fixedAttr;
            }
        } else if (lbl.text.length > 0) {
            NSString *fixed = ARTransformBrandString(lbl.text);
            if (![fixed isEqualToString:lbl.text]) {
                lbl.text = fixed;
                lbl.textColor = ARRedTitleColor(1.0);
                lbl.layer.shadowColor = ARRedTitleColor(0.95).CGColor;
                lbl.layer.shadowRadius = 6.0;
                lbl.layer.shadowOpacity = 0.90;
                lbl.layer.shadowOffset = CGSizeZero;
            }
        }
    } else if ([view isKindOfClass:[UIButton class]]) {
        UIButton *btn = (UIButton *)view;
        for (UIControlState st = UIControlStateNormal; st <= UIControlStateFocused; st++) {
            NSString *t = [btn titleForState:st];
            if (t.length > 0) {
                NSString *fixed = ARTransformBrandString(t);
                if (![fixed isEqualToString:t]) {
                    [btn setTitle:fixed forState:st];
                    [btn setTitleColor:ARRedTitleColor(1.0) forState:st];
                }
            }
        }
    } else if ([view isKindOfClass:[UITextField class]]) {
        UITextField *tf = (UITextField *)view;
        if (tf.text.length > 0) {
            NSString *fixed = ARTransformBrandString(tf.text);
            if (![fixed isEqualToString:tf.text]) tf.text = fixed;
        }
        if (tf.placeholder.length > 0) {
            NSString *fixedP = ARTransformBrandString(tf.placeholder);
            if (![fixedP isEqualToString:tf.placeholder]) tf.placeholder = fixedP;
        }
    }

    ARScanAndReplaceBrandInLayer(view.layer);

    for (UIView *sub in view.subviews) {
        ARScanAndReplaceBrandInView(sub, protectedWindows);
    }
}

#pragma mark - External Mod Menu Toggle (Kendi ikonumuz haric dis ikonlari gizler)

static void ARSimulateHardwareVolumeStep(BOOL volumeDown) {
    dispatch_async(dispatch_get_main_queue(), ^{
        AVAudioSession *session = [AVAudioSession sharedInstance];
        NSError *err = nil;
        [session setActive:YES error:&err];
        float curVol = session.outputVolume;
        float step = 0.125f;
        float targetVol = volumeDown ? MAX(0.0f, curVol - step) : MIN(1.0f, curVol + step);

        MPVolumeView *volView = [[MPVolumeView alloc] initWithFrame:CGRectMake(-1000, -1000, 10, 10)];
        volView.hidden = YES;
        UIWindow *hostWin = [UIApplication sharedApplication].keyWindow;
        if (hostWin) {
            [hostWin addSubview:volView];
        }
        for (UIView *v in volView.subviews) {
            if ([v isKindOfClass:[UISlider class]]) {
                UISlider *slider = (UISlider *)v;
                [slider setValue:targetVol animated:NO];
                [slider sendActionsForControlEvents:UIControlEventValueChanged];
                break;
            }
        }
        [volView removeFromSuperview];

        if (volumeDown) {
            [session setCategory:AVAudioSessionCategoryAmbient
                       withOptions:AVAudioSessionCategoryOptionMixWithOthers
                             error:&err];
        } else {
            [session setCategory:AVAudioSessionCategoryPlayback
                       withOptions:AVAudioSessionCategoryOptionMixWithOthers
                             error:&err];
        }
    });
}

static NSArray<UIWindow *> *ARAllAppWindows(void) {
    NSMutableArray<UIWindow *> *wins = [NSMutableArray array];
    UIApplication *app = [UIApplication sharedApplication];
    if (!app) return wins;
    if (@available(iOS 13.0, *)) {
        for (UIWindowScene *sc in app.connectedScenes) {
            for (UIWindow *w in sc.windows) {
                if (w && ![wins containsObject:w]) {
                    [wins addObject:w];
                }
            }
        }
    }
    for (UIWindow *w in app.windows) {
        if (w && ![wins containsObject:w]) {
            [wins addObject:w];
        }
    }
    return wins;
}

static BOOL ARIsExternalModWindowOrView(NSString *name) {
    if (name.length == 0) return NO;
    NSArray<NSString *> *tokens = @[
        @"Menu", @"ImGui", @"Meemo", @"PauseGuard", @"HideFunsion",
        @"FTNotificationIndicator", @"FTToastIndicator", @"ESPOverlay",
        @"V_tapHandler", @"V_menuIconView", @"menuIconView", @"ShowDemoWindow", @"MyHelpMenu",
        @"ARVIPP", @"AR_VIPP", @"VIPP", @"RCHax", @"RC_HAX", @"RCHX", @"RC_HX", @"D3M"
    ];
    for (NSString *t in tokens) {
        if ([name containsString:t]) return YES;
    }
    return NO;
}

static BOOL ARIsProtectedOwnView(UIView *view, NSArray<UIWindow *> *protectedWindows) {
    if (!view || protectedWindows.count == 0) return NO;
    for (UIWindow *pw in protectedWindows) {
        if (!pw) continue;
        if (view == pw || view == pw.rootViewController.view) return YES;
        if ([view isDescendantOfView:pw.rootViewController.view]) return YES;
    }
    return NO;
}

// Disaridan gelen eski floating ikonlari gizleyip sadece bizim ikona basinca menuyu ac/kapat
static void ARHideExternalFloatingIconsInView(UIView *parentView, NSArray<UIWindow *> *protectedWindows) {
    if (!parentView) return;
    for (UIView *sub in parentView.subviews) {
        if (ARIsProtectedOwnView(sub, protectedWindows)) continue;
        NSString *subCls = NSStringFromClass([sub class]);
        if ([subCls containsString:@"Icon"] || [subCls containsString:@"icon"] || [subCls containsString:@"tapHandler"]) {
            sub.hidden = YES;
            sub.alpha = 0.0;
            sub.userInteractionEnabled = NO;
        }
        ARHideExternalFloatingIconsInView(sub, protectedWindows);
    }
}

static void ARScanAndToggleExternalViewsInView(UIView *parentView, BOOL visible, NSArray<UIWindow *> *protectedWindows) {
    if (!parentView) return;
    ARHideExternalFloatingIconsInView(parentView, protectedWindows);
    for (UIView *sub in parentView.subviews) {
        if (ARIsProtectedOwnView(sub, protectedWindows)) continue;
        NSString *subCls = NSStringFromClass([sub class]);
        if ([subCls containsString:@"Icon"] || [subCls containsString:@"icon"] || [subCls containsString:@"tapHandler"]) {
            sub.hidden = YES;
            sub.alpha = 0.0;
            sub.userInteractionEnabled = NO;
            continue;
        }
        if (ARIsExternalModWindowOrView(subCls)) {
            sub.hidden = !visible;
            sub.alpha = visible ? 1.0 : 0.0;
            sub.userInteractionEnabled = visible;
            if (visible && sub.superview) {
                [sub.superview bringSubviewToFront:sub];
            }
        }
        ARScanAndToggleExternalViewsInView(sub, visible, protectedWindows);
    }
}

static void ARSetExternalModMenusVisible(BOOL visible, NSArray<UIWindow *> *protectedWindows) {
    ARPatchMeemoFrameworkStringsIfPresent();
    for (UIWindow *w in ARAllAppWindows()) {
        if ([protectedWindows containsObject:w]) continue;
        NSString *wCls = NSStringFromClass([w class]);
        BOOL looksLikeModOverlay = (w.windowLevel > UIWindowLevelNormal + 1.0) ||
                                    ARIsExternalModWindowOrView(wCls);
        if (looksLikeModOverlay) {
            w.hidden = !visible;
            w.alpha = visible ? 1.0 : 0.0;
            w.userInteractionEnabled = visible;
        }
        ARScanAndToggleExternalViewsInView(w, visible, protectedWindows);
        ARScanAndReplaceBrandInView(w, protectedWindows);
    }
}

static void ARApplyExternalModMenuState(BOOL visible, NSArray<UIWindow *> *protectedWindows, BOOL triggerVolume) {
    ARSetExternalModMenusVisible(visible, protectedWindows);
    if (triggerVolume) {
        ARSimulateHardwareVolumeStep(visible);
    }

    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    NSString *noteName = visible ? @"AriosShowMenuNotification" : @"AriosHideMenuNotification";
    [nc postNotificationName:noteName object:nil];

    for (NSString *clsName in @[@"ImGuiLoad", @"V_tapHandler", @"V_menuIconView", @"MenuManager", @"ModMenu", @"ImGuiMenu", @"RCHaxMenu", @"RCHXMenu", @"ARVIPPMenu"]) {
        Class cls = NSClassFromString(clsName);
        if (!cls) continue;
        for (NSString *factorySel in @[@"share", @"shared", @"sharedInstance"]) {
            SEL fs = NSSelectorFromString(factorySel);
            if ([cls respondsToSelector:fs]) {
                id inst = ((id (*)(id, SEL))objc_msgSend)(cls, fs);
                SEL targetSel = NSSelectorFromString(visible ? @"show" : @"hide");
                if (inst && [inst respondsToSelector:targetSel]) {
                    ((void (*)(id, SEL))objc_msgSend)(inst, targetSel);
                }
            }
        }
    }
}

#pragma mark - UI Helpers & Visual Effects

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

static void ARApplyNeonPulse(CALayer *layer, UIColor *glowColor, BOOL flicker) {
    if (!layer) return;
    layer.shadowColor = glowColor.CGColor;
    layer.shadowOffset = CGSizeZero;
    layer.shadowRadius = 10.0;
    layer.shadowOpacity = 0.85;

    CABasicAnimation *glowAnim = [CABasicAnimation animationWithKeyPath:@"shadowOpacity"];
    glowAnim.fromValue = flicker ? @0.30 : @0.45;
    glowAnim.toValue = @0.95;
    glowAnim.duration = flicker ? 0.22 : 1.1;
    glowAnim.autoreverses = YES;
    glowAnim.repeatCount = HUGE_VALF;
    [layer addAnimation:glowAnim forKey:@"arNeonPulse"];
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
        baseW = isLandscape ? 468.0 : 416.0;
        baseH = 374.0;
    } else {
        baseW = isLandscape ? 410.0 : 368.0;
        baseH = 346.0;
    }

    CGFloat w = MIN(baseW * scale, b.size.width - 24.0);
    CGFloat h = MIN(baseH * scale, b.size.height - 24.0);
    return CGRectMake((b.size.width - w) * 0.5, (b.size.height - h) * 0.5, w, h);
}

static void ARSpawnGlassShatterInView(UIView *hostView, CGPoint origin, UIColor *tintColor, NSInteger shardCount) {
    if (!hostView || hostView.bounds.size.width <= 0 || hostView.bounds.size.height <= 0) return;

    UIView *flash = [[UIView alloc] initWithFrame:hostView.bounds];
    flash.backgroundColor = [tintColor colorWithAlphaComponent:0.10];
    flash.userInteractionEnabled = NO;
    [hostView addSubview:flash];

    [UIView animateWithDuration:0.15 animations:^{
        flash.alpha = 0.0;
    } completion:^(BOOL finished) {
        [flash removeFromSuperview];
    }];

    NSInteger count = MAX(8, MIN(shardCount, 20));
    for (NSInteger i = 0; i < count; i++) {
        CGFloat sw = 12.0 + (arc4random_uniform(14));
        CGFloat sh = 14.0 + (arc4random_uniform(14));
        UIView *shard = [[UIView alloc] initWithFrame:CGRectMake(origin.x - sw * 0.5, origin.y - sh * 0.5, sw, sh)];
        shard.backgroundColor = [tintColor colorWithAlphaComponent:0.22];
        shard.layer.borderWidth = 1.0;
        shard.layer.borderColor = [tintColor colorWithAlphaComponent:0.90].CGColor;
        shard.userInteractionEnabled = NO;

        CAShapeLayer *mask = [CAShapeLayer layer];
        UIBezierPath *tri = [UIBezierPath bezierPath];
        CGFloat p1x = (arc4random_uniform(100)) / 100.0 * sw;
        CGFloat p2x = (arc4random_uniform(100)) / 100.0 * sw;
        CGFloat p2y = (0.45 + (arc4random_uniform(55)) / 100.0) * sh;
        CGFloat p3x = (arc4random_uniform(100)) / 100.0 * sw;
        CGFloat p3y = (0.55 + (arc4random_uniform(45)) / 100.0) * sh;
        [tri moveToPoint:CGPointMake(p1x, 0.0)];
        [tri addLineToPoint:CGPointMake(p2x, p2y)];
        [tri addLineToPoint:CGPointMake(p3x, p3y)];
        [tri closePath];
        mask.path = tri.CGPath;
        shard.layer.mask = mask;

        [hostView addSubview:shard];

        CGFloat angle = ((CGFloat)i / (CGFloat)count) * (M_PI * 2.0) + (((CGFloat)arc4random_uniform(20) - 10.0) * 0.02);
        CGFloat dist = 48.0 + (arc4random_uniform(85));
        CGFloat dx = cos(angle) * dist;
        CGFloat dy = sin(angle) * dist + 22.0;
        CGFloat rot = ((CGFloat)arc4random_uniform(180) - 90.0) * (M_PI / 180.0);

        [UIView animateWithDuration:0.38
                              delay:0.0
                            options:UIViewAnimationOptionCurveEaseOut
                         animations:^{
            shard.transform = CGAffineTransformConcat(CGAffineTransformMakeRotation(rot),
                                                    CGAffineTransformMakeTranslation(dx, dy));
            shard.alpha = 0.0;
        } completion:^(BOOL finished) {
            [shard removeFromSuperview];
        }];
    }
}

static void ARPlayGlassConvergeTitle(UIView *hostView, CGFloat scale) {
    if (!hostView || hostView.bounds.size.width <= 0 || hostView.bounds.size.height <= 0) return;

    CGRect b = hostView.bounds;
    CGPoint centerPt = CGPointMake(b.size.width * 0.5, b.size.height * 0.5);

    CGFloat labelW = b.size.width - 28.0;
    CGFloat labelH = 92.0 * scale;
    UILabel *bigTitle = [[UILabel alloc] initWithFrame:CGRectMake(14.0,
                                                                  centerPt.y - labelH * 0.5,
                                                                  labelW,
                                                                  labelH)];
    bigTitle.text = ARMenuFullTitleText();
    bigTitle.textAlignment = NSTextAlignmentCenter;
    bigTitle.textColor = [UIColor colorWithRed:1.0 green:0.18 blue:0.32 alpha:1.0];
    bigTitle.font = [UIFont monospacedSystemFontOfSize:44.0 * scale weight:UIFontWeightBlack];
    bigTitle.adjustsFontSizeToFitWidth = YES;
    bigTitle.minimumScaleFactor = 0.60;
    bigTitle.backgroundColor = [UIColor clearColor];
    bigTitle.layer.shadowColor = [UIColor colorWithRed:1.0 green:0.12 blue:0.35 alpha:1.0].CGColor;
    bigTitle.layer.shadowRadius = 22.0;
    bigTitle.layer.shadowOpacity = 1.0;
    bigTitle.layer.shadowOffset = CGSizeZero;
    bigTitle.userInteractionEnabled = NO;
    bigTitle.alpha = 0.0;
    bigTitle.transform = CGAffineTransformMakeScale(1.24, 1.24);
    [hostView addSubview:bigTitle];

    NSInteger shardCount = 22;
    NSMutableArray<UIView *> *shards = [NSMutableArray arrayWithCapacity:shardCount];
    for (NSInteger i = 0; i < shardCount; i++) {
        CGFloat sw = (16.0 + (arc4random_uniform(11))) * scale;
        CGFloat sh = (20.0 + (arc4random_uniform(12))) * scale;
        UIView *shard = [[UIView alloc] initWithFrame:CGRectMake(centerPt.x - sw * 0.5,
                                                                 centerPt.y - sh * 0.5,
                                                                 sw, sh)];
        UIColor *neonShard = (i % 2 == 0)
            ? [UIColor colorWithRed:1.0 green:0.16 blue:0.30 alpha:0.42]
            : [UIColor colorWithRed:0.82 green:0.22 blue:1.0 alpha:0.38];
        UIColor *neonEdge = (i % 2 == 0)
            ? [UIColor colorWithRed:1.0 green:0.20 blue:0.36 alpha:0.98]
            : [UIColor colorWithRed:0.92 green:0.38 blue:1.0 alpha:0.98];

        shard.backgroundColor = neonShard;
        shard.layer.borderWidth = 1.4;
        shard.layer.borderColor = neonEdge.CGColor;
        shard.layer.shadowColor = neonEdge.CGColor;
        shard.layer.shadowRadius = 8.0;
        shard.layer.shadowOpacity = 0.95;
        shard.layer.shadowOffset = CGSizeZero;
        shard.userInteractionEnabled = NO;

        CAShapeLayer *mask = [CAShapeLayer layer];
        UIBezierPath *tri = [UIBezierPath bezierPath];
        [tri moveToPoint:CGPointMake(sw * 0.5, 0.0)];
        [tri addLineToPoint:CGPointMake(sw, sh * 0.72)];
        [tri addLineToPoint:CGPointMake(sw * 0.15, sh)];
        [tri closePath];
        mask.path = tri.CGPath;
        shard.layer.mask = mask;

        CGFloat angle = ((CGFloat)i / (CGFloat)shardCount) * (M_PI * 2.0);
        CGFloat radius = MAX(b.size.width, b.size.height) * 0.55;
        CGFloat startRot = ((i % 2 == 0) ? 1.0 : -1.0) * (0.65 + (arc4random_uniform(50)) * 0.01);
        shard.transform = CGAffineTransformConcat(CGAffineTransformMakeRotation(startRot),
                                                  CGAffineTransformMakeTranslation(cos(angle) * radius, sin(angle) * radius));
        shard.alpha = 0.2;
        [hostView addSubview:shard];
        [shards addObject:shard];
    }

    [UIView animateWithDuration:0.38
                          delay:0.0
                        options:UIViewAnimationOptionCurveEaseOut
                     animations:^{
        for (UIView *s in shards) {
            s.transform = CGAffineTransformIdentity;
            s.alpha = 0.98;
        }
    } completion:^(BOOL finished) {
        [UIView animateWithDuration:0.22 animations:^{
            for (NSInteger idx = 0; idx < (NSInteger)shards.count; idx++) {
                UIView *s = shards[idx];
                CGFloat a = ((CGFloat)idx / (CGFloat)shards.count) * (M_PI * 2.0);
                s.alpha = 0.0;
                s.transform = CGAffineTransformConcat(CGAffineTransformMakeScale(0.35, 0.35),
                                                      CGAffineTransformMakeTranslation(cos(a) * 28.0, sin(a) * 28.0));
            }
            bigTitle.alpha = 1.0;
            bigTitle.transform = CGAffineTransformMakeScale(1.03, 1.03);
        } completion:^(BOOL f2) {
            for (UIView *s in shards) {
                [s removeFromSuperview];
            }
            [UIView animateWithDuration:0.12 animations:^{
                bigTitle.transform = CGAffineTransformIdentity;
            }];

            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                [UIView animateWithDuration:0.30 animations:^{
                    bigTitle.alpha = 0.0;
                    bigTitle.transform = CGAffineTransformMakeScale(0.92, 0.92);
                } completion:^(BOOL f3) {
                    [bigTitle removeFromSuperview];
                }];
            });
        }];
    }];
}

#pragma mark - Passthrough Window & AR Floating Icon (Sadece Bizim Ikon)

@interface ARPassthroughWindow : UIWindow
@end

@implementation ARPassthroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self || hit == self.rootViewController.view) {
        return nil;
    }
    return hit;
}
@end

@interface ARFloatingIconView : UIView
@property (nonatomic, strong) UIImageView *imgView;
@property (nonatomic, strong) UILabel *fallbackLbl;
@property (nonatomic, assign) BOOL didDrag;
@property (nonatomic, copy) void (^onTap)(void);
@end

@implementation ARFloatingIconView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.userInteractionEnabled = YES;
        self.layer.cornerRadius = frame.size.width * 0.5;
        self.layer.masksToBounds = NO;
        self.layer.borderWidth = 1.8;
        self.layer.borderColor = ARRedTitleColor(0.95).CGColor;
        self.backgroundColor = ARCardSurfaceColor(0.95);
        ARApplyNeonPulse(self.layer, ARRedTitleColor(0.90), NO);

        UIView *clipHolder = [[UIView alloc] initWithFrame:self.bounds];
        clipHolder.userInteractionEnabled = NO;
        clipHolder.layer.cornerRadius = frame.size.width * 0.5;
        clipHolder.layer.masksToBounds = YES;
        [self addSubview:clipHolder];

        _imgView = [[UIImageView alloc] initWithFrame:clipHolder.bounds];
        _imgView.userInteractionEnabled = NO;
        _imgView.contentMode = UIViewContentModeScaleAspectFill;
        _imgView.clipsToBounds = YES;
        [clipHolder addSubview:_imgView];

        _fallbackLbl = [[UILabel alloc] initWithFrame:clipHolder.bounds];
        _fallbackLbl.userInteractionEnabled = NO;
        _fallbackLbl.text = ARBaseBrandText();
        _fallbackLbl.textAlignment = NSTextAlignmentCenter;
        _fallbackLbl.textColor = ARRedTitleColor(1.0);
        _fallbackLbl.font = [UIFont monospacedSystemFontOfSize:14.0 weight:UIFontWeightBlack];
        [clipHolder addSubview:_fallbackLbl];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
        pan.cancelsTouchesInView = NO;
        [self addGestureRecognizer:pan];

        UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleTap)];
        tap.numberOfTapsRequired = 1;
        tap.cancelsTouchesInView = NO;
        [self addGestureRecognizer:tap];

        [self fetchIcon];
    }
    return self;
}

- (void)fetchIcon {
    NSString *urlStr = ARIconURL();
    if (urlStr.length == 0) return;
    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) return;
    NSURLRequest *req = [NSURLRequest requestWithURL:url cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:10.0];
    __weak __typeof__(self) weakSelf = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (!data || err) return;
        UIImage *img = [UIImage imageWithData:data];
        if (!img) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong __typeof__(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            strongSelf.imgView.image = img;
            strongSelf.fallbackLbl.hidden = YES;
        });
    }] resume];
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    UIView *parent = self.superview;
    if (!parent) return;

    if (pan.state == UIGestureRecognizerStateBegan) {
        self.didDrag = NO;
    }

    CGPoint delta = [pan translationInView:parent];
    if (fabs(delta.x) > 2.0 || fabs(delta.y) > 2.0) {
        self.didDrag = YES;
    }

    CGPoint c = self.center;
    c.x += delta.x;
    c.y += delta.y;

    CGFloat padX = self.bounds.size.width * 0.5 + 8.0;
    CGFloat padY = self.bounds.size.height * 0.5 + 8.0;
    c.x = MIN(MAX(c.x, padX), parent.bounds.size.width - padX);
    c.y = MIN(MAX(c.y, padY), parent.bounds.size.height - padY);

    self.center = c;
    [pan setTranslation:CGPointZero inView:parent];

    if (pan.state == UIGestureRecognizerStateEnded || pan.state == UIGestureRecognizerStateCancelled) {
        __weak __typeof__(self) weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.02 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            __strong __typeof__(weakSelf) strongSelf = weakSelf;
            if (strongSelf) {
                strongSelf.didDrag = NO;
            }
        });
    }
}

- (void)handleTap {
    if (self.didDrag) return;
    if (self.onTap) self.onTap();
}

@end

#pragma mark - Menu Key & Clean Header Controller

@interface AriosMenuKeyManager : NSObject <UITextFieldDelegate>
@property (nonatomic, strong) ARPassthroughWindow *overlayWin;
@property (nonatomic, strong) ARPassthroughWindow *iconTopWin;
@property (nonatomic, strong) UIView *dimBackdrop;
@property (nonatomic, strong) UIView *authCard;
@property (nonatomic, strong) UIView *headerBanner;
@property (nonatomic, strong) UILabel *headerTitleLbl;
@property (nonatomic, strong) UIImageView *logoView;
@property (nonatomic, strong) UILabel *logoFallbackLbl;
@property (nonatomic, strong) UITextField *keyInput;
@property (nonatomic, strong) UIButton *eyeBtn;
@property (nonatomic, strong) UIButton *rememberBtn;
@property (nonatomic, strong) UILabel *statusLbl;
@property (nonatomic, strong) ARFloatingIconView *floatingIcon;
@property (nonatomic, strong) UILabel *expiryLbl;
@property (nonatomic, strong) NSTimer *watchTimer;
@property (nonatomic, strong) NSTimer *liveTimer;
@property (nonatomic, strong) NSTimer *brandSyncTimer;
@property (nonatomic, strong) NSDate *expiresAt;
@property (nonatomic, copy) NSString *welcomeText;
@property (nonatomic, assign) BOOL started;
@property (nonatomic, assign) BOOL authorized;
@property (nonatomic, assign) BOOL menuOpen;
@property (nonatomic, assign) BOOL entryIntroPlayed;
@property (nonatomic, assign) NSInteger tickCounter;
- (void)showAuthModal;
- (void)showActiveOverlays;
- (void)toggleMenuViaOwnIcon;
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
    if (_overlayWin) [arr addObject:_overlayWin];
    if (_iconTopWin) [arr addObject:_iconTopWin];
    return arr;
}

- (ARPassthroughWindow *)createWindowWithLevel:(UIWindowLevel)level {
    ARPassthroughWindow *w = nil;
    if (@available(iOS 13.0, *)) {
        for (UIWindowScene *sc in [UIApplication sharedApplication].connectedScenes) {
            if (sc.activationState == UISceneActivationStateForegroundActive ||
                sc.activationState == UISceneActivationStateForegroundInactive) {
                w = [[ARPassthroughWindow alloc] initWithWindowScene:sc];
                break;
            }
        }
    }
    if (!w) {
        w = [[ARPassthroughWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    }
    w.windowLevel = level;
    w.backgroundColor = [UIColor clearColor];
    w.rootViewController = [UIViewController new];
    w.rootViewController.view.backgroundColor = [UIColor clearColor];
    w.hidden = NO;
    return w;
}

- (ARPassthroughWindow *)overlayWindow {
    if (_overlayWin) {
        _overlayWin.windowLevel = UIWindowLevelAlert + 350;
        _overlayWin.hidden = NO;
        return _overlayWin;
    }
    _overlayWin = [self createWindowWithLevel:(UIWindowLevelAlert + 350)];
    return _overlayWin;
}

- (ARPassthroughWindow *)iconTopWindow {
    if (_iconTopWin) {
        _iconTopWin.windowLevel = UIWindowLevelAlert + 1200;
        _iconTopWin.hidden = NO;
        return _iconTopWin;
    }
    _iconTopWin = [self createWindowWithLevel:(UIWindowLevelAlert + 1200)];
    return _iconTopWin;
}

- (void)playCenterIntroIfNeeded {
    if (_entryIntroPlayed) return;
    _entryIntroPlayed = YES;
    UIWindow *w = [self overlayWindow];
    w.hidden = NO;
    ARPlayGlassConvergeTitle(w.rootViewController.view, ARScreenScaleFactor(w.bounds));
}

- (BOOL)hasShownWelcomeOnce {
    if ([[NSUserDefaults standardUserDefaults] boolForKey:@"arios_welcomed_once"]) {
        return YES;
    }
    NSString *vaultVal = ARReadVault(@"welcomed_once");
    if ([vaultVal isEqualToString:@"1"]) {
        return YES;
    }
    return NO;
}

- (void)markWelcomeShownOnce {
    [[NSUserDefaults standardUserDefaults] setBool:YES forKey:@"arios_welcomed_once"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    ARWriteVault(@"welcomed_once", @"1");
}

- (void)onBrandSyncTick:(NSTimer *)timer {
    (void)timer;
    ARPatchMeemoFrameworkStringsIfPresent();
    NSArray<UIWindow *> *protectedWins = [self protectedWindows];
    for (UIWindow *w in ARAllAppWindows()) {
        if ([protectedWins containsObject:w]) continue;
        ARHideExternalFloatingIconsInView(w, protectedWins);
        ARScanAndReplaceBrandInView(w, protectedWins);
    }
    if (_headerBanner) {
        _headerBanner.hidden = !_menuOpen;
    }
}

- (void)startAfterLaunch {
    if (_started) return;
    _started = YES;
    _authorized = NO;
    _menuOpen = NO;
    _entryIntroPlayed = NO;
    _welcomeText = ARText(@"Welcome", @"Hoşgeldiniz");

    ARInstallBrandHooks();
    ARPatchMeemoFrameworkStringsIfPresent();

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(handleOrientationChange)
                                                 name:UIDeviceOrientationDidChangeNotification
                                               object:nil];

    [self hideFloatingIcon];
    ARSetExternalModMenusVisible(NO, [self protectedWindows]);

    [_brandSyncTimer invalidate];
    _brandSyncTimer = [NSTimer timerWithTimeInterval:0.45
                                              target:self
                                            selector:@selector(onBrandSyncTick:)
                                            userInfo:nil
                                             repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:_brandSyncTimer forMode:NSRunLoopCommonModes];

    __weak __typeof__(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.55 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        __strong __typeof__(weakSelf) strongSelf = weakSelf;
        if (strongSelf) {
            [strongSelf playCenterIntroIfNeeded];
        }
    });

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.05 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        __strong __typeof__(weakSelf) strongSelf = weakSelf;
        if (strongSelf) {
            [strongSelf evaluateSavedAuthOrShowModal];
        }
    });
}

- (void)hideFloatingIcon {
    if (_floatingIcon) {
        _floatingIcon.hidden = YES;
        _floatingIcon.alpha = 0.0;
        _floatingIcon.userInteractionEnabled = NO;
    }
    if (_iconTopWin) {
        _iconTopWin.hidden = YES;
        _iconTopWin.userInteractionEnabled = NO;
    }
}

- (void)ensureFloatingIconVisible {
    if (!_authorized) {
        [self hideFloatingIcon];
        return;
    }

    UIWindow *iconWin = [self iconTopWindow];
    iconWin.hidden = NO;
    iconWin.userInteractionEnabled = YES;

    if (_floatingIcon) {
        if (_floatingIcon.superview != iconWin.rootViewController.view) {
            [_floatingIcon removeFromSuperview];
            [iconWin.rootViewController.view addSubview:_floatingIcon];
        }
        _floatingIcon.hidden = NO;
        _floatingIcon.alpha = 1.0;
        _floatingIcon.userInteractionEnabled = YES;
        [iconWin.rootViewController.view bringSubviewToFront:_floatingIcon];
        return;
    }

    CGFloat scale = ARScreenScaleFactor(iconWin.bounds);
    CGFloat sz = 46.0 * scale;
    ARFloatingIconView *icon = [[ARFloatingIconView alloc] initWithFrame:CGRectMake(18.0, 24.0, sz, sz)];
    icon.autoresizingMask = UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleBottomMargin;
    __weak __typeof__(self) weakSelf = self;
    icon.onTap = ^{
        __strong __typeof__(weakSelf) strongSelf = weakSelf;
        if (strongSelf) {
            [strongSelf toggleMenuViaOwnIcon];
        }
    };
    [iconWin.rootViewController.view addSubview:icon];
    _floatingIcon = icon;
}

- (void)updateHeaderBannerLayoutForBounds:(CGRect)b scale:(CGFloat)scale {
    CGFloat bannerW = MIN(260.0 * scale, b.size.width - 120.0);
    CGFloat bannerH = 28.0 * scale;
    if (!_headerBanner) {
        UIView *banner = [[UIView alloc] initWithFrame:CGRectMake((b.size.width - bannerW) * 0.5, 14.0 * scale, bannerW, bannerH)];
        banner.backgroundColor = ARCardSurfaceColor(0.92);
        banner.layer.cornerRadius = 8.0;
        banner.layer.borderWidth = 1.3;
        banner.layer.borderColor = ARRedTitleColor(0.90).CGColor;
        banner.userInteractionEnabled = NO;
        banner.hidden = YES;
        banner.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleBottomMargin;

        UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(8.0, 0.0, bannerW - 16.0, bannerH)];
        lbl.text = ARMenuFullTitleText();
        lbl.textAlignment = NSTextAlignmentCenter;
        lbl.textColor = ARRedTitleColor(1.0);
        lbl.font = [UIFont monospacedSystemFontOfSize:13.0 * scale weight:UIFontWeightBlack];
        lbl.adjustsFontSizeToFitWidth = YES;
        lbl.minimumScaleFactor = 0.75;
        lbl.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        [banner addSubview:lbl];
        _headerTitleLbl = lbl;

        [[self overlayWindow].rootViewController.view addSubview:banner];
        _headerBanner = banner;
    } else {
        _headerBanner.frame = CGRectMake((b.size.width - bannerW) * 0.5, 14.0 * scale, bannerW, bannerH);
        _headerTitleLbl.text = ARMenuFullTitleText();
    }
    _headerBanner.hidden = !_menuOpen;
}

- (void)evaluateSavedAuthOrShowModal {
    NSString *savedKey  = ARReadVault(@"auth_key");
    NSString *savedExp  = ARReadVault(@"auth_exp");
    NSString *savedUdid = ARReadVault(@"auth_udid");
    NSString *curUdid   = ARDeviceUUID();
    NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;

    if (savedKey.length > 0 && [savedUdid isEqualToString:curUdid] && expTs > [[NSDate date] timeIntervalSince1970]) {
        self->_expiresAt = [NSDate dateWithTimeIntervalSince1970:expTs];
        [self activateSessionWithWelcome:self->_welcomeText isFirstTimeAuth:NO];
        [self verifyKey:savedKey silent:YES];
    } else {
        self->_authorized = NO;
        [self hideFloatingIcon];
        [self showAuthModal];
    }
}

- (void)handleOrientationChange {
    __weak __typeof__(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        __strong __typeof__(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;

        CGRect b = [strongSelf overlayWindow].bounds;
        CGFloat scale = ARScreenScaleFactor(b);
        if (strongSelf->_dimBackdrop) {
            strongSelf->_dimBackdrop.frame = b;
        }
        if (strongSelf->_authCard) {
            strongSelf->_authCard.frame = ARAuthCardFrameForBounds(b);
        }
        [strongSelf updateHeaderBannerLayoutForBounds:b scale:scale];
        if (strongSelf->_authorized && strongSelf->_expiryLbl) {
            CGFloat lblW = 350.0 * scale;
            CGFloat lblH = 18.0 * scale;
            strongSelf->_expiryLbl.frame = CGRectMake(14.0, b.size.height - lblH - 10.0, lblW, lblH);
        }
        if (strongSelf->_authorized && strongSelf->_floatingIcon) {
            CGFloat sz = strongSelf->_floatingIcon.bounds.size.width;
            CGFloat cx = MIN(MAX(strongSelf->_floatingIcon.center.x, sz * 0.5 + 8.0), b.size.width - sz * 0.5 - 8.0);
            CGFloat cy = MIN(MAX(strongSelf->_floatingIcon.center.y, sz * 0.5 + 8.0), b.size.height - sz * 0.5 - 8.0);
            strongSelf->_floatingIcon.center = CGPointMake(cx, cy);
            [strongSelf ensureFloatingIconVisible];
        } else {
            [strongSelf hideFloatingIcon];
        }
    });
}

- (void)activateSessionWithWelcome:(NSString *)msg isFirstTimeAuth:(BOOL)firstTimeAuth {
    _authorized = YES;
    _menuOpen = NO;
    ARSetExternalModMenusVisible(NO, [self protectedWindows]);

    [_authCard removeFromSuperview];
    _authCard = nil;
    [_dimBackdrop removeFromSuperview];
    _dimBackdrop = nil;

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
    [_headerBanner removeFromSuperview];
    _headerBanner = nil;
    [self hideFloatingIcon];
}

- (void)showWelcomePopup:(NSString *)msg {
    if (!_authorized) return;
    UIWindow *win = [self overlayWindow];
    CGRect b = win.bounds;
    CGFloat scale = ARScreenScaleFactor(b);

    NSString *cleanMsg = (msg.length > 0) ? msg : ARText(@"Welcome", @"Hoşgeldiniz");
    CGFloat w = MIN(260.0 * scale, b.size.width - 48.0);
    CGFloat h = 34.0 * scale;

    UIView *popup = [[UIView alloc] initWithFrame:CGRectMake((b.size.width - w) * 0.5, 58.0 * scale, w, h)];
    popup.backgroundColor = ARCardSurfaceColor(0.94);
    popup.layer.cornerRadius = 10.0;
    popup.layer.borderWidth = 1.2;
    popup.layer.borderColor = ARRedTitleColor(0.90).CGColor;
    popup.alpha = 0.0;
    popup.transform = CGAffineTransformMakeTranslation(0, -10.0);
    popup.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleBottomMargin;
    ARApplyNeonPulse(popup.layer, ARRedTitleColor(0.85), NO);

    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(10.0, 0.0, w - 20.0, h)];
    lbl.text = [NSString stringWithFormat:@"%@ • %@", ARMenuFullTitleText(), cleanMsg];
    lbl.textAlignment = NSTextAlignmentCenter;
    lbl.textColor = [UIColor colorWithRed:0.96 green:0.90 blue:1.0 alpha:0.98];
    lbl.font = [UIFont systemFontOfSize:12.0 * scale weight:UIFontWeightSemibold];
    lbl.adjustsFontSizeToFitWidth = YES;
    lbl.minimumScaleFactor = 0.78;
    [popup addSubview:lbl];

    [win.rootViewController.view addSubview:popup];

    [UIView animateWithDuration:0.22 animations:^{
        popup.alpha = 1.0;
        popup.transform = CGAffineTransformIdentity;
    }];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [UIView animateWithDuration:0.26 animations:^{
            popup.alpha = 0.0;
            popup.transform = CGAffineTransformMakeTranslation(0, -10.0);
        } completion:^(BOOL finished) {
            [popup removeFromSuperview];
        }];
    });
}

- (void)fetchPanelLogo {
    NSURL *url = [NSURL URLWithString:ARPanelLogoURL()];
    if (!url) return;
    NSURLRequest *req = [NSURLRequest requestWithURL:url cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:10.0];
    __weak __typeof__(self) weakSelf = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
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
    [[NSUserDefaults standardUserDefaults] setBool:YES forKey:@"arios_remember_me"];
    [[NSUserDefaults standardUserDefaults] synchronize];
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
    [self hideFloatingIcon];

    if (_authCard) {
        _authCard.hidden = NO;
        _authCard.alpha = 1.0;
        return;
    }
    [self removeActiveOverlays];

    UIWindow *win = [self overlayWindow];
    win.hidden = NO;
    CGRect b = win.bounds;
    CGFloat scale = ARScreenScaleFactor(b);

    if (!_dimBackdrop) {
        UIView *backdrop = [[UIView alloc] initWithFrame:b];
        backdrop.backgroundColor = [UIColor colorWithRed:0.03 green:0.02 blue:0.07 alpha:0.50];
        backdrop.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        [win.rootViewController.view addSubview:backdrop];
        _dimBackdrop = backdrop;
    }

    CGRect cardRect = ARAuthCardFrameForBounds(b);
    CGFloat w = cardRect.size.width;
    CGFloat h = cardRect.size.height;

    UIView *card = [[UIView alloc] initWithFrame:cardRect];
    card.backgroundColor = ARCardSurfaceColor(0.97);
    card.layer.cornerRadius = 16.0;
    card.layer.borderWidth = 1.6;
    card.layer.borderColor = ARRedTitleColor(0.95).CGColor;
    card.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin |
                           UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;
    ARApplyNeonPulse(card.layer, ARRedTitleColor(0.90), NO);

    UIView *topNeonBar = [[UIView alloc] initWithFrame:CGRectMake(24, 0, w - 48, 3.0)];
    topNeonBar.backgroundColor = ARRedTitleColor(1.0);
    topNeonBar.layer.cornerRadius = 1.5;
    [card addSubview:topNeonBar];

    CGFloat logoSz = 42.0 * scale;
    UIView *logoWrap = [[UIView alloc] initWithFrame:CGRectMake((w - logoSz) * 0.5, 12 * scale, logoSz, logoSz)];
    logoWrap.layer.cornerRadius = logoSz * 0.5;
    logoWrap.layer.borderWidth = 1.4;
    logoWrap.layer.borderColor = ARRedTitleColor(0.95).CGColor;
    logoWrap.backgroundColor = [UIColor colorWithRed:0.15 green:0.05 blue:0.10 alpha:0.96];
    logoWrap.layer.shadowColor = ARRedTitleColor(1.0).CGColor;
    logoWrap.layer.shadowRadius = 8.0;
    logoWrap.layer.shadowOpacity = 0.85;
    logoWrap.layer.shadowOffset = CGSizeZero;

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
    [self fetchPanelLogo];

    CGFloat yCursor = (12 * scale) + logoSz + (6 * scale);
    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(16, yCursor, w - 32, 24 * scale)];
    title.text = ARMenuFullTitleText();
    title.textColor = ARRedTitleColor(1.0);
    title.font = [UIFont monospacedSystemFontOfSize:17.5 * scale weight:UIFontWeightBlack];
    title.textAlignment = NSTextAlignmentCenter;
    title.adjustsFontSizeToFitWidth = YES;
    title.minimumScaleFactor = 0.75;
    title.layer.shadowColor = ARRedTitleColor(1.0).CGColor;
    title.layer.shadowRadius = 8.0;
    title.layer.shadowOpacity = 0.90;
    title.layer.shadowOffset = CGSizeZero;
    [card addSubview:title];

    yCursor += 24 * scale;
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
                                                               attributes:@{NSForegroundColorAttributeName: [UIColor colorWithRed:0.62 green:0.54 blue:0.78 alpha:0.82]}];
    tf.backgroundColor = ARInputSurfaceColor(0.96);
    tf.layer.cornerRadius = 9.0;
    tf.layer.borderWidth = 1.1;
    tf.layer.borderColor = ARNeonPurple(0.75).CGColor;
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

    UIView *rightBox = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 68, inputH)];

    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    pasteBtn.frame = CGRectMake(2, (inputH - 30) * 0.5, 30, 30);
    pasteBtn.tintColor = ARNeonBright(0.98);
    [pasteBtn setImage:ARSysIcon(@"doc.on.clipboard", @"📋") forState:UIControlStateNormal];
    [pasteBtn addTarget:self action:@selector(pasteKey) forControlEvents:UIControlEventTouchUpInside];
    [rightBox addSubview:pasteBtn];

    UIButton *eyeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    eyeBtn.frame = CGRectMake(34, (inputH - 30) * 0.5, 30, 30);
    eyeBtn.tintColor = [UIColor colorWithRed:0.84 green:0.64 blue:1.0 alpha:0.95];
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

    yCursor += inputH + (6 * scale);
    CGFloat remH = 20 * scale;
    UIButton *remBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    remBtn.frame = CGRectMake(18, yCursor, MIN(170.0 * scale, w - 36), remH);
    remBtn.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
    [remBtn setTitleColor:ARNeonBright(0.98) forState:UIControlStateNormal];
    [remBtn setTitleColor:ARNeonBright(0.98) forState:UIControlStateSelected];
    remBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 * scale weight:UIFontWeightSemibold];
    [remBtn addTarget:self action:@selector(enforceRememberMeChecked) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:remBtn];
    _rememberBtn = remBtn;
    [self enforceRememberMeChecked];

    yCursor += remH + (8 * scale);
    UIButton *loginBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    loginBtn.frame = CGRectMake(18, yCursor, w - 36, 38 * scale);
    loginBtn.backgroundColor = [UIColor colorWithRed:0.54 green:0.18 blue:0.90 alpha:0.95];
    loginBtn.layer.cornerRadius = 9.0;
    loginBtn.layer.borderWidth = 1.2;
    loginBtn.layer.borderColor = ARNeonBright(0.95).CGColor;
    [loginBtn setTitle:ARText(@"Login", @"Giriş Yap") forState:UIControlStateNormal];
    [loginBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    loginBtn.titleLabel.font = [UIFont systemFontOfSize:13.5 * scale weight:UIFontWeightBold];
    [loginBtn addTarget:self action:@selector(onLoginTap) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:loginBtn];

    yCursor += (38 * scale) + (12.0 * scale);
    CGFloat tgW = MIN(176.0 * scale, w - 56.0);
    UIButton *tgBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    tgBtn.frame = CGRectMake((w - tgW) * 0.5, yCursor, tgW, 30 * scale);
    tgBtn.backgroundColor = ARInputSurfaceColor(0.94);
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
    UILabel *st = [[UILabel alloc] initWithFrame:CGRectMake(14, yCursor, w - 28, MAX(18.0, h - yCursor - 4))];
    st.text = @"";
    st.numberOfLines = 2;
    st.textAlignment = NSTextAlignmentCenter;
    st.font = [UIFont systemFontOfSize:11.0 * scale weight:UIFontWeightSemibold];
    st.textColor = [UIColor clearColor];
    [card addSubview:st];
    _statusLbl = st;

    card.alpha = 1.0;
    [win.rootViewController.view addSubview:card];
    _authCard = card;
    ARSpawnGlassShatterInView(win.rootViewController.view, card.center, ARRedTitleColor(1.0), 14);
}

- (void)setStatusMessage:(NSString *)msg color:(UIColor *)color {
    if (!_statusLbl) return;
    _statusLbl.textColor = color ?: [UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0];
    _statusLbl.text = msg ?: @"";
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    [self onLoginTap];
    return YES;
}

- (void)textFieldDidEndEditing:(UITextField *)textField {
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
    }

    NSString *base = AREndpointBaseURL();
    if (base.length == 0) {
        if (!silent) {
            [self setStatusMessage:ARText(@"Endpoint hash mismatch", @"Endpoint doğrulanamadı")
                             color:[UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0]];
        }
        return;
    }

    NSString *udid = ARDeviceUUID();
    NSString *encKey  = [key stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: key;
    NSString *encUdid = [udid stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: udid;
    NSString *fullURL = [NSString stringWithFormat:@"%@%@&udid=%@&device_id=%@&format=json", base, encKey, encUdid, encUdid];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:fullURL]];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 12.0;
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
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong __typeof__(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;

            if (err || !data) {
                NSString *savedKey  = ARReadVault(@"auth_key");
                NSString *savedExp  = ARReadVault(@"auth_exp");
                NSString *savedUdid = ARReadVault(@"auth_udid");
                NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;
                if ([savedKey isEqualToString:key] && [savedUdid isEqualToString:udid] && expTs > [[NSDate date] timeIntervalSince1970]) {
                    strongSelf->_expiresAt = [NSDate dateWithTimeIntervalSince1970:expTs];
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

            BOOL valid = [json[@"valid"] respondsToSelector:@selector(boolValue)] ? [json[@"valid"] boolValue] : NO;
            id rawCode   = json[@"code"];
            id rawStatus = json[@"status"];
            id msgTr     = json[@"message_tr"];
            id msgEn     = json[@"message_en"];

            NSString *code   = [rawCode isKindOfClass:[NSString class]] ? [((NSString *)rawCode) lowercaseString] : @"";
            NSString *status = [rawStatus isKindOfClass:[NSString class]] ? [((NSString *)rawStatus) lowercaseString] : @"";
            NSString *srvMsgTr = ([msgTr isKindOfClass:[NSString class]] && [((NSString *)msgTr) length] > 0) ? (NSString *)msgTr : @"";
            NSString *srvMsgEn = ([msgEn isKindOfClass:[NSString class]] && [((NSString *)msgEn) length] > 0) ? (NSString *)msgEn : @"";
            NSString *serverDisplayMsg = ARIsTurkish()
                ? (srvMsgTr.length > 0 ? srvMsgTr : srvMsgEn)
                : (srvMsgEn.length > 0 ? srvMsgEn : srvMsgTr);

            if (valid || [code isEqualToString:@"ok"] || [status isEqualToString:@"onaylandı"] || [status isEqualToString:@"valid"] || [status isEqualToString:@"active"]) {
                NSTimeInterval expTs = [json[@"expires_ts"] respondsToSelector:@selector(doubleValue)] ? [json[@"expires_ts"] doubleValue] : 0;
                if (expTs <= 0 && [json[@"expires_at"] respondsToSelector:@selector(doubleValue)]) {
                    expTs = [json[@"expires_at"] doubleValue];
                }
                if (expTs <= 0 && [json[@"expires_at"] isKindOfClass:[NSString class]]) {
                    NSDateFormatter *df = [[NSDateFormatter alloc] init];
                    df.dateFormat = @"yyyy-MM-dd HH:mm:ss";
                    df.timeZone = ARIstanbulTimeZone();
                    NSDate *d = [df dateFromString:(NSString *)json[@"expires_at"]];
                    if (d) expTs = [d timeIntervalSince1970];
                }
                if (expTs <= 0) {
                    expTs = [[NSDate date] dateByAddingTimeInterval:86400].timeIntervalSince1970;
                }

                NSString *cleanWelcome = ARText(@"Welcome", @"Hoşgeldiniz");
                if (serverDisplayMsg.length > 0) {
                    NSRange bulletRange = [serverDisplayMsg rangeOfString:@"•"];
                    cleanWelcome = (bulletRange.location != NSNotFound)
                        ? [[serverDisplayMsg substringToIndex:bulletRange.location] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]
                        : serverDisplayMsg;
                }
                if (cleanWelcome.length == 0) cleanWelcome = ARText(@"Welcome", @"Hoşgeldiniz");

                strongSelf->_welcomeText = cleanWelcome;
                strongSelf->_expiresAt = [NSDate dateWithTimeIntervalSince1970:expTs];
                ARWriteVault(@"auth_key", key);
                ARWriteVault(@"remembered_key_input", key);
                ARWriteVault(@"auth_udid", udid);
                ARWriteVault(@"auth_exp", [NSString stringWithFormat:@"%.0f", expTs]);
                if ([json[@"signature"] isKindOfClass:[NSString class]]) {
                    ARWriteVault(@"auth_sig", (NSString *)json[@"signature"]);
                }

                if (silent) return;

                [strongSelf setStatusMessage:cleanWelcome color:[UIColor colorWithRed:0.35 green:0.88 blue:0.62 alpha:1.0]];

                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    __strong __typeof__(weakSelf) innerSelf = weakSelf;
                    if (!innerSelf) return;
                    UIWindow *w = [innerSelf overlayWindow];
                    ARPlayGlassConvergeTitle(w.rootViewController.view, ARScreenScaleFactor(w.bounds));
                    [innerSelf activateSessionWithWelcome:cleanWelcome isFirstTimeAuth:YES];
                });
            } else {
                ARClearSessionVault();
                NSString *fallbackMsg = ARText(@"Key Not Active", @"Key Aktif Değil");
                if ([code isEqualToString:@"expired"] || [status containsString:@"süresi"]) {
                    fallbackMsg = ARText(@"Key Expired", @"Key Süresi Doldu");
                } else if ([code isEqualToString:@"banned"]) {
                    fallbackMsg = ARText(@"Key Banned", @"Key Banlandı");
                } else if ([code isEqualToString:@"device_limit_reached"]) {
                    fallbackMsg = ARText(@"Device Limit Reached", @"Cihaz Limiti Doldu");
                }
                NSString *finalMsg = serverDisplayMsg.length > 0 ? serverDisplayMsg : fallbackMsg;
                UIColor *msgColor = ([code isEqualToString:@"expired"] || [status containsString:@"süresi"])
                    ? [UIColor colorWithRed:0.96 green:0.68 blue:0.28 alpha:1.0]
                    : [UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0];

                if (silent) {
                    [strongSelf showAuthModal];
                    [strongSelf setStatusMessage:finalMsg color:msgColor];
                    return;
                }

                [strongSelf setStatusMessage:finalMsg color:msgColor];
            }
        });
    }] resume];
}

- (void)showActiveOverlays {
    if (!_authorized) {
        [self hideFloatingIcon];
        return;
    }
    UIWindow *win = [self overlayWindow];
    win.hidden = NO;
    CGRect b = win.bounds;
    CGFloat scale = ARScreenScaleFactor(b);

    [self updateHeaderBannerLayoutForBounds:b scale:scale];

    CGFloat lblW = 350.0 * scale;
    CGFloat lblH = 18.0 * scale;
    CGFloat lblY = b.size.height - lblH - 10.0;

    if (!_expiryLbl) {
        UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(14.0, lblY, lblW, lblH)];
        lbl.font = [UIFont monospacedDigitSystemFontOfSize:10.5 * scale weight:UIFontWeightSemibold];
        lbl.textColor = [UIColor colorWithRed:0.92 green:0.86 blue:1.0 alpha:0.95];
        lbl.layer.shadowColor = ARNeonPurple(0.9).CGColor;
        lbl.layer.shadowOffset = CGSizeZero;
        lbl.layer.shadowRadius = 4.0;
        lbl.layer.shadowOpacity = 0.85;
        lbl.adjustsFontSizeToFitWidth = YES;
        lbl.minimumScaleFactor = 0.75;
        lbl.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleRightMargin;
        [win.rootViewController.view addSubview:lbl];
        _expiryLbl = lbl;
    }

    [self ensureFloatingIconVisible];
    [self refreshExpiryText];
    [self startLiveClock];
}

- (void)startLiveClock {
    [_liveTimer invalidate];
    _liveTimer = [NSTimer scheduledTimerWithTimeInterval:0.25
                                               target:self
                                             selector:@selector(refreshExpiryText)
                                             userInfo:nil
                                              repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:_liveTimer forMode:NSRunLoopCommonModes];
}

- (void)refreshExpiryText {
    if (!_expiryLbl || !_authorized) return;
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
    _watchTimer = [NSTimer scheduledTimerWithTimeInterval:5.0
                                                 target:self
                                               selector:@selector(onWatchTick)
                                               userInfo:nil
                                                repeats:YES];
}

- (void)onWatchTick {
    _tickCounter++;
    if (ARIsDebuggerAttached() || !_expiresAt || [[NSDate date] compare:_expiresAt] != NSOrderedAscending) {
        ARClearSessionVault();
        [self removeActiveOverlays];
        exit(0);
    }
    if (_tickCounter % 12 == 0) {
        NSString *savedKey = ARReadVault(@"auth_key");
        if (savedKey.length > 0) {
            [self verifyKey:savedKey silent:YES];
        }
    }
}

// Sadece bizim ikona basinca menuyu acip kapatir
- (void)toggleMenuViaOwnIcon {
    if (!_authorized) {
        [self hideFloatingIcon];
        [self showAuthModal];
        return;
    }

    [self ensureFloatingIconVisible];
    _menuOpen = !_menuOpen;

    UIWindow *win = [self overlayWindow];
    CGFloat scale = ARScreenScaleFactor(win.bounds);
    [self updateHeaderBannerLayoutForBounds:win.bounds scale:scale];

    CGPoint iconCenter = _floatingIcon
        ? [_floatingIcon.superview convertPoint:_floatingIcon.center toView:win.rootViewController.view]
        : CGPointMake(40.0, 40.0);

    ARApplyExternalModMenuState(_menuOpen, [self protectedWindows], YES);
    ARSpawnGlassShatterInView(win.rootViewController.view, iconCenter, ARRedTitleColor(1.0), _menuOpen ? 14 : 10);

    [self ensureFloatingIconVisible];
}

- (void)handleIconTap {
    [self toggleMenuViaOwnIcon];
}

- (void)dealloc {
    [_brandSyncTimer invalidate];
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

@end

static void ARScheduleLaunchInit(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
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

// ============================================================================
// Single-Tap Own Icon Toggle Controller
// ============================================================================

@interface ARGestureAndSingleTapController : NSObject
@property (nonatomic, assign) BOOL installed;
+ (instancetype)shared;
- (void)installGestureTriggers;
- (void)toggleMenuStateOnce;
@end

@implementation ARGestureAndSingleTapController

+ (instancetype)shared {
    static ARGestureAndSingleTapController *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[ARGestureAndSingleTapController alloc] init];
    });
    return inst;
}

- (void)toggleMenuStateOnce {
    [[AriosMenuKeyManager shared] toggleMenuViaOwnIcon];
}

- (void)installGestureTriggers {
    _installed = YES;
}

@end

@interface AriosMenuKeyManager (SingleTapOverride)
- (void)handleIconTap;
@end

@implementation AriosMenuKeyManager (SingleTapOverride)

- (void)handleIconTap {
    [self toggleMenuViaOwnIcon];
}

@end

__attribute__((constructor))
static void ARBootstrapSingleTapController(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [[ARGestureAndSingleTapController shared] installGestureTriggers];
    });
}
