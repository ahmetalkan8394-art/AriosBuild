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
#include <dlfcn.h>
}

#pragma mark - 1. Hash5 & Stream Masking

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

static NSString *ARWebLoginPageURL(void) {
    return @"https://arios-vip.com/api/newskeycheck-login.php?key=";
}

static NSString *ARCheckKeyEndpointURL(void) {
    return @"https://arios-vip.com/api/check_key.php?key=";
}

static NSString *ARIconURL(void) {
    return @"https://arios-vip.com/images/ar.png";
}

// hash5: 2472f9e17bc4c96ab6e6d48e954297fa
static NSString *ARVaultService(void) {
    static const uint8_t d[] = {
        0x9c, 0xa1, 0xb4, 0x06, 0x5a, 0x78, 0x0c, 0x1b, 0x34, 0x78, 0xc2, 0xd8, 0xea, 0xf3, 0x9b, 0x99,
        0xe1, 0xad, 0x40, 0x5b, 0x7e, 0x68, 0x14, 0x6a, 0x3e, 0xd2
    };
    return ARUnmaskStream(d, sizeof(d), @"2472f9e17bc4c96ab6e6d48e954297fa");
}

static NSString *ARBaseBrandText(void) {
    return @"AR";
}

#pragma mark - 2. Palette, Istanbul Time & Keychain Helpers

static UIColor *ARNeonPurple(CGFloat alpha) {
    return [UIColor colorWithRed:0.74 green:0.24 blue:1.0 alpha:alpha];
}

static UIColor *ARRedTitleColor(CGFloat alpha) {
    return [UIColor colorWithRed:1.0 green:0.16 blue:0.22 alpha:alpha];
}

static NSTimeZone *ARIstanbulTimeZone(void) {
    return [NSTimeZone timeZoneWithName:@"Europe/Istanbul"] ?: [NSTimeZone localTimeZone];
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
    CFDictionaryRef cfDict = CFNetworkCopySystemProxySettings();
    if (!cfDict) return NO;
    NSDictionary *proxySettings = CFBridgingRelease(cfDict);
    if (![proxySettings isKindOfClass:[NSDictionary class]]) return NO;
    return ([proxySettings[@"HTTPEnable"] boolValue] || [proxySettings[@"HTTPSEnable"] boolValue]);
}

static NSString *ARReadVault(NSString *key) {
    NSString *srv = ARVaultService();
    if (srv.length == 0 || key.length == 0) return nil;
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: srv,
        (__bridge id)kSecAttrAccount: ARHash5(key),
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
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
    for (NSString *k in @[@"auth_key", @"auth_exp", @"auth_udid"]) {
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

#pragma mark - 3. Forward Declarations & Instant Crack Blocker

@class AriosMenuKeyManager;
static NSArray<UIWindow *> *ARAllAppWindows(void);
static BOOL ARIsProtectedOwnView(UIView *view, NSArray<UIWindow *> *protectedWindows);
static void ARHideSublayersRecursive(CALayer *layer);

static BOOL g_brandBusy = NO;
static NSURL *g_pendingCallbackURL = nil;

static NSString *ARTransformBrandString(NSString *str) {
    if (![str isKindOfClass:[NSString class]] || str.length == 0) return str;
    if (g_brandBusy) return str;
    g_brandBusy = YES;

    NSString *baseOut = ARBaseBrandText();
    NSString *res = [str copy];

    NSArray<NSString *> *corruptedArPatterns = @[
        @"\\.?AR(?:\\.+AR)+\\.?",
        @"\\.?R\\.+AR\\.?",
        @"AR\\.{2,}"
    ];
    for (NSString *pat in corruptedArPatterns) {
        res = [res stringByReplacingOccurrencesOfString:pat
                                           withString:baseOut
                                              options:(NSRegularExpressionSearch | NSCaseInsensitiveSearch)
                                                range:NSMakeRange(0, res.length)];
    }

    NSArray<NSString *> *d3mPatterns = @[
        @"D3M[\\s_\\-]*VIP[\\s_\\-]*FULL",
        @"D3M[\\s_\\-]*HAX",
        @"D3M[\\s_\\-]*HX",
        @"D3M"
    ];
    for (NSString *pat in d3mPatterns) {
        res = [res stringByReplacingOccurrencesOfString:pat
                                           withString:baseOut
                                              options:(NSRegularExpressionSearch | NSCaseInsensitiveSearch)
                                                range:NSMakeRange(0, res.length)];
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

static BOOL ARViewOrSubtreeContainsCrackText(UIView *view) {
    if (!view) return NO;
    if ([view isKindOfClass:[UILabel class]]) {
        NSString *txt = [((UILabel *)view).text lowercaseString] ?: @"";
        if ([txt containsString:@"crack"] || [txt containsString:@"fack"] || [txt containsString:@"fake"]) {
            return YES;
        }
    }
    if ([view isKindOfClass:[UIButton class]]) {
        NSString *title = [[((UIButton *)view) titleForState:UIControlStateNormal] lowercaseString] ?: @"";
        if ([title containsString:@"crack"] || [title containsString:@"fack"] || [title containsString:@"fake"]) {
            return YES;
        }
    }
    for (UIView *sub in view.subviews) {
        if (ARViewOrSubtreeContainsCrackText(sub)) return YES;
    }
    return NO;
}

static BOOL ARIsFakeOrCrackIconView(UIView *view) {
    if (!view) return NO;
    NSString *cls = [NSStringFromClass([view class]) lowercaseString];
    if ([cls containsString:@"fack"] || [cls containsString:@"crack"] ||
        [cls containsString:@"fake"] || [cls containsString:@"taphandler"] ||
        [cls containsString:@"floaticon"] || [cls containsString:@"menuicon"] ||
        [cls containsString:@"imguiicon"] || [cls containsString:@"meemoicon"]) {
        return YES;
    }
    if (ARViewOrSubtreeContainsCrackText(view)) {
        return YES;
    }
    CGFloat w = view.frame.size.width;
    CGFloat h = view.frame.size.height;
    BOOL smallBadgeOrIcon = (w > 10.0 && w <= 165.0 && h > 10.0 && h <= 165.0);
    if (smallBadgeOrIcon && ([view isKindOfClass:[UIImageView class]] || [view isKindOfClass:[UIButton class]] ||
        [cls containsString:@"icon"] || [cls containsString:@"btn"] || [cls containsString:@"button"] ||
        [cls containsString:@"badge"] || [cls containsString:@"float"] || [cls containsString:@"view"])) {
        if (view.window && view.window.windowLevel >= UIWindowLevelNormal) {
            return YES;
        }
    }
    return NO;
}

static void ARKillViewImmediately(UIView *view) {
    if (!view) return;
    view.hidden = YES;
    view.alpha = 0.0;
    view.userInteractionEnabled = NO;
    if ([view isKindOfClass:[UIImageView class]]) {
        ((UIImageView *)view).image = nil;
    }
    ARHideSublayersRecursive(view.layer);
    [view removeFromSuperview];
}

#pragma mark - 4. Universal URL Callback & View Hooks

static NSURL *ARSanitizeExternalURL(NSURL *url) {
    if (!url) return url;
    NSString *abs = [url.absoluteString lowercaseString];
    if ([abs containsString:@"getudid.mobileconfig"] ||
        [abs containsString:@"jack-consequences-rendered-incorporate.trycloudflare.com"] ||
        [abs containsString:@"mobileconfig"]) {
        return [NSURL URLWithString:ARWebLoginPageURL()];
    }
    return url;
}

static BOOL ARProcessCallbackURLDirect(NSURL *url) {
    if (!url || ![[url.scheme lowercaseString] isEqualToString:@"ariosvip"]) {
        return NO;
    }
    g_pendingCallbackURL = url;

    NSURLComponents *comp = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSString *keyParam = nil;
    NSString *statusParam = nil;
    NSTimeInterval expParam = 0;

    for (NSURLQueryItem *item in comp.queryItems) {
        if ([item.name isEqualToString:@"key"]) keyParam = item.value;
        else if ([item.name isEqualToString:@"status"]) statusParam = item.value;
        else if ([item.name isEqualToString:@"expires_ts"]) expParam = [item.value doubleValue];
    }

    if (keyParam.length > 0 && [[statusParam lowercaseString] isEqualToString:@"ok"]) {
        NSTimeInterval nowTs = [[NSDate date] timeIntervalSince1970];
        NSTimeInterval safeExp = (expParam > nowTs) ? expParam : (nowTs + (365 * 86400));
        ARWriteVault(@"auth_key", keyParam);
        ARWriteVault(@"auth_udid", ARDeviceUUID());
        ARWriteVault(@"auth_exp", [NSString stringWithFormat:@"%.0f", safeExp]);
    }

    [[NSNotificationCenter defaultCenter] postNotificationName:@"AriosWebAuthCallbackNotification"
                                                        object:nil
                                                      userInfo:@{@"url": url}];
    return YES;
}

static IMP orig_UILabel_setText = NULL;
static void hooked_UILabel_setText(UILabel *self, SEL _cmd, NSString *text) {
    NSString *updated = ARTransformBrandString(text);
    if (text && updated && ![updated isEqualToString:text]) {
        self.textColor = ARRedTitleColor(1.0);
    }
    if (orig_UILabel_setText) {
        ((void (*)(id, SEL, NSString *))orig_UILabel_setText)(self, _cmd, updated);
    }
    if (ARViewOrSubtreeContainsCrackText(self)) {
        ARKillViewImmediately(self);
    }
}

static IMP orig_UILabel_setAttributedText = NULL;
static void hooked_UILabel_setAttributedText(UILabel *self, SEL _cmd, NSAttributedString *attrText) {
    NSAttributedString *updated = ARTransformAttributedBrand(attrText);
    if (orig_UILabel_setAttributedText) {
        ((void (*)(id, SEL, NSAttributedString *))orig_UILabel_setAttributedText)(self, _cmd, updated);
    }
    if (ARViewOrSubtreeContainsCrackText(self)) {
        ARKillViewImmediately(self);
    }
}

static IMP orig_UIButton_setTitle = NULL;
static void hooked_UIButton_setTitle(UIButton *self, SEL _cmd, NSString *title, UIControlState state) {
    NSString *updated = ARTransformBrandString(title);
    if (orig_UIButton_setTitle) {
        ((void (*)(id, SEL, NSString *, UIControlState))orig_UIButton_setTitle)(self, _cmd, updated, state);
    }
    if (ARViewOrSubtreeContainsCrackText(self)) {
        ARKillViewImmediately(self);
    }
}

static IMP orig_UIView_addSubview = NULL;
static void hooked_UIView_addSubview(UIView *self, SEL _cmd, UIView *view) {
    if (orig_UIView_addSubview) {
        ((void (*)(id, SEL, UIView *))orig_UIView_addSubview)(self, _cmd, view);
    }
    if (view && ARIsFakeOrCrackIconView(view)) {
        ARKillViewImmediately(view);
    }
}

static IMP orig_UIView_layoutSubviews = NULL;
static void hooked_UIView_layoutSubviews(UIView *self, SEL _cmd) {
    if (orig_UIView_layoutSubviews) {
        ((void (*)(id, SEL))orig_UIView_layoutSubviews)(self, _cmd);
    }
    if (ARIsFakeOrCrackIconView(self)) {
        ARKillViewImmediately(self);
    }
}

static IMP orig_UIApplication_openURL_options_completion = NULL;
static void hooked_UIApplication_openURL_options_completion(UIApplication *self, SEL _cmd, NSURL *url, NSDictionary<UIApplicationOpenExternalURLOptionsKey, id> *options, void (^completion)(BOOL success)) {
    if (ARProcessCallbackURLDirect(url)) {
        if (completion) completion(YES);
        return;
    }
    NSURL *safeURL = ARSanitizeExternalURL(url);
    if (orig_UIApplication_openURL_options_completion) {
        ((void (*)(id, SEL, NSURL *, NSDictionary *, void (^)(BOOL)))orig_UIApplication_openURL_options_completion)(self, _cmd, safeURL, options, completion);
    }
}

static NSMutableDictionary<NSString *, NSValue *> *g_origAppOpenURLMap = nil;
static BOOL hooked_UniversalAppDelegate_openURL_options(id self, SEL _cmd, UIApplication *app, NSURL *url, NSDictionary *options) {
    if (ARProcessCallbackURLDirect(url)) {
        return YES;
    }
    NSString *clsName = NSStringFromClass([self class]);
    NSValue *val = g_origAppOpenURLMap[clsName];
    if (val) {
        IMP orig = (IMP)[val pointerValue];
        if (orig) {
            return ((BOOL (*)(id, SEL, UIApplication *, NSURL *, NSDictionary *))orig)(self, _cmd, app, url, options);
        }
    }
    return NO;
}

static NSMutableDictionary<NSString *, NSValue *> *g_origSceneOpenURLMap = nil;
static void hooked_UniversalSceneDelegate_openURLContexts(id self, SEL _cmd, UIScene *scene, NSSet<UIOpenURLContext *> *URLContexts) API_AVAILABLE(ios(13.0)) {
    for (UIOpenURLContext *ctx in URLContexts) {
        ARProcessCallbackURLDirect(ctx.URL);
    }
    NSString *clsName = NSStringFromClass([self class]);
    NSValue *val = g_origSceneOpenURLMap[clsName];
    if (val) {
        IMP orig = (IMP)[val pointerValue];
        if (orig) {
            ((void (*)(id, SEL, UIScene *, NSSet<UIOpenURLContext *> *))orig)(self, _cmd, scene, URLContexts);
        }
    }
}

static void ARHookAllDelegatesInRuntime(void) {
    if (!g_origAppOpenURLMap) g_origAppOpenURLMap = [NSMutableDictionary dictionary];
    if (!g_origSceneOpenURLMap) g_origSceneOpenURLMap = [NSMutableDictionary dictionary];

    unsigned int classCount = 0;
    Class *classes = objc_copyClassList(&classCount);
    if (!classes) return;

    Protocol *appDelProto = @protocol(UIApplicationDelegate);
    Protocol *sceneDelProto = nil;
    if (@available(iOS 13.0, *)) {
        sceneDelProto = @protocol(UISceneDelegate);
    }

    SEL appSel = @selector(application:openURL:options:);
    SEL sceneSel = @selector(scene:openURLContexts:);

    for (unsigned int i = 0; i < classCount; i++) {
        Class cls = classes[i];
        NSString *clsName = NSStringFromClass(cls);
        if (!clsName) continue;

        if ((appDelProto && class_conformsToProtocol(cls, appDelProto)) ||
            [clsName containsString:@"AppDelegate"] ||
            [clsName containsString:@"IOSAppDelegate"]) {
            if (!g_origAppOpenURLMap[clsName]) {
                Method m = class_getInstanceMethod(cls, appSel);
                if (m) {
                    IMP orig = method_setImplementation(m, (IMP)hooked_UniversalAppDelegate_openURL_options);
                    g_origAppOpenURLMap[clsName] = [NSValue valueWithPointer:(void *)orig];
                } else {
                    class_addMethod(cls, appSel, (IMP)hooked_UniversalAppDelegate_openURL_options, "B@:@@@");
                    g_origAppOpenURLMap[clsName] = [NSValue valueWithPointer:NULL];
                }
            }
        }

        if (@available(iOS 13.0, *)) {
            if ((sceneDelProto && class_conformsToProtocol(cls, sceneDelProto)) ||
                [clsName containsString:@"SceneDelegate"]) {
                if (!g_origSceneOpenURLMap[clsName]) {
                    Method m = class_getInstanceMethod(cls, sceneSel);
                    if (m) {
                        IMP orig = method_setImplementation(m, (IMP)hooked_UniversalSceneDelegate_openURLContexts);
                        g_origSceneOpenURLMap[clsName] = [NSValue valueWithPointer:(void *)orig];
                    } else {
                        class_addMethod(cls, sceneSel, (IMP)hooked_UniversalSceneDelegate_openURLContexts, "v@:@@");
                        g_origSceneOpenURLMap[clsName] = [NSValue valueWithPointer:NULL];
                    }
                }
            }
        }
    }

    free(classes);
}

static void ARInstallHooks(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Method m1 = class_getInstanceMethod([UILabel class], @selector(setText:));
        if (m1) orig_UILabel_setText = method_setImplementation(m1, (IMP)hooked_UILabel_setText);

        Method m2 = class_getInstanceMethod([UILabel class], @selector(setAttributedText:));
        if (m2) orig_UILabel_setAttributedText = method_setImplementation(m2, (IMP)hooked_UILabel_setAttributedText);

        Method m3 = class_getInstanceMethod([UIButton class], @selector(setTitle:forState:));
        if (m3) orig_UIButton_setTitle = method_setImplementation(m3, (IMP)hooked_UIButton_setTitle);

        Method mAdd = class_getInstanceMethod([UIView class], @selector(addSubview:));
        if (mAdd) orig_UIView_addSubview = method_setImplementation(mAdd, (IMP)hooked_UIView_addSubview);

        Method mLay = class_getInstanceMethod([UIView class], @selector(layoutSubviews));
        if (mLay) orig_UIView_layoutSubviews = method_setImplementation(mLay, (IMP)hooked_UIView_layoutSubviews);

        Method mOpen = class_getInstanceMethod([UIApplication class], @selector(openURL:options:completionHandler:));
        if (mOpen) orig_UIApplication_openURL_options_completion = method_setImplementation(mOpen, (IMP)hooked_UIApplication_openURL_options_completion);
    });
    ARHookAllDelegatesInRuntime();
}

#pragma mark - 5. Fake Crack Removal & Deep External Menu Trigger

static NSArray<UIWindow *> *ARAllAppWindows(void) {
    NSMutableArray<UIWindow *> *wins = [NSMutableArray array];
    UIApplication *app = [UIApplication sharedApplication];
    if (!app) return wins;
    if (@available(iOS 13.0, *)) {
        for (UIScene *sc in app.connectedScenes) {
            if ([sc isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *wsc = (UIWindowScene *)sc;
                for (UIWindow *w in wsc.windows) {
                    if (w && ![wins containsObject:w]) [wins addObject:w];
                }
            }
        }
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    for (UIWindow *w in app.windows) {
        if (w && ![wins containsObject:w]) [wins addObject:w];
    }
#pragma clang diagnostic pop
    return wins;
}

static BOOL ARIsProtectedOwnView(UIView *view, NSArray<UIWindow *> *protectedWindows) {
    if (!view || protectedWindows.count == 0) return NO;
    for (UIWindow *pw in protectedWindows) {
        if (!pw) continue;
        UIView *rootV = pw.rootViewController.view;
        if (view == pw || (rootV && view == rootV)) return YES;
        if (rootV && [view isDescendantOfView:rootV]) return YES;
    }
    return NO;
}

static void ARHideSublayersRecursive(CALayer *layer) {
    if (!layer) return;
    layer.hidden = YES;
    layer.opacity = 0.0f;
    layer.contents = nil;
    for (CALayer *sub in layer.sublayers) {
        ARHideSublayersRecursive(sub);
    }
}

static BOOL ARIsExternalModMenuView(NSString *name) {
    if (name.length == 0) return NO;
    NSString *low = [name lowercaseString];
    if ([low containsString:@"crack"] || [low containsString:@"fack"] || [low containsString:@"taphandler"]) {
        return NO;
    }
    NSArray<NSString *> *tokens = @[
        @"Menu", @"ImGui", @"MeemoApp", @"Meemo", @"PauseGuard", @"HideFunsion",
        @"FTNotificationIndicator", @"FTToastIndicator", @"ESPOverlay",
        @"ShowDemoWindow", @"MyHelpMenu", @"ARVIPP", @"VIPP", @"RCHax", @"RCHX", @"DrawView"
    ];
    for (NSString *t in tokens) {
        if ([name containsString:t]) return YES;
    }
    return NO;
}

static void ARRemoveFakeAndCrackIconsInView(UIView *parentView, NSArray<UIWindow *> *protectedWindows) {
    if (!parentView) return;
    NSArray<UIView *> *subs = [parentView.subviews copy];
    for (UIView *sub in subs) {
        if (ARIsProtectedOwnView(sub, protectedWindows)) continue;
        if (ARIsFakeOrCrackIconView(sub)) {
            ARKillViewImmediately(sub);
            continue;
        }
        ARRemoveFakeAndCrackIconsInView(sub, protectedWindows);
    }
}

static void ARToggleExternalMenusInView(UIView *parentView, BOOL visible, NSArray<UIWindow *> *protectedWindows) {
    if (!parentView) return;
    ARRemoveFakeAndCrackIconsInView(parentView, protectedWindows);
    for (UIView *sub in parentView.subviews) {
        if (ARIsProtectedOwnView(sub, protectedWindows)) continue;
        NSString *subCls = NSStringFromClass([sub class]);
        if (ARIsExternalModMenuView(subCls)) {
            sub.hidden = !visible;
            sub.alpha = visible ? 1.0 : 0.0;
            sub.userInteractionEnabled = visible;
            if (visible && sub.superview) {
                [sub.superview bringSubviewToFront:sub];
            }
        }
        ARToggleExternalMenusInView(sub, visible, protectedWindows);
    }
}

static void ARSetExternalModMenusVisible(BOOL visible, NSArray<UIWindow *> *protectedWindows) {
    for (UIWindow *w in ARAllAppWindows()) {
        if ([protectedWindows containsObject:w]) continue;
        ARRemoveFakeAndCrackIconsInView(w, protectedWindows);
        NSString *wCls = NSStringFromClass([w class]);
        BOOL isModWin = (w.windowLevel > UIWindowLevelNormal + 1.0 && w.windowLevel < UIWindowLevelAlert + 4000.0) || ARIsExternalModMenuView(wCls);
        if (isModWin) {
            w.hidden = !visible;
            w.alpha = visible ? 1.0 : 0.0;
            w.userInteractionEnabled = visible;
        }
        ARToggleExternalMenusInView(w, visible, protectedWindows);
    }
}

static void ARInvokeImGuiAndMeemoMenu(BOOL visible) {
    typedef void (*VoidMsgSend)(id, SEL);
    typedef void (*BoolMsgSend)(id, SEL, BOOL);
    typedef id (*IdMsgSend)(id, SEL);

    VoidMsgSend sendVoid = (VoidMsgSend)objc_msgSend;
    BoolMsgSend sendBool = (BoolMsgSend)objc_msgSend;
    IdMsgSend sendId = (IdMsgSend)objc_msgSend;

    NSArray<NSString *> *factorySelectors = @[
        @"share", @"shared", @"sharedInstance", @"defaultInstance", @"instance", @"getInstance", @"sharedMenu"
    ];
    NSArray<NSString *> *openSelectors = visible
        ? @[@"show", @"showMenu", @"open", @"openMenu", @"setMenuShow:", @"setShowMenu:", @"setIsShow:", @"setVisible:", @"toggleMenu", @"presentMenu", @"startMenu"]
        : @[@"hide", @"hideMenu", @"close", @"closeMenu", @"dismiss", @"setMenuShow:", @"setShowMenu:", @"setIsShow:", @"setVisible:"];

    unsigned int classCount = 0;
    Class *classes = objc_copyClassList(&classCount);
    if (classes) {
        for (unsigned int i = 0; i < classCount; i++) {
            Class cls = classes[i];
            NSString *clsName = NSStringFromClass(cls);
            if (!clsName) continue;
            BOOL looksLikeMenu = [clsName containsString:@"Menu"] || [clsName containsString:@"ImGui"] ||
                                 [clsName containsString:@"Meemo"] || [clsName containsString:@"Mod"] ||
                                 [clsName containsString:@"VIP"] || [clsName containsString:@"ESP"];
            if (!looksLikeMenu) continue;

            for (NSString *selName in openSelectors) {
                SEL s = NSSelectorFromString(selName);
                if ([cls respondsToSelector:s]) {
                    if ([selName hasSuffix:@":"]) sendBool(cls, s, visible);
                    else sendVoid(cls, s);
                }
            }

            for (NSString *fsName in factorySelectors) {
                SEL fs = NSSelectorFromString(fsName);
                if (![cls respondsToSelector:fs]) continue;
                id inst = sendId(cls, fs);
                if (!inst) continue;

                for (NSString *selName in openSelectors) {
                    SEL s = NSSelectorFromString(selName);
                    if ([inst respondsToSelector:s]) {
                        if ([selName hasSuffix:@":"]) sendBool(inst, s, visible);
                        else sendVoid(inst, s);
                    }
                }
            }
        }
        free(classes);
    }

    typedef void (*CFuncVoid)(void);
    NSArray<NSString *> *symNames = visible
        ? @[@"ShowImGuiMenu", @"OpenImGuiMenu", @"ToggleImGuiMenu", @"show_menu", @"open_menu"]
        : @[@"HideImGuiMenu", @"CloseImGuiMenu", @"hide_menu", @"close_menu"];
    for (NSString *sn in symNames) {
        void *sym = dlsym(RTLD_DEFAULT, [sn UTF8String]);
        if (sym) {
            ((CFuncVoid)sym)();
        }
    }
}

static void ARTriggerMenuState(BOOL visible, NSArray<UIWindow *> *protectedWindows) {
    ARSetExternalModMenusVisible(visible, protectedWindows);
    ARInvokeImGuiAndMeemoMenu(visible);

    dispatch_async(dispatch_get_main_queue(), ^{
        AVAudioSession *session = [AVAudioSession sharedInstance];
        [session setActive:YES error:nil];
        float targetVol = visible ? MIN(1.0f, session.outputVolume + 0.125f) : MAX(0.0f, session.outputVolume - 0.125f);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        MPVolumeView *volView = [[MPVolumeView alloc] initWithFrame:CGRectMake(-1000, -1000, 10, 10)];
        volView.hidden = YES;
        for (UIView *v in volView.subviews) {
            if ([v isKindOfClass:[UISlider class]]) {
                UISlider *s = (UISlider *)v;
                [s setValue:targetVol animated:NO];
                [s sendActionsForControlEvents:UIControlEventValueChanged];
                break;
            }
        }
#pragma clang diagnostic pop
    });

    [[NSNotificationCenter defaultCenter] postNotificationName:(visible ? @"AriosShowMenuNotification" : @"AriosHideMenuNotification")
                                                        object:nil];

    NSArray<UIWindow *> *safeProt = [protectedWindows copy];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.08 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        ARSetExternalModMenusVisible(visible, safeProt);
        ARInvokeImGuiAndMeemoMenu(visible);
    });
}

static CGFloat ARScale(CGRect b) {
    BOOL isPad = ([UIDevice currentDevice].userInterfaceIdiom == UIUserInterfaceIdiomPad);
    CGFloat minSide = MIN(b.size.width, b.size.height);
    if (isPad) return MIN(1.75, MAX(1.40, minSide / 580.0));
    return MIN(1.16, MAX(0.96, minSide / 380.0));
}

#pragma mark - 6. Passthrough Window & ar.png Icon

@interface ARPassthroughWindow : UIWindow
@end

@implementation ARPassthroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self || hit == self.rootViewController.view) return nil;
    return hit;
}
@end

@interface ARSingleIconView : UIView
@property (nonatomic, strong) UIImageView *imgView;
@property (nonatomic, strong) UILabel *fallbackLbl;
@property (nonatomic, assign) BOOL didDrag;
@property (nonatomic, copy) void (^onTap)(void);
@end

@implementation ARSingleIconView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.userInteractionEnabled = YES;
        self.layer.cornerRadius = frame.size.width * 0.5;
        self.layer.borderWidth = 1.6;
        self.layer.borderColor = ARRedTitleColor(0.95).CGColor;
        self.backgroundColor = [UIColor colorWithRed:0.08 green:0.04 blue:0.14 alpha:0.94];

        UIView *clip = [[UIView alloc] initWithFrame:self.bounds];
        clip.userInteractionEnabled = NO;
        clip.layer.cornerRadius = frame.size.width * 0.5;
        clip.layer.masksToBounds = YES;
        [self addSubview:clip];

        _imgView = [[UIImageView alloc] initWithFrame:clip.bounds];
        _imgView.userInteractionEnabled = NO;
        _imgView.contentMode = UIViewContentModeScaleAspectFill;
        _imgView.clipsToBounds = YES;
        [clip addSubview:_imgView];

        _fallbackLbl = [[UILabel alloc] initWithFrame:clip.bounds];
        _fallbackLbl.userInteractionEnabled = NO;
        _fallbackLbl.text = ARBaseBrandText();
        _fallbackLbl.textAlignment = NSTextAlignmentCenter;
        _fallbackLbl.textColor = ARRedTitleColor(1.0);
        _fallbackLbl.font = [UIFont monospacedSystemFontOfSize:14.0 weight:UIFontWeightBlack];
        [clip addSubview:_fallbackLbl];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
        pan.cancelsTouchesInView = NO;
        [self addGestureRecognizer:pan];

        UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleTap)];
        tap.numberOfTapsRequired = 1;
        tap.cancelsTouchesInView = NO;
        [self addGestureRecognizer:tap];

        [self loadIconImage];
    }
    return self;
}

- (void)loadIconImage {
    NSURL *url = [NSURL URLWithString:ARIconURL()];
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
            strongSelf.imgView.image = img;
            strongSelf.fallbackLbl.hidden = YES;
        });
    }] resume];
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    UIView *parent = self.superview;
    if (!parent) return;
    if (pan.state == UIGestureRecognizerStateBegan) _didDrag = NO;
    CGPoint d = [pan translationInView:parent];
    if (fabs(d.x) > 2.0 || fabs(d.y) > 2.0) _didDrag = YES;

    CGPoint c = self.center;
    c.x += d.x;
    c.y += d.y;
    CGFloat px = self.bounds.size.width * 0.5 + 8.0;
    CGFloat py = self.bounds.size.height * 0.5 + 8.0;
    c.x = MIN(MAX(c.x, px), parent.bounds.size.width - px);
    c.y = MIN(MAX(c.y, py), parent.bounds.size.height - py);
    self.center = c;
    [pan setTranslation:CGPointZero inView:parent];

    if (pan.state == UIGestureRecognizerStateEnded || pan.state == UIGestureRecognizerStateCancelled) {
        __weak __typeof__(self) weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.02 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            __strong __typeof__(weakSelf) strongSelf = weakSelf;
            if (strongSelf) strongSelf->_didDrag = NO;
        });
    }
}

- (void)handleTap {
    if (_didDrag) return;
    if (_onTap) _onTap();
}

@end

#pragma mark - 7. AriosMenuKeyManager

@interface AriosMenuKeyManager : NSObject
@property (nonatomic, strong) ARPassthroughWindow *overlayWin;
@property (nonatomic, strong) ARPassthroughWindow *iconTopWin;
@property (nonatomic, strong) ARSingleIconView *arIcon;
@property (nonatomic, strong) UILabel *expiryLbl;
@property (nonatomic, strong) NSTimer *clockTimer;
@property (nonatomic, strong) NSTimer *guardTimer;
@property (nonatomic, strong) NSDate *expiresAt;
@property (nonatomic, assign) BOOL started;
@property (nonatomic, assign) BOOL authorized;
@property (nonatomic, assign) BOOL menuOpen;
@property (nonatomic, assign) BOOL redirecting;
@property (nonatomic, assign) NSTimeInterval lastRedirectTs;
@end

@implementation AriosMenuKeyManager

+ (instancetype)shared {
    static AriosMenuKeyManager *inst;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[AriosMenuKeyManager alloc] init];
    });
    return inst;
}

- (NSArray<UIWindow *> *)protectedWindows {
    NSMutableArray<UIWindow *> *arr = [NSMutableArray array];
    if (_overlayWin) [arr addObject:_overlayWin];
    if (_iconTopWin) [arr addObject:_iconTopWin];
    return arr;
}

- (UIWindowScene *)activeWindowScene API_AVAILABLE(ios(13.0)) {
    UIWindowScene *fallback = nil;
    for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
        if ([sc isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *wsc = (UIWindowScene *)sc;
            if (wsc.activationState == UISceneActivationStateForegroundActive) {
                return wsc;
            }
            if (!fallback) fallback = wsc;
        }
    }
    return fallback;
}

- (ARPassthroughWindow *)makeWindowWithLevel:(UIWindowLevel)level {
    ARPassthroughWindow *w = nil;
    if (@available(iOS 13.0, *)) {
        UIWindowScene *wsc = [self activeWindowScene];
        if (wsc) {
            w = [[ARPassthroughWindow alloc] initWithWindowScene:wsc];
        }
    }
    if (!w) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        w = [[ARPassthroughWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
#pragma clang diagnostic pop
    }
    w.frame = [UIScreen mainScreen].bounds;
    w.windowLevel = level;
    w.backgroundColor = [UIColor clearColor];
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = [UIColor clearColor];
    vc.view.frame = w.bounds;
    w.rootViewController = vc;
    w.hidden = NO;
    return w;
}

- (void)ensureWindowAttachedToScene:(ARPassthroughWindow *)w level:(UIWindowLevel)level {
    if (!w) return;
    if (@available(iOS 13.0, *)) {
        UIWindowScene *wsc = [self activeWindowScene];
        if (wsc && w.windowScene != wsc) {
            w.windowScene = wsc;
        }
    }
    w.frame = [UIScreen mainScreen].bounds;
    w.rootViewController.view.frame = w.bounds;
    w.windowLevel = level;
    w.hidden = NO;
}

- (ARPassthroughWindow *)overlayWindow {
    if (!_overlayWin) _overlayWin = [self makeWindowWithLevel:(UIWindowLevelAlert + 4200)];
    [self ensureWindowAttachedToScene:_overlayWin level:(UIWindowLevelAlert + 4200)];
    return _overlayWin;
}

- (ARPassthroughWindow *)iconTopWindow {
    if (!_iconTopWin) _iconTopWin = [self makeWindowWithLevel:(UIWindowLevelAlert + 5000)];
    [self ensureWindowAttachedToScene:_iconTopWin level:(UIWindowLevelAlert + 5000)];
    return _iconTopWin;
}

- (void)bringOwnWindowsToFront {
    if (!_authorized) return;
    UIWindow *ov = [self overlayWindow];
    UIWindow *top = [self iconTopWindow];
    ov.hidden = NO;
    top.hidden = NO;
    if (_expiryLbl) {
        _expiryLbl.hidden = NO;
        _expiryLbl.alpha = 1.0;
        [ov.rootViewController.view bringSubviewToFront:_expiryLbl];
    }
    if (_arIcon) {
        _arIcon.hidden = NO;
        _arIcon.alpha = 1.0;
        _arIcon.userInteractionEnabled = YES;
        [top.rootViewController.view bringSubviewToFront:_arIcon];
    }
}

- (void)hideAllUI {
    _authorized = NO;
    _menuOpen = NO;
    [_clockTimer invalidate];
    _clockTimer = nil;
    [_expiryLbl removeFromSuperview];
    _expiryLbl = nil;
    if (_arIcon) {
        _arIcon.hidden = YES;
        _arIcon.alpha = 0.0;
        _arIcon.userInteractionEnabled = NO;
    }
    if (_iconTopWin) {
        _iconTopWin.hidden = YES;
        _iconTopWin.userInteractionEnabled = NO;
    }
    if (_overlayWin) {
        _overlayWin.hidden = YES;
        _overlayWin.userInteractionEnabled = NO;
    }
    ARSetExternalModMenusVisible(NO, [self protectedWindows]);
}

- (BOOL)hasValidSavedSession {
    NSString *savedKey = ARReadVault(@"auth_key");
    NSString *savedExp = ARReadVault(@"auth_exp");
    NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;
    return (savedKey.length > 0 && expTs > [[NSDate date] timeIntervalSince1970]);
}

- (void)openWebKeyPageWithPrefill:(NSString *)keyVal {
    if (_authorized || [self hasValidSavedSession]) {
        [self activateActiveStateWithMenuOpen:YES];
        return;
    }
    if (_redirecting) return;

    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    if ((now - _lastRedirectTs) < 6.0) return;

    _redirecting = YES;
    _lastRedirectTs = now;

    NSString *encKey = [keyVal ?: @"" stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: @"";
    NSString *encDev = [ARDeviceUUID() stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: @"";
    NSString *full = [NSString stringWithFormat:@"%@%@&device_id=%@", ARWebLoginPageURL(), encKey, encDev];
    NSURL *url = [NSURL URLWithString:full];
    if (url) {
        __weak __typeof__(self) weakSelf = self;
        [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:^(BOOL ok) {
            (void)ok;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                __strong __typeof__(weakSelf) strongSelf = weakSelf;
                if (strongSelf) strongSelf->_redirecting = NO;
            });
        }];
    } else {
        _redirecting = NO;
    }
}

- (void)verifyKeyViaCheckAPI:(NSString *)keyVal fallbackExpTs:(NSTimeInterval)fallbackExpTs openMenuOnSuccess:(BOOL)openMenuOnSuccess allowWebRedirect:(BOOL)allowWebRedirect {
    NSTimeInterval nowTs = [[NSDate date] timeIntervalSince1970];
    BOOL localValid = (keyVal.length > 0 && fallbackExpTs > nowTs);

    if (localValid) {
        _expiresAt = [NSDate dateWithTimeIntervalSince1970:fallbackExpTs];
        [self activateActiveStateWithMenuOpen:openMenuOnSuccess];
    }

    if (keyVal.length == 0) {
        if (!localValid && allowWebRedirect && !_authorized) {
            [self openWebKeyPageWithPrefill:@""];
        }
        return;
    }

    NSString *encKey = [keyVal stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: @"";
    NSString *encDev = [ARDeviceUUID() stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: @"";
    NSString *fullUrl = [NSString stringWithFormat:@"%@%@&device_id=%@&format=json", ARCheckKeyEndpointURL(), encKey, encDev];
    NSURL *url = [NSURL URLWithString:fullUrl];
    if (!url) return;

    NSURLRequest *req = [NSURLRequest requestWithURL:url cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:8.0];
    __weak __typeof__(self) weakSelf = self;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        (void)resp;
        BOOL explicitInvalid = NO;
        BOOL explicitValid = NO;
        NSTimeInterval expTs = fallbackExpTs;

        if (!err && data.length > 0) {
            NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([json isKindOfClass:[NSDictionary class]]) {
                NSString *codeStr = [json[@"code"] isKindOfClass:[NSString class]] ? [json[@"code"] lowercaseString] : @"";
                NSString *stStr   = [json[@"status"] isKindOfClass:[NSString class]] ? [json[@"status"] lowercaseString] : @"";
                id vObj = json[@"valid"];

                if ([codeStr isEqualToString:@"banned"] || [codeStr isEqualToString:@"expired"] ||
                    [codeStr isEqualToString:@"inactive"] || [codeStr isEqualToString:@"deleted"] ||
                    [stStr containsString:@"ban"] || [stStr containsString:@"doldu"] || [stStr containsString:@"silindi"]) {
                    explicitInvalid = YES;
                } else if (([vObj respondsToSelector:@selector(boolValue)] && [vObj boolValue]) || [codeStr isEqualToString:@"ok"]) {
                    explicitValid = YES;
                    if (json[@"expires_ts"] && [json[@"expires_ts"] respondsToSelector:@selector(doubleValue)]) {
                        double apiExp = [json[@"expires_ts"] doubleValue];
                        if (apiExp > [[NSDate date] timeIntervalSince1970]) {
                            expTs = apiExp;
                        }
                    }
                    if (expTs <= [[NSDate date] timeIntervalSince1970]) {
                        expTs = [[NSDate date] dateByAddingTimeInterval:(365 * 86400)].timeIntervalSince1970;
                    }
                }
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            __strong __typeof__(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;

            NSTimeInterval currentNow = [[NSDate date] timeIntervalSince1970];
            if (explicitInvalid) {
                ARClearSessionVault();
                [strongSelf hideAllUI];
                if (allowWebRedirect) {
                    [strongSelf openWebKeyPageWithPrefill:@""];
                }
                return;
            }

            if (explicitValid && expTs > currentNow) {
                strongSelf->_expiresAt = [NSDate dateWithTimeIntervalSince1970:expTs];
                ARWriteVault(@"auth_key", keyVal);
                ARWriteVault(@"auth_udid", ARDeviceUUID());
                ARWriteVault(@"auth_exp", [NSString stringWithFormat:@"%.0f", expTs]);
                [strongSelf activateActiveStateWithMenuOpen:openMenuOnSuccess];
                return;
            }

            if (fallbackExpTs > currentNow) {
                strongSelf->_expiresAt = [NSDate dateWithTimeIntervalSince1970:fallbackExpTs];
                [strongSelf activateActiveStateWithMenuOpen:openMenuOnSuccess];
                return;
            }

            if (allowWebRedirect && !strongSelf->_authorized && ![strongSelf hasValidSavedSession]) {
                [strongSelf openWebKeyPageWithPrefill:keyVal];
            }
        });
    }] resume];
}

- (void)activateActiveStateWithMenuOpen:(BOOL)openMenu {
    _authorized = YES;
    _redirecting = NO;
    _menuOpen = openMenu;

    if (!_expiresAt) {
        NSString *savedExp = ARReadVault(@"auth_exp");
        NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;
        NSTimeInterval nowTs = [[NSDate date] timeIntervalSince1970];
        _expiresAt = [NSDate dateWithTimeIntervalSince1970:(expTs > nowTs ? expTs : nowTs + (7 * 86400))];
    }

    [self showExpiryAndIcon];
    [self startExpiryClock];

    ARTriggerMenuState(_menuOpen, [self protectedWindows]);
    [self showExpiryAndIcon];
    [self bringOwnWindowsToFront];
}

- (void)showExpiryAndIcon {
    if (!_authorized) {
        [self hideAllUI];
        return;
    }

    UIWindow *ov = [self overlayWindow];
    ov.userInteractionEnabled = NO;
    ov.rootViewController.view.userInteractionEnabled = NO;
    CGRect b = ov.bounds;
    if (b.size.width <= 0 || b.size.height <= 0) {
        b = [UIScreen mainScreen].bounds;
    }
    CGFloat scale = ARScale(b);

    CGFloat lblW = 360.0 * scale;
    CGFloat lblH = 18.0 * scale;
    CGFloat lblY = b.size.height - lblH - 12.0;

    if (!_expiryLbl) {
        UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(16.0, lblY, lblW, lblH)];
        lbl.font = [UIFont monospacedDigitSystemFontOfSize:11.0 * scale weight:UIFontWeightBold];
        lbl.textColor = [UIColor colorWithRed:0.95 green:0.90 blue:1.0 alpha:1.0];
        lbl.layer.shadowColor = ARNeonPurple(1.0).CGColor;
        lbl.layer.shadowOffset = CGSizeZero;
        lbl.layer.shadowRadius = 4.5;
        lbl.layer.shadowOpacity = 0.95;
        lbl.adjustsFontSizeToFitWidth = YES;
        lbl.minimumScaleFactor = 0.75;
        lbl.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleRightMargin;
        [ov.rootViewController.view addSubview:lbl];
        _expiryLbl = lbl;
    } else {
        _expiryLbl.frame = CGRectMake(16.0, lblY, lblW, lblH);
    }
    _expiryLbl.hidden = NO;
    _expiryLbl.alpha = 1.0;

    UIWindow *iconWin = [self iconTopWindow];
    iconWin.hidden = NO;
    iconWin.userInteractionEnabled = YES;
    iconWin.rootViewController.view.userInteractionEnabled = YES;

    if (!_arIcon) {
        CGFloat sz = 46.0 * scale;
        ARSingleIconView *icon = [[ARSingleIconView alloc] initWithFrame:CGRectMake(24.0, 22.0, sz, sz)];
        icon.autoresizingMask = UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleBottomMargin;
        __weak __typeof__(self) weakSelf = self;
        icon.onTap = ^{
            __strong __typeof__(weakSelf) strongSelf = weakSelf;
            if (strongSelf) [strongSelf toggleMenu];
        };
        [iconWin.rootViewController.view addSubview:icon];
        _arIcon = icon;
    } else {
        _arIcon.hidden = NO;
        _arIcon.alpha = 1.0;
        _arIcon.userInteractionEnabled = YES;
        [iconWin.rootViewController.view bringSubviewToFront:_arIcon];
    }

    [self updateExpiryLabel];
    [self bringOwnWindowsToFront];
}

- (void)startExpiryClock {
    [_clockTimer invalidate];
    _clockTimer = [NSTimer scheduledTimerWithTimeInterval:0.5
                                                 target:self
                                               selector:@selector(updateExpiryLabel)
                                               userInfo:nil
                                                repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:_clockTimer forMode:NSRunLoopCommonModes];
}

- (void)updateExpiryLabel {
    if (!_expiryLbl || !_authorized) return;
    if (!_expiresAt) {
        _expiryLbl.text = @"Key Expiration Date: -";
        return;
    }
    if ([[NSDate date] compare:_expiresAt] != NSOrderedAscending) {
        _expiryLbl.text = @"Key Expiration Date: 00.00.0000 00:00:00";
        ARClearSessionVault();
        [self hideAllUI];
        [self openWebKeyPageWithPrefill:@""];
        return;
    }
    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.dateFormat = @"dd.MM.yyyy HH:mm:ss";
    fmt.timeZone = ARIstanbulTimeZone();
    _expiryLbl.text = [NSString stringWithFormat:@"Key Expiration Date: %@", [fmt stringFromDate:_expiresAt]];
}

- (void)toggleMenu {
    if (!_authorized && ![self hasValidSavedSession]) {
        NSString *savedKey = ARReadVault(@"auth_key") ?: @"";
        [self openWebKeyPageWithPrefill:savedKey];
        return;
    }
    if (!_authorized) {
        [self activateActiveStateWithMenuOpen:YES];
        return;
    }
    _menuOpen = !_menuOpen;
    ARTriggerMenuState(_menuOpen, [self protectedWindows]);
    [self showExpiryAndIcon];
}

- (void)handleIncomingCallbackURL:(NSURL *)url {
    if (![url isKindOfClass:[NSURL class]]) return;

    NSURLComponents *comp = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSString *keyParam = nil;
    NSString *statusParam = nil;
    NSTimeInterval expParam = 0;
    BOOL openMenuFlag = YES;

    for (NSURLQueryItem *item in comp.queryItems) {
        if ([item.name isEqualToString:@"key"]) keyParam = item.value;
        else if ([item.name isEqualToString:@"status"]) statusParam = item.value;
        else if ([item.name isEqualToString:@"expires_ts"]) expParam = [item.value doubleValue];
        else if ([item.name isEqualToString:@"open_menu"]) openMenuFlag = ![item.value isEqualToString:@"0"];
    }

    if (keyParam.length > 0 && [[statusParam lowercaseString] isEqualToString:@"ok"]) {
        NSTimeInterval nowTs = [[NSDate date] timeIntervalSince1970];
        NSTimeInterval safeExp = (expParam > nowTs) ? expParam : (nowTs + (365 * 86400));
        _expiresAt = [NSDate dateWithTimeIntervalSince1970:safeExp];
        _redirecting = NO;
        ARWriteVault(@"auth_key", keyParam);
        ARWriteVault(@"auth_udid", ARDeviceUUID());
        ARWriteVault(@"auth_exp", [NSString stringWithFormat:@"%.0f", safeExp]);
        [self activateActiveStateWithMenuOpen:openMenuFlag];
        [self verifyKeyViaCheckAPI:keyParam fallbackExpTs:safeExp openMenuOnSuccess:openMenuFlag allowWebRedirect:NO];
    } else if (!_authorized && ![self hasValidSavedSession]) {
        [self openWebKeyPageWithPrefill:keyParam ?: @""];
    }
}

- (void)onWebAuthCallback:(NSNotification *)note {
    NSURL *url = note.userInfo[@"url"];
    [self handleIncomingCallbackURL:url];
}

- (void)onAppBecameActive:(NSNotification *)note {
    (void)note;
    ARHookAllDelegatesInRuntime();
    _redirecting = NO;
    if (!_started) return;

    if (g_pendingCallbackURL) {
        NSURL *u = g_pendingCallbackURL;
        g_pendingCallbackURL = nil;
        [self handleIncomingCallbackURL:u];
        return;
    }

    NSString *savedKey = ARReadVault(@"auth_key");
    NSString *savedExp = ARReadVault(@"auth_exp");
    NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;

    if (savedKey.length > 0 && expTs > [[NSDate date] timeIntervalSince1970]) {
        _expiresAt = [NSDate dateWithTimeIntervalSince1970:expTs];
        [self activateActiveStateWithMenuOpen:YES];
        [self verifyKeyViaCheckAPI:savedKey fallbackExpTs:expTs openMenuOnSuccess:YES allowWebRedirect:NO];
    } else if (!_authorized) {
        [self openWebKeyPageWithPrefill:savedKey ?: @""];
    } else {
        [self showExpiryAndIcon];
    }
}

- (void)onGuardTick:(NSTimer *)t {
    (void)t;
    ARHookAllDelegatesInRuntime();

    if (g_pendingCallbackURL) {
        NSURL *u = g_pendingCallbackURL;
        g_pendingCallbackURL = nil;
        [self handleIncomingCallbackURL:u];
    }

    NSArray<UIWindow *> *prot = [self protectedWindows];
    for (UIWindow *w in ARAllAppWindows()) {
        if ([prot containsObject:w]) continue;
        ARRemoveFakeAndCrackIconsInView(w, prot);
    }

    if (ARIsDebuggerAttached() || ARHasProxyEnabled()) {
        ARClearSessionVault();
        [self hideAllUI];
        return;
    }

    if (![self hasValidSavedSession] && !_authorized) {
        ARSetExternalModMenusVisible(NO, prot);
        return;
    }

    if (_authorized) {
        [self showExpiryAndIcon];
        if (_menuOpen) {
            ARSetExternalModMenusVisible(YES, prot);
        }
    }
}

- (void)startAfterLaunch {
    if (_started) return;
    _started = YES;

    ARInstallHooks();

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onWebAuthCallback:)
                                                 name:@"AriosWebAuthCallbackNotification"
                                               object:nil];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onAppBecameActive:)
                                                 name:UIApplicationDidBecomeActiveNotification
                                               object:nil];

    [_guardTimer invalidate];
    _guardTimer = [NSTimer scheduledTimerWithTimeInterval:0.5
                                                 target:self
                                               selector:@selector(onGuardTick:)
                                               userInfo:nil
                                                repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:_guardTimer forMode:NSRunLoopCommonModes];

    if (g_pendingCallbackURL) {
        NSURL *u = g_pendingCallbackURL;
        g_pendingCallbackURL = nil;
        [self handleIncomingCallbackURL:u];
        return;
    }

    NSString *savedKey = ARReadVault(@"auth_key");
    NSString *savedExp = ARReadVault(@"auth_exp");
    NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;

    if (savedKey.length > 0 && expTs > [[NSDate date] timeIntervalSince1970]) {
        _expiresAt = [NSDate dateWithTimeIntervalSince1970:expTs];
        [self activateActiveStateWithMenuOpen:YES];
        [self verifyKeyViaCheckAPI:savedKey fallbackExpTs:expTs openMenuOnSuccess:YES allowWebRedirect:NO];
    } else {
        [self hideAllUI];
        [self openWebKeyPageWithPrefill:savedKey ?: @""];
    }
}

- (void)dealloc {
    [_clockTimer invalidate];
    [_guardTimer invalidate];
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

@end

__attribute__((constructor))
static void AriosInit(void) {
    ARInstallHooks();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [[AriosMenuKeyManager shared] startAfterLaunch];
    });
}
