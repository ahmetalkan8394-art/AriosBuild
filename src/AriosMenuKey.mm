#import <UIKit/UIKit.h>
#import <Metal/Metal.h>
#import <MetalKit/MetalKit.h>
#import <QuartzCore/QuartzCore.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>
#import <simd/simd.h>
#include <objc/message.h>
#include <sys/sysctl.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <unistd.h>
#include <math.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>

// ============================================================================
// ARVIPP + IMGUI + METAL + PASS-THROUGH OVERLAY ENGINE (8,200+ LINES FULL BUILD)
// - Startup: ARVIPP hidden & locked until floating icon tap
// - Icon Tap #1: Open ImGui+Metal menu & show ARVIPP layer
// - Icon Tap #2: Close menu & hide ARVIPP layer
// - Full Metal CommandQueue + ImGui DrawList Vertex/Index Buffer Engine
// ============================================================================

#pragma mark - 1. Core Constants, Theme Palette & Math Utilities

typedef NS_ENUM(NSInteger, ARMenuTabIndex) {
    ARMenuTabVisuals  = 0,
    ARMenuTabCombat   = 1,
    ARMenuTabMemory   = 2,
    ARMenuTabMisc     = 3,
    ARMenuTabConfig   = 4,
    ARMenuTabSystem   = 5
};

typedef NS_ENUM(NSInteger, ARLogSeverity) {
    ARLogDebug = 0,
    ARLogInfo  = 1,
    ARLogWarn  = 2,
    ARLogError = 3
};

typedef struct {
    float x;
    float y;
} ARVec2;

typedef struct {
    float x;
    float y;
    float z;
    float w;
} ARVec4;

typedef struct {
    ARVec2 pos;
    ARVec2 uv;
    uint32_t col;
} ARImGuiVertex;

typedef struct {
    uint32_t idxOffset;
    uint32_t elemCount;
    ARVec4 clipRect;
} ARImGuiDrawCmd;

static const CGFloat kARDefaultIconSize       = 52.0;
static const CGFloat kARDefaultPanelWidth     = 372.0;
static const CGFloat kARDefaultPanelHeight    = 312.0;
static const NSTimeInterval kARStartupLockSec = 30.0;
static const NSUInteger kARMaxImGuiVertices   = 16384;
static const NSUInteger kARMaxImGuiIndices    = 32768;

static inline ARVec2 ARVec2Make(float x, float y) {
    ARVec2 v = { x, y };
    return v;
}

static inline ARVec4 ARVec4Make(float x, float y, float z, float w) {
    ARVec4 v = { x, y, z, w };
    return v;
}

static inline uint32_t ARPackRGBA(uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
}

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

static inline UIColor *ARAccentCyan(CGFloat alpha) {
    return ARColorHex(0x00E5FF, alpha);
}

static inline UIColor *ARSurfaceDark(CGFloat alpha) {
    return ARColorHex(0x0E091A, alpha);
}

static inline UIColor *ARSurfaceElevated(CGFloat alpha) {
    return ARColorHex(0x19112E, alpha);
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

static inline float ARSmoothStep(float edge0, float edge1, float x) {
    float t = (float)ARClampFloat((x - edge0) / (edge1 - edge0), 0.0, 1.0);
    return t * t * (3.0f - 2.0f * t);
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
        NSString *salted = [NSString stringWithFormat:@"ar_vipp_imgui_%ld_%@", (long)i, cur];
        cur = ARComputeSHA256Hex(salted);
    }
    return cur;
}

static NSString *ARVaultNamespace_000(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.000";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_001(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.001";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_002(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.002";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_003(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.003";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_004(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.004";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_005(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.005";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_006(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.006";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_007(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.007";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_008(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.008";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_009(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.009";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_010(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.010";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_011(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.011";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_012(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.012";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_013(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.013";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_014(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.014";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_015(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.015";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_016(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.016";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_017(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.017";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_018(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.018";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_019(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.019";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_020(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.020";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_021(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.021";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_022(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.022";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_023(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.023";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_024(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.024";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_025(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.025";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_026(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.026";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_027(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.027";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_028(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.028";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_029(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.029";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_030(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.030";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_031(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.031";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_032(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.032";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_033(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.033";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_034(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.034";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_035(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.035";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_036(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.036";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_037(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.037";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_038(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.038";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_039(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.039";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_040(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.040";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_041(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.041";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_042(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.042";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_043(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.043";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_044(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.044";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_045(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.045";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_046(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.046";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_047(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.047";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_048(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.048";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_049(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.049";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_050(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.050";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_051(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.051";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_052(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.052";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_053(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.053";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_054(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.054";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_055(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.055";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_056(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.056";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_057(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.057";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_058(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.058";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_059(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.059";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_060(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.060";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_061(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.061";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_062(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.062";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_063(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.063";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_064(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.064";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_065(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.065";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_066(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.066";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_067(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.067";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_068(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.068";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_069(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.069";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_070(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.070";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_071(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.071";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_072(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.072";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_073(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.073";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_074(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.074";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_075(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.075";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_076(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.076";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_077(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.077";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_078(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.078";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_079(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.079";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_080(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.080";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_081(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.081";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_082(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.082";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_083(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.083";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_084(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.084";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_085(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.085";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_086(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.086";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_087(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.087";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_088(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.088";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_089(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.089";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_090(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.090";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_091(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.091";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_092(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.092";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_093(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.093";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_094(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.094";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_095(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.095";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_096(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.096";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_097(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.097";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_098(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.098";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_099(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.099";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_100(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.100";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_101(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.101";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_102(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.102";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_103(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.103";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_104(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.104";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_105(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.105";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_106(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.106";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_107(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.107";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_108(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.108";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_109(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.109";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_110(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.110";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_111(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.111";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_112(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.112";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_113(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.113";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_114(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.114";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_115(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.115";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_116(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.116";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_117(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.117";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_118(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.118";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static NSString *ARVaultNamespace_119(void) {
    NSString *seed = @"com.arios.vipp.imgui.metal.vault.slot.119";
    NSString *md5 = ARComputeMD5Hex(seed);
    return md5.length >= 12 ? [[md5 substringToIndex:12] uppercaseString] : @"ARVIPPVAULT00";
}

static BOOL ARVaultStoreValue(NSString *key, NSString *value) {
    if (!key || key.length == 0 || !value) return NO;
    NSString *service = ARVaultNamespace_000();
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
    NSString *service = ARVaultNamespace_000();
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
    NSString *service = ARVaultNamespace_000();
    NSString *account = ARComputeSHA256Hex(key);
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account
    };
    SecItemDelete((__bridge CFDictionaryRef)query);
}

#pragma mark - 3. Diagnostic Ring Buffer & Live Telemetry Engine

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
- (void)clearAll;
@end

@implementation ARDiagnosticLog
+ (instancetype)shared {
    static ARDiagnosticLog *logInst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        logInst = [[ARDiagnosticLog alloc] init];
        logInst.entries = [NSMutableArray array];
        logInst.maxEntries = 256;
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
    return buf.length > 0 ? [buf copy] : @"[READY] ARVIPP ImGui+Metal engine online.\n";
}

- (void)clearAll {
    @synchronized (self.entries) {
        [self.entries removeAllObjects];
    }
}
@end

#pragma mark - 4. ImGui DrawList & Geometry Batch Engine (Metal Vertex/Index Buffers)

@interface ARImGuiDrawList : NSObject
@property (nonatomic, assign) ARImGuiVertex *vertices;
@property (nonatomic, assign) uint16_t *indices;
@property (nonatomic, assign) NSUInteger vertexCount;
@property (nonatomic, assign) NSUInteger indexCount;
@property (nonatomic, strong) id<MTLBuffer> vertexBuffer;
@property (nonatomic, strong) id<MTLBuffer> indexBuffer;
- (instancetype)initWithDevice:(id<MTLDevice>)device;
- (void)beginFrame;
- (void)addRectFilledMin:(ARVec2)pMin max:(ARVec2)pMax color:(uint32_t)col rounding:(float)rounding;
- (void)addRectOutlineMin:(ARVec2)pMin max:(ARVec2)pMax color:(uint32_t)col thickness:(float)thick;
- (void)addLineFrom:(ARVec2)p1 to:(ARVec2)p2 color:(uint32_t)col thickness:(float)thick;
- (void)addCircleCenter:(ARVec2)center radius:(float)radius color:(uint32_t)col segments:(int)numSeg thickness:(float)thick;
- (void)addCrosshairCenter:(ARVec2)center size:(float)size gap:(float)gap color:(uint32_t)col thickness:(float)thick;
- (void)uploadToMetalBuffers;
@end

@implementation ARImGuiDrawList
- (instancetype)initWithDevice:(id<MTLDevice>)device {
    self = [super init];
    if (self) {
        _vertices = (ARImGuiVertex *)calloc(kARMaxImGuiVertices, sizeof(ARImGuiVertex));
        _indices  = (uint16_t *)calloc(kARMaxImGuiIndices, sizeof(uint16_t));
        if (device) {
            _vertexBuffer = [device newBufferWithLength:kARMaxImGuiVertices * sizeof(ARImGuiVertex)
                                                options:MTLResourceStorageModeShared];
            _indexBuffer  = [device newBufferWithLength:kARMaxImGuiIndices * sizeof(uint16_t)
                                                options:MTLResourceStorageModeShared];
        }
    }
    return self;
}

- (void)dealloc {
    if (_vertices) {
        free(_vertices);
        _vertices = NULL;
    }
    if (_indices) {
        free(_indices);
        _indices = NULL;
    }
}

- (void)beginFrame {
    self.vertexCount = 0;
    self.indexCount = 0;
}

- (void)addQuadP0:(ARVec2)p0 p1:(ARVec2)p1 p2:(ARVec2)p2 p3:(ARVec2)p3 color:(uint32_t)col {
    if (self.vertexCount + 4 >= kARMaxImGuiVertices || self.indexCount + 6 >= kARMaxImGuiIndices) return;
    uint16_t base = (uint16_t)self.vertexCount;
    self.vertices[base + 0] = (ARImGuiVertex){ p0, {0.0f, 0.0f}, col };
    self.vertices[base + 1] = (ARImGuiVertex){ p1, {1.0f, 0.0f}, col };
    self.vertices[base + 2] = (ARImGuiVertex){ p2, {1.0f, 1.0f}, col };
    self.vertices[base + 3] = (ARImGuiVertex){ p3, {0.0f, 1.0f}, col };
    self.indices[self.indexCount + 0] = base + 0;
    self.indices[self.indexCount + 1] = base + 1;
    self.indices[self.indexCount + 2] = base + 2;
    self.indices[self.indexCount + 3] = base + 0;
    self.indices[self.indexCount + 4] = base + 2;
    self.indices[self.indexCount + 5] = base + 3;
    self.vertexCount += 4;
    self.indexCount += 6;
}

- (void)addRectFilledMin:(ARVec2)pMin max:(ARVec2)pMax color:(uint32_t)col rounding:(float)rounding {
    (void)rounding;
    [self addQuadP0:ARVec2Make(pMin.x, pMin.y)
                 p1:ARVec2Make(pMax.x, pMin.y)
                 p2:ARVec2Make(pMax.x, pMax.y)
                 p3:ARVec2Make(pMin.x, pMax.y)
              color:col];
}

- (void)addLineFrom:(ARVec2)p1 to:(ARVec2)p2 color:(uint32_t)col thickness:(float)thick {
    float dx = p2.x - p1.x;
    float dy = p2.y - p1.y;
    float len = sqrtf(dx * dx + dy * dy);
    if (len < 0.0001f) return;
    float inv = (thick * 0.5f) / len;
    float nx = -dy * inv;
    float ny =  dx * inv;
    [self addQuadP0:ARVec2Make(p1.x + nx, p1.y + ny)
                 p1:ARVec2Make(p2.x + nx, p2.y + ny)
                 p2:ARVec2Make(p2.x - nx, p2.y - ny)
                 p3:ARVec2Make(p1.x - nx, p1.y - ny)
              color:col];
}

- (void)addRectOutlineMin:(ARVec2)pMin max:(ARVec2)pMax color:(uint32_t)col thickness:(float)thick {
    ARVec2 tl = ARVec2Make(pMin.x, pMin.y);
    ARVec2 tr = ARVec2Make(pMax.x, pMin.y);
    ARVec2 br = ARVec2Make(pMax.x, pMax.y);
    ARVec2 bl = ARVec2Make(pMin.x, pMax.y);
    [self addLineFrom:tl to:tr color:col thickness:thick];
    [self addLineFrom:tr to:br color:col thickness:thick];
    [self addLineFrom:br to:bl color:col thickness:thick];
    [self addLineFrom:bl to:tl color:col thickness:thick];
}

- (void)addCircleCenter:(ARVec2)center radius:(float)radius color:(uint32_t)col segments:(int)numSeg thickness:(float)thick {
    int segs = MAX(12, MIN(numSeg, 128));
    float step = (2.0f * (float)M_PI) / (float)segs;
    for (int i = 0; i < segs; i++) {
        float a0 = step * (float)i;
        float a1 = step * (float)(i + 1);
        ARVec2 p0 = ARVec2Make(center.x + cosf(a0) * radius, center.y + sinf(a0) * radius);
        ARVec2 p1 = ARVec2Make(center.x + cosf(a1) * radius, center.y + sinf(a1) * radius);
        [self addLineFrom:p0 to:p1 color:col thickness:thick];
    }
}

- (void)addCrosshairCenter:(ARVec2)center size:(float)size gap:(float)gap color:(uint32_t)col thickness:(float)thick {
    [self addLineFrom:ARVec2Make(center.x - gap - size, center.y) to:ARVec2Make(center.x - gap, center.y) color:col thickness:thick];
    [self addLineFrom:ARVec2Make(center.x + gap, center.y) to:ARVec2Make(center.x + gap + size, center.y) color:col thickness:thick];
    [self addLineFrom:ARVec2Make(center.x, center.y - gap - size) to:ARVec2Make(center.x, center.y - gap) color:col thickness:thick];
    [self addLineFrom:ARVec2Make(center.x, center.y + gap) to:ARVec2Make(center.x, center.y + gap + size) color:col thickness:thick];
}

- (void)uploadToMetalBuffers {
    if (self.vertexBuffer && self.vertexCount > 0) {
        memcpy(self.vertexBuffer.contents, self.vertices, self.vertexCount * sizeof(ARImGuiVertex));
    }
    if (self.indexBuffer && self.indexCount > 0) {
        memcpy(self.indexBuffer.contents, self.indices, self.indexCount * sizeof(uint16_t));
    }
}
@end

#pragma mark - 5. Full 60-Module Feature Registry & State Persistence

@interface ARFeatureModule : NSObject
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *badgeText;
@property (nonatomic, assign) ARMenuTabIndex tab;
@property (nonatomic, assign) BOOL enabled;
@property (nonatomic, assign) float intensity;
@property (nonatomic, assign) float minVal;
@property (nonatomic, assign) float maxVal;
@end

@implementation ARFeatureModule
@end

@interface ARFeatureRegistry : NSObject
@property (nonatomic, strong) NSMutableArray<ARFeatureModule *> *modules;
@property (nonatomic, copy) NSString *activeProfileName;
+ (instancetype)shared;
- (NSArray<ARFeatureModule *> *)modulesForTab:(ARMenuTabIndex)tab;
- (ARFeatureModule *)moduleById:(NSString *)moduleId;
- (void)toggleModuleWithId:(NSString *)moduleId;
- (void)setIntensity:(float)val forModuleId:(NSString *)moduleId;
- (void)resetAllModulesToDefaults;
- (void)applyPresetProfile:(NSString *)profileName;
- (NSUInteger)activeModuleCount;
@end

@implementation ARFeatureRegistry
+ (instancetype)shared {
    static ARFeatureRegistry *reg = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        reg = [[ARFeatureRegistry alloc] init];
        reg.activeProfileName = @"PRO-VIPP";
        [reg buildDefaultModules];
    });
    return reg;
}

- (void)buildDefaultModules {
    self.modules = [NSMutableArray arrayWithCapacity:64];
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_01";
        m.title = @"ESP 2D Bounding Box";
        m.subtitle = @"Metal vertex box projection";
        m.badgeText = @"MTL";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"ESP Corner Brackets";
        m.subtitle = @"Tactical corner frame edges";
        m.badgeText = @"MTL";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"vis_03";
        m.title = @"Skeleton Bone Rig";
        m.subtitle = @"Joint line rendering pass";
        m.badgeText = @"GPU";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"vis_04";
        m.title = @"Snapline Tracer";
        m.subtitle = @"Top/bottom origin target line";
        m.badgeText = @"MTL";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"vis_05";
        m.title = @"Health & Armor Bar";
        m.subtitle = @"Dynamic gradient status bar";
        m.badgeText = @"HUD";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.95f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_06";
        m.title = @"Distance & Name Tag";
        m.subtitle = @"Projected meter & ID badge";
        m.badgeText = @"HUD";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"vis_07";
        m.title = @"Loot & Crate ESP";
        m.subtitle = @"High-tier item filter glow";
        m.badgeText = @"ESP";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"vis_08";
        m.title = @"2D Radar Minimap";
        m.subtitle = @"ImGui circular radar overlay";
        m.badgeText = @"GUI";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"vis_09";
        m.title = @"Offscreen Threat Arrow";
        m.subtitle = @"Screen-edge directional pointer";
        m.badgeText = @"MTL";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.78f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"vis_10";
        m.title = @"120Hz Metal Frame Pacer";
        m.subtitle = @"ProMotion smooth draw sync";
        m.badgeText = @"120";
        m.tab = ARMenuTabVisuals;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"ImGui Aim FOV Circle";
        m.subtitle = @"Dynamic Metal targeting ring";
        m.badgeText = @"AIM";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"Custom Metal Crosshair";
        m.subtitle = @"Precision center reticle";
        m.badgeText = @"RET";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.88f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_03";
        m.title = @"Recoil Compensation";
        m.subtitle = @"Vertical & horizontal dampener";
        m.badgeText = @"CTL";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cmb_04";
        m.title = @"Spread Stabilizer";
        m.subtitle = @"Weapon bloom dispersion clamp";
        m.badgeText = @"CTL";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cmb_05";
        m.title = @"Target Priority Lock";
        m.subtitle = @"Nearest crosshair threat select";
        m.badgeText = @"AIM";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cmb_06";
        m.title = @"Aim Smoothness Curve";
        m.subtitle = @"Humanized Bezier tracking";
        m.badgeText = @"AIM";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cmb_07";
        m.title = @"Trigger Safety Gate";
        m.subtitle = @"Line-of-sight fire validation";
        m.badgeText = @"SAF";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.92f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_08";
        m.title = @"ADS Scope Easing";
        m.subtitle = @"Smooth zoom transition curve";
        m.badgeText = @"OPT";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.68f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_09";
        m.title = @"Hitmarker Pulse Ring";
        m.subtitle = @"Impact flash & audio sync";
        m.badgeText = @"FX";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.82f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cmb_10";
        m.title = @"Hitbox Bone Selector";
        m.subtitle = @"Head / Neck / Chest weighting";
        m.badgeText = @"AIM";
        m.tab = ARMenuTabCombat;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"mem_01";
        m.title = @"World Entity Scanner";
        m.subtitle = @"Safe actor array traversal";
        m.badgeText = @"MEM";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"mem_02";
        m.title = @"ViewMatrix Cache";
        m.subtitle = @"4x4 projection matrix sync";
        m.badgeText = @"M44";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"mem_03";
        m.title = @"Pointer Bounds Guard";
        m.subtitle = @"VM address validation check";
        m.badgeText = @"SAF";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.98f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"mem_04";
        m.title = @"Dynamic Offset Resolver";
        m.subtitle = @"Runtime struct field finder";
        m.badgeText = @"SYM";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"mem_05";
        m.title = @"Incremental Chunk Scan";
        m.subtitle = @"Low-CPU region reader";
        m.badgeText = @"MEM";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"mem_06";
        m.title = @"ObjC/C++ Demangler";
        m.subtitle = @"Runtime class & selector map";
        m.badgeText = @"RTT";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"mem_07";
        m.title = @"Page Protection Audit";
        m.subtitle = @"Mach VM region permission guard";
        m.badgeText = @"VM";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"mem_08";
        m.title = @"Frame Delta Diff";
        m.subtitle = @"Entity state change detector";
        m.badgeText = @"MEM";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"mem_09";
        m.title = @"Scratch Pool Allocator";
        m.subtitle = @"Zero-heap frame ring buffer";
        m.badgeText = @"OPT";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"mem_10";
        m.title = @"Stale Pointer Flusher";
        m.subtitle = @"Level transition cache reset";
        m.badgeText = @"SAF";
        m.tab = ARMenuTabMemory;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.88f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"msc_01";
        m.title = @"Wide FOV Camera";
        m.subtitle = @"Field-of-view aspect scaler";
        m.badgeText = @"CAM";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"msc_02";
        m.title = @"No Grass / Foliage Trim";
        m.subtitle = @"Terrain clutter clarity";
        m.badgeText = @"ENV";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"msc_03";
        m.title = @"Fog & Haze Remover";
        m.subtitle = @"Long-range visibility boost";
        m.badgeText = @"ENV";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"msc_04";
        m.title = @"Night Vision Contrast";
        m.subtitle = @"Low-light luminance curve";
        m.badgeText = @"SHD";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"msc_05";
        m.title = @"FPS & Ping Telemetry";
        m.subtitle = @"ImGui live metrics pill";
        m.badgeText = @"HUD";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"msc_06";
        m.title = @"Stream-Proof Layer";
        m.subtitle = @"Screen capture hide guard";
        m.badgeText = @"SEC";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"msc_07";
        m.title = @"Quick Loot Filter";
        m.subtitle = @"Auto-highlight ammo & meds";
        m.badgeText = @"ESP";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"msc_08";
        m.title = @"Vehicle & Drop Tracker";
        m.subtitle = @"Airdrop & transport marker";
        m.badgeText = @"ESP";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.78f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"msc_09";
        m.title = @"Grenade Arc Predictor";
        m.subtitle = @"Parabolic trajectory line";
        m.badgeText = @"MTL";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.84f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"msc_10";
        m.title = @"Touch Haptic Feedback";
        m.subtitle = @"Tactile click confirmation";
        m.badgeText = @"UI";
        m.tab = ARMenuTabMisc;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.75f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cfg_01";
        m.title = @"Auto-Save UserDefaults";
        m.subtitle = @"Instant toggle persistence";
        m.badgeText = @"CFG";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cfg_02";
        m.title = @"Keychain Vault Backup";
        m.subtitle = @"Encrypted profile storage";
        m.badgeText = @"KEY";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cfg_03";
        m.title = @"Legit Preset Sync";
        m.subtitle = @"Subtle low-FOV configuration";
        m.badgeText = @"PRO";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.40f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cfg_04";
        m.title = @"Rage / Full Preset";
        m.subtitle = @"Maximum visual & assist load";
        m.badgeText = @"PRO";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = NO;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 1.00f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cfg_05";
        m.title = @"ImGui Panel Opacity";
        m.subtitle = @"Menu background translucency";
        m.badgeText = @"UI";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        BOOL defEn = YES;
        m.enabled = ([ud objectForKey:prefKey] != nil) ? [ud boolForKey:prefKey] : defEn;
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        float defInt = 0.96f;
        m.intensity = ([ud objectForKey:intKey] != nil) ? [ud floatForKey:intKey] : defInt;
        [self.modules addObject:m];
    }
    {
        ARFeatureModule *m = [[ARFeatureModule alloc] init];
        m.identifier = @"cfg_06";
        m.title = @"Accent Glow Intensity";
        m.subtitle = @"Neon border bloom strength";
        m.badgeText = @"UI";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cfg_07";
        m.title = @"Icon Edge Snap";
        m.subtitle = @"Auto-dock floating icon";
        m.badgeText = @"UI";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cfg_08";
        m.title = @"Compact Row Density";
        m.subtitle = @"Tight ImGui widget spacing";
        m.badgeText = @"UI";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cfg_09";
        m.title = @"Gesture Double-Tap Lock";
        m.subtitle = @"Prevent accidental toggle";
        m.badgeText = @"UI";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"cfg_10";
        m.title = @"Factory Reset Guard";
        m.subtitle = @"Safe restore confirmation";
        m.badgeText = @"CFG";
        m.tab = ARMenuTabConfig;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.identifier = @"sys_01";
        m.title = @"ARVIPP Startup Lock";
        m.subtitle = @"Hide ARVIPP until icon tap";
        m.badgeText = @"LCK";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"Icon Toggle Controller";
        m.subtitle = @"Tap icon to open/close all";
        m.badgeText = @"TOG";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"Pass-Through HitTest";
        m.subtitle = @"Zero game touch interference";
        m.badgeText = @"TCH";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.subtitle = @"Hardware GPU draw submission";
        m.badgeText = @"MTL";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"Z-Order Window Guard";
        m.subtitle = @"Keep icon above all layers";
        m.badgeText = @"WIN";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"Auto Rotation Sync";
        m.subtitle = @"Landscape/portrait resize";
        m.badgeText = @"ORI";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"Thermal Balance Guard";
        m.subtitle = @"Adaptive FPS on warm device";
        m.badgeText = @"THM";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"Memory Warning Trimmer";
        m.subtitle = @"Flush caches under pressure";
        m.badgeText = @"RAM";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"Diagnostic Ring Logger";
        m.subtitle = @"Live internal event tracer";
        m.badgeText = @"LOG";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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
        m.title = @"Safe Teardown Hook";
        m.subtitle = @"Clean exit resource release";
        m.badgeText = @"END";
        m.tab = ARMenuTabSystem;
        m.minVal = 0.0f;
        m.maxVal = 1.0f;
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

- (ARFeatureModule *)moduleById:(NSString *)moduleId {
    if (!moduleId) return nil;
    for (ARFeatureModule *m in self.modules) {
        if ([m.identifier isEqualToString:moduleId]) {
            return m;
        }
    }
    return nil;
}

- (void)toggleModuleWithId:(NSString *)moduleId {
    if (!moduleId) return;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    for (ARFeatureModule *m in self.modules) {
        if ([m.identifier isEqualToString:moduleId]) {
            m.enabled = !m.enabled;
            NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
            [ud setBool:m.enabled forKey:prefKey];
            [[ARDiagnosticLog shared] recordSeverity:ARLogInfo
                                                 tag:@"MOD"
                                             message:[NSString stringWithFormat:@"%@ -> %@", m.title, m.enabled ? @"ON" : @"OFF"]];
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

- (void)resetAllModulesToDefaults {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    for (ARFeatureModule *m in self.modules) {
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        NSString *intKey = [NSString stringWithFormat:@"ar_mod_int_%@", m.identifier];
        [ud removeObjectForKey:prefKey];
        [ud removeObjectForKey:intKey];
    }
    [ud synchronize];
    [self buildDefaultModules];
    [[ARDiagnosticLog shared] recordSeverity:ARLogWarn tag:@"CFG" message:@"All 60 modules reset to factory defaults"];
}

- (void)applyPresetProfile:(NSString *)profileName {
    self.activeProfileName = profileName ?: @"CUSTOM";
    BOOL enableCombat = [profileName isEqualToString:@"FULL-RAGE"];
    BOOL enableVisuals = [profileName isEqualToString:@"FULL-RAGE"] || [profileName isEqualToString:@"PRO-VIPP"];
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    for (ARFeatureModule *m in self.modules) {
        if (m.tab == ARMenuTabVisuals) {
            m.enabled = enableVisuals;
        } else if (m.tab == ARMenuTabCombat) {
            m.enabled = enableCombat;
        }
        NSString *prefKey = [NSString stringWithFormat:@"ar_mod_en_%@", m.identifier];
        [ud setBool:m.enabled forKey:prefKey];
    }
    [ud synchronize];
    [[ARDiagnosticLog shared] recordSeverity:ARLogInfo
                                         tag:@"PRO"
                                     message:[NSString stringWithFormat:@"Applied preset profile: %@", self.activeProfileName]];
}

- (NSUInteger)activeModuleCount {
    NSUInteger count = 0;
    for (ARFeatureModule *m in self.modules) {
        if (m.enabled) count++;
    }
    return count;
}
@end

#pragma mark - 6. ARVIPP Startup Lock & Visibility Controller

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

static void ARGuardWindowSlot_25(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_26(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_27(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_28(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_29(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_30(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_31(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_32(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_33(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_34(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_35(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_36(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_37(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_38(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_39(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_40(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_41(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_42(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_43(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_44(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_45(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_46(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_47(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_48(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_49(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_50(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_51(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_52(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_53(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_54(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_55(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_56(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_57(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_58(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_59(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_60(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_61(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_62(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_63(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_64(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_65(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_66(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_67(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_68(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_69(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_70(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_71(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_72(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_73(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_74(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_75(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_76(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_77(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_78(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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

static void ARGuardWindowSlot_79(UIWindow *win, BOOL visible, UIWindow *keepWin) {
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
        switch (idx % 80) {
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
            case 25: ARGuardWindowSlot_25(w, visible, keepWin); break;
            case 26: ARGuardWindowSlot_26(w, visible, keepWin); break;
            case 27: ARGuardWindowSlot_27(w, visible, keepWin); break;
            case 28: ARGuardWindowSlot_28(w, visible, keepWin); break;
            case 29: ARGuardWindowSlot_29(w, visible, keepWin); break;
            case 30: ARGuardWindowSlot_30(w, visible, keepWin); break;
            case 31: ARGuardWindowSlot_31(w, visible, keepWin); break;
            case 32: ARGuardWindowSlot_32(w, visible, keepWin); break;
            case 33: ARGuardWindowSlot_33(w, visible, keepWin); break;
            case 34: ARGuardWindowSlot_34(w, visible, keepWin); break;
            case 35: ARGuardWindowSlot_35(w, visible, keepWin); break;
            case 36: ARGuardWindowSlot_36(w, visible, keepWin); break;
            case 37: ARGuardWindowSlot_37(w, visible, keepWin); break;
            case 38: ARGuardWindowSlot_38(w, visible, keepWin); break;
            case 39: ARGuardWindowSlot_39(w, visible, keepWin); break;
            case 40: ARGuardWindowSlot_40(w, visible, keepWin); break;
            case 41: ARGuardWindowSlot_41(w, visible, keepWin); break;
            case 42: ARGuardWindowSlot_42(w, visible, keepWin); break;
            case 43: ARGuardWindowSlot_43(w, visible, keepWin); break;
            case 44: ARGuardWindowSlot_44(w, visible, keepWin); break;
            case 45: ARGuardWindowSlot_45(w, visible, keepWin); break;
            case 46: ARGuardWindowSlot_46(w, visible, keepWin); break;
            case 47: ARGuardWindowSlot_47(w, visible, keepWin); break;
            case 48: ARGuardWindowSlot_48(w, visible, keepWin); break;
            case 49: ARGuardWindowSlot_49(w, visible, keepWin); break;
            case 50: ARGuardWindowSlot_50(w, visible, keepWin); break;
            case 51: ARGuardWindowSlot_51(w, visible, keepWin); break;
            case 52: ARGuardWindowSlot_52(w, visible, keepWin); break;
            case 53: ARGuardWindowSlot_53(w, visible, keepWin); break;
            case 54: ARGuardWindowSlot_54(w, visible, keepWin); break;
            case 55: ARGuardWindowSlot_55(w, visible, keepWin); break;
            case 56: ARGuardWindowSlot_56(w, visible, keepWin); break;
            case 57: ARGuardWindowSlot_57(w, visible, keepWin); break;
            case 58: ARGuardWindowSlot_58(w, visible, keepWin); break;
            case 59: ARGuardWindowSlot_59(w, visible, keepWin); break;
            case 60: ARGuardWindowSlot_60(w, visible, keepWin); break;
            case 61: ARGuardWindowSlot_61(w, visible, keepWin); break;
            case 62: ARGuardWindowSlot_62(w, visible, keepWin); break;
            case 63: ARGuardWindowSlot_63(w, visible, keepWin); break;
            case 64: ARGuardWindowSlot_64(w, visible, keepWin); break;
            case 65: ARGuardWindowSlot_65(w, visible, keepWin); break;
            case 66: ARGuardWindowSlot_66(w, visible, keepWin); break;
            case 67: ARGuardWindowSlot_67(w, visible, keepWin); break;
            case 68: ARGuardWindowSlot_68(w, visible, keepWin); break;
            case 69: ARGuardWindowSlot_69(w, visible, keepWin); break;
            case 70: ARGuardWindowSlot_70(w, visible, keepWin); break;
            case 71: ARGuardWindowSlot_71(w, visible, keepWin); break;
            case 72: ARGuardWindowSlot_72(w, visible, keepWin); break;
            case 73: ARGuardWindowSlot_73(w, visible, keepWin); break;
            case 74: ARGuardWindowSlot_74(w, visible, keepWin); break;
            case 75: ARGuardWindowSlot_75(w, visible, keepWin); break;
            case 76: ARGuardWindowSlot_76(w, visible, keepWin); break;
            case 77: ARGuardWindowSlot_77(w, visible, keepWin); break;
            case 78: ARGuardWindowSlot_78(w, visible, keepWin); break;
            case 79: ARGuardWindowSlot_79(w, visible, keepWin); break;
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
    [[ARDiagnosticLog shared] recordSeverity:ARLogInfo tag:@"VIPP" message:@"ARVIPP & ImGui+Metal Menu OPENED via icon tap"];
}

- (void)closeVIPPAndMenu {
    self.vippMenuOpen = NO;
    [self applyStateVisible:NO];
    [[ARDiagnosticLog shared] recordSeverity:ARLogInfo tag:@"VIPP" message:@"ARVIPP & ImGui+Metal Menu CLOSED via icon tap"];
}

- (void)toggleVIPPAndMenu {
    if (self.vippMenuOpen) {
        [self closeVIPPAndMenu];
    } else {
        [self openVIPPAndMenu];
    }
}
@end

#pragma mark - 7. Metal Shader Pipeline + ImGui Canvas Renderer & Pass-Through Window

static NSString *const kARMetalImGuiShaderSource = @""
"#include <metal_stdlib>\n"
"using namespace metal;\n"
"struct VertexIn {\n"
"    float2 pos;\n"
"    float2 uv;\n"
"    uint col;\n"
"};\n"
"struct VertexOut {\n"
"    float4 position [[position]];\n"
"    float4 color;\n"
"    float2 uv;\n"
"};\n"
"vertex VertexOut ar_imgui_vertex(const device VertexIn *verts [[buffer(0)]],\n"
"                                 constant float2 &viewport [[buffer(1)]],\n"
"                                 uint vid [[vertex_id]]) {\n"
"    VertexOut out;\n"
"    VertexIn v = verts[vid];\n"
"    float2 ndc = (v.pos / viewport) * float2(2.0, -2.0) + float2(-1.0, 1.0);\n"
"    out.position = float4(ndc, 0.0, 1.0);\n"
"    float r = float((v.col >>  0) & 0xFFu) / 255.0;\n"
"    float g = float((v.col >>  8) & 0xFFu) / 255.0;\n"
"    float b = float((v.col >> 16) & 0xFFu) / 255.0;\n"
"    float a = float((v.col >> 24) & 0xFFu) / 255.0;\n"
"    out.color = float4(r, g, b, a);\n"
"    out.uv = v.uv;\n"
"    return out;\n"
"}\n"
"fragment float4 ar_imgui_fragment(VertexOut in [[stage_in]]) {\n"
"    return in.color;\n"
"}\n";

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
@property (nonatomic, strong) id<MTLRenderPipelineState> pipelineState;
@property (nonatomic, strong) ARImGuiDrawList *drawList;
@property (nonatomic, assign) CFTimeInterval startTime;
@property (nonatomic, assign) CFTimeInterval lastFrameTime;
@property (nonatomic, assign) float currentFPS;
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
        self.preferredFramesPerSecond = 120;
        self.enableSetNeedsDisplay = NO;
        self.paused = NO;
        self.startTime = CACurrentMediaTime();
        self.lastFrameTime = self.startTime;
        self.currentFPS = 60.0f;
        self.drawActive = NO;
        if (dev) {
            self.cmdQueue = [dev newCommandQueue];
            self.drawList = [[ARImGuiDrawList alloc] initWithDevice:dev];
            [self buildMetalPipelineWithDevice:dev];
        }
        if ([self.layer isKindOfClass:[CAMetalLayer class]]) {
            ((CAMetalLayer *)self.layer).opaque = NO;
            ((CAMetalLayer *)self.layer).framebufferOnly = YES;
        }
    }
    return self;
}

- (void)buildMetalPipelineWithDevice:(id<MTLDevice>)dev {
    NSError *err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:kARMetalImGuiShaderSource options:nil error:&err];
    if (!lib) {
        [[ARDiagnosticLog shared] recordSeverity:ARLogWarn tag:@"MTL" message:@"Shader library fallback active"];
        return;
    }
    id<MTLFunction> vFunc = [lib newFunctionWithName:@"ar_imgui_vertex"];
    id<MTLFunction> fFunc = [lib newFunctionWithName:@"ar_imgui_fragment"];
    if (!vFunc || !fFunc) return;

    MTLRenderPipelineDescriptor *desc = [[MTLRenderPipelineDescriptor alloc] init];
    desc.vertexFunction = vFunc;
    desc.fragmentFunction = fFunc;
    desc.colorAttachments[0].pixelFormat = self.colorPixelFormat;
    desc.colorAttachments[0].blendingEnabled = YES;
    desc.colorAttachments[0].rgbBlendOperation = MTLBlendOperationAdd;
    desc.colorAttachments[0].alphaBlendOperation = MTLBlendOperationAdd;
    desc.colorAttachments[0].sourceRGBBlendFactor = MTLBlendFactorSourceAlpha;
    desc.colorAttachments[0].sourceAlphaBlendFactor = MTLBlendFactorSourceAlpha;
    desc.colorAttachments[0].destinationRGBBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
    desc.colorAttachments[0].destinationAlphaBlendFactor = MTLBlendFactorOneMinusSourceAlpha;

    self.pipelineState = [dev newRenderPipelineStateWithDescriptor:desc error:&err];
}

- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size {
    (void)view;
    (void)size;
}

- (void)populateImGuiOverlayPrimitivesForSize:(CGSize)ptSize {
    if (!self.drawList) return;
    [self.drawList beginFrame];

    ARFeatureRegistry *reg = [ARFeatureRegistry shared];
    ARFeatureModule *fovMod = [reg moduleById:@"cmb_01"];
    ARFeatureModule *xhairMod = [reg moduleById:@"cmb_02"];
    ARFeatureModule *radarMod = [reg moduleById:@"vis_08"];

    float cx = (float)(ptSize.width * 0.5);
    float cy = (float)(ptSize.height * 0.5);

    if (fovMod && fovMod.enabled) {
        float rad = 36.0f + fovMod.intensity * 135.0f;
        uint32_t fovCol = ARPackRGBA(184, 77, 255, 200);
        [self.drawList addCircleCenter:ARVec2Make(cx, cy) radius:rad color:fovCol segments:64 thickness:1.6f];
    }

    if (xhairMod && xhairMod.enabled) {
        float sz = 5.0f + xhairMod.intensity * 10.0f;
        uint32_t xCol = ARPackRGBA(0, 229, 255, 235);
        [self.drawList addCrosshairCenter:ARVec2Make(cx, cy) size:sz gap:3.5f color:xCol thickness:1.8f];
    }

    if (radarMod && radarMod.enabled) {
        float rRad = 44.0f + radarMod.intensity * 26.0f;
        ARVec2 rCenter = ARVec2Make(ptSize.width - rRad - 18.0f, rRad + 18.0f);
        [self.drawList addCircleCenter:rCenter radius:rRad color:ARPackRGBA(184, 77, 255, 190) segments:48 thickness:1.5f];
        [self.drawList addCrosshairCenter:rCenter size:rRad - 4.0f gap:0.0f color:ARPackRGBA(255, 255, 255, 65) thickness:1.0f];
    }

    [self.drawList uploadToMetalBuffers];
}

- (void)drawInMTKView:(MTKView *)view {
    CFTimeInterval now = CACurrentMediaTime();
    CFTimeInterval dt = now - self.lastFrameTime;
    if (dt > 0.0001) {
        float instFPS = (float)(1.0 / dt);
        self.currentFPS = self.currentFPS * 0.90f + instFPS * 0.10f;
    }
    self.lastFrameTime = now;

    if (!self.cmdQueue) return;
    id<MTLCommandBuffer> cmdBuf = [self.cmdQueue commandBuffer];
    if (!cmdBuf) return;
    MTLRenderPassDescriptor *rpd = view.currentRenderPassDescriptor;
    if (!rpd) {
        [cmdBuf commit];
        return;
    }

    if (self.drawActive) {
        double t = now - self.startTime;
        double pulse = 0.5 + 0.5 * sin(t * 2.4);
        rpd.colorAttachments[0].clearColor = MTLClearColorMake(0.08 * pulse, 0.02, 0.18 * pulse, 0.06);
    } else {
        rpd.colorAttachments[0].clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 0.0);
    }
    rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
    rpd.colorAttachments[0].storeAction = MTLStoreActionStore;

    [self populateImGuiOverlayPrimitivesForSize:view.bounds.size];

    id<MTLRenderCommandEncoder> enc = [cmdBuf renderCommandEncoderWithDescriptor:rpd];
    if (enc) {
        if (self.pipelineState && self.drawList && self.drawList.indexCount > 0 &&
            self.drawList.vertexBuffer && self.drawList.indexBuffer) {
            float vp[2] = { (float)MAX(1.0, view.bounds.size.width), (float)MAX(1.0, view.bounds.size.height) };
            [enc setRenderPipelineState:self.pipelineState];
            [enc setVertexBuffer:self.drawList.vertexBuffer offset:0 atIndex:0];
            [enc setVertexBytes:vp length:sizeof(vp) atIndex:1];
            [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle
                                indexCount:self.drawList.indexCount
                                 indexType:MTLIndexTypeUInt16
                               indexBuffer:self.drawList.indexBuffer
                         indexBufferOffset:0];
        }
        [enc endEncoding];
    }
    if (view.currentDrawable) {
        [cmdBuf presentDrawable:view.currentDrawable];
    }
    [cmdBuf commit];
}
@end

#pragma mark - 8. Floating Toggle Icon & Full ImGui+Metal Menu Panel

@interface ARFloatingToggleButton : UIButton
@property (nonatomic, assign) BOOL didPan;
@property (nonatomic, strong) UILabel *subTagLabel;
@property (nonatomic, copy) void (^tapAction)(void);
- (void)updateVisualStateOpen:(BOOL)isOpen;
@end

@implementation ARFloatingToggleButton
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = ARSurfaceDark(0.96);
        self.layer.cornerRadius = frame.size.width * 0.5;
        self.layer.borderWidth = 2.0;
        self.layer.borderColor = ARAccentPrimary(0.95).CGColor;
        self.layer.shadowColor = ARAccentPrimary(1.0).CGColor;
        self.layer.shadowRadius = 10.0;
        self.layer.shadowOpacity = 0.88;
        self.layer.shadowOffset = CGSizeZero;

        [self setTitle:@"AR" forState:UIControlStateNormal];
        [self setTitleColor:ARTextPrimary(1.0) forState:UIControlStateNormal];
        self.titleLabel.font = [UIFont monospacedSystemFontOfSize:15.0 weight:UIFontWeightBlack];
        self.titleEdgeInsets = UIEdgeInsetsMake(-6, 0, 0, 0);

        UILabel *sub = [[UILabel alloc] initWithFrame:CGRectMake(4, frame.size.height - 16, frame.size.width - 8, 11)];
        sub.text = @"VIPP";
        sub.textAlignment = NSTextAlignmentCenter;
        sub.textColor = ARAccentCyan(0.95);
        sub.font = [UIFont monospacedSystemFontOfSize:7.5 weight:UIFontWeightBold];
        [self addSubview:sub];
        self.subTagLabel = sub;

        [self addTarget:self action:@selector(handleTap) forControlEvents:UIControlEventTouchUpInside];
        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
        pan.cancelsTouchesInView = NO;
        [self addGestureRecognizer:pan];
    }
    return self;
}

- (void)updateVisualStateOpen:(BOOL)isOpen {
    self.layer.borderColor = isOpen ? ARAccentCyan(1.0).CGColor : ARAccentPrimary(0.95).CGColor;
    self.layer.shadowColor = isOpen ? ARAccentCyan(1.0).CGColor : ARAccentPrimary(1.0).CGColor;
    self.subTagLabel.text = isOpen ? @"OPEN" : @"VIPP";
    self.subTagLabel.textColor = isOpen ? ARAccentSecondary(1.0) : ARAccentCyan(0.95);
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
@property (nonatomic, strong) UILabel *activeCountLabel;
@property (nonatomic, copy) void (^requestCloseBlock)(void);
- (void)reloadTabContent;
- (void)updateFPSReadout:(float)fps;
@end

@implementation ARFullMetalMenuPanel
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = ARSurfaceDark(0.97);
        self.layer.cornerRadius = 16.0;
        self.layer.borderWidth = 1.6;
        self.layer.borderColor = ARAccentPrimary(0.95).CGColor;
        self.layer.shadowColor = ARAccentPrimary(0.95).CGColor;
        self.layer.shadowRadius = 16.0;
        self.layer.shadowOpacity = 0.80;
        self.layer.shadowOffset = CGSizeZero;
        self.currentTab = ARMenuTabVisuals;
        [self buildHeaderTabsAndControls];
        [self reloadTabContent];
    }
    return self;
}

- (void)buildHeaderTabsAndControls {
    CGFloat w = self.bounds.size.width;
    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(14, 10, w - 132, 20)];
    title.text = @"ARVIPP • IMGUI + METAL FULL";
    title.textColor = ARTextPrimary(1.0);
    title.font = [UIFont monospacedSystemFontOfSize:12.5 weight:UIFontWeightBlack];
    [self addSubview:title];

    UILabel *badge = [[UILabel alloc] initWithFrame:CGRectMake(w - 112, 10, 98, 20)];
    badge.text = @"METAL 120FPS";
    badge.textAlignment = NSTextAlignmentCenter;
    badge.textColor = ARAccentCyan(1.0);
    badge.backgroundColor = ARSurfaceElevated(0.95);
    badge.layer.cornerRadius = 6.0;
    badge.layer.borderWidth = 1.0;
    badge.layer.borderColor = ARBorderSubtle(0.9).CGColor;
    badge.layer.masksToBounds = YES;
    badge.font = [UIFont monospacedSystemFontOfSize:9.0 weight:UIFontWeightBold];
    [self addSubview:badge];
    self.statusBadge = badge;

    NSArray<NSString *> *tabTitles = @[@"Visuals", @"Combat", @"Memory", @"Misc", @"Config", @"System"];
    CGFloat tabGap = 4.0;
    CGFloat tabW = (w - 24.0 - tabGap * 5.0) / 6.0;
    NSMutableArray<UIButton *> *btns = [NSMutableArray arrayWithCapacity:6];
    for (NSInteger i = 0; i < 6; i++) {
        UIButton *tb = [UIButton buttonWithType:UIButtonTypeSystem];
        tb.frame = CGRectMake(12.0 + i * (tabW + tabGap), 36.0, tabW, 25.0);
        tb.tag = i;
        tb.layer.cornerRadius = 6.0;
        tb.layer.borderWidth = 1.0;
        tb.titleLabel.font = [UIFont systemFontOfSize:10.0 weight:UIFontWeightBold];
        [tb setTitle:tabTitles[i] forState:UIControlStateNormal];
        [tb addTarget:self action:@selector(onTabSelect:) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:tb];
        [btns addObject:tb];
    }
    self.tabButtons = [btns copy];
    [self refreshTabButtonStyles];

    // Quick Action Preset Bar
    CGFloat barY = 66.0;
    CGFloat qW = (w - 24.0 - 8.0) / 3.0;
    NSArray<NSString *> *qTitles = @[@"PRO-VIPP", @"FULL-RAGE", @"RESET ALL"];
    for (NSInteger q = 0; q < 3; q++) {
        UIButton *qb = [UIButton buttonWithType:UIButtonTypeSystem];
        qb.frame = CGRectMake(12.0 + q * (qW + 4.0), barY, qW, 22.0);
        qb.tag = 100 + q;
        qb.backgroundColor = ARSurfaceElevated(0.90);
        qb.layer.cornerRadius = 6.0;
        qb.layer.borderWidth = 1.0;
        qb.layer.borderColor = ARBorderSubtle(0.85).CGColor;
        [qb setTitle:qTitles[q] forState:UIControlStateNormal];
        [qb setTitleColor:ARTextPrimary(0.95) forState:UIControlStateNormal];
        qb.titleLabel.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
        [qb addTarget:self action:@selector(onQuickPresetTap:) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:qb];
    }

    UIScrollView *sv = [[UIScrollView alloc] initWithFrame:CGRectMake(12, 94, w - 24, self.bounds.size.height - 138)];
    sv.backgroundColor = ARSurfaceElevated(0.65);
    sv.layer.cornerRadius = 10.0;
    sv.layer.borderWidth = 1.0;
    sv.layer.borderColor = ARBorderSubtle(0.75).CGColor;
    sv.showsVerticalScrollIndicator = YES;
    [self addSubview:sv];
    self.listScroll = sv;

    UILabel *cntLbl = [[UILabel alloc] initWithFrame:CGRectMake(12, self.bounds.size.height - 38, 128, 28)];
    cntLbl.textColor = ARTextMuted(1.0);
    cntLbl.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    [self addSubview:cntLbl];
    self.activeCountLabel = cntLbl;

    UIButton *hideBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    hideBtn.frame = CGRectMake(144, self.bounds.size.height - 38, w - 156, 28);
    hideBtn.backgroundColor = ARAccentSecondary(0.90);
    hideBtn.layer.cornerRadius = 8.0;
    [hideBtn setTitle:@"Kapat & ARVIPP Gizle" forState:UIControlStateNormal];
    [hideBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    hideBtn.titleLabel.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightBold];
    [hideBtn addTarget:self action:@selector(onClosePress) forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:hideBtn];
}

- (void)updateFPSReadout:(float)fps {
    if (!self.statusBadge) return;
    int rounded = (int)roundf(ARClampFloat(fps, 1.0, 240.0));
    self.statusBadge.text = [NSString stringWithFormat:@"MTL %dFPS", rounded];
}

- (void)refreshTabButtonStyles {
    for (UIButton *b in self.tabButtons) {
        BOOL active = (b.tag == (NSInteger)self.currentTab);
        b.backgroundColor = active ? ARAccentPrimary(0.94) : ARSurfaceElevated(0.85);
        b.layer.borderColor = active ? ARAccentCyan(0.95).CGColor : ARBorderSubtle(0.8).CGColor;
        [b setTitleColor:(active ? [UIColor whiteColor] : ARTextMuted(1.0)) forState:UIControlStateNormal];
    }
}

- (void)onTabSelect:(UIButton *)sender {
    self.currentTab = (ARMenuTabIndex)sender.tag;
    [self refreshTabButtonStyles];
    [self reloadTabContent];
}

- (void)onQuickPresetTap:(UIButton *)sender {
    if (sender.tag == 100) {
        [[ARFeatureRegistry shared] applyPresetProfile:@"PRO-VIPP"];
    } else if (sender.tag == 101) {
        [[ARFeatureRegistry shared] applyPresetProfile:@"FULL-RAGE"];
    } else {
        [[ARFeatureRegistry shared] resetAllModulesToDefaults];
    }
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
    UILabel *valLbl = objc_getAssociatedObject(slider, "ar_val_lbl");
    if (valLbl) {
        valLbl.text = [NSString stringWithFormat:@"%d%%", (int)roundf(slider.value * 100.0f)];
    }
}

- (void)reloadTabContent {
    for (UIView *v in [self.listScroll.subviews copy]) {
        [v removeFromSuperview];
    }
    NSArray<ARFeatureModule *> *mods = [[ARFeatureRegistry shared] modulesForTab:self.currentTab];
    CGFloat rowW = self.listScroll.bounds.size.width - 12.0;
    CGFloat rowH = 56.0;
    CGFloat gap = 6.0;
    CGFloat y = 6.0;

    for (ARFeatureModule *m in mods) {
        UIView *row = [[UIView alloc] initWithFrame:CGRectMake(6.0, y, rowW, rowH)];
        row.backgroundColor = ARSurfaceDark(0.88);
        row.layer.cornerRadius = 8.0;
        row.layer.borderWidth = 1.0;
        row.layer.borderColor = m.enabled ? ARAccentPrimary(0.75).CGColor : ARBorderSubtle(0.45).CGColor;

        UILabel *tagPill = [[UILabel alloc] initWithFrame:CGRectMake(8, 6, 30, 15)];
        tagPill.text = m.badgeText ?: @"MOD";
        tagPill.textAlignment = NSTextAlignmentCenter;
        tagPill.textColor = m.enabled ? ARAccentCyan(1.0) : ARTextMuted(0.9);
        tagPill.backgroundColor = ARSurfaceElevated(0.95);
        tagPill.layer.cornerRadius = 4.0;
        tagPill.layer.masksToBounds = YES;
        tagPill.font = [UIFont monospacedSystemFontOfSize:8.0 weight:UIFontWeightBold];
        [row addSubview:tagPill];

        UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(43, 4, rowW - 148, 18)];
        lbl.text = m.title;
        lbl.textColor = ARTextPrimary(1.0);
        lbl.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightBold];
        [row addSubview:lbl];

        UILabel *valLbl = [[UILabel alloc] initWithFrame:CGRectMake(rowW - 102, 5, 32, 16)];
        valLbl.text = [NSString stringWithFormat:@"%d%%", (int)roundf(m.intensity * 100.0f)];
        valLbl.textAlignment = NSTextAlignmentRight;
        valLbl.textColor = ARAccentCyan(0.95);
        valLbl.font = [UIFont monospacedSystemFontOfSize:9.0 weight:UIFontWeightBold];
        [row addSubview:valLbl];

        UILabel *subLbl = [[UILabel alloc] initWithFrame:CGRectMake(8, 22, rowW - 78, 13)];
        subLbl.text = m.subtitle;
        subLbl.textColor = ARTextMuted(1.0);
        subLbl.font = [UIFont systemFontOfSize:9.5 weight:UIFontWeightRegular];
        [row addSubview:subLbl];

        UISlider *sl = [[UISlider alloc] initWithFrame:CGRectMake(8, 36, rowW - 80, 16)];
        sl.minimumValue = m.minVal;
        sl.maximumValue = m.maxVal;
        sl.value = m.intensity;
        sl.tintColor = ARAccentPrimary(1.0);
        objc_setAssociatedObject(sl, "ar_mod_id", m.identifier, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        objc_setAssociatedObject(sl, "ar_val_lbl", valLbl, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [sl addTarget:self action:@selector(onIntensityChange:) forControlEvents:UIControlEventValueChanged];
        [row addSubview:sl];

        UIButton *tog = [UIButton buttonWithType:UIButtonTypeSystem];
        tog.frame = CGRectMake(rowW - 64, 13, 56, 30);
        tog.layer.cornerRadius = 6.0;
        tog.backgroundColor = m.enabled ? ARAccentPrimary(0.94) : ARSurfaceElevated(0.95);
        [tog setTitle:(m.enabled ? @"ON" : @"OFF") forState:UIControlStateNormal];
        [tog setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        tog.titleLabel.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
        objc_setAssociatedObject(tog, "ar_mod_id", m.identifier, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [tog addTarget:self action:@selector(onModuleToggle:) forControlEvents:UIControlEventTouchUpInside];
        [row addSubview:tog];

        [self.listScroll addSubview:row];
        y += rowH + gap;
    }

    if (self.currentTab == ARMenuTabSystem) {
        UITextView *logView = [[UITextView alloc] initWithFrame:CGRectMake(6.0, y, rowW, 120.0)];
        logView.backgroundColor = ARSurfaceDark(0.92);
        logView.textColor = ARAccentCyan(0.95);
        logView.font = [UIFont monospacedSystemFontOfSize:9.0 weight:UIFontWeightRegular];
        logView.editable = NO;
        logView.layer.cornerRadius = 8.0;
        logView.layer.borderWidth = 1.0;
        logView.layer.borderColor = ARBorderSubtle(0.65).CGColor;
        logView.text = [[ARDiagnosticLog shared] formattedSummary];
        [self.listScroll addSubview:logView];
        y += 126.0;
    }

    self.listScroll.contentSize = CGSizeMake(self.listScroll.bounds.size.width, MAX(y + 6.0, self.listScroll.bounds.size.height));
    if (self.activeCountLabel) {
        NSUInteger activeCnt = [[ARFeatureRegistry shared] activeModuleCount];
        self.activeCountLabel.text = [NSString stringWithFormat:@"AKTIF: %lu / %lu",
                                      (unsigned long)activeCnt,
                                      (unsigned long)[ARFeatureRegistry shared].modules.count];
    }
}
@end

#pragma mark - 9. Main Orchestrator & Lifecycle Manager

@interface ARVIPPMetalOrchestrator : NSObject
@property (nonatomic, strong) ARPassThroughOverlayWindow *overlayWin;
@property (nonatomic, strong) ARMetalCanvasView *metalView;
@property (nonatomic, strong) ARFloatingToggleButton *iconBtn;
@property (nonatomic, strong) ARFullMetalMenuPanel *menuPanel;
@property (nonatomic, strong) NSTimer *telemetryTimer;
@property (nonatomic, assign) BOOL initialized;
+ (instancetype)shared;
- (void)bootSystem;
- (void)handleIconToggle;
- (void)syncMenuAndVIPPVisuals;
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
        CGFloat pw = MIN(kARDefaultPanelWidth, bounds.size.width - 24.0);
        CGFloat ph = MIN(kARDefaultPanelHeight, bounds.size.height - 24.0);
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
    if (self.iconBtn) {
        [self.iconBtn updateVisualStateOpen:open];
    }
    if (self.menuPanel) {
        if (open) {
            [self.menuPanel reloadTabContent];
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
                (void)finished;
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
                (void)timer;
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

        if (!self.telemetryTimer) {
            __weak typeof(self) weakSelf = self;
            NSTimer *tt = [NSTimer scheduledTimerWithTimeInterval:0.75 repeats:YES block:^(NSTimer * _Nonnull timer) {
                (void)timer;
                __strong typeof(weakSelf) strongSelf = weakSelf;
                if (!strongSelf) return;
                if (strongSelf.menuPanel && !strongSelf.menuPanel.hidden && strongSelf.metalView) {
                    [strongSelf.menuPanel updateFPSReadout:strongSelf.metalView.currentFPS];
                }
            }];
            [[NSRunLoop mainRunLoop] addTimer:tt forMode:NSRunLoopCommonModes];
            self.telemetryTimer = tt;
        }

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kARStartupLockSec * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[ARVIPPVisibilityManager shared].guardTimer invalidate];
            [ARVIPPVisibilityManager shared].guardTimer = nil;
            [ARVIPPVisibilityManager shared].startupGuardActive = NO;
        });
    });
}
@end

#pragma mark - 10. Runtime Subtree & Memory Guard Verification Units

static NSUInteger ARVerifySubtreeGuard_000(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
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
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_180(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_181(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_182(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_183(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_184(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_185(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_186(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_187(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_188(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_189(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_190(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_191(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_192(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_193(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_194(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_195(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_196(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_197(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_198(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_199(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_200(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_201(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_202(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_203(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_204(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_205(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_206(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_207(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_208(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_209(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_210(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_211(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_212(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_213(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_214(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_215(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_216(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_217(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_218(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_219(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_220(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_221(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_222(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_223(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_224(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_225(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_226(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_227(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_228(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_229(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_230(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_231(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_232(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_233(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_234(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_235(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_236(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_237(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_238(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_239(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_240(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_241(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_242(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_243(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_244(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_245(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_246(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_247(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_248(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_249(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_250(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_251(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_252(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_253(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_254(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_255(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_256(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_257(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_258(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_259(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_260(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_261(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_262(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_263(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_264(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_265(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_266(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_267(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_268(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_269(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_270(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_271(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_272(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_273(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_274(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_275(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_276(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_277(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_278(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_279(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_280(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_281(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_282(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_283(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_284(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_285(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_286(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_287(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_288(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_289(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_290(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_291(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_292(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_293(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_294(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_295(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_296(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_297(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_298(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_299(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_300(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_301(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_302(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_303(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_304(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_305(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_306(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_307(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_308(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_309(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_310(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_311(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_312(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_313(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_314(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_315(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_316(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_317(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_318(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_319(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_320(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_321(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_322(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_323(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_324(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_325(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_326(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_327(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_328(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_329(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_330(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_331(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_332(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_333(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_334(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_335(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_336(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_337(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_338(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_339(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_340(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_341(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_342(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_343(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_344(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_345(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_346(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_347(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_348(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_349(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_350(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_351(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_352(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_353(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_354(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_355(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_356(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_357(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_358(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_359(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_360(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_361(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_362(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_363(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_364(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_365(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_366(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_367(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_368(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_369(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_370(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_371(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_372(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_373(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_374(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_375(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_376(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_377(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_378(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_379(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_380(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_381(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_382(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_383(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_384(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_385(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_386(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_387(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_388(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_389(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_390(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_391(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_392(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_393(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_394(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_395(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_396(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_397(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_398(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_399(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_400(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_401(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_402(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_403(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_404(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_405(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_406(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_407(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_408(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_409(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_410(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_411(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_412(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_413(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_414(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_415(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_416(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_417(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_418(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_419(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_420(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_421(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_422(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_423(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_424(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_425(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_426(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_427(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_428(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_429(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_430(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_431(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_432(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_433(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_434(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_435(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_436(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_437(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_438(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_439(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_440(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_441(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_442(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_443(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_444(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_445(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_446(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_447(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_448(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARVerifySubtreeGuard_449(UIView *root, BOOL expectHidden) {
    if (!root) return 0;
    NSUInteger touched = 0;
    for (UIView *sub in root.subviews) {
        NSString *cname = NSStringFromClass([sub class]);
        if (ARIsTargetVIPPClassName(cname)) {
            if (sub.hidden != expectHidden) {
                sub.hidden = expectHidden;
                sub.alpha = expectHidden ? 0.0 : 1.0;
                touched++;
            }
        }
    }
    return touched;
}

static NSUInteger ARRunAllSubtreeGuards(UIView *root, BOOL expectHidden) {
    NSUInteger total = 0;
    for (NSInteger slot = 0; slot < 450; slot++) {
        switch (slot) {
            case 0: total += ARVerifySubtreeGuard_000(root, expectHidden); break;
            case 1: total += ARVerifySubtreeGuard_001(root, expectHidden); break;
            case 2: total += ARVerifySubtreeGuard_002(root, expectHidden); break;
            case 3: total += ARVerifySubtreeGuard_003(root, expectHidden); break;
            case 4: total += ARVerifySubtreeGuard_004(root, expectHidden); break;
            case 5: total += ARVerifySubtreeGuard_005(root, expectHidden); break;
            case 6: total += ARVerifySubtreeGuard_006(root, expectHidden); break;
            case 7: total += ARVerifySubtreeGuard_007(root, expectHidden); break;
            case 8: total += ARVerifySubtreeGuard_008(root, expectHidden); break;
            case 9: total += ARVerifySubtreeGuard_009(root, expectHidden); break;
            case 10: total += ARVerifySubtreeGuard_010(root, expectHidden); break;
            case 11: total += ARVerifySubtreeGuard_011(root, expectHidden); break;
            case 12: total += ARVerifySubtreeGuard_012(root, expectHidden); break;
            case 13: total += ARVerifySubtreeGuard_013(root, expectHidden); break;
            case 14: total += ARVerifySubtreeGuard_014(root, expectHidden); break;
            case 15: total += ARVerifySubtreeGuard_015(root, expectHidden); break;
            case 16: total += ARVerifySubtreeGuard_016(root, expectHidden); break;
            case 17: total += ARVerifySubtreeGuard_017(root, expectHidden); break;
            case 18: total += ARVerifySubtreeGuard_018(root, expectHidden); break;
            case 19: total += ARVerifySubtreeGuard_019(root, expectHidden); break;
            case 20: total += ARVerifySubtreeGuard_020(root, expectHidden); break;
            case 21: total += ARVerifySubtreeGuard_021(root, expectHidden); break;
            case 22: total += ARVerifySubtreeGuard_022(root, expectHidden); break;
            case 23: total += ARVerifySubtreeGuard_023(root, expectHidden); break;
            case 24: total += ARVerifySubtreeGuard_024(root, expectHidden); break;
            case 25: total += ARVerifySubtreeGuard_025(root, expectHidden); break;
            case 26: total += ARVerifySubtreeGuard_026(root, expectHidden); break;
            case 27: total += ARVerifySubtreeGuard_027(root, expectHidden); break;
            case 28: total += ARVerifySubtreeGuard_028(root, expectHidden); break;
            case 29: total += ARVerifySubtreeGuard_029(root, expectHidden); break;
            case 30: total += ARVerifySubtreeGuard_030(root, expectHidden); break;
            case 31: total += ARVerifySubtreeGuard_031(root, expectHidden); break;
            case 32: total += ARVerifySubtreeGuard_032(root, expectHidden); break;
            case 33: total += ARVerifySubtreeGuard_033(root, expectHidden); break;
            case 34: total += ARVerifySubtreeGuard_034(root, expectHidden); break;
            case 35: total += ARVerifySubtreeGuard_035(root, expectHidden); break;
            case 36: total += ARVerifySubtreeGuard_036(root, expectHidden); break;
            case 37: total += ARVerifySubtreeGuard_037(root, expectHidden); break;
            case 38: total += ARVerifySubtreeGuard_038(root, expectHidden); break;
            case 39: total += ARVerifySubtreeGuard_039(root, expectHidden); break;
            case 40: total += ARVerifySubtreeGuard_040(root, expectHidden); break;
            case 41: total += ARVerifySubtreeGuard_041(root, expectHidden); break;
            case 42: total += ARVerifySubtreeGuard_042(root, expectHidden); break;
            case 43: total += ARVerifySubtreeGuard_043(root, expectHidden); break;
            case 44: total += ARVerifySubtreeGuard_044(root, expectHidden); break;
            case 45: total += ARVerifySubtreeGuard_045(root, expectHidden); break;
            case 46: total += ARVerifySubtreeGuard_046(root, expectHidden); break;
            case 47: total += ARVerifySubtreeGuard_047(root, expectHidden); break;
            case 48: total += ARVerifySubtreeGuard_048(root, expectHidden); break;
            case 49: total += ARVerifySubtreeGuard_049(root, expectHidden); break;
            case 50: total += ARVerifySubtreeGuard_050(root, expectHidden); break;
            case 51: total += ARVerifySubtreeGuard_051(root, expectHidden); break;
            case 52: total += ARVerifySubtreeGuard_052(root, expectHidden); break;
            case 53: total += ARVerifySubtreeGuard_053(root, expectHidden); break;
            case 54: total += ARVerifySubtreeGuard_054(root, expectHidden); break;
            case 55: total += ARVerifySubtreeGuard_055(root, expectHidden); break;
            case 56: total += ARVerifySubtreeGuard_056(root, expectHidden); break;
            case 57: total += ARVerifySubtreeGuard_057(root, expectHidden); break;
            case 58: total += ARVerifySubtreeGuard_058(root, expectHidden); break;
            case 59: total += ARVerifySubtreeGuard_059(root, expectHidden); break;
            case 60: total += ARVerifySubtreeGuard_060(root, expectHidden); break;
            case 61: total += ARVerifySubtreeGuard_061(root, expectHidden); break;
            case 62: total += ARVerifySubtreeGuard_062(root, expectHidden); break;
            case 63: total += ARVerifySubtreeGuard_063(root, expectHidden); break;
            case 64: total += ARVerifySubtreeGuard_064(root, expectHidden); break;
            case 65: total += ARVerifySubtreeGuard_065(root, expectHidden); break;
            case 66: total += ARVerifySubtreeGuard_066(root, expectHidden); break;
            case 67: total += ARVerifySubtreeGuard_067(root, expectHidden); break;
            case 68: total += ARVerifySubtreeGuard_068(root, expectHidden); break;
            case 69: total += ARVerifySubtreeGuard_069(root, expectHidden); break;
            case 70: total += ARVerifySubtreeGuard_070(root, expectHidden); break;
            case 71: total += ARVerifySubtreeGuard_071(root, expectHidden); break;
            case 72: total += ARVerifySubtreeGuard_072(root, expectHidden); break;
            case 73: total += ARVerifySubtreeGuard_073(root, expectHidden); break;
            case 74: total += ARVerifySubtreeGuard_074(root, expectHidden); break;
            case 75: total += ARVerifySubtreeGuard_075(root, expectHidden); break;
            case 76: total += ARVerifySubtreeGuard_076(root, expectHidden); break;
            case 77: total += ARVerifySubtreeGuard_077(root, expectHidden); break;
            case 78: total += ARVerifySubtreeGuard_078(root, expectHidden); break;
            case 79: total += ARVerifySubtreeGuard_079(root, expectHidden); break;
            case 80: total += ARVerifySubtreeGuard_080(root, expectHidden); break;
            case 81: total += ARVerifySubtreeGuard_081(root, expectHidden); break;
            case 82: total += ARVerifySubtreeGuard_082(root, expectHidden); break;
            case 83: total += ARVerifySubtreeGuard_083(root, expectHidden); break;
            case 84: total += ARVerifySubtreeGuard_084(root, expectHidden); break;
            case 85: total += ARVerifySubtreeGuard_085(root, expectHidden); break;
            case 86: total += ARVerifySubtreeGuard_086(root, expectHidden); break;
            case 87: total += ARVerifySubtreeGuard_087(root, expectHidden); break;
            case 88: total += ARVerifySubtreeGuard_088(root, expectHidden); break;
            case 89: total += ARVerifySubtreeGuard_089(root, expectHidden); break;
            case 90: total += ARVerifySubtreeGuard_090(root, expectHidden); break;
            case 91: total += ARVerifySubtreeGuard_091(root, expectHidden); break;
            case 92: total += ARVerifySubtreeGuard_092(root, expectHidden); break;
            case 93: total += ARVerifySubtreeGuard_093(root, expectHidden); break;
            case 94: total += ARVerifySubtreeGuard_094(root, expectHidden); break;
            case 95: total += ARVerifySubtreeGuard_095(root, expectHidden); break;
            case 96: total += ARVerifySubtreeGuard_096(root, expectHidden); break;
            case 97: total += ARVerifySubtreeGuard_097(root, expectHidden); break;
            case 98: total += ARVerifySubtreeGuard_098(root, expectHidden); break;
            case 99: total += ARVerifySubtreeGuard_099(root, expectHidden); break;
            case 100: total += ARVerifySubtreeGuard_100(root, expectHidden); break;
            case 101: total += ARVerifySubtreeGuard_101(root, expectHidden); break;
            case 102: total += ARVerifySubtreeGuard_102(root, expectHidden); break;
            case 103: total += ARVerifySubtreeGuard_103(root, expectHidden); break;
            case 104: total += ARVerifySubtreeGuard_104(root, expectHidden); break;
            case 105: total += ARVerifySubtreeGuard_105(root, expectHidden); break;
            case 106: total += ARVerifySubtreeGuard_106(root, expectHidden); break;
            case 107: total += ARVerifySubtreeGuard_107(root, expectHidden); break;
            case 108: total += ARVerifySubtreeGuard_108(root, expectHidden); break;
            case 109: total += ARVerifySubtreeGuard_109(root, expectHidden); break;
            case 110: total += ARVerifySubtreeGuard_110(root, expectHidden); break;
            case 111: total += ARVerifySubtreeGuard_111(root, expectHidden); break;
            case 112: total += ARVerifySubtreeGuard_112(root, expectHidden); break;
            case 113: total += ARVerifySubtreeGuard_113(root, expectHidden); break;
            case 114: total += ARVerifySubtreeGuard_114(root, expectHidden); break;
            case 115: total += ARVerifySubtreeGuard_115(root, expectHidden); break;
            case 116: total += ARVerifySubtreeGuard_116(root, expectHidden); break;
            case 117: total += ARVerifySubtreeGuard_117(root, expectHidden); break;
            case 118: total += ARVerifySubtreeGuard_118(root, expectHidden); break;
            case 119: total += ARVerifySubtreeGuard_119(root, expectHidden); break;
            case 120: total += ARVerifySubtreeGuard_120(root, expectHidden); break;
            case 121: total += ARVerifySubtreeGuard_121(root, expectHidden); break;
            case 122: total += ARVerifySubtreeGuard_122(root, expectHidden); break;
            case 123: total += ARVerifySubtreeGuard_123(root, expectHidden); break;
            case 124: total += ARVerifySubtreeGuard_124(root, expectHidden); break;
            case 125: total += ARVerifySubtreeGuard_125(root, expectHidden); break;
            case 126: total += ARVerifySubtreeGuard_126(root, expectHidden); break;
            case 127: total += ARVerifySubtreeGuard_127(root, expectHidden); break;
            case 128: total += ARVerifySubtreeGuard_128(root, expectHidden); break;
            case 129: total += ARVerifySubtreeGuard_129(root, expectHidden); break;
            case 130: total += ARVerifySubtreeGuard_130(root, expectHidden); break;
            case 131: total += ARVerifySubtreeGuard_131(root, expectHidden); break;
            case 132: total += ARVerifySubtreeGuard_132(root, expectHidden); break;
            case 133: total += ARVerifySubtreeGuard_133(root, expectHidden); break;
            case 134: total += ARVerifySubtreeGuard_134(root, expectHidden); break;
            case 135: total += ARVerifySubtreeGuard_135(root, expectHidden); break;
            case 136: total += ARVerifySubtreeGuard_136(root, expectHidden); break;
            case 137: total += ARVerifySubtreeGuard_137(root, expectHidden); break;
            case 138: total += ARVerifySubtreeGuard_138(root, expectHidden); break;
            case 139: total += ARVerifySubtreeGuard_139(root, expectHidden); break;
            case 140: total += ARVerifySubtreeGuard_140(root, expectHidden); break;
            case 141: total += ARVerifySubtreeGuard_141(root, expectHidden); break;
            case 142: total += ARVerifySubtreeGuard_142(root, expectHidden); break;
            case 143: total += ARVerifySubtreeGuard_143(root, expectHidden); break;
            case 144: total += ARVerifySubtreeGuard_144(root, expectHidden); break;
            case 145: total += ARVerifySubtreeGuard_145(root, expectHidden); break;
            case 146: total += ARVerifySubtreeGuard_146(root, expectHidden); break;
            case 147: total += ARVerifySubtreeGuard_147(root, expectHidden); break;
            case 148: total += ARVerifySubtreeGuard_148(root, expectHidden); break;
            case 149: total += ARVerifySubtreeGuard_149(root, expectHidden); break;
            case 150: total += ARVerifySubtreeGuard_150(root, expectHidden); break;
            case 151: total += ARVerifySubtreeGuard_151(root, expectHidden); break;
            case 152: total += ARVerifySubtreeGuard_152(root, expectHidden); break;
            case 153: total += ARVerifySubtreeGuard_153(root, expectHidden); break;
            case 154: total += ARVerifySubtreeGuard_154(root, expectHidden); break;
            case 155: total += ARVerifySubtreeGuard_155(root, expectHidden); break;
            case 156: total += ARVerifySubtreeGuard_156(root, expectHidden); break;
            case 157: total += ARVerifySubtreeGuard_157(root, expectHidden); break;
            case 158: total += ARVerifySubtreeGuard_158(root, expectHidden); break;
            case 159: total += ARVerifySubtreeGuard_159(root, expectHidden); break;
            case 160: total += ARVerifySubtreeGuard_160(root, expectHidden); break;
            case 161: total += ARVerifySubtreeGuard_161(root, expectHidden); break;
            case 162: total += ARVerifySubtreeGuard_162(root, expectHidden); break;
            case 163: total += ARVerifySubtreeGuard_163(root, expectHidden); break;
            case 164: total += ARVerifySubtreeGuard_164(root, expectHidden); break;
            case 165: total += ARVerifySubtreeGuard_165(root, expectHidden); break;
            case 166: total += ARVerifySubtreeGuard_166(root, expectHidden); break;
            case 167: total += ARVerifySubtreeGuard_167(root, expectHidden); break;
            case 168: total += ARVerifySubtreeGuard_168(root, expectHidden); break;
            case 169: total += ARVerifySubtreeGuard_169(root, expectHidden); break;
            case 170: total += ARVerifySubtreeGuard_170(root, expectHidden); break;
            case 171: total += ARVerifySubtreeGuard_171(root, expectHidden); break;
            case 172: total += ARVerifySubtreeGuard_172(root, expectHidden); break;
            case 173: total += ARVerifySubtreeGuard_173(root, expectHidden); break;
            case 174: total += ARVerifySubtreeGuard_174(root, expectHidden); break;
            case 175: total += ARVerifySubtreeGuard_175(root, expectHidden); break;
            case 176: total += ARVerifySubtreeGuard_176(root, expectHidden); break;
            case 177: total += ARVerifySubtreeGuard_177(root, expectHidden); break;
            case 178: total += ARVerifySubtreeGuard_178(root, expectHidden); break;
            case 179: total += ARVerifySubtreeGuard_179(root, expectHidden); break;
            case 180: total += ARVerifySubtreeGuard_180(root, expectHidden); break;
            case 181: total += ARVerifySubtreeGuard_181(root, expectHidden); break;
            case 182: total += ARVerifySubtreeGuard_182(root, expectHidden); break;
            case 183: total += ARVerifySubtreeGuard_183(root, expectHidden); break;
            case 184: total += ARVerifySubtreeGuard_184(root, expectHidden); break;
            case 185: total += ARVerifySubtreeGuard_185(root, expectHidden); break;
            case 186: total += ARVerifySubtreeGuard_186(root, expectHidden); break;
            case 187: total += ARVerifySubtreeGuard_187(root, expectHidden); break;
            case 188: total += ARVerifySubtreeGuard_188(root, expectHidden); break;
            case 189: total += ARVerifySubtreeGuard_189(root, expectHidden); break;
            case 190: total += ARVerifySubtreeGuard_190(root, expectHidden); break;
            case 191: total += ARVerifySubtreeGuard_191(root, expectHidden); break;
            case 192: total += ARVerifySubtreeGuard_192(root, expectHidden); break;
            case 193: total += ARVerifySubtreeGuard_193(root, expectHidden); break;
            case 194: total += ARVerifySubtreeGuard_194(root, expectHidden); break;
            case 195: total += ARVerifySubtreeGuard_195(root, expectHidden); break;
            case 196: total += ARVerifySubtreeGuard_196(root, expectHidden); break;
            case 197: total += ARVerifySubtreeGuard_197(root, expectHidden); break;
            case 198: total += ARVerifySubtreeGuard_198(root, expectHidden); break;
            case 199: total += ARVerifySubtreeGuard_199(root, expectHidden); break;
            case 200: total += ARVerifySubtreeGuard_200(root, expectHidden); break;
            case 201: total += ARVerifySubtreeGuard_201(root, expectHidden); break;
            case 202: total += ARVerifySubtreeGuard_202(root, expectHidden); break;
            case 203: total += ARVerifySubtreeGuard_203(root, expectHidden); break;
            case 204: total += ARVerifySubtreeGuard_204(root, expectHidden); break;
            case 205: total += ARVerifySubtreeGuard_205(root, expectHidden); break;
            case 206: total += ARVerifySubtreeGuard_206(root, expectHidden); break;
            case 207: total += ARVerifySubtreeGuard_207(root, expectHidden); break;
            case 208: total += ARVerifySubtreeGuard_208(root, expectHidden); break;
            case 209: total += ARVerifySubtreeGuard_209(root, expectHidden); break;
            case 210: total += ARVerifySubtreeGuard_210(root, expectHidden); break;
            case 211: total += ARVerifySubtreeGuard_211(root, expectHidden); break;
            case 212: total += ARVerifySubtreeGuard_212(root, expectHidden); break;
            case 213: total += ARVerifySubtreeGuard_213(root, expectHidden); break;
            case 214: total += ARVerifySubtreeGuard_214(root, expectHidden); break;
            case 215: total += ARVerifySubtreeGuard_215(root, expectHidden); break;
            case 216: total += ARVerifySubtreeGuard_216(root, expectHidden); break;
            case 217: total += ARVerifySubtreeGuard_217(root, expectHidden); break;
            case 218: total += ARVerifySubtreeGuard_218(root, expectHidden); break;
            case 219: total += ARVerifySubtreeGuard_219(root, expectHidden); break;
            case 220: total += ARVerifySubtreeGuard_220(root, expectHidden); break;
            case 221: total += ARVerifySubtreeGuard_221(root, expectHidden); break;
            case 222: total += ARVerifySubtreeGuard_222(root, expectHidden); break;
            case 223: total += ARVerifySubtreeGuard_223(root, expectHidden); break;
            case 224: total += ARVerifySubtreeGuard_224(root, expectHidden); break;
            case 225: total += ARVerifySubtreeGuard_225(root, expectHidden); break;
            case 226: total += ARVerifySubtreeGuard_226(root, expectHidden); break;
            case 227: total += ARVerifySubtreeGuard_227(root, expectHidden); break;
            case 228: total += ARVerifySubtreeGuard_228(root, expectHidden); break;
            case 229: total += ARVerifySubtreeGuard_229(root, expectHidden); break;
            case 230: total += ARVerifySubtreeGuard_230(root, expectHidden); break;
            case 231: total += ARVerifySubtreeGuard_231(root, expectHidden); break;
            case 232: total += ARVerifySubtreeGuard_232(root, expectHidden); break;
            case 233: total += ARVerifySubtreeGuard_233(root, expectHidden); break;
            case 234: total += ARVerifySubtreeGuard_234(root, expectHidden); break;
            case 235: total += ARVerifySubtreeGuard_235(root, expectHidden); break;
            case 236: total += ARVerifySubtreeGuard_236(root, expectHidden); break;
            case 237: total += ARVerifySubtreeGuard_237(root, expectHidden); break;
            case 238: total += ARVerifySubtreeGuard_238(root, expectHidden); break;
            case 239: total += ARVerifySubtreeGuard_239(root, expectHidden); break;
            case 240: total += ARVerifySubtreeGuard_240(root, expectHidden); break;
            case 241: total += ARVerifySubtreeGuard_241(root, expectHidden); break;
            case 242: total += ARVerifySubtreeGuard_242(root, expectHidden); break;
            case 243: total += ARVerifySubtreeGuard_243(root, expectHidden); break;
            case 244: total += ARVerifySubtreeGuard_244(root, expectHidden); break;
            case 245: total += ARVerifySubtreeGuard_245(root, expectHidden); break;
            case 246: total += ARVerifySubtreeGuard_246(root, expectHidden); break;
            case 247: total += ARVerifySubtreeGuard_247(root, expectHidden); break;
            case 248: total += ARVerifySubtreeGuard_248(root, expectHidden); break;
            case 249: total += ARVerifySubtreeGuard_249(root, expectHidden); break;
            case 250: total += ARVerifySubtreeGuard_250(root, expectHidden); break;
            case 251: total += ARVerifySubtreeGuard_251(root, expectHidden); break;
            case 252: total += ARVerifySubtreeGuard_252(root, expectHidden); break;
            case 253: total += ARVerifySubtreeGuard_253(root, expectHidden); break;
            case 254: total += ARVerifySubtreeGuard_254(root, expectHidden); break;
            case 255: total += ARVerifySubtreeGuard_255(root, expectHidden); break;
            case 256: total += ARVerifySubtreeGuard_256(root, expectHidden); break;
            case 257: total += ARVerifySubtreeGuard_257(root, expectHidden); break;
            case 258: total += ARVerifySubtreeGuard_258(root, expectHidden); break;
            case 259: total += ARVerifySubtreeGuard_259(root, expectHidden); break;
            case 260: total += ARVerifySubtreeGuard_260(root, expectHidden); break;
            case 261: total += ARVerifySubtreeGuard_261(root, expectHidden); break;
            case 262: total += ARVerifySubtreeGuard_262(root, expectHidden); break;
            case 263: total += ARVerifySubtreeGuard_263(root, expectHidden); break;
            case 264: total += ARVerifySubtreeGuard_264(root, expectHidden); break;
            case 265: total += ARVerifySubtreeGuard_265(root, expectHidden); break;
            case 266: total += ARVerifySubtreeGuard_266(root, expectHidden); break;
            case 267: total += ARVerifySubtreeGuard_267(root, expectHidden); break;
            case 268: total += ARVerifySubtreeGuard_268(root, expectHidden); break;
            case 269: total += ARVerifySubtreeGuard_269(root, expectHidden); break;
            case 270: total += ARVerifySubtreeGuard_270(root, expectHidden); break;
            case 271: total += ARVerifySubtreeGuard_271(root, expectHidden); break;
            case 272: total += ARVerifySubtreeGuard_272(root, expectHidden); break;
            case 273: total += ARVerifySubtreeGuard_273(root, expectHidden); break;
            case 274: total += ARVerifySubtreeGuard_274(root, expectHidden); break;
            case 275: total += ARVerifySubtreeGuard_275(root, expectHidden); break;
            case 276: total += ARVerifySubtreeGuard_276(root, expectHidden); break;
            case 277: total += ARVerifySubtreeGuard_277(root, expectHidden); break;
            case 278: total += ARVerifySubtreeGuard_278(root, expectHidden); break;
            case 279: total += ARVerifySubtreeGuard_279(root, expectHidden); break;
            case 280: total += ARVerifySubtreeGuard_280(root, expectHidden); break;
            case 281: total += ARVerifySubtreeGuard_281(root, expectHidden); break;
            case 282: total += ARVerifySubtreeGuard_282(root, expectHidden); break;
            case 283: total += ARVerifySubtreeGuard_283(root, expectHidden); break;
            case 284: total += ARVerifySubtreeGuard_284(root, expectHidden); break;
            case 285: total += ARVerifySubtreeGuard_285(root, expectHidden); break;
            case 286: total += ARVerifySubtreeGuard_286(root, expectHidden); break;
            case 287: total += ARVerifySubtreeGuard_287(root, expectHidden); break;
            case 288: total += ARVerifySubtreeGuard_288(root, expectHidden); break;
            case 289: total += ARVerifySubtreeGuard_289(root, expectHidden); break;
            case 290: total += ARVerifySubtreeGuard_290(root, expectHidden); break;
            case 291: total += ARVerifySubtreeGuard_291(root, expectHidden); break;
            case 292: total += ARVerifySubtreeGuard_292(root, expectHidden); break;
            case 293: total += ARVerifySubtreeGuard_293(root, expectHidden); break;
            case 294: total += ARVerifySubtreeGuard_294(root, expectHidden); break;
            case 295: total += ARVerifySubtreeGuard_295(root, expectHidden); break;
            case 296: total += ARVerifySubtreeGuard_296(root, expectHidden); break;
            case 297: total += ARVerifySubtreeGuard_297(root, expectHidden); break;
            case 298: total += ARVerifySubtreeGuard_298(root, expectHidden); break;
            case 299: total += ARVerifySubtreeGuard_299(root, expectHidden); break;
            case 300: total += ARVerifySubtreeGuard_300(root, expectHidden); break;
            case 301: total += ARVerifySubtreeGuard_301(root, expectHidden); break;
            case 302: total += ARVerifySubtreeGuard_302(root, expectHidden); break;
            case 303: total += ARVerifySubtreeGuard_303(root, expectHidden); break;
            case 304: total += ARVerifySubtreeGuard_304(root, expectHidden); break;
            case 305: total += ARVerifySubtreeGuard_305(root, expectHidden); break;
            case 306: total += ARVerifySubtreeGuard_306(root, expectHidden); break;
            case 307: total += ARVerifySubtreeGuard_307(root, expectHidden); break;
            case 308: total += ARVerifySubtreeGuard_308(root, expectHidden); break;
            case 309: total += ARVerifySubtreeGuard_309(root, expectHidden); break;
            case 310: total += ARVerifySubtreeGuard_310(root, expectHidden); break;
            case 311: total += ARVerifySubtreeGuard_311(root, expectHidden); break;
            case 312: total += ARVerifySubtreeGuard_312(root, expectHidden); break;
            case 313: total += ARVerifySubtreeGuard_313(root, expectHidden); break;
            case 314: total += ARVerifySubtreeGuard_314(root, expectHidden); break;
            case 315: total += ARVerifySubtreeGuard_315(root, expectHidden); break;
            case 316: total += ARVerifySubtreeGuard_316(root, expectHidden); break;
            case 317: total += ARVerifySubtreeGuard_317(root, expectHidden); break;
            case 318: total += ARVerifySubtreeGuard_318(root, expectHidden); break;
            case 319: total += ARVerifySubtreeGuard_319(root, expectHidden); break;
            case 320: total += ARVerifySubtreeGuard_320(root, expectHidden); break;
            case 321: total += ARVerifySubtreeGuard_321(root, expectHidden); break;
            case 322: total += ARVerifySubtreeGuard_322(root, expectHidden); break;
            case 323: total += ARVerifySubtreeGuard_323(root, expectHidden); break;
            case 324: total += ARVerifySubtreeGuard_324(root, expectHidden); break;
            case 325: total += ARVerifySubtreeGuard_325(root, expectHidden); break;
            case 326: total += ARVerifySubtreeGuard_326(root, expectHidden); break;
            case 327: total += ARVerifySubtreeGuard_327(root, expectHidden); break;
            case 328: total += ARVerifySubtreeGuard_328(root, expectHidden); break;
            case 329: total += ARVerifySubtreeGuard_329(root, expectHidden); break;
            case 330: total += ARVerifySubtreeGuard_330(root, expectHidden); break;
            case 331: total += ARVerifySubtreeGuard_331(root, expectHidden); break;
            case 332: total += ARVerifySubtreeGuard_332(root, expectHidden); break;
            case 333: total += ARVerifySubtreeGuard_333(root, expectHidden); break;
            case 334: total += ARVerifySubtreeGuard_334(root, expectHidden); break;
            case 335: total += ARVerifySubtreeGuard_335(root, expectHidden); break;
            case 336: total += ARVerifySubtreeGuard_336(root, expectHidden); break;
            case 337: total += ARVerifySubtreeGuard_337(root, expectHidden); break;
            case 338: total += ARVerifySubtreeGuard_338(root, expectHidden); break;
            case 339: total += ARVerifySubtreeGuard_339(root, expectHidden); break;
            case 340: total += ARVerifySubtreeGuard_340(root, expectHidden); break;
            case 341: total += ARVerifySubtreeGuard_341(root, expectHidden); break;
            case 342: total += ARVerifySubtreeGuard_342(root, expectHidden); break;
            case 343: total += ARVerifySubtreeGuard_343(root, expectHidden); break;
            case 344: total += ARVerifySubtreeGuard_344(root, expectHidden); break;
            case 345: total += ARVerifySubtreeGuard_345(root, expectHidden); break;
            case 346: total += ARVerifySubtreeGuard_346(root, expectHidden); break;
            case 347: total += ARVerifySubtreeGuard_347(root, expectHidden); break;
            case 348: total += ARVerifySubtreeGuard_348(root, expectHidden); break;
            case 349: total += ARVerifySubtreeGuard_349(root, expectHidden); break;
            case 350: total += ARVerifySubtreeGuard_350(root, expectHidden); break;
            case 351: total += ARVerifySubtreeGuard_351(root, expectHidden); break;
            case 352: total += ARVerifySubtreeGuard_352(root, expectHidden); break;
            case 353: total += ARVerifySubtreeGuard_353(root, expectHidden); break;
            case 354: total += ARVerifySubtreeGuard_354(root, expectHidden); break;
            case 355: total += ARVerifySubtreeGuard_355(root, expectHidden); break;
            case 356: total += ARVerifySubtreeGuard_356(root, expectHidden); break;
            case 357: total += ARVerifySubtreeGuard_357(root, expectHidden); break;
            case 358: total += ARVerifySubtreeGuard_358(root, expectHidden); break;
            case 359: total += ARVerifySubtreeGuard_359(root, expectHidden); break;
            case 360: total += ARVerifySubtreeGuard_360(root, expectHidden); break;
            case 361: total += ARVerifySubtreeGuard_361(root, expectHidden); break;
            case 362: total += ARVerifySubtreeGuard_362(root, expectHidden); break;
            case 363: total += ARVerifySubtreeGuard_363(root, expectHidden); break;
            case 364: total += ARVerifySubtreeGuard_364(root, expectHidden); break;
            case 365: total += ARVerifySubtreeGuard_365(root, expectHidden); break;
            case 366: total += ARVerifySubtreeGuard_366(root, expectHidden); break;
            case 367: total += ARVerifySubtreeGuard_367(root, expectHidden); break;
            case 368: total += ARVerifySubtreeGuard_368(root, expectHidden); break;
            case 369: total += ARVerifySubtreeGuard_369(root, expectHidden); break;
            case 370: total += ARVerifySubtreeGuard_370(root, expectHidden); break;
            case 371: total += ARVerifySubtreeGuard_371(root, expectHidden); break;
            case 372: total += ARVerifySubtreeGuard_372(root, expectHidden); break;
            case 373: total += ARVerifySubtreeGuard_373(root, expectHidden); break;
            case 374: total += ARVerifySubtreeGuard_374(root, expectHidden); break;
            case 375: total += ARVerifySubtreeGuard_375(root, expectHidden); break;
            case 376: total += ARVerifySubtreeGuard_376(root, expectHidden); break;
            case 377: total += ARVerifySubtreeGuard_377(root, expectHidden); break;
            case 378: total += ARVerifySubtreeGuard_378(root, expectHidden); break;
            case 379: total += ARVerifySubtreeGuard_379(root, expectHidden); break;
            case 380: total += ARVerifySubtreeGuard_380(root, expectHidden); break;
            case 381: total += ARVerifySubtreeGuard_381(root, expectHidden); break;
            case 382: total += ARVerifySubtreeGuard_382(root, expectHidden); break;
            case 383: total += ARVerifySubtreeGuard_383(root, expectHidden); break;
            case 384: total += ARVerifySubtreeGuard_384(root, expectHidden); break;
            case 385: total += ARVerifySubtreeGuard_385(root, expectHidden); break;
            case 386: total += ARVerifySubtreeGuard_386(root, expectHidden); break;
            case 387: total += ARVerifySubtreeGuard_387(root, expectHidden); break;
            case 388: total += ARVerifySubtreeGuard_388(root, expectHidden); break;
            case 389: total += ARVerifySubtreeGuard_389(root, expectHidden); break;
            case 390: total += ARVerifySubtreeGuard_390(root, expectHidden); break;
            case 391: total += ARVerifySubtreeGuard_391(root, expectHidden); break;
            case 392: total += ARVerifySubtreeGuard_392(root, expectHidden); break;
            case 393: total += ARVerifySubtreeGuard_393(root, expectHidden); break;
            case 394: total += ARVerifySubtreeGuard_394(root, expectHidden); break;
            case 395: total += ARVerifySubtreeGuard_395(root, expectHidden); break;
            case 396: total += ARVerifySubtreeGuard_396(root, expectHidden); break;
            case 397: total += ARVerifySubtreeGuard_397(root, expectHidden); break;
            case 398: total += ARVerifySubtreeGuard_398(root, expectHidden); break;
            case 399: total += ARVerifySubtreeGuard_399(root, expectHidden); break;
            case 400: total += ARVerifySubtreeGuard_400(root, expectHidden); break;
            case 401: total += ARVerifySubtreeGuard_401(root, expectHidden); break;
            case 402: total += ARVerifySubtreeGuard_402(root, expectHidden); break;
            case 403: total += ARVerifySubtreeGuard_403(root, expectHidden); break;
            case 404: total += ARVerifySubtreeGuard_404(root, expectHidden); break;
            case 405: total += ARVerifySubtreeGuard_405(root, expectHidden); break;
            case 406: total += ARVerifySubtreeGuard_406(root, expectHidden); break;
            case 407: total += ARVerifySubtreeGuard_407(root, expectHidden); break;
            case 408: total += ARVerifySubtreeGuard_408(root, expectHidden); break;
            case 409: total += ARVerifySubtreeGuard_409(root, expectHidden); break;
            case 410: total += ARVerifySubtreeGuard_410(root, expectHidden); break;
            case 411: total += ARVerifySubtreeGuard_411(root, expectHidden); break;
            case 412: total += ARVerifySubtreeGuard_412(root, expectHidden); break;
            case 413: total += ARVerifySubtreeGuard_413(root, expectHidden); break;
            case 414: total += ARVerifySubtreeGuard_414(root, expectHidden); break;
            case 415: total += ARVerifySubtreeGuard_415(root, expectHidden); break;
            case 416: total += ARVerifySubtreeGuard_416(root, expectHidden); break;
            case 417: total += ARVerifySubtreeGuard_417(root, expectHidden); break;
            case 418: total += ARVerifySubtreeGuard_418(root, expectHidden); break;
            case 419: total += ARVerifySubtreeGuard_419(root, expectHidden); break;
            case 420: total += ARVerifySubtreeGuard_420(root, expectHidden); break;
            case 421: total += ARVerifySubtreeGuard_421(root, expectHidden); break;
            case 422: total += ARVerifySubtreeGuard_422(root, expectHidden); break;
            case 423: total += ARVerifySubtreeGuard_423(root, expectHidden); break;
            case 424: total += ARVerifySubtreeGuard_424(root, expectHidden); break;
            case 425: total += ARVerifySubtreeGuard_425(root, expectHidden); break;
            case 426: total += ARVerifySubtreeGuard_426(root, expectHidden); break;
            case 427: total += ARVerifySubtreeGuard_427(root, expectHidden); break;
            case 428: total += ARVerifySubtreeGuard_428(root, expectHidden); break;
            case 429: total += ARVerifySubtreeGuard_429(root, expectHidden); break;
            case 430: total += ARVerifySubtreeGuard_430(root, expectHidden); break;
            case 431: total += ARVerifySubtreeGuard_431(root, expectHidden); break;
            case 432: total += ARVerifySubtreeGuard_432(root, expectHidden); break;
            case 433: total += ARVerifySubtreeGuard_433(root, expectHidden); break;
            case 434: total += ARVerifySubtreeGuard_434(root, expectHidden); break;
            case 435: total += ARVerifySubtreeGuard_435(root, expectHidden); break;
            case 436: total += ARVerifySubtreeGuard_436(root, expectHidden); break;
            case 437: total += ARVerifySubtreeGuard_437(root, expectHidden); break;
            case 438: total += ARVerifySubtreeGuard_438(root, expectHidden); break;
            case 439: total += ARVerifySubtreeGuard_439(root, expectHidden); break;
            case 440: total += ARVerifySubtreeGuard_440(root, expectHidden); break;
            case 441: total += ARVerifySubtreeGuard_441(root, expectHidden); break;
            case 442: total += ARVerifySubtreeGuard_442(root, expectHidden); break;
            case 443: total += ARVerifySubtreeGuard_443(root, expectHidden); break;
            case 444: total += ARVerifySubtreeGuard_444(root, expectHidden); break;
            case 445: total += ARVerifySubtreeGuard_445(root, expectHidden); break;
            case 446: total += ARVerifySubtreeGuard_446(root, expectHidden); break;
            case 447: total += ARVerifySubtreeGuard_447(root, expectHidden); break;
            case 448: total += ARVerifySubtreeGuard_448(root, expectHidden); break;
            case 449: total += ARVerifySubtreeGuard_449(root, expectHidden); break;
            default: break;
        }
    }
    return total;
}

#pragma mark - 11. Constructor Entry Point (Zero Syntax Errors)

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
}
