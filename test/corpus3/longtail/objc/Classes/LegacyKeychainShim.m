//
//  LegacyKeychainShim.m
//  Meadowlark
//
//  Reads notes written by the 2.x app so the migrator can re-encrypt them.
//
#import "LegacyKeychainShim.h"
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>

@implementation LegacyKeychainShim

+ (NSData *)decryptLegacyNote:(NSData *)blob key:(NSData *)key iv:(NSData *)iv
{
    size_t outLen = 0;
    NSMutableData *out = [NSMutableData dataWithLength:blob.length + kCCBlockSizeAES128];

    CCCryptorStatus st = CCCrypt(kCCDecrypt,
                                 kCCAlgorithmAES,
                                 kCCOptionPKCS7Padding,
                                 key.bytes, kCCKeySizeAES128,
                                 iv.bytes,
                                 blob.bytes, blob.length,
                                 out.mutableBytes, out.length,
                                 &outLen);
    if (st != kCCSuccess) {
        NSLog(@"legacy decrypt failed: %d", st);
        return nil;
    }
    out.length = outLen;
    return out;
}

// 2.x stored a checksum of each decrypted note next to the blob; the migrator
// refuses to carry over a note whose body no longer matches it.
+ (BOOL)legacyNote:(NSData *)plain matchesChecksum:(NSString *)storedHex
{
    unsigned char digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(plain.bytes, (CC_LONG)plain.length, digest);

    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA1_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA1_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    if (![hex isEqualToString:storedHex.lowercaseString]) {
        NSLog(@"legacy note checksum mismatch, skipping");
        return NO;
    }
    return YES;
}

@end
