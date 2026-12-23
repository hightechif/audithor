// Deliberately insecure SDK used to regression-test XCFramework scanning.
#import <CommonCrypto/CommonCrypto.h>
#include <TargetConditionals.h>
#include <stdlib.h>
#import "VulnKit.h"

@implementation VulnKitClient

- (void)send:(NSData *)payload {
    unsigned char digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(payload.bytes, (CC_LONG)payload.length, digest);
    NSLog(@"POST %@ nonce=%d", @"http://kit.fixture-insecure.com/v1/events", rand());
#if TARGET_OS_SIMULATOR
    // Only in the simulator slice, to prove that slice is not scanned.
    NSLog(@"%@", @"http://simulator-only.fixture-insecure.com/");
#endif
}

@end
