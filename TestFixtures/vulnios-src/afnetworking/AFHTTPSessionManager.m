// Stub third-party SDK. Findings in here are hidden by default.
#import <CommonCrypto/CommonCrypto.h>
#import <Foundation/Foundation.h>

@interface AFHTTPSessionManager : NSObject
- (void)GET:(NSString *)path;
@end

@implementation AFHTTPSessionManager

- (void)GET:(NSString *)path {
    NSString *url = [@"http://sdk.fixture-insecure.com/" stringByAppendingString:path];
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(url.UTF8String, (CC_LONG)strlen(url.UTF8String), digest);
    NSLog(@"GET %@", url);
}

@end
