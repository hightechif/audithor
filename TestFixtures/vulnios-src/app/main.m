// Deliberately insecure iOS app used to regression-test AudiThor's checks.
// Never copy any of this into real code. Compiled without ARC and without
// stack protection on purpose.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include "legacy.h"

// Removed from the SDK; declared here so the binary still references the class.
@interface UIWebView : NSObject
- (void)loadRequest:(NSURLRequest *)request;
@end

@interface AFHTTPSessionManager : NSObject
- (void)GET:(NSString *)path;
@end

extern int UIApplicationMain(int argc, char *argv[], NSString *principal, NSString *delegate);

static NSString *const kLoginURL = @"http://api.fixture-insecure.com/v1/login";
static NSString *const kGoogleAPIKey = @"AIzaSyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW";
static NSString *const kAWSAccessKey = @"AKIAFIXTUREFAKE12345";

@interface FixtureLoginController : NSObject
- (void)loadLoginPage;
- (NSDictionary *)keychainQueryForToken:(NSData *)token;
@end

@implementation FixtureLoginController

- (void)loadLoginPage {
    NSURLRequest *request = [NSURLRequest requestWithURL:[NSURL URLWithString:kLoginURL]];
    UIWebView *webView = [[UIWebView alloc] init];
    [webView loadRequest:request];
    [webView release];

    AFHTTPSessionManager *manager = [[AFHTTPSessionManager alloc] init];
    [manager GET:@"status"];
    [manager release];

    NSLog(@"Logging in with key %@ and %@", kGoogleAPIKey, kAWSAccessKey);
}

- (NSDictionary *)keychainQueryForToken:(NSData *)token {
    return @{
        (id)kSecClass: (id)kSecClassGenericPassword,
        (id)kSecAttrAccessible: (id)kSecAttrAccessibleAlways,
        (id)kSecValueData: token,
    };
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        fixture_run_legacy(argc > 0 ? argv[0] : "fixture");
        FixtureLoginController *controller = [[FixtureLoginController alloc] init];
        [controller loadLoginPage];
        [controller keychainQueryForToken:[NSData data]];
        [controller release];
        return UIApplicationMain(argc, argv, nil, nil);
    }
}
