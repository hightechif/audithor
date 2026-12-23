// Weak hashes, weak cipher, weak randomness and unbounded string copies.
#include <CommonCrypto/CommonCrypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "legacy.h"

static char g_buffer[256];
static unsigned char g_digest[CC_SHA1_DIGEST_LENGTH];

static void copy_unbounded(const char *input) {
    char local[64];
    strcpy(local, "user=");
    strcat(local, "fixture;");
    sprintf(g_buffer, "%s%.32s", local, input);
}

static void weak_hashes(void) {
    CC_MD5(g_buffer, (CC_LONG)strlen(g_buffer), g_digest);
    CC_SHA1(g_buffer, (CC_LONG)strlen(g_buffer), g_digest);
}

static void weak_cipher(void) {
    unsigned char out[512];
    size_t moved = 0;
    CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionECBMode, "8bytekey", kCCKeySizeDES,
            NULL, g_buffer, sizeof(g_buffer), out, sizeof(out), &moved);
}

static int weak_random(void) {
    srand(1234);
    return rand();
}

// Plain local helpers so an unstripped build carries dozens of local symbols.
static int local_helper_01(int value) { return value + 1; }
static int local_helper_02(int value) { return value + 2; }
static int local_helper_03(int value) { return value + 3; }
static int local_helper_04(int value) { return value + 4; }
static int local_helper_05(int value) { return value + 5; }
static int local_helper_06(int value) { return value + 6; }
static int local_helper_07(int value) { return value + 7; }
static int local_helper_08(int value) { return value + 8; }
static int local_helper_09(int value) { return value + 9; }
static int local_helper_10(int value) { return value + 10; }
static int local_helper_11(int value) { return value + 11; }
static int local_helper_12(int value) { return value + 12; }
static int local_helper_13(int value) { return value + 13; }
static int local_helper_14(int value) { return value + 14; }
static int local_helper_15(int value) { return value + 15; }
static int local_helper_16(int value) { return value + 16; }
static int local_helper_17(int value) { return value + 17; }
static int local_helper_18(int value) { return value + 18; }
static int local_helper_19(int value) { return value + 19; }
static int local_helper_20(int value) { return value + 20; }
static int local_helper_21(int value) { return value + 21; }
static int local_helper_22(int value) { return value + 22; }
static int local_helper_23(int value) { return value + 23; }
static int local_helper_24(int value) { return value + 24; }
static int local_helper_25(int value) { return value + 25; }
static int local_helper_26(int value) { return value + 26; }
static int local_helper_27(int value) { return value + 27; }
static int local_helper_28(int value) { return value + 28; }
static int local_helper_29(int value) { return value + 29; }
static int local_helper_30(int value) { return value + 30; }
static int local_helper_31(int value) { return value + 31; }
static int local_helper_32(int value) { return value + 32; }
static int local_helper_33(int value) { return value + 33; }
static int local_helper_34(int value) { return value + 34; }
static int local_helper_35(int value) { return value + 35; }
static int local_helper_36(int value) { return value + 36; }
static int local_helper_37(int value) { return value + 37; }
static int local_helper_38(int value) { return value + 38; }
static int local_helper_39(int value) { return value + 39; }
static int local_helper_40(int value) { return value + 40; }

void fixture_run_legacy(const char *input) {
    int total = 0;
    total = local_helper_01(total);
    total = local_helper_02(total);
    total = local_helper_03(total);
    total = local_helper_04(total);
    total = local_helper_05(total);
    total = local_helper_06(total);
    total = local_helper_07(total);
    total = local_helper_08(total);
    total = local_helper_09(total);
    total = local_helper_10(total);
    total = local_helper_11(total);
    total = local_helper_12(total);
    total = local_helper_13(total);
    total = local_helper_14(total);
    total = local_helper_15(total);
    total = local_helper_16(total);
    total = local_helper_17(total);
    total = local_helper_18(total);
    total = local_helper_19(total);
    total = local_helper_20(total);
    total = local_helper_21(total);
    total = local_helper_22(total);
    total = local_helper_23(total);
    total = local_helper_24(total);
    total = local_helper_25(total);
    total = local_helper_26(total);
    total = local_helper_27(total);
    total = local_helper_28(total);
    total = local_helper_29(total);
    total = local_helper_30(total);
    total = local_helper_31(total);
    total = local_helper_32(total);
    total = local_helper_33(total);
    total = local_helper_34(total);
    total = local_helper_35(total);
    total = local_helper_36(total);
    total = local_helper_37(total);
    total = local_helper_38(total);
    total = local_helper_39(total);
    total = local_helper_40(total);
    copy_unbounded(input);
    weak_hashes();
    weak_cipher();
    printf("%d %d\n", total, weak_random());
}
