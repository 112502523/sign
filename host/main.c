#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tee_client_api.h>


#define SIGN_UUID \
    { 0xecb3e996, 0x3990, 0x498a, \
      { 0xb1, 0x3b, 0x34, 0x22, 0x17, 0x9e, 0x9e, 0x28 } }


#define CMD_GEN_KEY         0
#define CMD_SIGN_DATA       1
#define CMD_GET_PUBLIC_KEY  2

#define MAX_INPUT_SIZE      1024
#define SIG_BUF_SIZE        256
#define MODULUS_BUF_SIZE    256
#define EXPONENT_BUF_SIZE   8

static void print_hex(const char *title, const uint8_t *buf, size_t len)
{
    size_t i;

    printf("%s (len=%zu):\n", title, len);
    for (i = 0; i < len; i++) {
        printf("%02x", buf[i]);
        if ((i + 1) % 16 == 0)
            printf("\n");
        else
            printf(" ");
    }
    if (len % 16 != 0)
        printf("\n");
}

int main(void)
{
    TEEC_Result res;
    TEEC_Context ctx;
    TEEC_Session sess;
    TEEC_Operation op;
    TEEC_UUID uuid = SIGN_UUID;
    uint32_t err_origin;

    char input[MAX_INPUT_SIZE];
    size_t input_len;

    uint8_t signature[SIG_BUF_SIZE];
    size_t sig_len = sizeof(signature);

    uint8_t modulus[MODULUS_BUF_SIZE];
    uint8_t exponent[EXPONENT_BUF_SIZE];
    size_t modulus_len = sizeof(modulus);
    size_t exponent_len = sizeof(exponent);

    memset(&ctx, 0, sizeof(ctx));
    memset(&sess, 0, sizeof(sess));

    printf("Initialize context...\n");
    res = TEEC_InitializeContext(NULL, &ctx);
    if (res != TEEC_SUCCESS)
        errx(1, "TEEC_InitializeContext failed with code 0x%x", res);

    printf("Open session...\n");
    res = TEEC_OpenSession(&ctx, &sess, &uuid,
                           TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
    if (res != TEEC_SUCCESS) {
        TEEC_FinalizeContext(&ctx);
        errx(1, "TEEC_OpenSession failed with code 0x%x origin 0x%x",
             res, err_origin);
    }
    
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE,
                                     TEEC_NONE, TEEC_NONE);

    printf("Invoke CMD_GEN_KEY...\n");
    res = TEEC_InvokeCommand(&sess, CMD_GEN_KEY, &op, &err_origin);
    if (res != TEEC_SUCCESS) {
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        errx(1, "CMD_GEN_KEY failed with code 0x%x origin 0x%x",
             res, err_origin);
    }

    /*
     * Read input data from stdin
     */
    printf("Please input data to sign: ");
    if (!fgets(input, sizeof(input), stdin)) {
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        errx(1, "Failed to read input");
    }

    input_len = strlen(input);
    if (input_len > 0 && input[input_len - 1] == '\n') {
        input[input_len - 1] = '\0';
        input_len--;
    }

    if (input_len == 0) {
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        errx(1, "Empty input is not allowed");
    }

    /*
     * Sign input data
     */
    memset(signature, 0, sizeof(signature));
    sig_len = sizeof(signature);

    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_NONE,
                                     TEEC_NONE);
    op.params[0].tmpref.buffer = input;
    op.params[0].tmpref.size = input_len;
    op.params[1].tmpref.buffer = signature;
    op.params[1].tmpref.size = sig_len;

    printf("Invoke CMD_SIGN_DATA...\n");
    res = TEEC_InvokeCommand(&sess, CMD_SIGN_DATA, &op, &err_origin);
    if (res != TEEC_SUCCESS) {
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        errx(1, "CMD_SIGN_DATA failed with code 0x%x origin 0x%x",
             res, err_origin);
    }
    sig_len = op.params[1].tmpref.size;

    printf("\nInput data:\n%s\n\n", input);
    print_hex("Signature", signature, sig_len);

    /*
     * Get public key
     */
    memset(modulus, 0, sizeof(modulus));
    memset(exponent, 0, sizeof(exponent));
    modulus_len = sizeof(modulus);
    exponent_len = sizeof(exponent);

    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_NONE,
                                     TEEC_NONE);
    op.params[0].tmpref.buffer = modulus;
    op.params[0].tmpref.size = modulus_len;
    op.params[1].tmpref.buffer = exponent;
    op.params[1].tmpref.size = exponent_len;

    printf("\nInvoke CMD_GET_PUBLIC_KEY...\n");
    res = TEEC_InvokeCommand(&sess, CMD_GET_PUBLIC_KEY, &op, &err_origin);
    if (res != TEEC_SUCCESS) {
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        errx(1, "CMD_GET_PUBLIC_KEY failed with code 0x%x origin 0x%x",
             res, err_origin);
    }

    modulus_len = op.params[0].tmpref.size;
    exponent_len = op.params[1].tmpref.size;

    print_hex("Public key modulus (n)", modulus, modulus_len);
    print_hex("Public key exponent (e)", exponent, exponent_len);

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);

    return 0;
}
