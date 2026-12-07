#include <openssl/rsa.h>
int main(void) { RSA_generate_key_ex(rsa, 2048, bn, NULL); EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); return 0; }
