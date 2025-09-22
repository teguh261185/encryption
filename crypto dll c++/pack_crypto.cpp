// pack_crypto.cpp dll agar bisa dipanggil disemua bahasa dan multi os
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/buffer.h>
#include <openssl/sha.h>
#include <string>
#include <vector>
#include <stdexcept>
#include <cstring>
#include <sstream>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

#define AES_BLOCK_SIZE 16
#define DERIVE_ITER 100000
#define DERIVE_KEY_LEN 32

// --- Helpers ---
std::vector<unsigned char> base64_decode(const std::string& in) {
    BIO* bio, * b64;
    int decodeLen = (int)(in.length() * 3 / 4 + 1);
    std::vector<unsigned char> out(decodeLen);
    bio = BIO_new_mem_buf(in.data(), (int)in.size());
    b64 = BIO_new(BIO_f_base64());
    bio = BIO_push(b64, bio);
    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    int len = BIO_read(bio, out.data(), (int)in.size());
    BIO_free_all(bio);
    out.resize(len);
    return out;
}

std::string base64_encode(const std::vector<unsigned char>& in) {
    BIO* bio, * b64;
    BUF_MEM* bufferPtr;
    b64 = BIO_new(BIO_f_base64());
    bio = BIO_new(BIO_s_mem());
    b64 = BIO_push(b64, bio);
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(b64, in.data(), (int)in.size());
    BIO_flush(b64);
    BIO_get_mem_ptr(b64, &bufferPtr);
    std::string out(bufferPtr->data, bufferPtr->length);
    BIO_free_all(b64);
    return out;
}

std::vector<unsigned char> unpad(const std::vector<unsigned char>& data) {
    if (data.empty()) throw std::runtime_error("Invalid padding");
    unsigned char pad = data.back();
    if (pad == 0 || pad > AES_BLOCK_SIZE) throw std::runtime_error("Invalid pad value");
    for (size_t i = 0; i < pad; i++) {
        if (data[data.size() - 1 - i] != pad)
            throw std::runtime_error("Invalid PKCS7 padding");
    }
    std::vector<unsigned char> out(data.begin(), data.end() - pad);
    return out;
}

std::vector<unsigned char> pad(const std::vector<unsigned char>& data) {
    size_t padlen = AES_BLOCK_SIZE - (data.size() % AES_BLOCK_SIZE);
    std::vector<unsigned char> out = data;
    out.insert(out.end(), padlen, (unsigned char)padlen);
    return out;
}

std::vector<unsigned char> derive_key(const std::string& password,
    const std::vector<unsigned char>& salt) {
    std::vector<unsigned char> key(DERIVE_KEY_LEN);
    if (!PKCS5_PBKDF2_HMAC(password.c_str(), (int)password.size(),
        salt.data(), (int)salt.size(),
        DERIVE_ITER, EVP_sha256(),
        DERIVE_KEY_LEN, key.data())) {
        throw std::runtime_error("PBKDF2 failed");
    }
    return key;
}

std::vector<unsigned char> aes_encrypt(const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& iv,
    const std::vector<unsigned char>& plaintext) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("CTX failed");

    if (!EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key.data(), iv.data()))
        throw std::runtime_error("EncryptInit failed");

    std::vector<unsigned char> ciphertext(plaintext.size() + AES_BLOCK_SIZE);
    int len1 = 0, len2 = 0;
    EVP_EncryptUpdate(ctx, ciphertext.data(), &len1, plaintext.data(), (int)plaintext.size());
    EVP_EncryptFinal_ex(ctx, ciphertext.data() + len1, &len2);
    ciphertext.resize(len1 + len2);
    EVP_CIPHER_CTX_free(ctx);
    return ciphertext;
}

std::vector<unsigned char> aes_decrypt(const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& iv,
    const std::vector<unsigned char>& ciphertext) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("CTX failed");

    if (!EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key.data(), iv.data()))
        throw std::runtime_error("DecryptInit failed");

    std::vector<unsigned char> plaintext(ciphertext.size() + AES_BLOCK_SIZE);
    int len1 = 0, len2 = 0;
    if (!EVP_DecryptUpdate(ctx, plaintext.data(), &len1,
        ciphertext.data(), (int)ciphertext.size())) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptUpdate failed");
    }
    if (!EVP_DecryptFinal_ex(ctx, plaintext.data() + len1, &len2)) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptFinal failed");
    }
    plaintext.resize(len1 + len2);
    EVP_CIPHER_CTX_free(ctx);
    return plaintext;
}

std::vector<unsigned char> hmac_sha256(const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& data) {
    unsigned int len = EVP_MAX_MD_SIZE;
    std::vector<unsigned char> mac(len);
    HMAC(EVP_sha256(), key.data(), (int)key.size(),
        data.data(), (int)data.size(), mac.data(), &len);
    mac.resize(len);
    return mac;
}

// --- Exported Functions ---
extern "C" EXPORT const char* pack_encrypt(const char* plaintext_c,
    const char* user_key_c,
    const char* server_key_c,
    const char* sep_c) {
    static std::string result;
    try {
        std::string plaintext(plaintext_c);
        std::string user_key(user_key_c);
        std::string server_key(server_key_c);
        std::string separator(sep_c);

        // user layer dengan private key milik user
        std::vector<unsigned char> salt(16), iv(16);
        RAND_bytes(salt.data(), (int)salt.size());
        RAND_bytes(iv.data(), (int)iv.size());

        auto key_user = derive_key(user_key, salt);
        std::vector<unsigned char> pt_bytes(plaintext.begin(), plaintext.end());
        auto ct_user = aes_encrypt(key_user, iv, pad(pt_bytes));

        std::vector<unsigned char> user_layer;
        user_layer.insert(user_layer.end(), salt.begin(), salt.end());
        user_layer.insert(user_layer.end(), iv.begin(), iv.end());
        user_layer.insert(user_layer.end(), ct_user.begin(), ct_user.end());

        auto user_hmac = hmac_sha256(key_user, user_layer);

        // server layer dengan public key milik server
        std::vector<unsigned char> salt_s(16), iv_s(16);
        RAND_bytes(salt_s.data(), (int)salt_s.size());
        RAND_bytes(iv_s.data(), (int)iv_s.size());

        auto key_server = derive_key(server_key, salt_s);

        std::vector<unsigned char> data_to_encrypt = user_layer;
        data_to_encrypt.insert(data_to_encrypt.end(), user_hmac.begin(), user_hmac.end());

        auto ct_server = aes_encrypt(key_server, iv_s, pad(data_to_encrypt));
        auto hmac_server = hmac_sha256(key_server, ct_server);

        // final package
        std::ostringstream oss;
        oss << base64_encode(salt_s) << separator
            << base64_encode(iv_s) << separator
            << base64_encode(ct_server) << separator
            << base64_encode(hmac_server);

        result = oss.str();
        return result.c_str();
    }
    catch (const std::exception& e) {
        result = std::string("Error: ") + e.what();
        return result.c_str();
    }
}

extern "C" EXPORT const char* pack_decrypt(const char* encrypted_c,
    const char* user_key_c,
    const char* server_key_c,
    const char* sep_c) {
    static std::string result;
    try {
        std::string enc(encrypted_c);
        std::string user_key(user_key_c);
        std::string server_key(server_key_c);
        std::string separator(sep_c);

        // split
        size_t p1 = enc.find(separator);
        size_t p2 = enc.find(separator, p1 + separator.size());
        size_t p3 = enc.find(separator, p2 + separator.size());
        if (p1 == std::string::npos || p2 == std::string::npos || p3 == std::string::npos)
            throw std::runtime_error("Invalid format");

        auto salt_s = base64_decode(enc.substr(0, p1));
        auto iv_s = base64_decode(enc.substr(p1 + separator.size(), p2 - p1 - separator.size()));
        auto ct_s = base64_decode(enc.substr(p2 + separator.size(), p3 - p2 - separator.size()));
        auto hmac_s = base64_decode(enc.substr(p3 + separator.size()));

        auto key_server = derive_key(server_key, salt_s);
        if (hmac_sha256(key_server, ct_s) != hmac_s)
            throw std::runtime_error("Server HMAC mismatch");

        auto dec_server = unpad(aes_decrypt(key_server, iv_s, ct_s));

        if (dec_server.size() < 16 + 16 + 1 + 32)
            throw std::runtime_error("Too short");

        std::vector<unsigned char> user_layer(dec_server.begin(),
            dec_server.end() - 32);
        std::vector<unsigned char> user_hmac(dec_server.end() - 32, dec_server.end());

        auto salt_u = std::vector<unsigned char>(user_layer.begin(), user_layer.begin() + 16);
        auto iv_u = std::vector<unsigned char>(user_layer.begin() + 16, user_layer.begin() + 32);
        auto ct_u = std::vector<unsigned char>(user_layer.begin() + 32, user_layer.end());

        auto key_user = derive_key(user_key, salt_u);
        if (hmac_sha256(key_user, user_layer) != user_hmac)
            throw std::runtime_error("User HMAC mismatch");

        auto pt_bytes = unpad(aes_decrypt(key_user, iv_u, ct_u));
        result.assign(pt_bytes.begin(), pt_bytes.end());
        return result.c_str();
    }
    catch (const std::exception& e) {
        result = std::string("Error: ") + e.what();
        return result.c_str();
    }
}
