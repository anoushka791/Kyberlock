#include "crypto.h"
#include <fstream>
#include <iostream>
#include <vector>
#include <oqs/oqs.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <chrono>
#include <string>
#include <filesystem>
#include <iomanip>

using namespace std;
using ios_base = std::ios_base;
using std::chrono::high_resolution_clock;
using std::chrono::duration;
using std::chrono::microseconds;

constexpr auto bin = std::ios::binary;
namespace fs = filesystem;

constexpr size_t AES_KEY_SIZE = 32;
constexpr size_t AES_IV_SIZE  = 12;
constexpr size_t AES_TAG_SIZE = 16;
constexpr size_t CHUNK_SIZE   = 4096;


void print_progress_bar(int current, int total, int bar_width = 50) {
    float progress = float(current) / total;
    int pos = bar_width * progress;

    cout << "\r[";
    for (int i = 0; i < bar_width; ++i) {
        if (i < pos) cout << "#";
        else if (i == pos) cout << ">";
        else cout << " ";
    }
    cout << "] " << int(progress * 100.0) << " %" << flush;
}

string bytes_to_size(size_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    size_t unit_index = 0;
    double size = static_cast<double>(bytes);

    while (size >= 1024 && unit_index < 4) {
        size /= 1024;
        ++unit_index;
    }

    ostringstream out;
    out << fixed << setprecision(4) << size << " " << units[unit_index];
    return out.str();
}

void print_hex(const vector<uint8_t>& data) {
    for (uint8_t b : data)
        printf("%02X", b);
    puts("");
}

uintmax_t get_file_size(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    return in ? static_cast<uintmax_t>(in.tellg()) : 0;
}

vector<uint8_t> generate_random_bytes(size_t len) {
    vector<uint8_t> buf(len);
    if (RAND_bytes(buf.data(), len) != 1) {
        cerr << "RAND_bytes failed\n";
        exit(1);
    }
    return buf;
}
void decrypt_file_streamed(const string& in_path, const string& out_path, const vector<uint8_t>& key) {
    ifstream infile(in_path, ios::binary);
    ofstream outfile(out_path, ios::binary);

    if (!infile || !outfile) {
        cerr << "[ERROR] Cannot open input or output file.\n";
        return;
    }

    // Determine file size
    infile.seekg(0, ios::end);
    size_t total_size = infile.tellg();
    infile.seekg(0, ios::beg);

    if (total_size < AES_IV_SIZE + AES_TAG_SIZE) {
        cerr << "[ERROR] Encrypted file too small.\n";
        return;
    }

    // Read IV (first 12 bytes)
    vector<uint8_t> iv(AES_IV_SIZE);
    infile.read(reinterpret_cast<char*>(iv.data()), AES_IV_SIZE);

    // Read Tag (last 16 bytes)
    infile.seekg(-AES_TAG_SIZE, ios::end);
    vector<uint8_t> tag(AES_TAG_SIZE);
    infile.read(reinterpret_cast<char*>(tag.data()), AES_TAG_SIZE);

    // Seek to start of ciphertext
    size_t cipher_start = AES_IV_SIZE;
    size_t cipher_end = total_size - AES_TAG_SIZE;
    infile.seekg(cipher_start, ios::beg);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL);

    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, AES_IV_SIZE, NULL);
    EVP_DecryptInit_ex(ctx, NULL, NULL, key.data(), iv.data());

    vector<uint8_t> in_buf(CHUNK_SIZE);
    vector<uint8_t> out_buf(CHUNK_SIZE + EVP_CIPHER_block_size(EVP_aes_256_gcm()));

    size_t remaining = cipher_end - cipher_start;
    int len;

    while (remaining > 0) {
        size_t to_read = min(remaining, CHUNK_SIZE);
        infile.read(reinterpret_cast<char*>(in_buf.data()), to_read);

        if (!infile) {
            cerr << "[ERROR] Failed to read ciphertext.\n";
            EVP_CIPHER_CTX_free(ctx);
            return;
        }

        if (!EVP_DecryptUpdate(ctx, out_buf.data(), &len, in_buf.data(), to_read)) {
            cerr << "[ERROR] Decryption failed.\n";
            EVP_CIPHER_CTX_free(ctx);
            return;
        }

        outfile.write(reinterpret_cast<char*>(out_buf.data()), len);
        remaining -= to_read;
    }

    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, AES_TAG_SIZE, tag.data());

    if (EVP_DecryptFinal_ex(ctx, out_buf.data(), &len) <= 0) {
        cerr << "[ERROR] Authentication failed! Wrong key or corrupted file.\n";
        EVP_CIPHER_CTX_free(ctx);
        return;
    }

    outfile.write(reinterpret_cast<char*>(out_buf.data()), len);
    EVP_CIPHER_CTX_free(ctx);

}

void encrypt_file_streamed(const string& in_path, const string& out_path, const vector<uint8_t>& key) {
    ifstream in(in_path, ios::binary);
    ofstream out(out_path, ios::binary);

    if (!in || !out) {
        cerr << "Failed to open input or output file\n";
        exit(1);
    }

    vector<uint8_t> iv = generate_random_bytes(AES_IV_SIZE);
    out.write(reinterpret_cast<const char*>(iv.data()), iv.size());

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        cerr << "EVP_CIPHER_CTX_new failed\n";
        exit(1);
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1) {
        cerr << "EncryptInit failed\n";
        EVP_CIPHER_CTX_free(ctx);
        exit(1);
    }

    vector<uint8_t> in_buf(CHUNK_SIZE);
    vector<uint8_t> out_buf(CHUNK_SIZE + EVP_CIPHER_block_size(EVP_aes_256_gcm()));

    int len;

    while (in.good()) {
        in.read(reinterpret_cast<char*>(in_buf.data()), CHUNK_SIZE);
        streamsize read_len = in.gcount();
        if (read_len <= 0) break;

        if (EVP_EncryptUpdate(ctx, out_buf.data(), &len, in_buf.data(), read_len) != 1) {
            cerr << "EncryptUpdate failed\n";
            EVP_CIPHER_CTX_free(ctx);
            exit(1);
        }
        out.write(reinterpret_cast<const char*>(out_buf.data()), len);
    }

    if (EVP_EncryptFinal_ex(ctx, out_buf.data(), &len) != 1) {
        cerr << "EncryptFinal failed\n";
        EVP_CIPHER_CTX_free(ctx);
        exit(1);
    }
    out.write(reinterpret_cast<const char*>(out_buf.data()), len);

    vector<uint8_t> tag(AES_TAG_SIZE);
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, AES_TAG_SIZE, tag.data()) != 1) {
        cerr << "Get TAG failed\n";
        EVP_CIPHER_CTX_free(ctx);
        exit(1);
    }
    out.write(reinterpret_cast<const char*>(tag.data()), tag.size());

    EVP_CIPHER_CTX_free(ctx);
}

void write_file_binary(const string& path, const vector<uint8_t>& data) {
    ofstream out(path, ios::binary);
    if (!out) throw runtime_error("Failed to open file for writing: " + path);
    out.write(reinterpret_cast<const char*>(data.data()), data.size());
}

vector<uint8_t> read_file_binary(const string& path) {
    ifstream file(path, bin);
    if (!file) {
        cerr << "[ERROR] Cannot open file: " << path << "\n";
        return {};
    }

    file.seekg(0, std::ios::end);
    size_t size = file.tellg();
    file.seekg(0,  std::ios::beg);

    vector<uint8_t> buffer(size);
    file.read(reinterpret_cast<char*>(buffer.data()), size);
    return buffer;
}

vector<uint8_t> deriveAESKey(const vector<uint8_t>& shared_secret) {
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!pctx) throw runtime_error("Failed to create HKDF context");

    if (EVP_PKEY_derive_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(pctx, shared_secret.data(), shared_secret.size()) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        throw runtime_error("HKDF setup failed");
    }

    std::vector<uint8_t> aes_key(32); // 256-bit AES key
    size_t outlen = aes_key.size();
    if (EVP_PKEY_derive(pctx, aes_key.data(), &outlen) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        throw runtime_error("AES key derivation failed");
    }

    EVP_PKEY_CTX_free(pctx);
    return aes_key;
}

vector<uint8_t> aes_decrypt_kyber(const string& privkey_path, int algo_id) {
    const char* kem_algs[] = {
        OQS_KEM_alg_kyber_512,
        OQS_KEM_alg_kyber_768,
        OQS_KEM_alg_kyber_1024
    };

    if (algo_id < 0 || algo_id > 2) {
        throw runtime_error("Invalid Kyber algo_id. Use 0 (512), 1 (768), or 2 (1024)");
    }

    const char* selected_alg = kem_algs[algo_id];
    OQS_KEM* kem = OQS_KEM_new(selected_alg);
    if (!kem) throw runtime_error("Failed to initialize Kyber KEM");

    // Load private key
    auto privkey = read_file_binary(privkey_path);
    if (privkey.size() != kem->length_secret_key) {
        OQS_KEM_free(kem);
        throw runtime_error("Private key length does not match expected Kyber key size");
    }

    // Load Kyber ciphertext
    vector<uint8_t> ciphertext = read_file_binary("aes_ciphertext.bin");
    if (ciphertext.size() != kem->length_ciphertext) {
        OQS_KEM_free(kem);
        throw runtime_error("Ciphertext size mismatch");
    }

    // Decapsulate shared secret
    vector<uint8_t> shared_secret(kem->length_shared_secret);
    if (OQS_KEM_decaps(kem, shared_secret.data(), ciphertext.data(), privkey.data()) != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        throw runtime_error("Kyber decapsulation failed");
    }

    // Derive AES-256 key
    vector<uint8_t> aes_key = deriveAESKey(shared_secret);

    OQS_KEM_free(kem);
    return aes_key;
}

int aes_encrypt_ecdh(const string& pubkey_path, int algo_id, const string& input_path, const string& output_path) {
    // Choose EC curve based on algo_id
    const int curves[] = { NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1 };
    if (algo_id < 3 || algo_id > 5) {
        cerr << "Invalid ECDH algo_id. Use 3 (P-256), 4 (P-384), or 5 (P-521)\n";
        return -1;
    }

    int nid = curves[algo_id - 3];

    // Load peer's public key
    auto pub_bytes = read_file_binary(pubkey_path);
    const unsigned char* p = pub_bytes.data();
    EC_KEY* peer_pubkey = d2i_EC_PUBKEY(nullptr, &p, pub_bytes.size());
    if (!peer_pubkey) {
        cerr << "Failed to parse public key\n";
        return -1;
    }

    // Create our ephemeral EC key
    EC_KEY* eph_key = EC_KEY_new_by_curve_name(nid);
    if (!eph_key || !EC_KEY_generate_key(eph_key)) {
        EC_KEY_free(peer_pubkey);
        cerr << "Failed to generate ephemeral ECDH key\n";
        return -1;
    }

    // Derive shared secret
    int field_size = EC_GROUP_get_degree(EC_KEY_get0_group(eph_key));
    size_t secret_len = (field_size + 7) / 8;
    vector<uint8_t> shared_secret(secret_len);

    int derived_len = ECDH_compute_key(shared_secret.data(), shared_secret.size(),
                                       EC_KEY_get0_public_key(peer_pubkey), eph_key, nullptr);
    if (derived_len <= 0) {
        EC_KEY_free(peer_pubkey);
        EC_KEY_free(eph_key);
        cerr << "ECDH key agreement failed\n";
        return -1;
    }
    shared_secret.resize(derived_len); // trim if needed

    // Derive AES key from shared secret
    auto aes_key = deriveAESKey(shared_secret);  // Uses HKDF-SHA256
    // Encrypt file
    encrypt_file_streamed(input_path, output_path, aes_key);

    // Save ephemeral public key (needed for decryption)
    int pub_len = i2d_EC_PUBKEY(eph_key, nullptr);
    vector<uint8_t> eph_pub(pub_len);
    unsigned char* out = eph_pub.data();
    i2d_EC_PUBKEY(eph_key, &out);

    write_file_binary("aes_ciphertext.bin", eph_pub);  // ephemeral public key

    EC_KEY_free(peer_pubkey);
    EC_KEY_free(eph_key);
    return 0;
}

vector<uint8_t> aes_decrypt_ecdh(const string& privkey_path, int algo_id) {
    int nid;
    if (algo_id == 3) nid = NID_X9_62_prime256v1;     // P-256
    else if (algo_id == 4) nid = NID_secp384r1;       // P-384
    else throw runtime_error("Invalid ECDH algo_id");

    auto pub_bytes = read_file_binary("aes_ciphertext.bin");
    const unsigned char* p = pub_bytes.data();
    EC_KEY* peer_pubkey = d2i_EC_PUBKEY(nullptr, &p, pub_bytes.size());
    if (!peer_pubkey) throw runtime_error("Failed to parse peer public key");

    // Load our private key
    auto priv_bytes = read_file_binary(privkey_path);
    const unsigned char* q = priv_bytes.data();
    EC_KEY* my_privkey = d2i_ECPrivateKey(nullptr, &q, priv_bytes.size());
    if (!my_privkey) {
        EC_KEY_free(peer_pubkey);
        throw runtime_error("Failed to parse our private key");
    }

    // Ensure both keys use the same group
    const EC_GROUP* group = EC_KEY_get0_group(peer_pubkey);
    if (!group || EC_GROUP_get_curve_name(group) != nid) {
        EC_KEY_free(peer_pubkey);
        EC_KEY_free(my_privkey);
        throw runtime_error("ECDH key mismatch or invalid group");
    }

    // Derive shared secret
    int field_size = EC_GROUP_get_degree(group);
    int secret_len = (field_size + 7) / 8;
    vector<uint8_t> shared_secret(secret_len);

    int len = ECDH_compute_key(shared_secret.data(), shared_secret.size(),
                               EC_KEY_get0_public_key(peer_pubkey), my_privkey, nullptr);
    if (len <= 0) {
        EC_KEY_free(peer_pubkey);
        EC_KEY_free(my_privkey);
        throw runtime_error("ECDH key computation failed");
    }

    // Derive AES key using SHA256 (HKDF can be used instead too)
    auto aes_key = deriveAESKey(shared_secret);
    EC_KEY_free(peer_pubkey);
    EC_KEY_free(my_privkey);

    return aes_key;
}

int aes_encrypt_kyber(const string& pubkey_path, int algo_id, const string& input_path, const string& output_path) {
    const char* kem_algs[] = {
        OQS_KEM_alg_kyber_512,
        OQS_KEM_alg_kyber_768,
        OQS_KEM_alg_kyber_1024
    };

    if (algo_id < 0 || algo_id > 2) {
        cerr << "Invalid Kyber algo_id. Use 0 (512), 1 (768), or 2 (1024)\n";
        return -1;
    }

    const char* selected_alg = kem_algs[algo_id];
    OQS_KEM* kem = OQS_KEM_new(selected_alg);
    if (!kem) {
        cerr << "Failed to initialize Kyber KEM\n";
        return -1;
    }

    auto pubkey = read_file_binary(pubkey_path);
    if (pubkey.size() != kem->length_public_key) {
        OQS_KEM_free(kem);
        cerr << "Public key length does not match expected Kyber key size\n";
        return -1;
    }

    vector<uint8_t> ciphertext(kem->length_ciphertext);
    vector<uint8_t> shared_secret(kem->length_shared_secret);

    if (OQS_KEM_encaps(kem, ciphertext.data(), shared_secret.data(), pubkey.data()) != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        cerr << "Kyber encapsulation failed\n";
        return -1;
    }

    // Derive AES-256 key from shared secret
    auto aes_key = deriveAESKey(shared_secret);  // HKDF

    // Encrypt file
    encrypt_file_streamed(input_path, output_path, aes_key);

    // Save only the ciphertext (to be used during decapsulation)
    write_file_binary("aes_ciphertext.bin", ciphertext);

    OQS_KEM_free(kem);
    return 0;
}

double encrypt_file(const string& input_path, const string& output_path,
                   const string& pubkey_path, const int algo_id)
{
    auto start = high_resolution_clock::now();
    auto end = high_resolution_clock::now();
    int ret = -1;

    if (algo_id >= 0 && algo_id <= 2) {
        start = high_resolution_clock::now();
        ret = aes_encrypt_kyber(pubkey_path, algo_id, input_path, output_path);
        end = high_resolution_clock::now();
    } else if (algo_id > 2 && algo_id <=4) {
        start = high_resolution_clock::now();
        ret = aes_encrypt_ecdh(pubkey_path, algo_id, input_path, output_path);
        end = high_resolution_clock::now();
    } else {
        cout<< "Invalid Algorithm ID\n";
        return -1.0;
    }
    if (ret == 0) {
        duration<double, micro> duration_us = end - start;
        return duration_us.count();
    } else {
        cerr << "Encryption Failed\n";
    }
    return -1.0;
}

double decrypt_file(const string& input_path, const string& output_path,
                    const string& privkey_path, const int algo_id)
{
    vector<uint8_t> aes_key;
    auto start = high_resolution_clock::now();
    auto end = high_resolution_clock::now();

    if (algo_id >= 0 && algo_id <= 2) {
        start = high_resolution_clock::now();
        aes_key = aes_decrypt_kyber(privkey_path, algo_id);
    } else if (algo_id > 2 && algo_id <=4) {
        start = high_resolution_clock::now();
        aes_key = aes_decrypt_ecdh(privkey_path, algo_id);
    } else {
        cerr << "Invalid Algorithm\n";
        return -1.0;
    }
    decrypt_file_streamed(input_path, output_path, aes_key);
    end = high_resolution_clock::now();
    duration<double, micro> duration_us = end - start;
    return duration_us.count();
}

int write_keys_to_file(const vector<uint8_t>& pub, const vector<uint8_t>& priv, const string& prefix) {
    string pub_path = prefix + ".pub";
    string priv_path = prefix + ".priv";

    ofstream out_pub(pub_path, ios::binary);
    if (!out_pub) {
        cerr << "[ERROR] Could not open " << pub_path << " for writing.\n";
        return 1;
    }
    out_pub.write(reinterpret_cast<const char*>(pub.data()), pub.size());
    out_pub.close();

    // Write private key
    ofstream out_priv(priv_path, ios::binary);
    if (!out_priv) {
        cerr << "[ERROR] Could not open " << priv_path << " for writing.\n";
        return 1;
    }
    out_priv.write(reinterpret_cast<const char*>(priv.data()), priv.size());
    out_priv.close();

    return 0;
}

int generate_kyber512_keypair(vector<uint8_t>& pub, vector<uint8_t>& priv,const string& prefix) {
    OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_kyber_512);
    if (!kem) return 1;

    pub.resize(kem->length_public_key);
    priv.resize(kem->length_secret_key);

    if (OQS_KEM_keypair(kem, pub.data(), priv.data()) != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        return 1;
    }

    OQS_KEM_free(kem);
    return write_keys_to_file(pub, priv, prefix);
}

int generate_kyber768_keypair(vector<uint8_t>& pub, vector<uint8_t>& priv,const string& prefix) {
    OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_kyber_768);
    if (!kem) return 1;

    pub.resize(kem->length_public_key);
    priv.resize(kem->length_secret_key);

    if (OQS_KEM_keypair(kem, pub.data(), priv.data()) != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        return 1;
    }

    OQS_KEM_free(kem);
    return write_keys_to_file(pub, priv, prefix);
}

int generate_kyber1024_keypair(vector<uint8_t>& pub, vector<uint8_t>& priv,const string& prefix) {
    OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_kyber_1024);
    if (!kem) return 1;

    pub.resize(kem->length_public_key);
    priv.resize(kem->length_secret_key);

    if (OQS_KEM_keypair(kem, pub.data(), priv.data()) != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        return 1;
    }

    OQS_KEM_free(kem);
    return write_keys_to_file(pub, priv, prefix);
}

int generate_ecc256_keypair(vector<uint8_t>& pub, vector<uint8_t>& priv, const string& prefix) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0) {
        cerr << "Failed to init EVP keygen\n";
        if (ctx) EVP_PKEY_CTX_free(ctx);
        return 1;
    }

    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string("group", (char*)"prime256v1", 0),
        OSSL_PARAM_END
    };

    if (EVP_PKEY_CTX_set_params(ctx, params) <= 0) {
        cerr << "Failed to set EC group param\n";
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        cerr << "Key generation failed\n";
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }

    EVP_PKEY_CTX_free(ctx);

    unsigned char* priv_buf = nullptr;
    int priv_len = i2d_PrivateKey(pkey, &priv_buf);
    if (priv_len <= 0) {
        cerr << "Failed to encode private key\n";
        EVP_PKEY_free(pkey);
        return 1;
    }
    priv.assign(priv_buf, priv_buf + priv_len);
    OPENSSL_free(priv_buf);

    unsigned char* pub_buf = nullptr;
    int pub_len = i2d_PUBKEY(pkey, &pub_buf);
    if (pub_len <= 0) {
        cerr << "Failed to encode public key\n";
        EVP_PKEY_free(pkey);
        return 1;
    }
    pub.assign(pub_buf, pub_buf + pub_len);
    OPENSSL_free(pub_buf);

    EVP_PKEY_free(pkey);
    return write_keys_to_file(pub, priv, prefix);
}

int generate_ecc384_keypair(vector<uint8_t>& pub, vector<uint8_t>& priv, const string& prefix) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0) {
        cerr << "Failed to init EVP keygen\n";
        if (ctx) EVP_PKEY_CTX_free(ctx);
        return 1;
    }

    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string("group", (char*)"secp384r1", 0),
        OSSL_PARAM_END
    };

    if (EVP_PKEY_CTX_set_params(ctx, params) <= 0) {
        cerr << "Failed to set EC group param\n";
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        cerr << "Key generation failed\n";
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }

    EVP_PKEY_CTX_free(ctx);

    unsigned char* priv_buf = nullptr;
    int priv_len = i2d_PrivateKey(pkey, &priv_buf);
    if (priv_len <= 0) {
        cerr << "Failed to encode private key\n";
        EVP_PKEY_free(pkey);
        return 1;
    }
    priv.assign(priv_buf, priv_buf + priv_len);
    OPENSSL_free(priv_buf);

    unsigned char* pub_buf = nullptr;
    int pub_len = i2d_PUBKEY(pkey, &pub_buf);
    if (pub_len <= 0) {
        cerr << "Failed to encode public key\n";
        EVP_PKEY_free(pkey);
        return 1;
    }
    pub.assign(pub_buf, pub_buf + pub_len);
    OPENSSL_free(pub_buf);

    EVP_PKEY_free(pkey);
    return write_keys_to_file(pub, priv, prefix);
}

double generate_keys(int algo_id, const std::string& prefix) 
{
    vector<uint8_t> pubkey, privkey;
    auto start = high_resolution_clock::now();

    bool success = false;
    switch (algo_id) {
        case 0: success = (generate_kyber512_keypair(pubkey, privkey, prefix) == 0); break;
        case 1: success = (generate_kyber768_keypair(pubkey, privkey, prefix) == 0); break;
        case 2: success = (generate_kyber1024_keypair(pubkey, privkey, prefix) == 0); break;
        case 3: success = (generate_ecc256_keypair(pubkey, privkey, prefix) == 0); break;
        case 4: success = (generate_ecc384_keypair(pubkey, privkey, prefix) == 0); break;
        default:
            std::cerr << "[ERROR] Unsupported algorithm ID.\n";
            return -1.0;
    }

    auto end = high_resolution_clock::now();

    if (!success) {
        std::cerr << "[ERROR] Key generation failed.\n";
        return -1.0;
    }

    duration<double, std::micro> duration_us = end - start;
    return duration_us.count();
}
void benchmark_gen( const vector<int> &algo_id_list, const vector<int> &size_num_list,
                    const int iterations)
{
    for(int i=0; i < size_num_list.size(); i++) 
    {
        int size_bytes = size_num_list[i];
        string filename = "benchmark_" + to_string(size_bytes) + ".txt";
        write_file_binary(filename, generate_random_bytes(size_bytes));
        double avg_key, avg_encrypt, avg_decrypt; 
        cout<<"Results for "<< bytes_to_size(size_num_list[i])<<" file ("<<iterations<<" iterations)\n\n";
        cout << left << setw(15) << "Algorithm"
             << setw(15) << "KeyGen (ms)"
             << setw(18) << "Encryption (ms)"
             << setw(18) << "Decryption (ms)" 
             << setw(18) << "Total size"
             << "\n------------------------------------\n";
        for(int j=0; j < algo_id_list.size(); j++) 
        {
            double key_time_taken = 0.0;
            double encrypt_time_taken = 0.0;
            double decrypt_time_taken = 0.0;
            double encrypt_file_size = 0.0;
            for(int k=0; k < iterations; k++) 
            {
                print_progress_bar(k + 1, iterations);


                key_time_taken += generate_keys(algo_id_list[j], "benchmark_key");
                encrypt_time_taken += encrypt_file(filename, "benchmark.pqc", "benchmark_key.pub", algo_id_list[j]);
                decrypt_time_taken += decrypt_file("benchmark.pqc", "benchmark_decrypt.txt","benchmark_key.priv",algo_id_list[j]);
            }
        cout << "\r" << string(60, ' ') << "\r" << flush;
        avg_key = key_time_taken / (iterations*1000);
        avg_encrypt = encrypt_time_taken / (iterations*1000);
        avg_decrypt = decrypt_time_taken / (iterations*1000);
        encrypt_file_size = get_file_size("benchmark.pqc");
        vector<string> algo_list= {"kyber512","kyber768","kyber1024","ecc-p256","ecc-p384"};

        cout << left << setw(15) << algo_list[algo_id_list[j]]
             << setw(15) << fixed << setprecision(2) << avg_key
             << setw(18) << fixed << setprecision(2) << avg_encrypt
             << setw(18) << fixed << setprecision(2) << avg_decrypt
             << setw(18) << bytes_to_size(encrypt_file_size)<< "\n";
        }
        cout<<"***************************************\n";
        //fs::remove("benchmark.pqc");
        //fs::remove("benchmark_decrypt.txt");
        fs::remove("benchmark_key.pub");
        fs::remove("benchmark_key.priv");
        //fs::remove(filename);
    }
}

