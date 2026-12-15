#include "ecdsaobj.h"
#include "segwit_addr.h"
#include <cstdlib>
#include <climits>
#include <memory>
#include <openssl/ec.h>
#include <openssl/ossl_typ.h>
#include <secp256k1.h>
#include <secp256k1_recovery.h>
#include <vector>
#include <string.h>

std::string encodeBase58check(void* data, size_t _datasize)
{
    char output_raw[256]; /* raw input type converted to raw output type */
    size_t output_raw_size = sizeof(output_raw);
    memset(&output_raw, 0, output_raw_size);
    BitcoinResult format_result = BITCOIN_ERROR;
    format_result =::Bitcoin_EncodeBase58Check(
        output_raw, output_raw_size, &output_raw_size, data, _datasize);
    assert(format_result == BITCOIN_SUCCESS);
    return std::string(output_raw);
}

BitcoinRIPEMD160 sha256ripemd160encode(void* _data, size_t _datasize)
{
    BitcoinSHA256 pubkeyhash;
    BitcoinRIPEMD160 pubkeyhashripemd160;
    Bitcoin_SHA256(&pubkeyhash, _data, _datasize);
    Bitcoin_RIPEMD160(&pubkeyhashripemd160, pubkeyhash.data, BITCOIN_SHA256_SIZE);
    return pubkeyhashripemd160;
}

BTCtools::BTCtools() {}

int BTCtools::genRandomkey()
{
    if (m_key_pair_obj != nullptr)
    {
        EC_KEY_free(m_key_pair_obj);
    }

    m_key_pair_obj = EC_KEY_new_by_curve_name(NID_secp256k1);
    if (!m_key_pair_obj)
    {
        return 0;
    }

    EC_KEY_set_conv_form(m_key_pair_obj, POINT_CONVERSION_COMPRESSED);
    return EC_KEY_generate_key(m_key_pair_obj);
}

int BTCtools::setKeyPair(unsigned char* _privatekey, size_t _size)
{
    if (!_privatekey || _size == 0 || _size > INT_MAX)
    {
        return 0;
    }

    BIGNUM* privkey = BN_bin2bn(_privatekey, _size, nullptr);
    if (!privkey)
    {
        return 0;
    }

    const int result = setKeyPair(privkey);
    BN_clear_free(privkey);
    return result;
}

bool BTCtools::setKeyPairWIF(const std::string& wif)
{
    if (wif.empty())
    {
        return false;
    }

    unsigned char decoded[40] = {};
    size_t decodedSize = 0;
    if (Bitcoin_DecodeBase58Check(decoded, sizeof(decoded), &decodedSize,
                                  wif.data(), wif.size()) != BITCOIN_SUCCESS)
    {
        return false;
    }

    if ((decodedSize != 33 && decodedSize != 34) ||
        (decodedSize == 34 && decoded[33] != 0x01))
    {
        return false;
    }

    CNETWORK decodedNetwork;
    switch (decoded[0])
    {
    case 0x80:
        decodedNetwork = CNETWORK::mainnet;
        break;
    case 0xef:
        decodedNetwork = CNETWORK::testnet;
        break;
    case 0x9e:
        decodedNetwork = CNETWORK::doge;
        break;
    default:
        return false;
    }

    if (setKeyPair(decoded + 1, BITCOIN_PRIVATEKEY_SIZE) != 1)
    {
        return false;
    }

    network = decodedNetwork;
    EC_KEY_set_conv_form(m_key_pair_obj,
                         decodedSize == 34 ? POINT_CONVERSION_COMPRESSED : POINT_CONVERSION_UNCOMPRESSED);
    return true;
}

int BTCtools::setKeyPair(BIGNUM* _privatekey)
{
    if (!_privatekey || BN_is_zero(_privatekey) || BN_is_negative(_privatekey))
    {
        return 0;
    }

    EC_KEY* newKey = EC_KEY_new_by_curve_name(NID_secp256k1);
    BN_CTX* ctx = BN_CTX_new();
    EC_POINT* pubKey = nullptr;
    int result = 0;
    if (newKey && ctx)
    {
        const EC_GROUP* group = EC_KEY_get0_group(newKey);
        BIGNUM* order = BN_new();
        pubKey = EC_POINT_new(group);
        if (order && pubKey && EC_GROUP_get_order(group, order, ctx) == 1 &&
            BN_cmp(_privatekey, order) < 0 &&
            EC_POINT_mul(group, pubKey, _privatekey, nullptr, nullptr, ctx) == 1 &&
            EC_KEY_set_private_key(newKey, _privatekey) == 1 &&
            EC_KEY_set_public_key(newKey, pubKey) == 1)
        {
            EC_KEY_set_conv_form(newKey, POINT_CONVERSION_COMPRESSED);
            result = EC_KEY_check_key(newKey);
        }

        BN_free(order);
    }

    EC_POINT_free(pubKey);
    BN_CTX_free(ctx);
    if (result == 1)
    {
        EC_KEY_free(m_key_pair_obj);
        m_key_pair_obj = newKey;
    }
    else
    {
        EC_KEY_free(newKey);
    }

    return result;
}

BIGNUM* BTCtools::getPrivateKey() const
{
    if (m_key_pair_obj == nullptr)
    {
        return nullptr;
    }

    return (BIGNUM*) EC_KEY_get0_private_key(m_key_pair_obj);
}

std::string BTCtools::getPrivateKeyHex() const
{
    BIGNUM* priv = getPrivateKey();
    if (!priv)
    {
        return "";
    }

    char* PrivatekeyHex = BN_bn2hex(priv);
    std::string result(PrivatekeyHex);
    OPENSSL_free(PrivatekeyHex);
    return result;
}

std::string BTCtools::getPrivateKeyBase58Check() const
{
    unsigned char rawPrivatekey[BITCOIN_PRIVATEKEY_SIZE] = {};
    const BIGNUM* privateKey = getPrivateKey();
    if (!privateKey ||
        BN_bn2binpad(privateKey, rawPrivatekey, sizeof(rawPrivatekey)) !=
        static_cast<int>(sizeof(rawPrivatekey)))
        return {};
    return encodeBase58check(rawPrivatekey,
                             BITCOIN_PRIVATEKEY_SIZE);
}

std::unique_ptr<unsigned char[] > BTCtools::getPrivateKeyWIF_bin() const
{
    auto WIF_privatekey = std::make_unique<unsigned char[] >(BITCOIN_PRIVATEKEY_WIF_SIZE);
    unsigned char rawPrivatekey[BITCOIN_PRIVATEKEY_SIZE] = {};
    unsigned char prefix;
    memset(WIF_privatekey.get(), 0, BITCOIN_PRIVATEKEY_WIF_SIZE);
    const BIGNUM* privateKey = getPrivateKey();
    if (!privateKey ||
        BN_bn2binpad(privateKey, rawPrivatekey, sizeof(rawPrivatekey)) !=
        static_cast<int>(sizeof(rawPrivatekey)))
        return {};
    switch (network)
    {
    case CNETWORK::mainnet:
        prefix = 0x80;
        break;
    case CNETWORK::testnet:
        prefix = 0xef;
        break;
    case CNETWORK::doge:
        prefix = 0x9e;
        break;
    }

    memcpy(WIF_privatekey.get(), &prefix, 1);
    memcpy(WIF_privatekey.get() + 1, rawPrivatekey, BITCOIN_PRIVATEKEY_SIZE);
    if (EC_KEY_get_conv_form(m_key_pair_obj) == POINT_CONVERSION_COMPRESSED)
    {
        WIF_privatekey[BITCOIN_PRIVATEKEY_SIZE + 1] = 0x01;
    }

    return WIF_privatekey;
}

std::string BTCtools::getPrivateKeyWIF_str() const
{
    const auto wif = getPrivateKeyWIF_bin();
    if (!wif) return {};
    const size_t length = BITCOIN_PRIVATEKEY_SIZE + 1 +
        (EC_KEY_get_conv_form(m_key_pair_obj) == POINT_CONVERSION_COMPRESSED ? 1 : 0);
    return encodeBase58check(wif.get(), length);
}

const EC_POINT* BTCtools::getPublicKey() const
{
    if (m_key_pair_obj == nullptr)
    {
        return nullptr;
    }

    return (EC_POINT*) EC_KEY_get0_public_key(m_key_pair_obj);
}

std::string BTCtools::getPublicKeyHex(point_conversion_form_t _pform) const
{
    const EC_GROUP* secp256k1_group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    char* result_hex =
        EC_POINT_point2hex(secp256k1_group, getPublicKey(), _pform, nullptr);
    std::string result(result_hex);
    OPENSSL_free(result_hex);
    EC_GROUP_free((EC_GROUP*) secp256k1_group);
    return result;
}

std::string
BTCtools::getPublicKeyBase58Check(point_conversion_form_t _pform) const
{
    unsigned char* pbuf = nullptr;
    unsigned char postfix = 0x01;
    unsigned char WIF_publickey[BITCOIN_PRIVATEKEY_WIF_SIZE];
    memset(WIF_publickey, 0, BITCOIN_PRIVATEKEY_WIF_SIZE);
    const EC_GROUP* secp256k1_group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    size_t sbuf = EC_POINT_point2buf(secp256k1_group, getPublicKey(), _pform,
                                     &pbuf, nullptr);
    EC_GROUP_free((EC_GROUP*) secp256k1_group);
    if (pbuf)
    {
        memcpy(WIF_publickey, pbuf,
            sbuf > BITCOIN_PRIVATEKEY_WIF_SIZE - 1 ? BITCOIN_PRIVATEKEY_WIF_SIZE - 1 : sbuf);
        OPENSSL_free(pbuf);
    }

    memcpy(WIF_publickey + BITCOIN_PRIVATEKEY_WIF_SIZE - 1, &postfix, 1);
    return encodeBase58check(WIF_publickey, BITCOIN_PRIVATEKEY_WIF_SIZE);
}

std::unique_ptr<unsigned char[] >
BTCtools::getPublicKeyRaw(point_conversion_form_t _pform) const
{
    EC_GROUP* secp256k1_group = EC_GROUP_new_by_curve_name(NID_secp256k1);

    unsigned char* result = nullptr;
    size_t len = EC_POINT_point2buf(secp256k1_group, getPublicKey(), _pform, &result, nullptr);
    EC_GROUP_free(secp256k1_group);

    std::unique_ptr<unsigned char[] > pubkey_raw(new unsigned char[len]);
    if (result)
    {
        memcpy(pubkey_raw.get(), result, len);
        OPENSSL_free(result);
    }

    return pubkey_raw;
}

std::unique_ptr<unsigned char[] >
BTCtools::makeRawLagacyAddress(
    point_conversion_form_t _pform) const
{
    std::unique_ptr<unsigned char[] > pubkey_raw = getPublicKeyRaw(_pform);

    BitcoinRIPEMD160 pubkeyhashripemd160 = sha256ripemd160encode(
        pubkey_raw.get(), BITCOIN_PUBLICKEY_COMMPRESSED_SIZE);
    auto btcAddress = std::make_unique<unsigned char[] >(BITCOIN_ADDRESS_SIZE);
    char prefix;
    switch (network)
    {
    case CNETWORK::mainnet:
        prefix = 0;
        break;
    case CNETWORK::testnet:
        prefix = 0x6f;
        break;
    case CNETWORK::doge:
        prefix = 0x1e;
        break;
    default:
        prefix = 0;
        break;
    }

    memcpy(btcAddress.get(), &prefix, 1);
    memcpy(btcAddress.get() + 1, pubkeyhashripemd160.data,
           BITCOIN_RIPEMD160_SIZE);

    return btcAddress;
}

std::string BTCtools::getLagacyAddress(point_conversion_form_t _pform) const
{
    auto lagacyRawAddress = makeRawLagacyAddress(_pform);
    std::string result =
        encodeBase58check(lagacyRawAddress.get(), BITCOIN_ADDRESS_SIZE);
    // free(lagacyRawAddress);
    return result;
}

std::string BTCtools::getSegwitAddress() const
{
    if (m_key_pair_obj == nullptr)
    {
        return std::string("");
    }

    std::vector<unsigned char> prefixRipemd160(BITCOIN_RIPEMD160_SIZE + 2, 0);

    std::unique_ptr<unsigned char[] > pubkey_raw = getPublicKeyRaw(POINT_CONVERSION_COMPRESSED);

    BitcoinRIPEMD160 pubkeyhashripemd160 = sha256ripemd160encode(
        pubkey_raw.get(), BITCOIN_PUBLICKEY_COMMPRESSED_SIZE);

    unsigned char prefix = 0x14;
    prefixRipemd160[1] = prefix;
    memcpy(prefixRipemd160.data() + 2, pubkeyhashripemd160.data, BITCOIN_RIPEMD160_SIZE);

    BitcoinRIPEMD160 pubkeyhashripemd160_2 =
        sha256ripemd160encode(prefixRipemd160.data(), prefixRipemd160.size());

    unsigned char result[BITCOIN_ADDRESS_SIZE];
    memset(result, 0, BITCOIN_ADDRESS_SIZE);
    switch (network)
    {
    case CNETWORK::mainnet:
        prefix = 0x05;
        break;
    case CNETWORK::testnet:
        prefix = 0xc4;
        break;
    case CNETWORK::doge:
        prefix = 0x16;
        break;
    default:
        prefix = 0x05;
        break;
    }

    result[0] = prefix;
    memcpy(result + 1, pubkeyhashripemd160_2.data, BITCOIN_RIPEMD160_SIZE);

    return encodeBase58check((void*) result, BITCOIN_ADDRESS_SIZE);
}

std::string BTCtools::getBech32Address() const
{
    auto lagacyRawAddress = makeRawLagacyAddress(POINT_CONVERSION_COMPRESSED);
    char outputbuffer[256];
    std::string hrp;
    memset(outputbuffer, 0, sizeof(outputbuffer));
    switch (network)
    {
    case mainnet:
        hrp = std::string("bc");
        break;
    case testnet:
        hrp = std::string("tb");
        break;
    case doge:
        hrp = std::string("dc");
        break;
    }

    segwit_addr_encode(outputbuffer, hrp.c_str(), 0,
                       (const uint8_t*) lagacyRawAddress.get() + 1,
        BITCOIN_RIPEMD160_SIZE);
    return std::string(outputbuffer);
}

static void appendCompactSize(std::string& output, uint64_t value)
{
    if (value < 253)
    {
        output.push_back(static_cast<char>(value));
    }
    else if (value <= 0xffff)
    {
        output.push_back(static_cast<char>(253));
        output.push_back(static_cast<char>(value));
        output.push_back(static_cast<char>(value >> 8));
    }
    else if (value <= 0xffffffffULL)
    {
        output.push_back(static_cast<char>(254));
        for (int i = 0; i < 4; ++i)
        {
            output.push_back(static_cast<char>(value >>(8 * i)));
        }
    }
    else
    {
        output.push_back(static_cast<char>(255));
        for (int i = 0; i < 8; ++i)
        {
            output.push_back(static_cast<char>(value >>(8 * i)));
        }
    }
}

std::string prepareSignMsg(const char* msg)
{
    if (!msg) return {};
    const std::string prefix("Bitcoin Signed Message:\n");
    const std::string message(msg);
    std::string serialized;
    appendCompactSize(serialized, prefix.size());
    serialized += prefix;
    appendCompactSize(serialized, message.size());
    serialized += message;
    return serialized;
}

static bool makeCompactSignature(const unsigned char* hash, EC_KEY* key, unsigned char output[65])
{
    if (!key ||!hash)
    {
        return false;
    }

    const BIGNUM* privateKey = EC_KEY_get0_private_key(key);
    if (!privateKey)
    {
        return false;
    }

    unsigned char secret[32] = {};
    if (BN_bn2binpad(privateKey, secret, sizeof(secret)) != sizeof(secret))
    {
        OPENSSL_cleanse(secret, sizeof(secret));
        return false;
    }

    secp256k1_context* context = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
    secp256k1_ecdsa_recoverable_signature signature;
    secp256k1_ecdsa_recoverable_signature parsedSignature;
    secp256k1_pubkey recoveredPublicKey;
    secp256k1_pubkey expectedPublicKey;
    unsigned char compact[64];
    unsigned char recoveredSerialized[33];
    unsigned char expectedSerialized[33];
    unsigned char extraEntropy[32] = {};
    size_t recoveredLength = sizeof(recoveredSerialized);
    size_t expectedLength = sizeof(expectedSerialized);
    int recoveryId = 0;
    bool success = context &&
        secp256k1_ec_seckey_verify(context, secret) &&
        secp256k1_ecdsa_sign_recoverable(context, &signature, hash, secret,
                                         nullptr, nullptr) &&
        secp256k1_ecdsa_recoverable_signature_serialize_compact(
        context, compact, &recoveryId, &signature);
    // Electrum uses libsecp256k1's RFC6979 nonce and grinds until r is below
    // 2^255. Match its little-endian extra-entropy counter so the resulting
    // compact signature is deterministic and byte-for-byte compatible.
    unsigned int counter = 0;
    while (success && (compact[0] & 0x80))
    {
        ++counter;
        memset(extraEntropy, 0, sizeof(extraEntropy));
        for (size_t i = 0; i < sizeof(counter); ++i)
        {
            extraEntropy[i] = static_cast<unsigned char>(counter >>(8 * i));
        }

        success = secp256k1_ecdsa_sign_recoverable(
            context, &signature, hash, secret, nullptr, extraEntropy) &&
            secp256k1_ecdsa_recoverable_signature_serialize_compact(
            context, compact, &recoveryId, &signature);
    }

    if (success)
    {
        success = secp256k1_ecdsa_recoverable_signature_parse_compact(
            context, &parsedSignature, compact, recoveryId) &&
            secp256k1_ecdsa_recover(context, &recoveredPublicKey,
                                    &parsedSignature, hash) &&
            secp256k1_ec_pubkey_create(context, &expectedPublicKey, secret) &&
            secp256k1_ec_pubkey_serialize(context, recoveredSerialized,
                                          &recoveredLength,
            &recoveredPublicKey,
            SECP256K1_EC_COMPRESSED) &&
            secp256k1_ec_pubkey_serialize(context, expectedSerialized,
                                          &expectedLength,
            &expectedPublicKey,
            SECP256K1_EC_COMPRESSED) &&
            recoveredLength == expectedLength &&
            memcmp(recoveredSerialized, expectedSerialized,
                   expectedLength) == 0;
    }

    if (success)
    {
        const bool compressed =
            EC_KEY_get_conv_form(key) == POINT_CONVERSION_COMPRESSED;
        output[0] = static_cast<unsigned char>(27 + recoveryId +(compressed ? 4 : 0));
        memcpy(output + 1, compact, sizeof(compact));
    }

    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(extraEntropy, sizeof(extraEntropy));
    if (context)
    {
        secp256k1_context_destroy(context);
    }

    return success;
}

std::string BTCtools::SignMessage(const std::string msg) const
{
    if (!m_key_pair_obj) return {};
    const std::string serialized = prepareSignMsg(msg.c_str());
    BitcoinSHA256 hash;
    Bitcoin_DoubleSHA256(&hash, serialized.data(), serialized.size());
    unsigned char compact[65];
    if (!makeCompactSignature(hash.data, m_key_pair_obj, compact)) return {};
    size_t encodedLength = 0;
    char* encoded = base64_encode(compact, sizeof(compact), &encodedLength);
    if (!encoded) return {};
    std::string result(encoded, encodedLength);
    free(encoded);
    return result;
}

bool VerifyBitcoinMessage(
    const std::string& address,
    const std::string& message,
    const std::string& signatureText)
{
    if (signatureText.size() != 88 || signatureText[87] != '=' ||
        signatureText[86] == '=')
    {
        return false;
    }

    for (size_t i = 0; i < signatureText.size(); ++i)
    {
        const unsigned char ch = static_cast<unsigned char>(signatureText[i]);
        if (ch == '=' && i != 87)
        {
            return false;
        }

        const bool valid = (ch >= 'A' && ch <= 'Z') ||(ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=';
        if (!valid)
        {
            return false;
        }
    }

    size_t decodedSize = 0;
    unsigned char* decoded = base64_decode(signatureText.c_str(), signatureText.size(), &decodedSize);
    if (!decoded || decodedSize != 65)
    {
        free(decoded);
        return false;
    }

    const int header = decoded[0];
    if (header < 27 || header > 34)
    {
        free(decoded);
        return false;
    }

    const bool compressed = ((header - 27) & 4) != 0;
    const int recoveryId = (header - 27) & 3;

    unsigned char addressData[32] = {};
    size_t addressSize = 0;
    const BitcoinResult addressResult = Bitcoin_DecodeBase58Check(
        addressData, sizeof(addressData), &addressSize, address.data(), address.size());
    const bool base58CheckOk = addressResult == BITCOIN_SUCCESS && addressSize == 21;

    const std::string serialized = prepareSignMsg(message.c_str());
    BitcoinSHA256 hash;
    Bitcoin_DoubleSHA256(&hash, serialized.data(), serialized.size());
    secp256k1_context* context = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
    secp256k1_ecdsa_recoverable_signature parsed;
    secp256k1_pubkey recovered;
    unsigned char publicKey[65];
    size_t publicKeySize = sizeof(publicKey);
    unsigned char compressedPublicKey[33];
    size_t compressedPublicKeySize = sizeof(compressedPublicKey);
    const bool recoveredOk = context &&
        secp256k1_ecdsa_recoverable_signature_parse_compact(
        context, &parsed, decoded + 1, recoveryId) &&
        secp256k1_ecdsa_recover(context, &recovered, &parsed, hash.data) &&
        secp256k1_ec_pubkey_serialize(context, publicKey, &publicKeySize, &recovered,
                                      compressed ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED) &&
        secp256k1_ec_pubkey_serialize(context, compressedPublicKey,
                                      &compressedPublicKeySize, &recovered, SECP256K1_EC_COMPRESSED);
    free(decoded);
    if (context)
    {
        secp256k1_context_destroy(context);
    }

    if (!recoveredOk)
    {
        return false;
    }

    const BitcoinRIPEMD160 legacyHash = sha256ripemd160encode(publicKey, publicKeySize);
    const BitcoinRIPEMD160 witnessKeyHash = sha256ripemd160encode(
        compressedPublicKey, compressedPublicKeySize);

    if (base58CheckOk)
    {
        const unsigned char version = addressData[0];
        const bool legacyVersion = version == 0x00 || version == 0x6f || version == 0x1e;
        const bool scriptVersion = version == 0x05 || version == 0xc4 || version == 0x16;
        if (legacyVersion && memcmp(addressData + 1, legacyHash.data,
                                    BITCOIN_RIPEMD160_SIZE) == 0)
        {
            return true;
        }

        if (scriptVersion)
        {
            unsigned char redeemScript[22] = {0x00, 0x14};
            memcpy(redeemScript + 2, witnessKeyHash.data, BITCOIN_RIPEMD160_SIZE);
            const BitcoinRIPEMD160 scriptHash = sha256ripemd160encode(
                redeemScript, sizeof(redeemScript));
            if (memcmp(addressData + 1, scriptHash.data,
                       BITCOIN_RIPEMD160_SIZE) == 0)
            {
                return true;
            }
        }
    }

    int witnessVersion = -1;
    uint8_t witnessProgram[40] = {};
    size_t witnessProgramSize = 0;
    const char * hrps[] = {"bc", "tb", "dc"};
    for (const char* hrp : hrps)
    {
        if (segwit_addr_decode(&witnessVersion, witnessProgram,
                               &witnessProgramSize, hrp, address.c_str()) &&
            witnessVersion == 0 && witnessProgramSize == BITCOIN_RIPEMD160_SIZE &&
            memcmp(witnessProgram, witnessKeyHash.data,
                   BITCOIN_RIPEMD160_SIZE) == 0)
        {
            return true;
        }
    }

    return false;
}
