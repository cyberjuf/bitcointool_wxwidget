#include "ecdsaobj.h"
#include "segwit_addr.h"
#include <cstdlib>
#include <memory>
#include <openssl/ec.h>
#include <openssl/ossl_typ.h>
#include <string>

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
    return EC_KEY_generate_key(m_key_pair_obj);
}

int BTCtools::setKeyPair(unsigned char* _privatekey, size_t _size)
{
    BIGNUM* privkey = BN_bin2bn(_privatekey, _size, nullptr);
    return setKeyPair(privkey);
}

int BTCtools::setKeyPair(BIGNUM* _privatekey)
{
    if (m_key_pair_obj != nullptr)
    {
        EC_KEY_free(m_key_pair_obj);
        m_key_pair_obj = nullptr;
    }

    m_key_pair_obj = EC_KEY_new_by_curve_name(NID_secp256k1);
    if (!m_key_pair_obj)
    {
        applog(APPLOG_ERROR, __func__, "EC_KEY_new_by_curve_name failed: %s",
               "ERROR!!!");
        return BITCOIN_ERROR_LIBRARY_FAILURE; // BITCOIN_ERROR_INVALID_FORMAT
    }

    EC_GROUP* secp256k1_group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    EC_POINT* pub_key = EC_POINT_new(secp256k1_group);
    BN_CTX* ctx = BN_CTX_new();
    EC_POINT_mul(secp256k1_group, pub_key, _privatekey, NULL, NULL, ctx);
    EC_KEY_set_private_key(m_key_pair_obj, _privatekey);
    EC_KEY_set_public_key(m_key_pair_obj, pub_key);
    BN_CTX_free(ctx);
    EC_POINT_free(pub_key);
    EC_GROUP_free(secp256k1_group);
    return EC_KEY_check_key(m_key_pair_obj);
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
    char* PrivatekeyHex = BN_bn2hex(getPrivateKey());
    return std::string(PrivatekeyHex);
}

std::string BTCtools::getPrivateKeyBase58Check() const
{
    unsigned char rawPrivatekey[BITCOIN_PRIVATEKEY_SIZE];
    BN_bn2bin(getPrivateKey(), rawPrivatekey);
    return encodeBase58check(rawPrivatekey,
                             BITCOIN_PRIVATEKEY_SIZE);
}

std::unique_ptr<unsigned char> BTCtools::getPrivateKeyWIF_bin() const
{
    unsigned char* WIF_privatekey =
        (unsigned char*) malloc(BITCOIN_PRIVATEKEY_WIF_SIZE),
        rawPrivatekey[BITCOIN_PRIVATEKEY_SIZE];
    unsigned char prefix, postfix;
    memset(WIF_privatekey, 0, BITCOIN_PRIVATEKEY_WIF_SIZE);
    BN_bn2bin(getPrivateKey(), rawPrivatekey);
    switch (network)
    {
    case CNETWORK::mainnet:
        prefix = 0x80;
        postfix = 0x01;
        break;
    case CNETWORK::testnet:
        prefix = 0xef;
        postfix = 0x01;
        break;
    case CNETWORK::doge:
        prefix = 0x9e;
        postfix = 0x01;
        break;
    }

    memcpy(WIF_privatekey, &prefix, 1);
    memcpy(WIF_privatekey + 1, rawPrivatekey, BITCOIN_PRIVATEKEY_SIZE);
    memcpy(WIF_privatekey + BITCOIN_PRIVATEKEY_SIZE + 1, &postfix, 1);
    return std::unique_ptr<unsigned char>(WIF_privatekey);
}

std::string BTCtools::getPrivateKeyWIF_str() const
{
    return encodeBase58check(getPrivateKeyWIF_bin().get(),
                             BITCOIN_PRIVATEKEY_WIF_SIZE);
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
    char* result =
        EC_POINT_point2hex(secp256k1_group, getPublicKey(), _pform, nullptr);
    EC_GROUP_free((EC_GROUP*) secp256k1_group);
    return std::string(result);
}

std::string
BTCtools::getPublicKeyBase58Check(point_conversion_form_t _pform) const
{
    unsigned char* pbuf;
    unsigned char postfix = 0x01;
    unsigned char WIF_publickey[BITCOIN_PRIVATEKEY_WIF_SIZE];
    memset(WIF_publickey, 0, BITCOIN_PRIVATEKEY_WIF_SIZE);
    const EC_GROUP* secp256k1_group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    size_t sbuf = EC_POINT_point2buf(secp256k1_group, getPublicKey(), _pform,
                                     &pbuf, nullptr);
    EC_GROUP_free((EC_GROUP*) secp256k1_group);
    memcpy(WIF_publickey, pbuf, sbuf);
    memcpy(WIF_publickey + sbuf, &postfix, 1);
    free(pbuf);
    return encodeBase58check(WIF_publickey, BITCOIN_PRIVATEKEY_WIF_SIZE);
}

std::unique_ptr<unsigned char>
BTCtools::getPublicKeyRaw(point_conversion_form_t _pform) const
{
    EC_GROUP* secp256k1_group = EC_GROUP_new_by_curve_name(NID_secp256k1);

    unsigned char* result;
    EC_POINT_point2buf(secp256k1_group, getPublicKey(), _pform, &result, nullptr);
    EC_GROUP_free(secp256k1_group);
    std::unique_ptr<unsigned char> pubkey_raw(result);
    return pubkey_raw;
}

std::unique_ptr<char>
BTCtools::makeRawLagacyAddress(point_conversion_form_t _pform) const
{
    EC_GROUP* secp256k1_group = nullptr;
    std::unique_ptr<unsigned char> pubkey_raw(getPublicKeyRaw(_pform));

    BitcoinRIPEMD160 pubkeyhashripemd160 = sha256ripemd160encode(
        pubkey_raw.get(), BITCOIN_PUBLICKEY_COMMPRESSED_SIZE);
    std::unique_ptr<char> btcAddress((char*) malloc(BITCOIN_ADDRESS_SIZE));
    char prefix;
    switch (network)
    {
    case CNETWORK::mainnet:
        prefix = 0;
        memcpy(btcAddress.get(), &prefix, 1);
        memcpy(btcAddress.get() + 1, pubkeyhashripemd160.data,
               BITCOIN_RIPEMD160_SIZE);
        break;
    case CNETWORK::testnet:
        prefix = 0x6f;
        memcpy(btcAddress.get(), &prefix, 1);
        memcpy(btcAddress.get() + 1, pubkeyhashripemd160.data,
               BITCOIN_RIPEMD160_SIZE);
        break;
    case CNETWORK::doge:
        prefix = 0x1e;
        memcpy(btcAddress.get(), &prefix, 1);
        memcpy(btcAddress.get() + 1, pubkeyhashripemd160.data,
               BITCOIN_RIPEMD160_SIZE);
        break;
    default:
        prefix = 0;
        memcpy(btcAddress.get(), &prefix, 1);
        memcpy(btcAddress.get() + 1, pubkeyhashripemd160.data,
               BITCOIN_RIPEMD160_SIZE);
        break;
    }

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

    char* result, *prefixRipemd160;
    prefixRipemd160 = (char*) malloc(BITCOIN_RIPEMD160_SIZE + 2);
    memset(prefixRipemd160, 0, BITCOIN_RIPEMD160_SIZE + 2);

    std::unique_ptr<unsigned char> pubkey_raw(getPublicKeyRaw(POINT_CONVERSION_COMPRESSED));

    BitcoinRIPEMD160 pubkeyhashripemd160 = sha256ripemd160encode(
        pubkey_raw.get(), BITCOIN_PUBLICKEY_COMMPRESSED_SIZE);

    unsigned char prefix = 0x14;
    memcpy(prefixRipemd160 + 1, &prefix, 1);
    memcpy(prefixRipemd160 + 2, pubkeyhashripemd160.data, BITCOIN_RIPEMD160_SIZE);

    BitcoinRIPEMD160 pubkeyhashripemd160_2 =
        sha256ripemd160encode(prefixRipemd160, BITCOIN_RIPEMD160_SIZE + 2);
    free(prefixRipemd160);
    result = (char*) malloc(BITCOIN_ADDRESS_SIZE);
    memset(result, 0, BITCOIN_ADDRESS_SIZE);
    switch (network)
    {
    case CNETWORK::mainnet:
        prefix = 0x05;
        memcpy(result, &prefix, 1);
        memcpy(result + 1, pubkeyhashripemd160_2.data, BITCOIN_RIPEMD160_SIZE);
        break;
    case CNETWORK::testnet:
        prefix = 0xc4;
        memcpy(result, &prefix, 1);
        memcpy(result + 1, pubkeyhashripemd160_2.data, BITCOIN_RIPEMD160_SIZE);
        break;
    case CNETWORK::doge:
        prefix = 0x16;
        memcpy(result, &prefix, 1);
        memcpy(result + 1, pubkeyhashripemd160_2.data, BITCOIN_RIPEMD160_SIZE);
        break;
    default:
        prefix = 0x05;
        memcpy(result, &prefix, 1);
        memcpy(result + 1, pubkeyhashripemd160_2.data, BITCOIN_RIPEMD160_SIZE);
        break;
    }

    std::string resutstr =
        encodeBase58check((void*) result, BITCOIN_ADDRESS_SIZE);
    free(result);
    return resutstr;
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

sigdata Signdata(const unsigned char* dgst, int dgstlen, EC_KEY* eckey)
{
    unsigned char* buffer, *pp;
    int buf_len;
    buf_len = ECDSA_size(eckey);
    buffer = (unsigned char*) OPENSSL_malloc(buf_len);
    pp = buffer;
    BitcoinSHA256 dgsthash;
    Bitcoin_DoubleSHA256(&dgsthash, dgst, dgstlen);
    if (!ECDSA_sign(0, dgsthash.data, SHA256_DIGEST_LENGTH, pp,
                    (unsigned int*) & buf_len, eckey))
    {
        /* error */
    }

    return {buffer, buf_len};
}

std::string prepareSignMsg(const char* msg)
{
    std::string bitcoinmsg("Bitcoin Signed Message:\n");
    unsigned char prefix = 0x18;
    char* result = (char*) malloc(bitcoinmsg.length() + 2 + strlen(msg));
    memset(result, 0, bitcoinmsg.length() + 2 + strlen(msg));
    memcpy(result, &prefix, 1);

    memcpy(result + 1, bitcoinmsg.c_str(), bitcoinmsg.length());
    unsigned char msgchar = strlen(msg);
    memcpy(result + 1 + bitcoinmsg.length(), &msgchar, 1);
    memcpy(result + 2 + bitcoinmsg.length(), msg, strlen(msg));
    return std::string(result);
}

std::string BTCtools::SignMessage(const std::string msg) const
{
    std::string msg_prepare = prepareSignMsg(msg.c_str());
    BitcoinSHA256 hash_msg;
    Bitcoin_DoubleSHA256(&hash_msg, msg_prepare.c_str(), msg_prepare.length());
    sigdata signed_msg = Signdata((const unsigned char*) hash_msg.data,
                                  BITCOIN_SHA256_SIZE, m_key_pair_obj);
    return base64_encode(signed_msg.sigbin, signed_msg.sig_len,
                         (size_t*) & signed_msg.sig_len);
}