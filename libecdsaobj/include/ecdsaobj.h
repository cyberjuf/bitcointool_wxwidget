#ifndef ECDSAOBJ_H
#define ECDSAOBJ_H
#include "applog.h"
#include "base58.h"
#include "base64.h"
#include "hash.h"
#include "openssl/bn.h"
#include "openssl/ec.h"
#include "openssl/ecdsa.h"
#include "openssl/obj_mac.h"
#include "openssl/sha.h"
#include <assert.h>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <errno.h>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ossl_typ.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <unistd.h>
#define BITCOIN_ADDRESS_SIZE 21
#define BITCOIN_PRIVATEKEY_WIF_SIZE 34
#define BITCOIN_PRIVATEKEY_SIZE 32
#define BITCOIN_PUBLICKEY_COMMPRESSED_SIZE 33
enum CNETWORK
{
    mainnet,
    testnet,
    doge
};

struct privatekeyST
{
    std::string privatekeyHex;
    std::string WIFHex;
    std::string WIFbase58;
};

std::string prepareSignMsg(const char* msg);

bool VerifyBitcoinMessage(
    const std::string& address,
    const std::string& message,
    const std::string& signature);

class BTCtools
{
private:
    EC_KEY* m_key_pair_obj = nullptr;

protected:
    std::unique_ptr<unsigned char[] >
    makeRawLagacyAddress(point_conversion_form_t _pform) const;

public:
    CNETWORK network = CNETWORK::mainnet;

    BTCtools();

    ~BTCtools()
    {
        if (m_key_pair_obj != nullptr)
        {
            EC_KEY_free(m_key_pair_obj);
        }
    }

/** Generate key pair private key and public key.
   *  \return 1 if SUCCESS and 0 otherwise.
   */
    int genRandomkey();

/** Set Privatekey to key pair obj automatic calculate publickey.
   * \param _privatekey
   *  \return 1 if SUCCESS and 0 otherwise.
   */
    int setKeyPair(unsigned char* _privatekey, size_t _size);

    int setKeyPair(BIGNUM* _privatekey);

    bool setKeyPairWIF(const std::string& wif);

/** Return Current Private key of object.
   *  \return BIGNUM of private key or null.
   */
    BIGNUM* getPrivateKey() const;

/** Return Current Public key of object.
   *  \return EC_POINT * of Public key or null.
   */
    const EC_POINT* getPublicKey() const;

    std::string getPrivateKeyHex() const;

    std::string getPrivateKeyWIF_str() const;

    std::unique_ptr<unsigned char[] > getPrivateKeyWIF_bin() const;

    std::string getPrivateKeyBase58Check() const;

    std::string getPublicKeyHex(point_conversion_form_t _pform) const;

    std::string getPublicKeyBase58Check(point_conversion_form_t _pform) const;

    std::unique_ptr<unsigned char[] >
    getPublicKeyRaw(point_conversion_form_t _pform) const;

    std::string getLagacyAddress(
        point_conversion_form_t _pform = POINT_CONVERSION_COMPRESSED) const;

    std::string getSegwitAddress() const;

    std::string getBech32Address() const;

    std::string SignMessage(const std::string msg) const;
};
#endif
