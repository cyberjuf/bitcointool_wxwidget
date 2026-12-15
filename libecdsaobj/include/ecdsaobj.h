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

    /** Generate a new random secp256k1 key pair, replacing the current pair.
     *  \return 1 on success, 0 on failure.
     */
    int genRandomkey();

    /** Set the private key from its big-endian byte representation.
     *  The public key is derived automatically. The input must contain 1 to 32
     *  bytes and represent a valid secp256k1 private key.
     *  \param _privatekey Private-key bytes.
     *  \param _size Number of bytes in _privatekey.
     *  \return 1 on success, 0 on failure.
     */
    int setKeyPair(unsigned char* _privatekey, size_t _size);

    /** Set the private key from a BIGNUM and derive its public key.
     *  The value must be in the range [1, secp256k1_order - 1].
     *  \param _privatekey Private-key integer; it is not modified.
     *  \return 1 on success, 0 on failure.
     */
    int setKeyPair(BIGNUM* _privatekey);

    /** Decode and set a Base58Check-encoded WIF private key.
     *  Updates network and public-key serialization form on success.
     *  \param wif WIF string for mainnet, testnet, or Dogecoin.
     *  \return true if the WIF is valid and the key was set; false otherwise.
     */
    bool setKeyPairWIF(const std::string& wif);

    /** Get the current private key.
     *  \return Borrowed pointer to the key's BIGNUM, or nullptr if no key is set.
     *  Do not free or modify the returned value; it is owned by this object.
     */
    BIGNUM* getPrivateKey() const;

    /** Get the current public key.
     *  \return Borrowed pointer to the public EC_POINT, or nullptr if no key is set.
     *  The returned point is owned by this object and must not be freed.
     */
    const EC_POINT* getPublicKey() const;

    /** Return the private key as hexadecimal text, or an empty string if unset. */
    std::string getPrivateKeyHex() const;

    /** Return the private key as WIF text, or an empty string if unset. */
    std::string getPrivateKeyWIF_str() const;

    /** Return the raw WIF payload bytes, or nullptr if no key is set. */
    std::unique_ptr<unsigned char[] > getPrivateKeyWIF_bin() const;

    /** Return the private key encoded with Base58Check, or empty if unset. */
    std::string getPrivateKeyBase58Check() const;

    /** Serialize the public key as hexadecimal using the requested point form. */
    std::string getPublicKeyHex(point_conversion_form_t _pform) const;

    /** Serialize the public key with Base58Check using the requested point form. */
    std::string getPublicKeyBase58Check(point_conversion_form_t _pform) const;

    /** Return the serialized public key bytes, or nullptr if no key is set. */
    std::unique_ptr<unsigned char[] >
    getPublicKeyRaw(point_conversion_form_t _pform) const;

    /** Return the legacy P2PKH address for the requested public-key form. */
    std::string getLagacyAddress(
        point_conversion_form_t _pform = POINT_CONVERSION_COMPRESSED) const;

    /** Return the native SegWit P2WPKH address for the current public key. */
    std::string getSegwitAddress() const;

    /** Return the Bech32 address for the current public key. */
    std::string getBech32Address() const;

    /** Sign a Bitcoin signed-message payload with the current private key.
     *  \return Base64-encoded compact signature, or an empty string on failure.
     */
    std::string SignMessage(const std::string msg) const;
};
#endif
