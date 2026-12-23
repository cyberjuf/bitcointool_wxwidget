# BTC Address Tool for wxWidgets

BTC Address Tool is a desktop application for generating Bitcoin-style keys and addresses, importing a WIF private key, and signing a message. It is also intended as an educational tool.

![Application screenshot](Screenshot.png)

## Features

- Generate a random private key and display its legacy, SegWit, and Bech32 addresses.
- Derive a key from text entered in the **Brain Wallet** field.
- Import a WIF private key and display the corresponding key and addresses.
- Sign a message and display the Base64-encoded signature.
- Choose Bitcoin mainnet, Bitcoin testnet, or Dogecoin address formats.
- Check the balances of all three generated Bitcoin mainnet addresses with the **Check Value** button. The results include each address and its BTC balance, plus a combined total, using the mempool.space API.
- Display a QR code for each address and private key. Private key QR codes are generated locally and remain sensitive.
- Choose encrypted or unencrypted saving in the **Save File** dialog. Encrypted saves ask for and confirm a password.
- Launching the app again brings the existing window forward instead of opening a duplicate.

## Requirements

You need a C++14 compiler, CMake 3.10 or newer, and these development libraries:

- OpenSSL
- wxWidgets (the `base`, `core`, and `net` components)
- libsecp256k1 (including its headers; used for message signing)
- libcurl (used to retrieve balances from mempool.space)
- libqrencode (used to generate QR codes locally)

Install the corresponding compiler, CMake, and library development packages for your operating system. CMake will report a missing dependency when configuring the project.

## Build

From the repository root, run:

```sh
cmake -S . -B build
cmake --build build
```

The executable is created at `build/wxbtctools.run`.

On Linux Wayland desktops, install the application entry and icon so the window
manager can match the app ID to the Bitcoin logo:

```sh
cmake --install build --prefix "$HOME/.local"
```

## Run

```sh
./build/wxbtctools.run
```

## Security notes

This application handles private keys directly. Unencrypted saves contain private key material, including WIF and hexadecimal forms, in plain text; protect them carefully. Encrypted saves use OpenSSL-compatible AES-256-CBC with PBKDF2-HMAC-SHA256 (100,000 iterations). Keep the password private; it cannot be recovered if lost. The encrypted file can be decrypted with OpenSSL:

```sh
openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -md sha256 \
  -in wallet.enc -out wallet.txt
```

The Brain Wallet feature hashes the entered text to derive a private key. Human-chosen phrases are generally guessable, so this feature is for learning and experimentation; do not use it to protect funds. For real funds, use a reputable wallet and follow its key backup and security guidance.

Signing requires a valid WIF key. Treat the key and generated signature as sensitive data, and verify the message and address before sharing a signature.

## License

This project is distributed under the MIT License. See [LICENSE.md](LICENSE.md).
