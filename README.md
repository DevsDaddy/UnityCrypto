# Unity Crypto Library
<img src="https://github.com/DevsDaddy/UnityCrypto/blob/main/DevsDaddy/Shared/CryptoLibrary/Preview.png?raw=true" alt="Unity Crypto Library" style="width: 100%" /><br/>
**Unity Crypto Library** is a set of free and open source **cross-platform tools** for using **cryptographic and hash functions** in your games. 
It also contains helper classes for handling files and web requests for your convenience.

I periodically update possible algorithms based on the latest research in crypto-graphy.

> **Note!** This library supports only Unity 2021+ versions

## Get Started
**Unity Crypto Library** is designed for your application and games security and using only default API's like **System** and **UnityEngine**.

**Installation process:**
- Download and import <a href="https://github.com/DevsDaddy/UnityCrypto/releases">latest release from this page</a>;
- See <a href="#usage">usage examples below</a>;

**Or Using Unity Package Manager:**<br/>
```https://github.com/DevsDaddy/UnityCrypto.git?path=/DevsDaddy/Shared/CryptoLibrary/```

## Usage
**You can use a simple controller for fast encryption/decryption:**
```csharp
// Setup Default Crypto-Provider
CryptoController.SetDefaultProvider(new AESProvider(new AESEncryptionOptions {
    cryptoKey = "myCryptoKey"
}));

// Simple Plain-Text Encryption-Decryption 
string encryptedText = CryptoController.Encrypt("MyTextToEncrypt");
string decryptedText = CryptoController.Decrypt(encryptedText);

// Or with in-line crypto-provider
string encryptedText2 = CryptoController.Encrypt("TextToEncrypt", new AESProvider(new AESEncryptionOptions {
    cryptoKey = "myCryptoKey"
}));
```

**Or initial crypto providers manually:***
```csharp
// Create your provider
AESProvider provider = new AESProvider(new AESEncryptionOptions {
    cryptoKey = "myCryptoKey"
});

// Work with provider
string encryptedText = provider.EncryptString("MyTextToEncrypt");
string decryptedText = provider.DecryptString(encryptedText);
```

**Also you can read/write files using util class (similar like CryptoController just for files):***
```csharp
// Setup Default Crypto-provider for Files
CryptoFile.SetDefaultProvider(new AESProvider(new AESEncryptionOptions {
    cryptoKey = "key"
}));

// Read and Decrypt File
string decryptedText = CryptoFile.ReadText("path_to_encrypted_file");

// Encrypt plain-text and save to file
bool writtenFile = CryptoFile.WriteText("path_to_encrypted_file", decryptedText);
```

## Crypto-Algorithms
**Library contains popular crypto modules:**
- **AES** (Recommended);
- **Triple DES** (Recommended);
- **BlowFish** (Recommended);
- **Twofish** (Recommended);
- **RSA** (Recommended for Web);
- **DES**;
- **Base64**;
- **XOR** (Only strings support, no byte array);

**Code Sample:**
```csharp
string encrypted = CryptoController.Encrypt("TextToEncrypt", new AESProvider(new AESEncryptionOptions {
    cryptoKey = "myCryptoKey"
}));

// Return Encrypted
Debug.Log(encrypted);
```

**Tamper protection (AES):**<br/>
`AESProvider` encrypts with AES-256-CBC and adds an HMAC-SHA256. Data that was modified, damaged or encrypted with another key is not decrypted: the provider throws a `CryptographicException`, and `CryptoFile` logs the error and returns `null`.

Always set your own `cryptoKey`: the default key is public, so it protects nothing. Tamper protection also doesn't stop a player who extracts the key from your game, or who restores an older valid file.

**Migrating AES data from version 1.0.0:**<br/>
> **Breaking change!** The old format had no tamper protection, so it is rejected by default and `CryptoFile` returns `null` for old files. Migrate them before you treat `null` as "no save".

```csharp
AESProvider legacyProvider = new AESProvider(new AESEncryptionOptions {
    cryptoKey = "myCryptoKey",
    allowLegacyFormat = true
});
AESProvider provider = new AESProvider(new AESEncryptionOptions {
    cryptoKey = "myCryptoKey"
});

string data = CryptoFile.ReadText(path, legacyProvider);
// Check that the data is really your save: the old format can't always detect a wrong key or a damaged file
if (data != null && IsValidSave(data)) {
    if (!File.Exists(path + ".bak")) File.Copy(path, path + ".bak");
    CryptoFile.WriteText(path, data, provider);
}
```
Use `allowLegacyFormat` only for the migration and never in your default provider. While it is on, there is effectively no tamper protection, because a file forged in the old format is accepted. Remove the migration code once your players have migrated.

## Hashing
**Library contains popular hashing functions:**
- **SHA1** / **SHA256** / **SHA512** (Recommended);
- **PBKDF2** (Recommended);
- **MD5**;
- **xxHash**;
- **RIPEMD-160**;
- **CRC32**;

**Code Sample:**
```csharp
string hashed = CryptoController.Encrypt("TextToEncrypt", new MD5Provider(new MD5EncryptionOptions { }));

// Return Hashed
Debug.Log(hashed);
```

## Examples
See framework usage examples in other projects:
* <a href="https://github.com/DevsDaddy/GameShield">Game Shield - Unity Game Security and Anti-Cheat Toolkit</a>;

## Coming Soon (TO-DO)
**I plan to add the following functionality in the near future:**
- Sending and accepting encrypted HTTP requests and working with encrypted data on sockets with server examples on NodeJS / CSharp;
- Read / Write files using chunks for large amounts of data;
- New Hashing Modules: Argon2, BCrypt, SCrypt, Whirlpool;
- New Encryption Modules like SPHINCS+;

## Join Community
- <a href="https://discord.gg/xuNTKRDebx">Discord Community</a>

## Support Me
**You can support the development and updating of libraries and assemblies by dropping a coin:**
<table>
  <tr><td>Bitcoin (BTC)</td><td>bc1qef2d34r4xkrm48zknjdjt7c0ea92ay9m2a7q55</td></tr>
  <tr><td>Etherium (ETH)</td><td>0x1112a2Ef850711DF4dE9c432376F255f416ef5d0</td></tr>
  <tr><td>Boosty</td><td>https://boosty.to/devsdaddy</td></tr>
</table>
