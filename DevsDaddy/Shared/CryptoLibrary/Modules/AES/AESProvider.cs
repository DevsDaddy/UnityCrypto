using System;
using System.Security.Cryptography;
using System.Text;
using DevsDaddy.Shared.CryptoLibrary.Core;

namespace DevsDaddy.Shared.CryptoLibrary.Modules.AES
{
    /// <summary>
    /// AES Encryption Provider.
    /// Using for encrypt/decrypt plain text or byte arrays.
    ///
    /// Data is encrypted with AES-256-CBC and authenticated with HMAC-SHA256 (encrypt-then-MAC),
    /// so data that was modified or encrypted with another key is rejected instead of decrypted.
    ///
    /// Format: magic (8) | iterations (4, big-endian) | salt (16) | IV (16) | ciphertext | HMAC (32).
    /// The HMAC covers everything before it.
    /// </summary>
    public class AESProvider : ICryptoProvider
    {
        // "UCAES" + 0x00 + format version (2) + 0x00
        private static readonly byte[] Magic = { 0x55, 0x43, 0x41, 0x45, 0x53, 0x00, 0x02, 0x00 };

        private const int IterationsSize = 4;
        private const int SaltSize = 16;
        private const int BlockSize = 16;
        private const int KeySize = 32;
        private const int TagSize = 32;
        // Limit for the iterations read from a file, because they are used before the file is verified
        private const int MaxIterations = 1000000;

        private AESEncryptionOptions _options;
        
        /// <summary>
        /// AES Cryptography Provider
        /// </summary>
        /// <param name="options"></param>
        public AESProvider(AESEncryptionOptions options = null) {
            _options = options ?? new AESEncryptionOptions();
        }

        /// <summary>
        /// Decrypt AES-encrypted base-64 string to plain-text
        /// </summary>
        /// <param name="encryptedString"></param>
        /// <returns></returns>
        /// <exception cref="CryptographicException">The data was modified, damaged or encrypted with another key</exception>
        public string DecryptString(string encryptedString) {
            byte[] encrypted;
            try {
                encrypted = Convert.FromBase64String(encryptedString);
            }
            catch (FormatException) {
                throw InvalidData();
            }

            return _options.encoding.GetString(DecryptBinary(encrypted));
        }

        /// <summary>
        /// Decrypt AES-encrypted binary
        /// </summary>
        /// <param name="encryptedBinary"></param>
        /// <returns></returns>
        /// <exception cref="CryptographicException">The data was modified, damaged or encrypted with another key</exception>
        public byte[] DecryptBinary(byte[] encryptedBinary) {
            if (encryptedBinary == null) throw new ArgumentNullException(nameof(encryptedBinary));

            // Data with the current header never falls back to the legacy format, even if it is damaged
            if (HasMagic(encryptedBinary)) return DecryptAuthenticated(encryptedBinary);
            if (_options.allowLegacyFormat) return DecryptLegacy(encryptedBinary);

            throw new CryptographicException(
                "The data is damaged or uses the old AES format without tamper protection. " +
                "To migrate old data, set AESEncryptionOptions.allowLegacyFormat to true and encrypt it again.");
        }

        /// <summary>
        /// Encrypt plain-text to AES-encrypted base-64 string
        /// </summary>
        /// <param name="decryptedString"></param>
        /// <returns></returns>
        public string EncryptString(string decryptedString) {
            byte[] encrypted = EncryptBinary(_options.encoding.GetBytes(decryptedString));
            return Convert.ToBase64String(encrypted);
        }

        /// <summary>
        /// Encrypt byte array to AES-encrypted byte array
        /// </summary>
        /// <param name="decryptedBinary"></param>
        /// <returns></returns>
        public byte[] EncryptBinary(byte[] decryptedBinary) {
            if (decryptedBinary == null) throw new ArgumentNullException(nameof(decryptedBinary));

            int iterations = _options.keyIterations;
            if (iterations < 1 || iterations > MaxIterations)
                throw new ArgumentOutOfRangeException(nameof(_options.keyIterations), iterations, "Must be from 1 to " + MaxIterations);

            byte[] salt = new byte[SaltSize];
            byte[] iv = new byte[BlockSize];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create())
            {
                random.GetBytes(salt);
                random.GetBytes(iv);
            }

            DeriveKeys(salt, iterations, out byte[] encryptionKey, out byte[] macKey);

            byte[] cipher;
            using (RijndaelManaged aes = CreateAes())
            using (ICryptoTransform encrypt = aes.CreateEncryptor(encryptionKey, iv))
                cipher = encrypt.TransformFinalBlock(decryptedBinary, 0, decryptedBinary.Length);

            int saltOffset = Magic.Length + IterationsSize;
            int ivOffset = saltOffset + SaltSize;
            int cipherOffset = ivOffset + BlockSize;
            int tagOffset = cipherOffset + cipher.Length;

            byte[] result = new byte[tagOffset + TagSize];
            Buffer.BlockCopy(Magic, 0, result, 0, Magic.Length);
            WriteInt32(result, Magic.Length, iterations);
            Buffer.BlockCopy(salt, 0, result, saltOffset, SaltSize);
            Buffer.BlockCopy(iv, 0, result, ivOffset, BlockSize);
            Buffer.BlockCopy(cipher, 0, result, cipherOffset, cipher.Length);

            using (HMACSHA256 hmac = new HMACSHA256(macKey))
                Buffer.BlockCopy(hmac.ComputeHash(result, 0, tagOffset), 0, result, tagOffset, TagSize);

            return result;
        }

        /// <summary>
        /// Verify the HMAC of the data and decrypt it only if the HMAC is valid
        /// </summary>
        /// <param name="data"></param>
        /// <returns></returns>
        private byte[] DecryptAuthenticated(byte[] data) {
            int saltOffset = Magic.Length + IterationsSize;
            int ivOffset = saltOffset + SaltSize;
            int cipherOffset = ivOffset + BlockSize;
            int tagOffset = data.Length - TagSize;
            int cipherLength = tagOffset - cipherOffset;

            // PKCS7 always adds padding, so there is at least one block
            if (cipherLength < BlockSize || cipherLength % BlockSize != 0) throw InvalidData();

            int iterations = ReadInt32(data, Magic.Length);
            if (iterations < 1 || iterations > MaxIterations) throw InvalidData();

            byte[] salt = new byte[SaltSize];
            byte[] iv = new byte[BlockSize];
            Buffer.BlockCopy(data, saltOffset, salt, 0, SaltSize);
            Buffer.BlockCopy(data, ivOffset, iv, 0, BlockSize);

            DeriveKeys(salt, iterations, out byte[] encryptionKey, out byte[] macKey);

            using (HMACSHA256 hmac = new HMACSHA256(macKey))
            {
                if (!TagEquals(hmac.ComputeHash(data, 0, tagOffset), data, tagOffset)) throw InvalidData();
            }

            using (RijndaelManaged aes = CreateAes())
            using (ICryptoTransform decrypt = aes.CreateDecryptor(encryptionKey, iv))
                return decrypt.TransformFinalBlock(data, cipherOffset, cipherLength);
        }

        /// <summary>
        /// Decrypt data of version 1.0.0: salt | IV | ciphertext. This format can't detect modified data.
        /// </summary>
        /// <param name="data"></param>
        /// <returns></returns>
        private byte[] DecryptLegacy(byte[] data) {
            int saltSize = _options.bufferKeySize;
            int ivSize = _options.blockSize / 8;
            int cipherOffset = saltSize + ivSize;
            if (data.Length < cipherOffset) throw InvalidData();
            // Only these paddings add nothing to empty data
            if (data.Length == cipherOffset && _options.paddingMode != PaddingMode.None && _options.paddingMode != PaddingMode.Zeros)
                throw InvalidData();

            byte[] salt = new byte[saltSize];
            byte[] iv = new byte[ivSize];
            Buffer.BlockCopy(data, 0, salt, 0, saltSize);
            Buffer.BlockCopy(data, saltSize, iv, 0, ivSize);

            using (Rfc2898DeriveBytes deriveBytes = new Rfc2898DeriveBytes(_options.cryptoKey, salt))
            using (RijndaelManaged rij = new RijndaelManaged())
            {
                rij.BlockSize = _options.blockSize;
                rij.KeySize = _options.keySize;
                rij.Mode = _options.cipherMode;
                rij.Padding = _options.paddingMode;

                using (ICryptoTransform decrypt = rij.CreateDecryptor(deriveBytes.GetBytes(_options.bufferKeySize), iv))
                    return decrypt.TransformFinalBlock(data, cipherOffset, data.Length - cipherOffset);
            }
        }

        /// <summary>
        /// Derive independent encryption and HMAC keys from the password.
        /// They also differ from the legacy key, so new data can't be passed off as legacy data.
        /// </summary>
        /// <param name="salt"></param>
        /// <param name="iterations"></param>
        /// <param name="encryptionKey"></param>
        /// <param name="macKey"></param>
        private void DeriveKeys(byte[] salt, int iterations, out byte[] encryptionKey, out byte[] macKey) {
            byte[] masterKey;
            using (Rfc2898DeriveBytes deriveBytes = new Rfc2898DeriveBytes(_options.cryptoKey, salt, iterations, HashAlgorithmName.SHA256))
                masterKey = deriveBytes.GetBytes(KeySize);

            using (HMACSHA256 hmac = new HMACSHA256(masterKey))
            {
                encryptionKey = hmac.ComputeHash(Encoding.ASCII.GetBytes("UnityCrypto.AES.v2.encryption"));
                macKey = hmac.ComputeHash(Encoding.ASCII.GetBytes("UnityCrypto.AES.v2.authentication"));
            }
        }

        /// <summary>
        /// Setup Manager for AES. A block size of 128 bits makes Rijndael the standard AES.
        /// </summary>
        /// <returns></returns>
        private static RijndaelManaged CreateAes() {
            RijndaelManaged aes = new RijndaelManaged();
            aes.BlockSize = BlockSize * 8;
            aes.KeySize = KeySize * 8;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            return aes;
        }

        private static bool HasMagic(byte[] data) {
            if (data.Length < Magic.Length) return false;
            for (int i = 0; i < Magic.Length; i++)
                if (data[i] != Magic[i]) return false;
            return true;
        }

        /// <summary>
        /// Compare HMAC in constant time, so the time doesn't show how many bytes are correct
        /// </summary>
        /// <param name="tag"></param>
        /// <param name="data"></param>
        /// <param name="offset"></param>
        /// <returns></returns>
        private static bool TagEquals(byte[] tag, byte[] data, int offset) {
            int difference = 0;
            for (int i = 0; i < TagSize; i++)
                difference |= tag[i] ^ data[offset + i];
            return difference == 0;
        }

        private static void WriteInt32(byte[] buffer, int offset, int value) {
            buffer[offset] = (byte)(value >> 24);
            buffer[offset + 1] = (byte)(value >> 16);
            buffer[offset + 2] = (byte)(value >> 8);
            buffer[offset + 3] = (byte)value;
        }

        private static int ReadInt32(byte[] buffer, int offset) {
            return (buffer[offset] << 24) | (buffer[offset + 1] << 16) | (buffer[offset + 2] << 8) | buffer[offset + 3];
        }

        // One error for every reason, so it doesn't help to forge data
        private static CryptographicException InvalidData() {
            return new CryptographicException("The data was modified, damaged or encrypted with another key.");
        }
    }
}
