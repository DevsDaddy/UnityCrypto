using System;
using System.IO;
using System.Security.Cryptography;
using DevsDaddy.Shared.CryptoLibrary.Core;

namespace DevsDaddy.Shared.CryptoLibrary.Modules.Twofish
{
    /// <summary>
    /// Twofish Crypto Provider.
    /// In CBC mode a random IV is stored before the ciphertext. Modified data is not detected.
    /// </summary>
    public class TwofishProvider : ICryptoProvider
    {
        // Provider Options and Worker
        private TwofishEncryptionOptions _options;
        private Twofish _worker;
        private const int BlockSize = 16;

        /// <summary>
        /// Twofish Provider
        /// </summary>
        /// <param name="options"></param>
        public TwofishProvider(TwofishEncryptionOptions options) {
            _options = options ?? new TwofishEncryptionOptions();
            if (_options.cryptoKey == null)
                throw new ArgumentException("TwofishEncryptionOptions.cryptoKey is required, because data can't be decrypted without it.", nameof(options));

            _worker = new Twofish() {
                KeySize = _options.keySize,
                Mode = _options.mode,
                Padding = _options.padding
            };

            _worker.Key = _options.cryptoKey;
        }
        
        /// <summary>
        /// Decrypt text encrypted by Twofish Provider
        /// </summary>
        /// <param name="encryptedString"></param>
        /// <returns></returns>
        public string DecryptString(string encryptedString) {
            byte[] decrypted = DecryptBinary(Convert.FromBase64String(encryptedString));
            return _options.encoding.GetString(decrypted);
        }

        /// <summary>
        /// Decrypt binary data using Twofish Provider to byte array
        /// </summary>
        /// <param name="encryptedBinary"></param>
        /// <returns></returns>
        public byte[] DecryptBinary(byte[] encryptedBinary) {
            if (encryptedBinary == null) throw new ArgumentNullException(nameof(encryptedBinary));

            // In CBC mode the first block is the IV
            int ivSize = _options.mode == CipherMode.CBC ? BlockSize : 0;
            if (encryptedBinary.Length < ivSize || encryptedBinary.Length % BlockSize != 0)
                throw new CryptographicException("The data is damaged or wasn't encrypted by Twofish Provider.");

            byte[] iv = new byte[BlockSize];
            Buffer.BlockCopy(encryptedBinary, 0, iv, 0, ivSize);

            var inputData = new MemoryStream(encryptedBinary, ivSize, encryptedBinary.Length - ivSize);
            var outputData = new MemoryStream();
            using var decryptor = _worker.CreateDecryptor(_worker.Key, iv);
            using (var csRead = new CryptoStream(inputData, decryptor, CryptoStreamMode.Read)) {
                csRead.CopyTo(outputData);
            }
            
            var bytes = outputData.ToArray();
            return bytes;
        }

        /// <summary>
        /// Encrypt Plain-Text using Twofish Provider
        /// </summary>
        /// <param name="decryptedString"></param>
        /// <returns></returns>
        public string EncryptString(string decryptedString) {
            byte[] encrypted = EncryptBinary(_options.encoding.GetBytes(decryptedString));
            return Convert.ToBase64String(encrypted);
        }

        /// <summary>
        /// Encrypt byte array using Twofish Provider
        /// </summary>
        /// <param name="decryptedBinary"></param>
        /// <returns></returns>
        public byte[] EncryptBinary(byte[] decryptedBinary) {
            if (decryptedBinary == null) throw new ArgumentNullException(nameof(decryptedBinary));

            byte[] iv = new byte[BlockSize];
            using (var random = RandomNumberGenerator.Create()) {
                random.GetBytes(iv);
            }

            var dataStream = new MemoryStream(decryptedBinary);
            using var encryptor = _worker.CreateEncryptor(_worker.Key, iv);
            var outDataStream = new MemoryStream();
            // In CBC mode the first block is the IV
            if (_options.mode == CipherMode.CBC) outDataStream.Write(iv, 0, iv.Length);
            using (var csWrite = new CryptoStream(outDataStream, encryptor, CryptoStreamMode.Write)) {
                dataStream.CopyTo(csWrite);
            }
            
            var bytes = outDataStream.ToArray();
            return bytes;
        }
    }
}