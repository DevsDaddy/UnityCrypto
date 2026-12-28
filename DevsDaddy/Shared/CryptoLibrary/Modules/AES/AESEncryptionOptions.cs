using System.Security.Cryptography;
using System.Text;
using DevsDaddy.Shared.CryptoLibrary.Core;

namespace DevsDaddy.Shared.CryptoLibrary.Modules.AES
{
    [System.Serializable]
    public class AESEncryptionOptions : IProviderOptions
    {
        public string cryptoKey = "AESPassword";
        public Encoding encoding = Encoding.UTF8;

        /// <summary>
        /// PBKDF2-HMAC-SHA256 iterations for newly encrypted data. The value is stored with the data,
        /// so it can be changed at any time without losing access to existing files.
        /// Raise it if the key is a password typed by a player. Every encryption and decryption gets slower.
        /// From 1 to 1000000.
        /// </summary>
        public int keyIterations = 1000;

        /// <summary>
        /// Allow decryption of data written by version 1.0.0, which has no tamper protection.
        /// Enable it only to migrate existing files. While it is on, there is effectively no tamper protection,
        /// because a file forged in the old format is accepted.
        /// </summary>
        public bool allowLegacyFormat = false;

        // New data is always AES-256-CBC with PKCS7 padding, authenticated by HMAC-SHA256

        /// <summary>Only for reading the 1.0.0 format with allowLegacyFormat. Ignored for new data.</summary>
        public int bufferKeySize = 32;
        /// <summary>Only for reading the 1.0.0 format with allowLegacyFormat. Ignored for new data.</summary>
        public int blockSize = 256;
        /// <summary>Only for reading the 1.0.0 format with allowLegacyFormat. Ignored for new data.</summary>
        public int keySize = 256;
        /// <summary>Only for reading the 1.0.0 format with allowLegacyFormat. Ignored for new data.</summary>
        public CipherMode cipherMode = CipherMode.CBC;
        /// <summary>Only for reading the 1.0.0 format with allowLegacyFormat. Ignored for new data.</summary>
        public PaddingMode paddingMode = PaddingMode.PKCS7;
    }
}
