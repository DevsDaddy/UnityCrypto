using System.Security.Cryptography;
using System.Text;
using DevsDaddy.Shared.CryptoLibrary.Core;

namespace DevsDaddy.Shared.CryptoLibrary.Modules.Twofish
{
    [System.Serializable]
    public class TwofishEncryptionOptions : IProviderOptions
    {
        public Encoding encoding = Encoding.UTF8;
        public int keySize = 256;
        public CipherMode mode = CipherMode.CBC;
        public PaddingMode padding = PaddingMode.PKCS7;

        /// <summary>
        /// Not used: every encryption generates a new random IV and stores it with the data
        /// </summary>
        [System.Obsolete("Not used. A random IV is generated for every encryption and stored with the data.")]
        public byte[] IV;

        /// <summary>
        /// Required. 16, 24 or 32 bytes
        /// </summary>
        public byte[] cryptoKey;
    }
}