using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using DevsDaddy.Shared.CryptoLibrary.Modules.Twofish;
using NUnit.Framework;

namespace DevsDaddy.Shared.CryptoLibrary.Tests
{
    public class TwofishProviderTests
    {
        private const string Save = "{\"gold\":100,\"level\":3}";
        // Save encrypted by an independent implementation (GNU Nettle): IV | ciphertext
        private const string KnownData = "EBESExQVFhcYGRobHB0eH37AAfkBL1KmLy+XFZHSvQ7RXV/zkG1YTx8Mhj20tdcG";

        private static readonly PaddingMode[] Paddings = {
            PaddingMode.PKCS7, PaddingMode.ANSIX923, PaddingMode.ISO10126
        };

        private static byte[] Key(int size = 32) {
            byte[] key = new byte[size];
            for (int i = 0; i < size; i++) key[i] = (byte)i;
            return key;
        }

        private static TwofishProvider Provider(byte[] key = null, CipherMode mode = CipherMode.CBC, PaddingMode padding = PaddingMode.PKCS7) {
            return new TwofishProvider(new TwofishEncryptionOptions {
                cryptoKey = key ?? Key(), mode = mode, padding = padding
            });
        }

        private static byte[] FromHex(string hex) {
            byte[] bytes = new byte[hex.Length / 2];
            for (int i = 0; i < bytes.Length; i++) bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return bytes;
        }

        // Test vectors from the Twofish paper: a zero block encrypted with 128, 192 and 256-bit keys
        private static void CheckVector(string key, string expected) {
            TwofishProvider provider = Provider(FromHex(key), CipherMode.ECB, PaddingMode.None);
            Assert.AreEqual(FromHex(expected), provider.EncryptBinary(new byte[16]));
            Assert.AreEqual(new byte[16], provider.DecryptBinary(FromHex(expected)));
        }

        [Test]
        public void OfficialVector_128BitKey() {
            CheckVector("00000000000000000000000000000000", "9F589F5CF6122C32B6BFEC2F2AE8C35A");
        }

        [Test]
        public void OfficialVector_192BitKey() {
            CheckVector("0123456789ABCDEFFEDCBA98765432100011223344556677", "CFD1D2E5A9BE9CDF501F13B892BD2248");
        }

        [Test]
        public void OfficialVector_256BitKey() {
            CheckVector("0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF", "37527BE0052334B89F0CFCCAE87CFA20");
        }

        [Test]
        public void KnownData_FromIndependentImplementation_IsDecrypted() {
            Assert.AreEqual(Save, Provider().DecryptString(KnownData));
        }

        [Test]
        public void EncryptedBinary_OfAnyLength_IsDecrypted() {
            foreach (int keySize in new[] { 16, 24, 32 })
            foreach (CipherMode mode in new[] { CipherMode.CBC, CipherMode.ECB })
            foreach (PaddingMode padding in Paddings) {
                TwofishProvider provider = Provider(Key(keySize), mode, padding);
                for (int length = 0; length <= 50; length++) {
                    byte[] data = new byte[length];
                    for (int i = 0; i < length; i++) data[i] = (byte)(i * 7);
                    Assert.AreEqual(data, provider.DecryptBinary(provider.EncryptBinary(data)), mode + " " + padding + " " + length);
                }
            }
        }

        [Test]
        public void EncryptedString_IsDecryptedByAnotherProvider() {
            // The IV used to be lost with the provider, so data couldn't be decrypted after a restart
            string text = "MyTextToEncrypt \u6e38\u620f \ud83d\ude00";
            Assert.AreEqual(text, Provider().DecryptString(Provider().EncryptString(text)));
        }

        [Test]
        public void SameText_IsEncryptedDifferently() {
            TwofishProvider provider = Provider();
            Assert.AreNotEqual(provider.EncryptString(Save), provider.EncryptString(Save));
        }

        [Test]
        public void OneProvider_WorksInParallel() {
            TwofishProvider provider = Provider();
            Parallel.For(0, 200, i => {
                string text = Save + i;
                Assert.AreEqual(text, provider.DecryptString(provider.EncryptString(text)));
            });
        }

        [Test]
        public void MissingKey_IsRejected() {
            Assert.Throws<ArgumentException>(() => new TwofishProvider(null));
            Assert.Throws<ArgumentException>(() => new TwofishProvider(new TwofishEncryptionOptions()));
        }

        [Test]
        public void DamagedData_IsRejected() {
            foreach (int length in new[] { 0, 1, 15, 16, 17, 31, 33 })
                Assert.Throws<CryptographicException>(() => Provider().DecryptBinary(new byte[length]), "Length " + length);
            Assert.Throws<CryptographicException>(() => Provider(mode: CipherMode.ECB).DecryptBinary(new byte[0]));
        }

        [Test]
        public void Null_IsRejected() {
            Assert.Throws<ArgumentNullException>(() => Provider().EncryptBinary(null));
            Assert.Throws<ArgumentNullException>(() => Provider().DecryptBinary(null));
        }
    }
}
