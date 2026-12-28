using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using DevsDaddy.Shared.CryptoLibrary.Modules.AES;
using NUnit.Framework;

namespace DevsDaddy.Shared.CryptoLibrary.Tests
{
    public class AESProviderTests
    {
        private const string Key = "unit-test-key";
        private const string Save = "{\"gold\":100,\"level\":3}";

        // Save encrypted by an independent implementation (Python, hashlib + pycryptodome)
        private const string KnownData = "VUNBRVMAAgAAAAPoAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8xbKhBpsCoXsgUO8cB0gKunllFv2S9PLUCKzvydK845ETwzow24M2kwJiQpILimJAo35AoNMOZ//Au0N5FUvW9";
        // Save encrypted by version 1.0.0 with default options and with blockSize = 128
        private const string LegacyData = "BAi4VuvTKUJBnsoOqxYR0muKFIq+zwrzjPWtVbndPiy/C6i+JjWv+XbbVJ+/blEzino4CpmgoG9m0zDIdNdkWsp6oE/2DKbYAqEADXCFxZJ1SlTrinnA316g168x7Dy1";
        private const string LegacyData128 = "1iC66M2jiloRFjvO2CDoAd6OAuZAooWL9+Nt0IjKWsCEnzhRxZwZXu9s7Ci32laqsBcvW0EfkJvueV5rjn0eb3S7eoxblVL8pDflsWkdc4U=";

        // Empty text with PaddingMode.Zeros, and Save with all format options changed
        private const string LegacyEmptyData = "WehhVq0luWbItMKwn9z2qoV0xX1A4YG9ybnUj13WFbLG0CJ64yoZ5wIFsIEcXcopz4YYj/mBsW7gkTpyesXpuA==";
        private const string LegacyCustomData = "/YuHWmJ4rCAm7kYYnFsNq54CNRwBkLhiaOGnmAbzHBinLM5MelzFF6YwqTCrruY4ahNtEE0HGd6HAQyvHUBJ/Q==";

        private const int IterationsOffset = 8;
        private const int SaltOffset = IterationsOffset + 4;
        private const int IvOffset = SaltOffset + 16;
        private const int CipherOffset = IvOffset + 16;

        private static AESProvider Provider(string key = Key, bool legacy = false, int iterations = 1000) {
            return new AESProvider(new AESEncryptionOptions {
                cryptoKey = key, allowLegacyFormat = legacy, keyIterations = iterations
            });
        }

        private static byte[] Part(byte[] data, int offset, int length) {
            byte[] part = new byte[length];
            Array.Copy(data, offset, part, 0, length);
            return part;
        }

        private static string Error(byte[] data) {
            return Assert.Throws<CryptographicException>(() => Provider().DecryptBinary(data)).Message;
        }

        [Test]
        public void EncryptedBinary_OfAnyLength_IsDecrypted() {
            AESProvider provider = Provider(iterations: 1);
            for (int length = 0; length <= 100; length++) {
                byte[] data = new byte[length];
                for (int i = 0; i < length; i++) data[i] = (byte)(i * 7);
                Assert.AreEqual(data, provider.DecryptBinary(provider.EncryptBinary(data)), "Length " + length);
            }
        }

        [Test]
        public void EncryptedString_WithUnicode_IsDecrypted() {
            string text = "\u0418\u0433\u0440\u0430 \u6e38\u620f \ud83d\ude00";
            Assert.AreEqual(text, Provider().DecryptString(Provider().EncryptString(text)));
        }

        [Test]
        public void KnownData_FromIndependentImplementation_IsDecrypted() {
            Assert.AreEqual(Save, Provider().DecryptString(KnownData));
        }

        [Test]
        public void SaltAndIv_AreRandom() {
            byte[] first = Provider().EncryptBinary(new byte[0]);
            byte[] second = Provider().EncryptBinary(new byte[0]);
            Assert.AreNotEqual(Part(first, SaltOffset, 16), Part(second, SaltOffset, 16));
            Assert.AreNotEqual(Part(first, IvOffset, 16), Part(second, IvOffset, 16));
        }

        [Test]
        public void Iterations_AreStoredInHeader() {
            byte[] data = Provider(iterations: 0x1234).EncryptBinary(new byte[0]);
            Assert.AreEqual(new byte[] { 0, 0, 0x12, 0x34 }, Part(data, IterationsOffset, 4));
        }

        [Test]
        public void HugeIterationsInFile_AreRejectedWithoutHanging() {
            byte[] data = Provider().EncryptBinary(new byte[0]);
            new byte[] { 0x00, 0x4C, 0x4B, 0x40 }.CopyTo(data, IterationsOffset); // 5 000 000
            Stopwatch time = Stopwatch.StartNew();
            Assert.Throws<CryptographicException>(() => Provider().DecryptBinary(data));
            Assert.Less(time.ElapsedMilliseconds, 1000);
        }

        [Test]
        public void EveryInvalidData_HasTheSameError() {
            // Different errors for the HMAC and the padding would help an attacker to decrypt data
            byte[] data = Provider().EncryptBinary(new byte[20]);
            string expected = Error(Part(data, 0, data.Length - 1));
            foreach (int offset in new[] { IvOffset, CipherOffset, CipherOffset + 16, CipherOffset + 31, data.Length - 1 }) {
                byte[] changed = (byte[])data.Clone();
                changed[offset] ^= 1;
                Assert.AreEqual(expected, Error(changed), "Byte " + offset);
            }
        }

        [Test]
        public void DamagedBase64_IsRejected() {
            Assert.Throws<CryptographicException>(() => Provider().DecryptString(KnownData.Substring(1)));
            Assert.Throws<CryptographicException>(() => Provider().DecryptString("not base64!"));
            Assert.Throws<CryptographicException>(() => Provider().DecryptString(""));
        }

        [Test]
        public void GoldChangedThroughIv_IsRejected() {
            // This attack changed gold from 100 to 999 without the key in version 1.0.0
            byte[] data = Provider().EncryptBinary(Encoding.UTF8.GetBytes(Save));
            int gold = Save.IndexOf("100", StringComparison.Ordinal);
            for (int i = 0; i < 3; i++) data[IvOffset + gold + i] ^= (byte)("100"[i] ^ "999"[i]);
            Assert.Throws<CryptographicException>(() => Provider().DecryptBinary(data));
        }

        [Test]
        public void AnyChangedByte_IsRejected() {
            byte[] data = Provider(iterations: 1).EncryptBinary(Encoding.UTF8.GetBytes(Save));
            for (int i = 0; i < data.Length; i++) {
                byte[] changed = (byte[])data.Clone();
                changed[i] ^= 1;
                Assert.Throws<CryptographicException>(() => Provider().DecryptBinary(changed), "Byte " + i);
            }
        }

        [Test]
        public void AnyShorterData_IsRejected() {
            byte[] data = Provider(iterations: 1).EncryptBinary(new byte[40]);
            for (int length = 0; length < data.Length; length++) {
                byte[] cut = new byte[length];
                Array.Copy(data, cut, length);
                Assert.Throws<CryptographicException>(() => Provider().DecryptBinary(cut), "Length " + length);
            }
        }

        [Test]
        public void WrongKey_IsRejected() {
            string encrypted = Provider().EncryptString(Save);
            Assert.Throws<CryptographicException>(() => Provider("another-key").DecryptString(encrypted));
        }

        [Test]
        public void IterationsChangedLater_OldDataIsStillDecrypted() {
            string encrypted = Provider(iterations: 2000).EncryptString(Save);
            Assert.AreEqual(Save, Provider(iterations: 1000).DecryptString(encrypted));
        }

        [Test]
        public void InvalidIterations_AreRejected() {
            Assert.Throws<ArgumentOutOfRangeException>(() => Provider(iterations: 0).EncryptString(Save));
            Assert.Throws<ArgumentOutOfRangeException>(() => Provider(iterations: int.MaxValue).EncryptString(Save));
        }

        [Test]
        public void LegacyData_IsRejectedByDefault() {
            Assert.Throws<CryptographicException>(() => Provider().DecryptString(LegacyData));
        }

        [Test]
        public void LegacyData_IsDecryptedWhenAllowed() {
            Assert.AreEqual(Save, Provider(legacy: true).DecryptString(LegacyData));
        }

        [Test]
        public void LegacyData_WithBlockSize128_IsDecryptedWhenAllowed() {
            // Version 1.0.0 could write this data, but failed to read it
            AESProvider provider = new AESProvider(new AESEncryptionOptions {
                cryptoKey = Key, allowLegacyFormat = true, blockSize = 128
            });
            Assert.AreEqual(Save, provider.DecryptString(LegacyData128));
        }

        [Test]
        public void NewData_IsDecryptedWhenLegacyIsAllowed() {
            Assert.AreEqual(Save, Provider(legacy: true).DecryptString(KnownData));
        }

        [Test]
        public void LegacyData_WithCustomOptions_IsDecryptedWhenAllowed() {
            AESProvider provider = new AESProvider(new AESEncryptionOptions {
                cryptoKey = Key, allowLegacyFormat = true, blockSize = 128, bufferKeySize = 16,
                cipherMode = CipherMode.CFB, paddingMode = PaddingMode.ANSIX923
            });
            Assert.AreEqual(Save, provider.DecryptString(LegacyCustomData));
        }

        [Test]
        public void LegacyEmptyData_IsDecryptedWhenAllowed() {
            AESProvider provider = new AESProvider(new AESEncryptionOptions {
                cryptoKey = Key, allowLegacyFormat = true, paddingMode = PaddingMode.Zeros
            });
            Assert.AreEqual("", provider.DecryptString(LegacyEmptyData));
            Assert.Throws<CryptographicException>(() => Provider(legacy: true).DecryptString(LegacyEmptyData));
        }

        [Test]
        public void ChangedData_IsRejectedEvenWhenLegacyIsAllowed() {
            byte[] data = Provider().EncryptBinary(Encoding.UTF8.GetBytes(Save));
            data[CipherOffset] ^= 1;
            Assert.Throws<CryptographicException>(() => Provider(legacy: true).DecryptBinary(data));
        }

        [Test]
        public void Null_IsRejected() {
            Assert.Throws<ArgumentNullException>(() => Provider().EncryptBinary(null));
            Assert.Throws<ArgumentNullException>(() => Provider().DecryptBinary(null));
        }
    }
}
