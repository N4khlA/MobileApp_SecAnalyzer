// Source of CryptoChecks.dll, a compiled fixture of tests/test_dotnet.py.
// "Bad" methods use a weak algorithm or mode, "Good" ones do not.
using System.Security.Cryptography;

namespace BankApp
{
    public class Crypto
    {
        public byte[] BadMd5(byte[] data) { return MD5.Create().ComputeHash(data); }
        public byte[] BadMd5Provider(byte[] data)
        {
            using (var md5 = new MD5CryptoServiceProvider()) return md5.ComputeHash(data);
        }
        public ICryptoTransform BadDes(byte[] key) { var d = DES.Create(); d.Key = key; return d.CreateEncryptor(); }
        public ICryptoTransform BadTripleDes() { return TripleDES.Create().CreateEncryptor(); }
        public ICryptoTransform BadEcb(byte[] key)
        {
            var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.ECB;
            return aes.CreateEncryptor();
        }
        public ICryptoTransform GoodCbc(byte[] key, byte[] iv)
        {
            var aes = Aes.Create();
            aes.Key = key; aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            return aes.CreateEncryptor();
        }
        public byte[] GoodSha256(byte[] data) { return SHA256.Create().ComputeHash(data); }
    }
}
