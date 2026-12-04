using CryptoLab1.Core;

namespace CryptoLab3.Tests;

public sealed class RijndaelTests
{
    [Theory]
    [InlineData("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a")]
    [InlineData("000102030405060708090a0b0c0d0e0f1011121314151617", "00112233445566778899aabbccddeeff", "dda97ca4864cdfe06eaf70a0ec0d7191")]
    [InlineData("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089")]
    [InlineData("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e03707344a4093822299f31d", "b24d275489e82bb8f7375e0d5fcdb1f481757c538b65148a")]
    [InlineData("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8", "7d15479076b69a46ffb3b3beae97ad8313f622f67fedb487de9f06b9ed9c8f19")]
    public void MatchesKnownCiphertext(string key, string plaintext, string ciphertext)
    {
        var message = Convert.FromHexString(plaintext);
        var expected = Convert.FromHexString(ciphertext);
        var cipher = new RijndaelCipher(message.Length);
        cipher.SetKey(Convert.FromHexString(key));
        Assert.Equal(expected, cipher.Encrypt(message));
        Assert.Equal(message, cipher.Decrypt(expected));
    }

    [Fact]
    public void AllSizesAndModuliRoundTrip()
    {
        var random = new Random(27);
        int[] sizes = [16, 24, 32];
        foreach (byte modulus in new BinaryPolynomialService().GetIrreducibleModuli())
            foreach (int blockSize in sizes)
            {
                var cipher = new RijndaelCipher(blockSize, modulus);
                foreach (int keySize in sizes)
                {
                    var key = new byte[keySize];
                    random.NextBytes(key);
                    cipher.SetKey(key);
                    var block = new byte[blockSize];
                    for (int i = 0; i < 2; i++)
                    {
                        random.NextBytes(block);
                        Assert.Equal(block, cipher.Decrypt(cipher.Encrypt(block)));
                    }
                }
            }
    }

    [Fact]
    public void ModesAndPaddingsHandleBlockBoundaries()
    {
        const int blockSize = 24;
        foreach (var mode in Enum.GetValues<CipherMode>())
            foreach (var padding in Enum.GetValues<PaddingMode>())
            {
                var context = new CryptoContext(new RijndaelCipher(blockSize), new byte[32], mode, padding);
                foreach (int length in new[] { 0, 1, blockSize, blockSize + 1, 137 })
                {
                    var data = Enumerable.Repeat((byte)45, length).ToArray();
                    Assert.Equal(data, context.Decrypt(context.Encrypt(data)));
                }
            }
    }
}
