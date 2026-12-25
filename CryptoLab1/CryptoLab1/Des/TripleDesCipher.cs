using CryptoLab1.Core;

namespace CryptoLab1.Des;

public sealed class TripleDesCipher : ISymmetricCipher
{
    private readonly ISymmetricCipher first = DesCipherFactory.Create();
    private readonly ISymmetricCipher second = DesCipherFactory.Create();
    private readonly ISymmetricCipher third = DesCipherFactory.Create();
    public int BlockSizeBytes => 8;

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24))
            throw new ArgumentException("Ключ TripleDES должен содержать 16 или 24 байта.", nameof(key));

        first.SetKey(key[..8]);
        second.SetKey(key[8..16]);
        third.SetKey(key.Length == 16 ? key[..8] : key[16..]);
    }

    public void Encrypt(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> temp = stackalloc byte[8];
        first.Encrypt(input, temp);
        second.Decrypt(temp, temp);
        third.Encrypt(temp, output);
    }

    public void Decrypt(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> temp = stackalloc byte[8];
        third.Decrypt(input, temp);
        second.Encrypt(temp, temp);
        first.Decrypt(temp, output);
    }

    public byte[] Encrypt(byte[] block)
    {
        var result = new byte[8];
        Encrypt(block, result);
        return result;
    }

    public byte[] Decrypt(byte[] block)
    {
        var result = new byte[8];
        Decrypt(block, result);
        return result;
    }
}
