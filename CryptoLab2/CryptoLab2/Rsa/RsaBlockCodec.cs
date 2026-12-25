using System.Buffers.Binary;
using System.Numerics;
using CryptoLab2.NumberTheory;

namespace CryptoLab2.Rsa;

public sealed class RsaBlockCodec(INumberTheoryService numbers)
{
    public INumberTheoryService Numbers { get; } = numbers ?? throw new ArgumentNullException(nameof(numbers));

    private static (int Plain, int Cipher) GetWidths(BigInteger modulus, BigInteger exponent)
    {
        if (modulus <= 1 || exponent <= 0)
            throw new ArgumentException("Нужны модуль больше единицы и положительная экспонента.");
        var plain = checked((int)((modulus.GetBitLength() - 1) / 8));
        if (plain == 0)
            throw new InvalidOperationException("Модуль слишком мал для байтового блока.");
        return (plain, modulus.GetByteCount(isUnsigned: true));
    }

    private static void WriteBlock(BigInteger value, Span<byte> destination)
    {
        var length = value.GetByteCount(isUnsigned: true);
        if (length > destination.Length)
            throw new ArgumentException("Представитель превышает указанную ширину блока.");
        destination[..^length].Clear();
        value.TryWriteBytes(destination[^length..], out _, isUnsigned: true, isBigEndian: true);
    }

    public RsaCiphertext Encrypt(ReadOnlySpan<byte> plaintext, RsaPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var (k, c) = GetWidths(key.Modulus, key.Exponent);
        var blocks = plaintext.IsEmpty ? 0 : 1 + (plaintext.Length - 1) / k;
        var data = new byte[checked(blocks * c)];
        var originalLength = plaintext.Length;
        for (var offset = 0; offset < data.Length; offset += c)
        {
            var width = Math.Min(k, plaintext.Length);
            var message = new BigInteger(plaintext[..width], isUnsigned: true, isBigEndian: true);
            WriteBlock(Numbers.ModPow(message, key.Exponent, key.Modulus), data.AsSpan(offset, c));
            plaintext = plaintext[width..];
        }
        return new(originalLength, k, c, data);
    }

    public byte[] Decrypt(RsaCiphertext ciphertext, RsaPrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(ciphertext);
        var (k, c) = GetWidths(key.Modulus, key.Exponent);
        if (ciphertext.PlainBlockSize != k || ciphertext.CipherBlockSize != c ||
            ciphertext.OriginalLength < 0 || ciphertext.OriginalLength > Array.MaxLength || ciphertext.Data is null)
            throw new ArgumentException("Некорректный заголовок RSA.", nameof(ciphertext));

        var length = (int)ciphertext.OriginalLength;
        var blocks = length == 0 ? 0 : 1 + (length - 1) / k;
        if ((long)blocks * c != ciphertext.Data.Length)
            throw new ArgumentException("Длина шифртекста не соответствует заголовку.", nameof(ciphertext));

        var plaintext = new byte[length];
        for (var i = 0; i < blocks; i++)
        {
            var value = new BigInteger(ciphertext.Data.AsSpan(i * c, c), isUnsigned: true, isBigEndian: true);
            if (value >= key.Modulus)
                throw new ArgumentException("Шифроблок должен быть меньше модуля.", nameof(ciphertext));
            var offset = i * k;
            var width = Math.Min(k, length - offset);
            WriteBlock(Numbers.ModPow(value, key.Exponent, key.Modulus), plaintext.AsSpan(offset, width));
        }
        return plaintext;
    }

    public Task EncryptFileAsync(string source, string destination, RsaPublicKey key,
        CancellationToken cancellationToken = default) =>
        ProcessFileAsync(source, destination, key.Modulus, key.Exponent, false, cancellationToken);

    public Task DecryptFileAsync(string source, string destination, RsaPrivateKey key,
        CancellationToken cancellationToken = default) =>
        ProcessFileAsync(source, destination, key.Modulus, key.Exponent, true, cancellationToken);

    private async Task ProcessFileAsync(string source, string destination, BigInteger modulus,
        BigInteger exponent, bool decrypt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var (plain, cipher) = GetWidths(modulus, exponent);
        await using var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, true);

        // Длина исходного файла определяет ширину последнего открытого блока.
        var header = new byte[sizeof(long)];
        long length = input.Length;
        if (decrypt)
        {
            await input.ReadExactlyAsync(header, token);
            length = BinaryPrimitives.ReadInt64LittleEndian(header);
            long payload = input.Length - header.Length;
            if (length < 0 || payload % cipher != 0 ||
                payload / cipher != (length == 0 ? 0 : (length - 1) / plain + 1))
                throw new InvalidDataException("Неверная длина файла RSA.");
        }
        else
            BinaryPrimitives.WriteInt64LittleEndian(header, length);

        await using var output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 65536, true);
        if (!decrypt)
            await output.WriteAsync(header, token);

        int batch = Math.Max(1, 65536 / cipher);
        var buffer = new byte[batch * cipher];
        var result = new byte[buffer.Length];
        var options = new ParallelOptions { CancellationToken = token };
        while (length > 0)
        {
            int bytes = (int)Math.Min(length, batch * plain);
            int blocks = (bytes - 1) / plain + 1;
            int read = decrypt ? blocks * cipher : bytes;
            int write = decrypt ? bytes : blocks * cipher;
            await input.ReadExactlyAsync(buffer.AsMemory(0, read), token);

            Parallel.For(0, blocks, options, i =>
            {
                int width = Math.Min(plain, bytes - i * plain);
                var from = decrypt ? buffer.AsSpan(i * cipher, cipher) : buffer.AsSpan(i * plain, width);
                var to = decrypt ? result.AsSpan(i * plain, width) : result.AsSpan(i * cipher, cipher);
                var value = new BigInteger(from, isUnsigned: true, isBigEndian: true);
                if (value >= modulus)
                    throw new InvalidDataException("Блок RSA должен быть меньше модуля.");
                WriteBlock(Numbers.ModPow(value, exponent, modulus), to);
            });
            await output.WriteAsync(result.AsMemory(0, write), token);
            length -= bytes;
        }
    }
}
